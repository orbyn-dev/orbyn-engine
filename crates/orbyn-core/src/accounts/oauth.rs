//! First-party web delegation. A grant never authenticates an Engine device.
use super::{AccountError, Accounts, DeviceState, Result, Session};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const CLIENT: &str = "compute-web";
pub const SCOPE: &str = "compute:read";
pub const CODE_SECONDS: i32 = 60;
const GRANT_SECONDS: i32 = 900;
pub(super) const ENGINEERING: &str = "engineering";
const ENGINEERING_SECONDS: i32 = 60;
const MAX_ENGINEERING_GRANTS: i64 = 8;
const PREFIX: &str = "ocw_";

/// Registration is explicit. No URL normalization, wildcard or caller-selected origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct WebClient {
    pub account_origin: &'static str,
    pub redirect_uri: &'static str,
}

impl WebClient {
    pub fn registered(environment: &str, account: &str, redirect: &str) -> Option<Self> {
        [
            (
                "staging",
                "http://127.0.0.1:5174",
                "http://127.0.0.1:19090/",
            ),
            (
                "staging",
                "https://account-staging.orbyn.dev",
                "https://compute-staging.orbyn.dev/",
            ),
            (
                "production",
                "https://account.orbyn.dev",
                "https://compute.orbyn.dev/",
            ),
        ]
        .into_iter()
        .find(|entry| *entry == (environment, account, redirect))
        .map(|(_, account_origin, redirect_uri)| Self {
            account_origin,
            redirect_uri,
        })
    }

    pub fn compute_origin(self) -> &'static str {
        self.redirect_uri.trim_end_matches('/')
    }
}

fn random_secret(prefix: &str) -> Result<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| AccountError::Internal)?;
    Ok(format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(bytes.as_slice())
    ))
}

fn digest(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

impl Accounts {
    pub async fn authorize_web(
        &self,
        session: &Session,
        client: WebClient,
        challenge: &str,
    ) -> Result<String> {
        if session.device_state != DeviceState::Trusted {
            return Err(AccountError::DeviceNotTrusted);
        }
        let challenge = URL_SAFE_NO_PAD
            .decode(challenge)
            .map_err(|_| AccountError::InvalidRequest)?;
        if challenge.len() != 32 {
            return Err(AccountError::InvalidRequest);
        }
        let code = random_secret("")?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM oauth_codes WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM oauth_grants WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        let inserted = sqlx::query(
            "INSERT INTO oauth_codes (code_digest, session_id, client_id, redirect_uri, scope, challenge, expires_at)
             SELECT $1, s.id, $2, $3, $4, $5, now() + make_interval(secs => $6)
             FROM sessions s JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
             WHERE s.id=$7 AND s.account_id=$8 AND s.device_id=$9 AND s.revoked_at IS NULL
               AND LEAST(s.expires_at,s.hard_expires_at)>now() AND d.state='trusted'",
        )
        .bind(digest(&code))
        .bind(CLIENT)
        .bind(client.redirect_uri)
        .bind(SCOPE)
        .bind(challenge)
        .bind(f64::from(CODE_SECONDS))
        .bind(session.id)
        .bind(session.account_id)
        .bind(session.device_id)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Err(AccountError::Unauthorized);
        }
        tx.commit().await?;
        Ok(code)
    }

    pub async fn exchange_web(
        &self,
        client: WebClient,
        code: &str,
        verifier: &str,
    ) -> Result<(String, i32)> {
        if code.len() != 43
            || !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(AccountError::InvalidRequest);
        }
        let token = random_secret(PREFIX)?;
        // One SQL statement owns consumption and issuance, including concurrent redemptions.
        let expires_in = sqlx::query_scalar(
            "WITH used AS (
                DELETE FROM oauth_codes
                WHERE code_digest=$1 AND client_id=$2 AND redirect_uri=$3 AND scope=$4
                  AND challenge=$5 AND expires_at>clock_timestamp()
                RETURNING session_id, client_id, redirect_uri, scope
             )
             INSERT INTO oauth_grants (token_digest, session_id, client_id, redirect_uri, scope, expires_at)
             SELECT $6, s.id, used.client_id, used.redirect_uri, used.scope,
                    LEAST(s.expires_at,s.hard_expires_at,now()+make_interval(secs => $7))
             FROM used JOIN sessions s ON s.id=used.session_id
             JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
             WHERE s.revoked_at IS NULL AND LEAST(s.expires_at,s.hard_expires_at)>now() AND d.state='trusted'
             RETURNING ceil(extract(epoch FROM expires_at - now()))::int",
        )
        .bind(digest(code))
        .bind(CLIENT)
        .bind(client.redirect_uri)
        .bind(SCOPE)
        .bind(digest(verifier))
        .bind(digest(&token))
        .bind(f64::from(GRANT_SECONDS))
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AccountError::InvalidRequest)?;
        Ok((token, expires_in))
    }

    /// The native workbench can read Hub status without forwarding its Engine session.
    /// Only the app signed at device enrollment counts. Checking never renews the parent.
    pub async fn engineering_compute(
        &self,
        client: WebClient,
        bearer: &str,
    ) -> Result<(String, i32)> {
        let session = self.check_session(bearer).await?;
        let mut tx = self.pool.begin().await?;
        // Serialize the cap per session, including simultaneous requests by local tools.
        sqlx::query_scalar::<_, Uuid>(
            "SELECT s.id FROM sessions s
             JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
             WHERE s.id=$1 AND s.revoked_at IS NULL
               AND LEAST(s.expires_at,s.hard_expires_at)>clock_timestamp()
               AND d.state='trusted' AND d.app=$2 FOR UPDATE OF s",
        )
        .bind(session.id)
        .bind(ENGINEERING)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AccountError::Unauthorized)?;
        sqlx::query("DELETE FROM oauth_grants WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        let active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth_grants
             WHERE session_id=$1 AND client_id=$2 AND expires_at>clock_timestamp()",
        )
        .bind(session.id)
        .bind(ENGINEERING)
        .fetch_one(&mut *tx)
        .await?;
        if active >= MAX_ENGINEERING_GRANTS {
            return Err(AccountError::TooManyAttempts);
        }
        let token = random_secret(PREFIX)?;
        let expires_in = sqlx::query_scalar(
            "INSERT INTO oauth_grants (token_digest, session_id, client_id, redirect_uri, scope, expires_at)
             SELECT $1, s.id, $2, $3, $4,
                    LEAST(s.expires_at,s.hard_expires_at,statement_timestamp()+make_interval(secs => $5))
             FROM sessions s JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
             WHERE s.id=$6 AND s.revoked_at IS NULL
               AND LEAST(s.expires_at,s.hard_expires_at)>statement_timestamp()
               AND d.state='trusted' AND d.app=$2
             RETURNING ceil(extract(epoch FROM expires_at - statement_timestamp()))::int",
        )
        .bind(digest(&token))
        .bind(ENGINEERING)
        .bind(client.redirect_uri)
        .bind(SCOPE)
        .bind(f64::from(ENGINEERING_SECONDS))
        .bind(session.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AccountError::Unauthorized)?;
        tx.commit().await?;
        Ok((token, expires_in))
    }

    pub async fn check_web(&self, client: WebClient, token: &str) -> Result<(Uuid, i32)> {
        if !token.starts_with(PREFIX) || token.len() != PREFIX.len() + 43 {
            return Err(AccountError::Unauthorized);
        }
        sqlx::query_as(
            "SELECT s.account_id, ceil(extract(epoch FROM LEAST(g.expires_at,s.expires_at,s.hard_expires_at)-now()))::int
             FROM oauth_grants g JOIN sessions s ON s.id=g.session_id
             JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
             WHERE g.token_digest=$1 AND g.redirect_uri=$3 AND g.scope=$4
               AND (g.client_id=$2 OR (g.client_id=$5 AND d.app=$5))
               AND s.revoked_at IS NULL AND d.state='trusted'
               AND LEAST(g.expires_at,s.expires_at,s.hard_expires_at)>now()",
        )
        .bind(digest(token))
        .bind(CLIENT)
        .bind(client.redirect_uri)
        .bind(SCOPE)
        .bind(ENGINEERING)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AccountError::Unauthorized)
    }

    pub async fn revoke_web(&self, client: WebClient, token: &str) -> Result<()> {
        sqlx::query("DELETE FROM oauth_grants WHERE token_digest=$1 AND client_id=$2 AND redirect_uri=$3 AND scope=$4")
        .bind(digest(token))
        .bind(CLIENT)
        .bind(client.redirect_uri)
        .bind(SCOPE)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
