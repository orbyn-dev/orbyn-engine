//! Session tokens. The token is 32 random bytes, base64url without padding; the
//! database keeps only its SHA-256 digest. A lookup goes through the unique
//! index on the digest of a value the caller cannot choose, so its timing says
//! nothing about stored tokens.

use super::{
    AccountError, Accounts, App, AuditAction, Client, DeviceState, NewSession, Result, Session,
    public_keys,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use orbyn_crypto::DevicePublic;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

/// A session lasts this long after its last use.
pub const SESSION_IDLE_DAYS: i32 = 30;
/// And never longer than this after sign-in.
pub const SESSION_MAX_DAYS: i32 = 365;

fn digest(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

pub(super) async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    device_id: Uuid,
    device_state: DeviceState,
) -> Result<NewSession> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| AccountError::Internal)?;
    let session_id = Uuid::new_v4();
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO sessions (id, token_digest, account_id, device_id, expires_at, hard_expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(days => $5), now() + make_interval(days => $6))
         RETURNING expires_at",
    )
    .bind(session_id)
    .bind(digest(bytes.as_slice()).as_slice())
    .bind(account_id)
    .bind(device_id)
    .bind(SESSION_IDLE_DAYS)
    .bind(SESSION_MAX_DAYS)
    .fetch_one(&mut **tx)
    .await?;
    Ok(NewSession {
        token: URL_SAFE_NO_PAD.encode(bytes.as_slice()),
        session_id,
        account_id,
        device_id,
        device_state,
        expires_at,
    })
}

/// A valid session and its device's keys/label, from [`Accounts::check_session_with_device`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedSession {
    pub id: Uuid,
    pub account_id: Uuid,
    pub device_id: Uuid,
    pub device_state: DeviceState,
    pub app: Option<App>,
    pub keys: DevicePublic,
}

#[derive(sqlx::FromRow)]
struct CheckedSessionRow {
    id: Uuid,
    account_id: Uuid,
    device_id: Uuid,
    state: String,
    app: Option<String>,
    signing_key: Vec<u8>,
    agreement_key: Vec<u8>,
}

fn decode_token_digest(token: &str) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(token.trim())
            .map_err(|_| AccountError::Unauthorized)?,
    );
    if bytes.len() != 32 {
        return Err(AccountError::Unauthorized);
    }
    Ok(digest(&bytes))
}

impl Accounts {
    /// The session for a bearer token, if it is live and its device is not
    /// removed. Each use moves the expiry on, up to the hard limit.
    pub async fn authenticate(&self, token: &str) -> Result<Session> {
        let token_digest = decode_token_digest(token)?;
        let row: Option<(Uuid, Uuid, Uuid, String)> = sqlx::query_as(
            "UPDATE sessions s
             SET last_seen_at = now(),
                 expires_at = LEAST(now() + make_interval(days => $2), s.hard_expires_at)
             FROM devices d
             WHERE s.token_digest = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
               AND d.id = s.device_id AND d.state <> 'removed'
             RETURNING s.id, s.account_id, s.device_id, d.state",
        )
        .bind(token_digest.as_slice())
        .bind(SESSION_IDLE_DAYS)
        .fetch_optional(&self.pool)
        .await?;
        let (id, account_id, device_id, state) = row.ok_or(AccountError::Unauthorized)?;
        Ok(Session {
            id,
            account_id,
            device_id,
            device_state: DeviceState::parse(&state)?,
        })
    }

    /// Like [`Accounts::authenticate`] but read-only: it neither extends the
    /// session nor writes anything, for checks repeated on an open connection.
    pub async fn check_session(&self, token: &str) -> Result<Session> {
        let token_digest = decode_token_digest(token)?;
        let row: Option<(Uuid, Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT s.id, s.account_id, s.device_id, d.state
             FROM sessions s JOIN devices d ON d.id = s.device_id
             WHERE s.token_digest = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
               AND d.state <> 'removed'",
        )
        .bind(token_digest.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let (id, account_id, device_id, state) = row.ok_or(AccountError::Unauthorized)?;
        Ok(Session {
            id,
            account_id,
            device_id,
            device_state: DeviceState::parse(&state)?,
        })
    }

    /// Read-only session and device verification for internal sibling services.
    /// Does not extend `expires_at` or update `last_seen_at`.
    pub async fn check_session_with_device(&self, token: &str) -> Result<CheckedSession> {
        let token_digest = decode_token_digest(token)?;
        let row: CheckedSessionRow = sqlx::query_as(
            "SELECT s.id, s.account_id, s.device_id, d.state, d.app, d.signing_key, d.agreement_key
             FROM sessions s JOIN devices d ON d.id = s.device_id
             WHERE s.token_digest = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
               AND d.state <> 'removed'",
        )
        .bind(token_digest.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AccountError::Unauthorized)?;
        Ok(CheckedSession {
            id: row.id,
            account_id: row.account_id,
            device_id: row.device_id,
            device_state: DeviceState::parse(&row.state)?,
            app: App::parse_opt(row.app.as_deref())?,
            keys: public_keys(&row.signing_key, &row.agreement_key)?,
        })
    }

    /// Signs this session out.
    pub async fn revoke_session(&self, client: &Client, session: &Session) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // The account first, like every writer: a deletion in flight holds it and then waits for
        // the session row, so taking it after the row would deadlock with the deletion.
        sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR SHARE")
            .bind(session.account_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE sessions SET revoked_at = now()
             WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
        )
        .bind(session.id)
        .bind(session.account_id)
        .execute(&mut *tx)
        .await?;
        // A device that signs out gets no more wake-ups, and could not delete its own token
        // afterwards.
        sqlx::query("DELETE FROM push_tokens WHERE device_id = $1")
            .bind(session.device_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM subscriptions WHERE device_id = $1 AND zone_id IS NULL")
            .bind(session.device_id)
            .execute(&mut *tx)
            .await?;
        self.audit(
            &mut *tx,
            client,
            Some(session.account_id),
            Some(session.device_id),
            AuditAction::SessionRevoked,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Signs every session of the account out, this one included. Trusted
    /// devices only, so a pending device cannot sign the others out, and only from a session
    /// that finished its sign-in in the last ten minutes (`reauthentication_required`).
    pub async fn revoke_all_sessions(&self, client: &Client, session: &Session) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        Self::refuse_during_deletion_shared(&mut tx, session.account_id).await?;
        self.require_trusted(&mut tx, session).await?;
        // Only a bearer token is needed otherwise, so the password must have been used lately.
        self.require_recent_sign_in(&mut tx, session).await?;
        let revoked = sqlx::query(
            "UPDATE sessions SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL",
        )
        .bind(session.account_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        // Every device is signed out, so none gets wake-ups.
        sqlx::query("DELETE FROM push_tokens WHERE account_id = $1")
            .bind(session.account_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM subscriptions WHERE account_id = $1 AND zone_id IS NULL")
            .bind(session.account_id)
            .execute(&mut *tx)
            .await?;
        self.audit(
            &mut *tx,
            client,
            Some(session.account_id),
            Some(session.device_id),
            AuditAction::SessionsRevokedAll,
        )
        .await?;
        tx.commit().await?;
        Ok(revoked)
    }
}
