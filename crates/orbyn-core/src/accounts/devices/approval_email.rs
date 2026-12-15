//! Email approval for legacy pending devices. An eight-digit code approves the pending
//! device for account endpoints; peer E2EE key sharing still requires explicit SAS pairing.
use super::*;
use crate::mail::{self, Kind, Mail};
use subtle::ConstantTimeEq;

fn digits() -> Result<String> {
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        let mut byte = [0];
        getrandom::fill(&mut byte).map_err(|_| AccountError::Internal)?;
        if byte[0] < 250 {
            code.push(char::from(b'0' + byte[0] % 10));
        }
    }
    Ok(code)
}

impl Accounts {
    fn approval_link_origin(&self) -> Option<&str> {
        let base = self.account_url.as_deref()?;
        let url = url::Url::parse(base).ok()?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        (url.origin().ascii_serialization() == base
            && (url.scheme() == "https" || (local && url.scheme() == "http")))
            .then_some(base)
    }

    /// Whether a pending device can request a link for this deployment.
    pub fn approval_link_configured(&self) -> bool {
        self.approval_link_origin().is_some()
    }

    fn approval_digest(&self, session: &Session, id: Uuid, code: &str) -> [u8; 32] {
        let mut data = Vec::with_capacity(72);
        for key in [session.account_id, session.device_id, session.id, id] {
            data.extend_from_slice(key.as_bytes());
        }
        data.extend_from_slice(code.as_bytes());
        self.secrets.digest("device-approval-email/v1", &data)
    }

    async fn pending_email(
        tx: &mut Transaction<'_, Postgres>,
        session: &Session,
    ) -> Result<String> {
        let email = sqlx::query_scalar("SELECT email FROM accounts WHERE id=$1 FOR NO KEY UPDATE")
            .bind(session.account_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(AccountError::Unauthorized)?;
        Self::refuse_during_deletion(tx, session.account_id).await?;
        sqlx::query(
            "SELECT id FROM devices WHERE id=$1 AND account_id=$2 AND state='pending' FOR SHARE",
        )
        .bind(session.device_id)
        .bind(session.account_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AccountError::InvalidRequest)?;
        sqlx::query(
            "SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND device_id=$3
             AND revoked_at IS NULL AND least(expires_at,hard_expires_at)>clock_timestamp() FOR SHARE",
        )
        .bind(session.id)
        .bind(session.account_id)
        .bind(session.device_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AccountError::Unauthorized)?;
        Ok(email)
    }

    /// Queue a review link or an eight-digit approval code to the account's existing address.
    pub async fn send_approval_email(
        &self,
        session: &Session,
        method: &str,
    ) -> Result<Option<crate::accounts::support::Reference>> {
        let mut tx = self.pool.begin().await?;
        let to = Self::pending_email(&mut tx, session).await?;
        sqlx::query("DELETE FROM device_approval_emails WHERE account_id=$1 AND sent_at<=clock_timestamp()-interval '1 hour'")
            .bind(session.account_id).execute(&mut *tx).await?;
        let limited: bool = sqlx::query_scalar(
            "SELECT count(*)>=3 OR count(*) FILTER (WHERE sent_at>clock_timestamp()-interval '1 minute')>0
             FROM device_approval_emails WHERE account_id=$1",
        ).bind(session.account_id).fetch_one(&mut *tx).await?;
        if limited {
            return Err(AccountError::TooManyAttempts);
        }
        let id = Uuid::new_v4();
        let (kind, value, digest) = match method {
            "code" => {
                let code = digits()?;
                let hash = self.approval_digest(session, id, &code);
                (Kind::ApprovalCode, code, Some(hash.to_vec()))
            }
            "link" => {
                let base = self
                    .approval_link_origin()
                    .ok_or(AccountError::InvalidRequest)?;
                (
                    Kind::ApprovalLink,
                    format!("{base}/#approve-device={}", session.device_id),
                    None,
                )
            }
            _ => return Err(AccountError::InvalidRequest),
        };
        sqlx::query(
            "UPDATE device_approval_emails SET digest=NULL WHERE account_id=$1 AND session_id=$2",
        )
        .bind(session.account_id)
        .bind(session.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO device_approval_emails (id,account_id,device_id,session_id,digest)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(id)
        .bind(session.account_id)
        .bind(session.device_id)
        .bind(session.id)
        .bind(digest)
        .execute(&mut *tx)
        .await?;
        mail::enqueue_with_id(
            &mut *tx,
            &self.secrets,
            &Mail {
                kind,
                account: Some(session.account_id),
                to,
                code: Some(value),
            },
            id,
        )
        .await?;
        let reference = self.issue_reference(&mut tx, id, kind.as_str()).await?;
        tx.commit().await?;
        Ok(reference)
    }

    /// Consume one challenge, approve the legacy pending device, and return the account email
    /// and updated trusted-device count.
    pub async fn verify_approval_email(
        &self,
        client: &Client,
        session: &Session,
        code: &str,
    ) -> Result<(String, i64)> {
        let mut tx = self.pool.begin().await?;
        let email = Self::pending_email(&mut tx, session).await?;
        let (id, digest): (Uuid, Vec<u8>) = sqlx::query_as(
            "SELECT id, digest FROM device_approval_emails
             WHERE account_id=$1 AND device_id=$2 AND session_id=$3 AND digest IS NOT NULL
             AND attempts<5 AND sent_at>clock_timestamp()-interval '10 minutes' FOR UPDATE",
        )
        .bind(session.account_id)
        .bind(session.device_id)
        .bind(session.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AccountError::InvalidEmailCode)?;
        let valid = code.len() == 8
            && code.bytes().all(|b| b.is_ascii_digit())
            && bool::from(
                self.approval_digest(session, id, code)
                    .as_slice()
                    .ct_eq(&digest),
            );
        sqlx::query(
            "UPDATE device_approval_emails SET attempts=attempts+1,
             digest=CASE WHEN $2 OR attempts=4 THEN NULL ELSE digest END WHERE id=$1",
        )
        .bind(id)
        .bind(valid)
        .execute(&mut *tx)
        .await?;
        if !valid {
            tx.commit().await?;
            return Err(AccountError::InvalidEmailCode);
        }
        if self.support_environment.is_some() {
            sqlx::query("UPDATE device_support_references SET consumed_at=clock_timestamp() WHERE request_id=$1 AND expires_at>now()")
                .bind(id).execute(&mut *tx).await?;
        }
        sqlx::query(
            "UPDATE devices SET state = 'trusted'
             WHERE id = $1 AND account_id = $2 AND state = 'pending'",
        )
        .bind(session.device_id)
        .bind(session.account_id)
        .execute(&mut *tx)
        .await?;
        self.audit(
            &mut *tx,
            client,
            Some(session.account_id),
            Some(session.device_id),
            AuditAction::DeviceApproved,
        )
        .await?;
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM devices WHERE account_id=$1 AND state='trusted'",
        )
        .bind(session.account_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((email, count))
    }
}
