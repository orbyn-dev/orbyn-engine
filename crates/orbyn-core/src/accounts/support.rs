//! Optional support evidence. No authorization or public lookup is provided here.
use super::{AccountError, Accounts, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub struct Reference(String);
impl Reference {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Accounts {
    pub fn with_support_references(mut self, environment: &'static str) -> Self {
        if matches!(environment, "production" | "staging") {
            self.support_environment = Some(environment);
        }
        self
    }

    pub(super) async fn issue_reference(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        purpose: &str,
    ) -> Result<Option<Reference>> {
        let Some(environment) = self.support_environment else {
            return Ok(None);
        };
        let mut bytes = [0u8; 24];
        getrandom::fill(&mut bytes).map_err(|_| AccountError::Internal)?;
        let reference = Reference(URL_SAFE_NO_PAD.encode(bytes));
        sqlx::query("INSERT INTO device_support_references (digest,request_id,environment,purpose,expires_at)
            VALUES ($1,$2,$3,$4,clock_timestamp()+interval '15 minutes')")
            .bind(Sha256::digest(reference.expose().as_bytes()).to_vec())
            .bind(id).bind(environment).bind(purpose).execute(&mut **tx).await?;
        Ok(Some(reference))
    }
}

#[derive(sqlx::FromRow)]
pub struct Evidence {
    pub queue: String,
    pub handoff: Option<String>,
    pub proof: String,
    pub requested_seconds_ago: i64,
    pub handoff_seconds_ago: Option<i64>,
    pub consumed_seconds_ago: Option<i64>,
}

/// Caller must first authorize and durably audit the operator request. An opaque
/// reference is never authorization. Do not expose this function to product routes.
pub async fn lookup(
    pool: &PgPool,
    environment: &str,
    purpose: &str,
    reference: &str,
) -> std::result::Result<Option<Evidence>, sqlx::Error> {
    if reference.len() != 32 {
        return Ok(None);
    }
    sqlx::query_as("SELECT
        CASE j.state WHEN 'queued' THEN 'queued' WHEN 'running' THEN
             CASE WHEN j.lease_until>statement_timestamp() THEN 'running' ELSE 'unknown' END
             WHEN 'done' THEN 'done' WHEN 'failed' THEN 'failed' ELSE 'unknown' END AS queue,
        r.handoff,
        CASE WHEN r.consumed_at IS NOT NULL THEN 'consumed'
             WHEN e.sent_at+interval '10 minutes'<=statement_timestamp() THEN 'expired'
             WHEN d.state IS DISTINCT FROM 'pending' OR s.id IS NULL OR s.revoked_at IS NOT NULL
               OR least(s.expires_at,s.hard_expires_at)<=statement_timestamp()
               OR a.deletion_scheduled_at IS NOT NULL
               OR (r.purpose='approval_code' AND (e.digest IS NULL OR e.attempts>=5))
               OR EXISTS (SELECT 1 FROM device_approval_emails newer
                   WHERE newer.account_id=e.account_id AND newer.session_id=e.session_id
                   AND newer.id<>e.id AND newer.sent_at>=e.sent_at) THEN 'stale'
             WHEN r.purpose='approval_link' THEN 'review_only' ELSE 'active' END AS proof,
        floor(extract(epoch FROM statement_timestamp()-e.sent_at))::bigint AS requested_seconds_ago,
        floor(extract(epoch FROM statement_timestamp()-r.handoff_at))::bigint AS handoff_seconds_ago,
        floor(extract(epoch FROM statement_timestamp()-r.consumed_at))::bigint AS consumed_seconds_ago
        FROM device_support_references r JOIN device_approval_emails e ON e.id=r.request_id
        JOIN accounts a ON a.id=e.account_id
        LEFT JOIN jobs j ON j.id=e.id
        LEFT JOIN sessions s ON s.id=e.session_id AND s.account_id=e.account_id AND s.device_id=e.device_id
        LEFT JOIN devices d ON d.id=e.device_id AND d.account_id=e.account_id
        WHERE r.digest=$1 AND r.environment=$2 AND r.purpose=$3 AND r.expires_at>statement_timestamp()")
        .bind(Sha256::digest(reference.as_bytes()).to_vec()).bind(environment).bind(purpose).fetch_optional(pool).await
}
