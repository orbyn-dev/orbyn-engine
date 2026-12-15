//! Dispatch checks for the live queue.
use super::*;

/// Before dispatching a code, reject expired, consumed or superseded requests.
/// Do not hold locks across SMTP. Verification always rechecks the live challenge.
pub async fn deliver_queued_job(
    pool: &sqlx::PgPool,
    job: &Job,
    secrets: Option<&AuthSecrets>,
    sender: &dyn Sender,
) -> Delivery {
    if job.payload["kind"] == Kind::ApprovalCode.as_str() {
        let active=sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT 1 FROM device_approval_emails e
             JOIN sessions s ON s.id=e.session_id AND s.account_id=e.account_id AND s.device_id=e.device_id
             JOIN devices d ON d.id=e.device_id AND d.account_id=e.account_id
             JOIN accounts a ON a.id=e.account_id
             WHERE e.id=$1 AND e.digest IS NOT NULL AND e.attempts<5
             AND e.sent_at>clock_timestamp()-interval '10 minutes'
             AND s.revoked_at IS NULL AND least(s.expires_at,s.hard_expires_at)>clock_timestamp()
             AND d.state='pending' AND a.deletion_scheduled_at IS NULL)"
        ).bind(job.id).fetch_one(pool).await;
        match active {
            Ok(true) => {}
            Ok(false) => return Delivery::GiveUp("the device code is no longer active".into()),
            Err(_) => return Delivery::Retry("the device code could not be checked".into()),
        }
    }
    deliver(job, secrets, sender).await
}
