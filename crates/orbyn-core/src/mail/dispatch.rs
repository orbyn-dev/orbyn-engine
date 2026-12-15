//! Dispatch checks for the live queue.
use super::*;

/// Before dispatching device mail, reject expired, consumed or superseded requests.
/// Do not hold locks across SMTP. Verification always rechecks the live challenge.
pub async fn deliver_queued_job(
    pool: &sqlx::PgPool,
    job: &Job,
    secrets: Option<&AuthSecrets>,
    sender: &dyn Sender,
) -> Delivery {
    let code = job.payload["kind"] == Kind::ApprovalCode.as_str();
    if code || job.payload["kind"] == Kind::ApprovalLink.as_str() {
        let active = sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT 1 FROM device_approval_emails e
             JOIN sessions s ON s.id=e.session_id AND s.account_id=e.account_id AND s.device_id=e.device_id
             JOIN devices d ON d.id=e.device_id AND d.account_id=e.account_id
             JOIN accounts a ON a.id=e.account_id
             WHERE e.id=$1 AND (($2 AND e.digest IS NOT NULL AND e.attempts<5) OR NOT $2)
             AND NOT EXISTS (SELECT 1 FROM device_approval_emails newer
                 WHERE newer.account_id=e.account_id AND newer.session_id=e.session_id
                 AND newer.id<>e.id AND newer.sent_at>=e.sent_at)
             AND e.sent_at>clock_timestamp()-interval '10 minutes'
             AND s.revoked_at IS NULL AND least(s.expires_at,s.hard_expires_at)>clock_timestamp()
             AND d.state='pending' AND a.deletion_scheduled_at IS NULL)"
        ).bind(job.id).bind(code).fetch_one(pool).await;
        match active {
            Ok(true) => {}
            Ok(false) => return Delivery::GiveUp("the device request is no longer active".into()),
            Err(_) => return Delivery::Retry("the device request could not be checked".into()),
        }
    }
    deliver_checked(job, secrets, sender, unix_now(), Some(pool)).await
}

pub(super) async fn deliver_checked(
    job: &Job,
    secrets: Option<&AuthSecrets>,
    sender: &dyn Sender,
    now: u64,
    pool: Option<&sqlx::PgPool>,
) -> Delivery {
    use base64::Engine;
    let Some(kind) = job.payload["kind"].as_str() else {
        return Delivery::GiveUp("the email job has no kind".to_owned());
    };
    let account = job.payload["account"]
        .as_str()
        .and_then(|text| Uuid::parse_str(text).ok());
    let give_up_at = job.payload["give_up_at"].as_u64();
    if give_up_at
        .is_none_or(|at| now > at || (now == at && lifetime(kind) < GIVE_UP_AFTER.as_secs()))
    {
        log_not_sent(kind, account);
        // How long it really waited: from when it was queued (the limit before its give-up time)
        // to now.
        let waited = give_up_at
            .map(|at| now.saturating_sub(at.saturating_sub(lifetime(kind))))
            .unwrap_or(GIVE_UP_AFTER.as_secs());
        return Delivery::GiveUp(format!(
            "it waited in the queue for {} and expired",
            lifetime_words(waited)
        ));
    }
    let Some(parsed) = Kind::parse(kind) else {
        return Delivery::GiveUp("the email job has an unknown kind".to_owned());
    };
    let Some(secrets) = secrets else {
        log_not_sent(kind, account);
        return Delivery::Sent;
    };
    let opened = job.payload["sealed"]
        .as_str()
        .and_then(|text| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(text)
                .ok()
        })
        .and_then(|sealed| secrets.open_mail(&aad(job.id, kind, account), &sealed))
        .and_then(|body| serde_json::from_slice::<Value>(&body).ok());
    let Some(body) = opened else {
        return Delivery::GiveUp("the email could not be opened".to_owned());
    };
    let Some(to) = body["to"].as_str() else {
        return Delivery::GiveUp("the email has no address".to_owned());
    };
    let mail = Mail {
        kind: parsed,
        account,
        to: to.to_owned(),
        code: body["code"].as_str().map(str::to_owned),
    };
    if parsed == Kind::VerifyEmail
        && let Some(pool) = pool
    {
        let (Some(_), Some(code)) = (account, mail.code.as_deref()) else {
            return Delivery::GiveUp("the sign-up message is incomplete".into());
        };
        match secrets.signup_mail_live(pool, to, code).await {
            Ok(true) => {}
            Ok(false) => return Delivery::GiveUp("the sign-up code is no longer active".into()),
            Err(_) => return Delivery::Retry("the sign-up code could not be checked".into()),
        }
    }
    match sender.send(&mail).await {
        Ok(()) => {
            if matches!(parsed, Kind::ApprovalLink | Kind::ApprovalCode)
                && let (Some(pool), Some(handoff)) = (pool, sender.handoff())
            {
                let event = match handoff {
                    Handoff::RelayAccepted => "relay_accepted",
                    Handoff::LogOnly => "log_only",
                };
                // A recording failure after SMTP must not trigger duplicate delivery.
                let _ = sqlx::query(
                    "UPDATE device_support_references SET handoff=$2,handoff_at=clock_timestamp()
                    WHERE request_id=$1 AND handoff IS NULL AND expires_at>clock_timestamp()",
                )
                .bind(job.id)
                .bind(event)
                .execute(pool)
                .await;
            }
            Delivery::Sent
        }
        // Whatever a sender says, the address is taken out of it before it is logged or stored.
        Err(error) if error.permanent => Delivery::GiveUp(scrub_for(&error.reason, &mail.to)),
        Err(error) => Delivery::Retry(scrub_for(&error.reason, &mail.to)),
    }
}
