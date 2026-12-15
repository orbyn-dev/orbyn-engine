use super::*;
use orbyn_core::{
    accounts::support::lookup,
    mail::{self, Handoff, Mail, SendFuture, Sender},
};

const HEADER: &str = "x-orbyn-support-reference";

async fn request(app: &Router, token: &str, method: &str) -> Option<String> {
    let req = Request::post(SEND)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"method":method}).to_string()))
        .expect("request");
    let res = app.clone().oneshot(req).await.expect("response");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    res.headers().get(HEADER).map(|value| {
        assert!(value.is_sensitive());
        value.to_str().expect("header").to_owned()
    })
}

struct Relay(Capture);
impl Sender for Relay {
    fn handoff(&self) -> Option<Handoff> {
        Some(Handoff::RelayAccepted)
    }
    fn send<'a>(&'a self, mail: &'a Mail) -> SendFuture<'a> {
        self.0.send(mail)
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn references_are_opt_in_redacted_and_bound_to_the_request() {
    let _turn = TURN.lock().await;
    let mut server = server().await;
    let p = pair(&server).await;
    let b = token(&p.b_session);
    set_pending(&server, &p.b_session["device_id"]).await;
    let pool = server.db.pool();
    assert!(request(&server.app, b, "link").await.is_none());
    age(&server, &p, 2).await;
    let secrets = || AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("secrets");
    let accounts = Accounts::new(pool.clone(), secrets())
        .with_account_url(ACCOUNT_URL)
        .with_support_references("staging");
    let app = router(AppState::new(Arc::new(Up)).with_accounts(accounts), &[]);
    server.app = app.clone();
    let link = request(&app, b, "link").await.expect("reference");
    let get = || lookup(pool, "staging", "approval_link", &link);
    let first = get().await.expect("lookup").expect("live");
    assert_eq!(first.queue, "queued");
    assert_eq!(first.proof, "review_only");
    assert!(first.handoff.is_none());
    for (seconds, expected) in [(60, "running"), (-1, "unknown")] {
        sqlx::query("UPDATE jobs SET state='running',leased_by='fixture',lease_until=now()+make_interval(secs=>$2)
            WHERE id IN (SELECT request_id FROM device_support_references r JOIN device_approval_emails e ON e.id=r.request_id WHERE e.account_id=$1)")
            .bind(p.account_id).bind(f64::from(seconds)).execute(pool).await.expect("set lease");
        assert_eq!(get().await.expect("lookup").expect("live").queue, expected);
    }
    sqlx::query("UPDATE jobs SET state='queued',leased_by=NULL,lease_until=NULL
        WHERE id IN (SELECT request_id FROM device_support_references r JOIN device_approval_emails e ON e.id=r.request_id WHERE e.account_id=$1)")
        .bind(p.account_id).execute(pool).await.expect("reset lease");
    for (env, purpose, value) in [
        ("production", "approval_link", link.as_str()),
        ("staging", "approval_code", &link),
        (
            "staging",
            "approval_link",
            "00000000000000000000000000000000",
        ),
    ] {
        assert!(
            lookup(pool, env, purpose, value)
                .await
                .expect("lookup")
                .is_none()
        );
    }
    mail::deliver_queued(pool, &secrets(), &mail::LogOnly)
        .await
        .expect("dispatch");
    assert_eq!(
        get()
            .await
            .expect("lookup")
            .expect("live")
            .handoff
            .as_deref(),
        Some("log_only")
    );
    age(&server, &p, 2).await;
    let reference = request(&app, b, "code").await.expect("reference");
    assert_ne!(reference, link);
    assert_eq!(get().await.expect("lookup").expect("live").proof, "stale");
    let relay = Relay(Capture::default());
    mail::deliver_queued(pool, &secrets(), &relay)
        .await
        .expect("dispatch");
    let code = relay
        .0
        .sent()
        .into_iter()
        .find(|m| m.kind == Kind::ApprovalCode && m.to == normalized(&p.email))
        .expect("mail")
        .code
        .expect("code");
    let read = || lookup(pool, "staging", "approval_code", &reference);
    let result = read().await.expect("lookup").expect("live");
    assert_eq!(result.handoff.as_deref(), Some("relay_accepted"));
    assert!(result.handoff_seconds_ago.is_some());
    assert_eq!(result.proof, "active");
    assert_eq!(verify(&server, &p.b_session, &code).await.0, StatusCode::OK);
    let consumed = read().await.expect("lookup").expect("live");
    assert_eq!(consumed.proof, "consumed");
    assert!(consumed.consumed_seconds_ago.is_some());
    age(&server, &p, 11).await;
    assert_eq!(get().await.expect("lookup").expect("live").proof, "expired");
    sqlx::query("UPDATE device_support_references SET expires_at=now() WHERE request_id IN (SELECT id FROM device_approval_emails WHERE account_id=$1)").bind(p.account_id).execute(pool).await.expect("expire");
    assert!(read().await.expect("lookup").is_none());
    // A worker can purge the expired digests without the API issuing another reference.
    orbyn_core::accounts::limits::prune(pool)
        .await
        .expect("periodic cleanup");
    let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM device_support_references r JOIN device_approval_emails e ON e.id=r.request_id WHERE e.account_id=$1")
        .bind(p.account_id).fetch_one(pool).await.expect("receipt count");
    assert_eq!(remaining, 0);
}
