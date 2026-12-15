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

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn operator_scope_audit_and_redaction() {
    use orbyn_core::accounts::operator::Operators;
    let _turn = TURN.lock().await;
    let server = server().await;
    let p = pair(&server).await;
    set_pending(&server, &p.b_session["device_id"]).await;
    let db = &server.db;
    let secrets = AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("secrets");
    let accounts = Accounts::new(db.pool().clone(), secrets).with_support_references("staging");
    let public = router(AppState::new(Arc::new(Up)).with_accounts(accounts), &[]);
    let reference = request(&public, token(&p.b_session), "code")
        .await
        .expect("receipt");
    let health = URL_SAFE_NO_PAD.encode([1; 32]);
    let support = URL_SAFE_NO_PAD.encode([2; 32]);
    let config = "staging:probe:health.read:FAfwN5z_X73FHNLxBREZe2IyOg_t6JMBdZj6fsnNFig,staging:helper:support.read:IaagEqdvWYM4CvcFTjR3kuiGVzISSlAbGev9BebVSdE";
    assert!(Operators::new(db.clone(), "production", config).is_none());
    assert!(Operators::new(db.clone(), "staging", &format!("{config},{config}")).is_none());
    let ops = Operators::new(db.clone(), "staging", config).expect("roles");
    let internal = orbyn_server::internal_router(AppState::new(Arc::new(Up)), Some("hub".into()));
    let private = internal.clone().merge(orbyn_server::operator_router(ops));
    async fn read(
        app: &Router,
        environment: &str,
        token: &str,
        purpose: &str,
        body: &str,
        local: bool,
    ) -> (StatusCode, String) {
        let peer: SocketAddr = if local {
            "127.0.0.1:5555"
        } else {
            "192.0.2.42:5555"
        }
        .parse()
        .expect("address");
        let req = Request::post(format!("/internal/v1/operator/{purpose}"))
            .header("authorization", format!("Bearer {token}"))
            .header("x-orbyn-environment", environment)
            .extension(ConnectInfo(peer))
            .body(Body::from(body.to_owned()))
            .expect("request");
        let response = app.clone().oneshot(req).await.expect("response");
        let status = response.status();
        if status.is_success() {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        (
            status,
            String::from_utf8(
                to_bytes(response.into_body(), 4096)
                    .await
                    .expect("body")
                    .to_vec(),
            )
            .expect("text"),
        )
    }
    for app in [&public, &internal] {
        assert_eq!(
            read(app, "staging", &health, "health", "", true).await.0,
            StatusCode::NOT_FOUND
        );
    }
    for (env, key, action, local) in [
        ("production", &health[..], "health", true),
        ("staging", &health, "approval_code", true),
        ("staging", &support, "health", true),
        ("staging", "hub", "health", true),
        ("staging", token(&p.b_session), "health", true),
        ("staging", &health, "health", false),
    ] {
        assert_eq!(
            read(&private, env, key, action, "", local).await,
            (StatusCode::FORBIDDEN, String::new())
        );
    }
    let stale = Uuid::new_v4();
    sqlx::query("INSERT INTO jobs(id,kind,state,lease_until) VALUES($1,'email','running',now()-interval '1 minute')").bind(stale).execute(db.pool()).await.expect("stale job");
    let (status, body) = read(&private, "staging", &health, "health", "", true).await;
    sqlx::query("DELETE FROM jobs WHERE id=$1")
        .bind(stale)
        .execute(db.pool())
        .await
        .expect("cleanup");
    let sample: Value = serde_json::from_str(&body).expect("sample");
    assert!(
        sample["health"]["stale_leases"]
            .as_i64()
            .expect("stale count")
            >= 1
    );
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("\"migrations_current\":true") && body.contains("\"worker_heartbeat\":null")
    );
    let (status, body) = read(
        &private,
        "staging",
        &support,
        "approval_code",
        &reference,
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"proof\":\"active\"") && !body.contains("queued_seconds"));
    let audit: String = sqlx::query_scalar("SELECT json_agg(a)::text FROM operator_audit a")
        .fetch_one(db.pool())
        .await
        .expect("audit");
    for secret in [&health, &support, &reference, &p.email] {
        assert!(!body.contains(secret) && !audit.contains(secret));
    }
    assert!(audit.contains("attempt") && audit.contains("denied") && audit.contains("found"));
    for purpose in ["approval_link", "approval_code"] {
        let input = if purpose == "approval_link" {
            &reference
        } else {
            "wrong"
        };
        assert_eq!(
            read(&private, "staging", &support, purpose, input, true).await,
            (StatusCode::NOT_FOUND, String::new())
        );
    }
    assert!(
        sqlx::query("UPDATE operator_audit SET actor='bad' WHERE false")
            .execute(db.pool())
            .await
            .is_err()
    );
    // Prevent only the final result from being audited. The successful lookup must be withheld.
    sqlx::query("ALTER TABLE operator_audit ADD CONSTRAINT test_block_result CHECK(outcome<>'found') NOT VALID").execute(db.pool()).await.expect("block result");
    let blocked = read(
        &private,
        "staging",
        &support,
        "approval_code",
        &reference,
        true,
    )
    .await;
    sqlx::query("ALTER TABLE operator_audit DROP CONSTRAINT test_block_result")
        .execute(db.pool())
        .await
        .expect("restore");
    assert_eq!(blocked, (StatusCode::SERVICE_UNAVAILABLE, String::new()));
    db.pool().close().await;
    assert_eq!(
        read(&private, "staging", &health, "health", "", true).await,
        (StatusCode::SERVICE_UNAVAILABLE, String::new())
    );
}
