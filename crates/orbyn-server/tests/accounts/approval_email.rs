use super::*;
use orbyn_core::sqlx;

const SEND: &str = "/v1/devices/approval-email";
const VERIFY: &str = "/v1/devices/approval-email/verify";

async fn send(server: &Server, session: &Value, method: &str) -> StatusCode {
    server
        .call(
            Method::POST,
            SEND,
            Some(token(session)),
            Some(json!({"method":method})),
        )
        .await
        .0
}

async fn verify(server: &Server, session: &Value, code: &str) -> (StatusCode, Value) {
    server
        .call(
            Method::POST,
            VERIFY,
            Some(token(session)),
            Some(json!({"code":code})),
        )
        .await
}

async fn age(server: &Server, p: &Pair, minutes: i32) {
    sqlx::query("UPDATE device_approval_emails SET sent_at=sent_at-make_interval(mins=>$2) WHERE account_id=$1")
        .bind(p.account_id).bind(minutes).execute(server.db.pool()).await.expect("age");
}

async fn message(server: &Server, p: &Pair, kind: Kind) -> String {
    let mail = server
        .mailbox()
        .await
        .sent()
        .into_iter()
        .rev()
        .find(|m| m.kind == kind && m.to == normalized(&p.email))
        .expect("delivery");
    let rendered = mail
        .render_for(Some("staging"), Some(ACCOUNT_URL))
        .expect("message");
    let value = mail.code.as_deref().expect("value");
    assert!(rendered.text.contains(value) && rendered.html.contains(value));
    assert!(!format!("{mail:?} {rendered:?}").contains(value));
    value.to_owned()
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn only_pending_sessions_can_request_email_approval_and_valid_code_approves_device() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let password = Uuid::new_v4().simple().to_string();
    let email = email();
    let a = DeviceKeys::generate().expect("keys");
    let first = s.register(&email, password.as_bytes(), &a).await;
    let second = DeviceKeys::generate().expect("keys");
    let p = Pair {
        account_id: uuid_of(&first["account_id"]),
        b_session: s.login(&email, password.as_bytes(), &second).await,
        email,
        a,
        a_session: first,
        b: second,
    };
    let b = &p.b_session;
    // Simulate a legacy pending device.
    set_pending(&s, &b["device_id"]).await;
    let (status, pending) = s
        .call(Method::GET, "/v1/devices/current", Some(token(b)), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        pending["capabilities"],
        json!({"version":1,"email_code":"approve","email_link":true,"signed_pairing":true})
    );
    assert_eq!(
        s.call(Method::GET, "/v1/devices", Some(token(b)), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.call(Method::POST, SEND, None, Some(json!({"method":"link"})))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&s, &p.a_session, "code").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.call(
            Method::POST,
            SEND,
            Some(token(b)),
            Some(json!({"method":"code","email":"other@example.com"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (one, two) = tokio::join!(send(&s, b, "code"), send(&s, b, "code"));
    assert!([one, two].contains(&StatusCode::NO_CONTENT));
    assert!([one, two].contains(&StatusCode::TOO_MANY_REQUESTS));
    let code = message(&s, &p, Kind::ApprovalCode).await;
    assert!(code.len() == 8 && code.bytes().all(|c| c.is_ascii_digit()));
    let again = s.login(&p.email, password.as_bytes(), &p.b).await;
    assert_eq!(verify(&s, &again, &code).await.0, StatusCode::BAD_REQUEST);
    let (left, right) = tokio::join!(verify(&s, b, &code), verify(&s, b, &code));
    let (success, failure) = if left.0 == StatusCode::OK {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(
        success,
        (
            StatusCode::OK,
            json!({"email":normalized(&p.email),"trusted_devices":2})
        )
    );
    assert_eq!(failure.0, StatusCode::BAD_REQUEST);
    let (_, current) = s
        .call(Method::GET, "/v1/devices/current", Some(token(b)), None)
        .await;
    assert_eq!(current["device"]["state"], "trusted");
    assert_eq!(
        current["capabilities"],
        json!({"version":1,"email_code":"unavailable","email_link":false,"signed_pairing":true})
    );
    // The newly approved device can now call trusted endpoints.
    assert_eq!(
        s.call(Method::GET, "/v1/devices", Some(token(b)), None)
            .await
            .0,
        StatusCode::OK
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE account_id = $1 AND device_id = $2 AND action = 'device.approved'",
    )
    .bind(p.account_id)
    .bind(uuid_of(&b["device_id"]))
    .fetch_one(s.db.pool())
    .await
    .expect("audit");
    assert_eq!(audited, 1);
    // Once trusted, it can no longer request pending-device approval emails.
    assert_eq!(send(&s, b, "code").await, StatusCode::BAD_REQUEST);

    // Use a second legacy pending device to verify cooldown, code replacement, link, and hourly cap.
    let third = DeviceKeys::generate().expect("keys");
    let c = s.login(&p.email, password.as_bytes(), &third).await;
    set_pending(&s, &c["device_id"]).await;
    assert_eq!(send(&s, &c, "link").await, StatusCode::TOO_MANY_REQUESTS);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, &c, "code").await, StatusCode::NO_CONTENT);
    let replaced = message(&s, &p, Kind::ApprovalCode).await;
    age(&s, &p, 2).await;
    assert_eq!(send(&s, &c, "link").await, StatusCode::NO_CONTENT);
    assert_eq!(
        message(&s, &p, Kind::ApprovalLink).await,
        format!(
            "{ACCOUNT_URL}/#approve-device={}",
            c["device_id"].as_str().expect("device")
        )
    );
    assert_eq!(verify(&s, &c, &replaced).await.0, StatusCode::BAD_REQUEST);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, &c, "code").await, StatusCode::TOO_MANY_REQUESTS);
    age(&s, &p, 61).await;
    assert_eq!(send(&s, &c, "code").await, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn pending_help_enforces_expiry_attempts_deletion_and_revocation() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let p = pair(&s).await;
    let b = &p.b_session;
    set_pending(&s, &b["device_id"]).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    let code = message(&s, &p, Kind::ApprovalCode).await;
    let wrong = if code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    let failure = verify(&s, b, wrong).await;
    assert_eq!(failure.0, StatusCode::BAD_REQUEST);
    for _ in 1..5 {
        assert_eq!(verify(&s, b, wrong).await, failure);
    }
    assert_eq!(verify(&s, b, &code).await, failure);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    let code = message(&s, &p, Kind::ApprovalCode).await;
    age(&s, &p, 11).await;
    assert_eq!(verify(&s, b, &code).await, failure);
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    let code = message(&s, &p, Kind::ApprovalCode).await;
    sqlx::query("UPDATE accounts SET deletion_scheduled_at=now()+interval '7 days' WHERE id=$1")
        .bind(p.account_id)
        .execute(s.db.pool())
        .await
        .expect("schedule");
    assert_eq!(send(&s, b, "link").await, StatusCode::CONFLICT);
    assert_eq!(verify(&s, b, &code).await.0, StatusCode::CONFLICT);
    sqlx::query("UPDATE sessions SET revoked_at=now() WHERE device_id=$1")
        .bind(uuid_of(&b["device_id"]))
        .execute(s.db.pool())
        .await
        .expect("revoke");
    assert_eq!(verify(&s, b, &code).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&s, b, "link").await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_delayed_worker_skips_superseded_and_expired_codes() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let p = pair(&s).await;
    let b = &p.b_session;
    set_pending(&s, &b["device_id"]).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    let count = || async {
        s.mailbox()
            .await
            .sent()
            .iter()
            .filter(|m| m.kind == Kind::ApprovalCode && m.to == normalized(&p.email))
            .count()
    };
    assert_eq!(count().await, 1);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    age(&s, &p, 11).await;
    assert_eq!(count().await, 1);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn new_sign_in_is_trusted_can_be_sas_paired_and_respects_live_device_cap() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let p = pair(&s).await;
    assert_eq!(p.b_session["device_state"], "trusted");

    // Device B can immediately call trusted endpoints, yet has no SAS approval until paired.
    let (status, list) = s
        .call(Method::GET, "/v1/devices", Some(token(&p.b_session)), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let b_entry = list["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|d| d["id"] == p.b_session["device_id"])
        .expect("device B");
    assert_eq!(b_entry["state"], "trusted");
    assert!(b_entry["approved_by"].is_null());

    // SAS peer pairing still works for a trusted device with approved_by IS NULL.
    let approved = s.approve_fully(&p).await;
    assert_eq!(approved["state"], "trusted");
    assert_eq!(approved["approved_by"], p.a_session["device_id"]);

    // Fill the account up to MAX_DEVICES (50) live devices; the next new device sign-in is capped.
    for i in 2..50 {
        let keys = DeviceKeys::generate().expect("keys");
        sqlx::query(
            "INSERT INTO devices (id, account_id, name, platform, signing_key, agreement_key, state)
             VALUES ($1, $2, $3, 'linux', $4, $5, 'trusted')",
        )
        .bind(Uuid::new_v4())
        .bind(p.account_id)
        .bind(format!("extra-{i}"))
        .bind(keys.public().signing.as_slice())
        .bind(keys.public().agreement.as_slice())
        .execute(s.db.pool())
        .await
        .expect("extra device");
    }
    let overflow = DeviceKeys::generate().expect("keys");
    let (login, status, started) = s.login_start(&p.email, b"correct horse").await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let finish = login
        .finish(b"correct horse", &unb64(&started["credential_response"]))
        .expect("finish");
    let (status, body) = s
        .login_finish(&started, &finish.finalization, &overflow)
        .await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &json!("too_many_attempts"))
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_delayed_worker_sends_only_the_latest_live_review_link() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let p = pair(&s).await;
    let b = &p.b_session;
    set_pending(&s, &b["device_id"]).await;
    assert_eq!(send(&s, b, "link").await, StatusCode::NO_CONTENT);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "link").await, StatusCode::NO_CONTENT);
    let count = || async {
        s.mailbox()
            .await
            .sent()
            .iter()
            .filter(|m| m.kind == Kind::ApprovalLink && m.to == normalized(&p.email))
            .count()
    };
    assert_eq!(count().await, 1);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "link").await, StatusCode::NO_CONTENT);
    age(&s, &p, 11).await;
    assert_eq!(count().await, 1);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn signup_dispatch_checks_the_live_code_and_allows_resending_same_code() {
    let _turn = TURN.lock().await;
    let s = server_with(generous()).await;
    for stale in [
        "UPDATE signup_codes SET salt=uuid_send(gen_random_uuid()) WHERE email=$1",
        "UPDATE signup_codes SET expires_at=now() WHERE email=$1",
        "UPDATE signup_codes SET wrong_guesses=10 WHERE email=$1",
        "UPDATE pending_signups SET expires_at=now() WHERE email=$1",
        "DELETE FROM signup_codes WHERE email=$1",
    ] {
        let address = email();
        let _id = start_as(&s, &address, &Uuid::new_v4().to_string()).await;
        sqlx::query(stale)
            .bind(normalized(&address))
            .execute(s.db.pool())
            .await
            .expect("invalidate");
        assert_eq!(mail_counts(&s, &address).await, (0, 0));
    }
    let address = email();
    let (id, code) = start_with_code(&s, &address).await;
    assert_eq!(s.resend(&id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(s.code_for(&address).await, code);
    assert_eq!(mail_counts(&s, &address).await, (2, 0));
    assert_eq!(s.resend(&id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(s.verify(&id, &code).await.0, StatusCode::CREATED);
    assert_eq!(mail_counts(&s, &address).await, (2, 0));
}

#[path = "approval_email/support.rs"]
mod support;
