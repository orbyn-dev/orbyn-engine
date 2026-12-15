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
    let rendered = mail.render().expect("message");
    let value = mail.code.as_deref().expect("value");
    assert!(rendered.text.contains(value) && rendered.html.contains(value));
    assert!(!format!("{mail:?} {rendered:?}").contains(value));
    value.to_owned()
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn only_pending_sessions_can_request_help_and_email_never_approves() {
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
            json!({"email":normalized(&p.email),"trusted_devices":1})
        )
    );
    assert_eq!(failure.0, StatusCode::BAD_REQUEST);
    let (_, current) = s
        .call(Method::GET, "/v1/devices/current", Some(token(b)), None)
        .await;
    assert_eq!(current["device"]["state"], "pending");
    assert_eq!(
        send(&s, &again, "link").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
    let replaced = message(&s, &p, Kind::ApprovalCode).await;
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "link").await, StatusCode::NO_CONTENT);
    assert_eq!(
        message(&s, &p, Kind::ApprovalLink).await,
        format!(
            "{ACCOUNT_URL}/#approve-device={}",
            b["device_id"].as_str().expect("device")
        )
    );
    assert_eq!(verify(&s, b, &replaced).await.0, StatusCode::BAD_REQUEST);
    age(&s, &p, 2).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::TOO_MANY_REQUESTS);
    age(&s, &p, 61).await;
    assert_eq!(send(&s, b, "code").await, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn pending_help_enforces_expiry_attempts_deletion_and_revocation() {
    let _turn = TURN.lock().await;
    let s = server().await;
    let p = pair(&s).await;
    let b = &p.b_session;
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
