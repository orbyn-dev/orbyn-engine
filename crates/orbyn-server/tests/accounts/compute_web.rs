//! A real OPAQUE account, one trusted device and one pending device.
use super::*;
use orbyn_core::accounts::oauth::WebClient;
use orbyn_core::sqlx;
use orbyn_server::internal_router;

const ACCOUNT: &str = "https://account-staging.orbyn.dev";
const COMPUTE: &str = "https://compute-staging.orbyn.dev";
const CALLBACK: &str = "https://compute-staging.orbyn.dev/";
const CHECK: &str = "/internal/v1/sessions/check-compute-web";
// RFC 7636 Appendix B
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async fn post(
    app: &Router,
    path: &str,
    origin: &str,
    bearer: &str,
    body: String,
) -> (StatusCode, Value) {
    let internal = path.starts_with("/internal/");
    let form = path == "/v1/oauth/token" || path == "/v1/oauth/revoke";
    let mut req = Request::post(path).header(header::ORIGIN, origin).header(
        header::CONTENT_TYPE,
        if form {
            "application/x-www-form-urlencoded"
        } else {
            "application/json"
        },
    );
    if internal {
        req = req.header("x-orbyn-internal-token", bearer);
    } else if !bearer.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    if !internal && response.status() != StatusCode::NOT_FOUND {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("response JSON")
    };
    (status, body)
}

fn request() -> Value {
    json!({"response_type":"code","client_id":"compute-web","scope":"compute:read",
        "redirect_uri":CALLBACK,"code_challenge_method":"S256","code_challenge":CHALLENGE})
}

async fn issue(app: &Router, session: &str) -> String {
    let (status, body) = post(
        app,
        "/v1/oauth/authorize",
        ACCOUNT,
        session,
        request().to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["expires_in"], 60);
    assert_eq!(body.as_object().expect("object").len(), 2);
    assert!(!body.to_string().contains(session));
    body["code"].as_str().expect("code").to_owned()
}

fn exchange(code: &str) -> String {
    format!(
        "grant_type=authorization_code&client_id=compute-web&redirect_uri={CALLBACK}&code={code}&code_verifier={VERIFIER}"
    )
}

async fn redeem(app: &Router, code: &str) -> (StatusCode, Value) {
    post(app, "/v1/oauth/token", COMPUTE, "", exchange(code)).await
}

async fn check(app: &Router, credential: &str) -> (StatusCode, Value) {
    post(
        app,
        CHECK,
        COMPUTE,
        "private",
        json!({"token":credential}).to_string(),
    )
    .await
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn compute_web_pkce_is_single_use_scoped_and_bound_to_a_live_trusted_session() {
    let _turn = TURN.lock().await;
    let server = server().await;
    let pair = pair(&server).await;
    let parent = token(&pair.a_session);
    let pending = token(&pair.b_session);
    let secrets = AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("secrets");
    let state = AppState::new(Arc::new(Up))
        .with_accounts(Accounts::new(server.db.pool().clone(), secrets))
        .with_compute_web(WebClient::registered("staging", ACCOUNT, CALLBACK).expect("registered"));
    let app = router(state.clone(), &[ACCOUNT.to_owned(), COMPUTE.to_owned()]);
    let internal = internal_router(state.clone(), Some("private".into()));
    let unsecured = internal_router(state, None);

    for (origin, session) in [(COMPUTE, parent), (ACCOUNT, pending), (ACCOUNT, "")] {
        assert!(
            post(
                &app,
                "/v1/oauth/authorize",
                origin,
                session,
                request().to_string()
            )
            .await
            .0
            .is_client_error()
        );
    }
    for (field, value) in [
        ("code_challenge_method", "plain"),
        ("code_challenge", "invalid"),
        (
            "redirect_uri",
            "https://compute-staging.orbyn.dev.evil.example/",
        ),
        ("client_id", "other"),
        ("scope", "compute:write"),
    ] {
        let mut req = request();
        req[field] = json!(value);
        assert_eq!(
            post(
                &app,
                "/v1/oauth/authorize",
                ACCOUNT,
                parent,
                req.to_string()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let code = issue(&app, parent).await;
    for invalid in [
        exchange(&code).replace(VERIFIER, &"a".repeat(43)),
        exchange(&code).replace(CALLBACK, COMPUTE),
        exchange(&code).replace("compute-web", "other"),
        format!("{}&code=bad", exchange(&code)),
    ] {
        assert_eq!(
            post(&app, "/v1/oauth/token", COMPUTE, "", invalid).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        post(&app, "/v1/oauth/token", ACCOUNT, "", exchange(&code))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (first, second) = tokio::join!(redeem(&app, &code), redeem(&app, &code));
    let (ok, other) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(ok.0, StatusCode::OK);
    assert_eq!(other.0, StatusCode::BAD_REQUEST);
    assert_eq!(ok.1["scope"], "compute:read");
    assert_eq!(ok.1["expires_in"], 900);
    let grant = ok.1["access_token"].as_str().expect("grant");
    assert!(grant.starts_with("ocw_") && grant.len() == 47);
    assert!(!ok.1.to_string().contains(parent));
    let (status, view) = check(&internal, grant).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["account_id"], pair.account_id.to_string());
    assert_eq!(view["scope"], "compute:read");
    assert!(matches!(view["expires_in"].as_i64(), Some(1..=900)));
    assert_eq!(view.as_object().expect("object").len(), 3);
    assert_eq!(check(&unsecured, grant).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(check(&internal, parent).await.0, StatusCode::UNAUTHORIZED);
    let body = json!({"token":grant}).to_string();
    assert_eq!(
        post(&internal, CHECK, COMPUTE, "wrong", body.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &internal,
            "/internal/v1/sessions/check",
            COMPUTE,
            "private",
            body
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .call(Method::GET, "/v1/devices/current", Some(grant), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for _ in 0..2 {
        assert_eq!(
            post(
                &app,
                "/v1/oauth/revoke",
                COMPUTE,
                "",
                format!("client_id=compute-web&token={grant}")
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(check(&internal, grant).await.0, StatusCode::UNAUTHORIZED);

    let expired = issue(&app, parent).await;
    sqlx::query("UPDATE oauth_codes SET expires_at=now() WHERE session_id IN (SELECT id FROM sessions WHERE account_id=$1)")
        .bind(pair.account_id).execute(server.db.pool()).await.expect("expire code");
    assert_eq!(redeem(&app, &expired).await.0, StatusCode::BAD_REQUEST);
    let grant = redeem(&app, &issue(&app, parent).await).await.1;
    sqlx::query("UPDATE oauth_grants SET expires_at=now() WHERE session_id IN (SELECT id FROM sessions WHERE account_id=$1)")
        .bind(pair.account_id).execute(server.db.pool()).await.expect("expire grant");
    assert_eq!(
        check(&internal, grant["access_token"].as_str().expect("grant"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // Authorization renews the Account session. Shorten it afterwards so redemption
    // must report the stored grant lifetime rather than the normal fifteen minutes.
    let code = issue(&app, parent).await;
    sqlx::query(
        "UPDATE sessions SET expires_at=now()+interval '2 minutes'
         WHERE account_id=$1 AND device_id=$2",
    )
    .bind(pair.account_id)
    .bind(uuid_of(&pair.a_session["device_id"]))
    .execute(server.db.pool())
    .await
    .expect("shorten parent session");
    let (status, live) = redeem(&app, &code).await;
    assert_eq!(status, StatusCode::OK);
    let lifetime = live["expires_in"].as_i64().expect("issued lifetime");
    assert!((1..=120).contains(&lifetime));
    let (status, checked) = check(&internal, live["access_token"].as_str().expect("grant")).await;
    assert_eq!(status, StatusCode::OK);
    assert!((1..=lifetime).contains(&checked["expires_in"].as_i64().expect("remaining lifetime")));
    let unused = issue(&app, parent).await;
    assert!(
        server
            .call(Method::DELETE, "/v1/sessions/current", Some(parent), None)
            .await
            .0
            .is_success()
    );
    assert_eq!(redeem(&app, &unused).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        check(&internal, live["access_token"].as_str().expect("grant"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}
