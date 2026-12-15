use super::*;

async fn access(app: &Router, bearer: &str, revoke: Option<&str>) -> (StatusCode, Value) {
    let request = match revoke {
        Some(id) => Request::delete(format!("/v1/accounts/grants/{id}")),
        None => Request::get("/v1/accounts/access"),
    }
    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
    .extension(ConnectInfo(SocketAddr::new(random_ip(), 40_000)))
    .body(Body::empty())
    .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.expect("body");
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("JSON")
        },
    )
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn account_access_lists_only_live_owned_grants_and_revokes_one() {
    let _turn = TURN.lock().await;
    let server = server_with(roomy()).await;
    let owner = pair(&server).await;
    let other = pair(&server).await;
    let parent = token(&owner.a_session);
    let sibling = token(&owner.b_session);
    let foreign = token(&other.a_session);
    let secrets = AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("secrets");
    let state = AppState::new(Arc::new(Up))
        .with_accounts(Accounts::new(server.db.pool().clone(), secrets))
        .with_compute_web(WebClient::registered("staging", ACCOUNT, CALLBACK).expect("registered"));
    let app = router(state.clone(), &[ACCOUNT.to_owned(), COMPUTE.to_owned()]);
    let internal = internal_router(state, Some("private".into()));
    let first = redeem(&app, &issue(&app, parent).await).await.1;
    let grant = first["access_token"].as_str().expect("credential");
    let second = redeem(&app, &issue(&app, parent).await).await.1;
    let survivor = second["access_token"].as_str().expect("credential");
    let (status, list) = access(&app, sibling, None).await;
    assert_eq!(status, StatusCode::OK);
    let sessions = list["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    for s in sessions {
        assert_eq!(s.as_object().expect("session").len(), 5);
        assert_eq!(s["current"], s["device_id"] == owner.b_session["device_id"]);
        uuid_of(&s["id"]);
    }
    let grants = list["grants"].as_array().expect("grants");
    assert_eq!(grants.len(), 2);
    for g in grants {
        assert_eq!(g.as_object().expect("grant").len(), 6);
        uuid_of(&g["id"]);
        assert_eq!(g["origin"], COMPUTE);
        assert_eq!(g["scope"], "compute:read");
        assert_eq!(g["device_id"], owner.a_session["device_id"]);
        assert_eq!(g["client_id"], "compute-web");
    }
    for secret in [grant, survivor, parent, sibling, "redirect_uri", "digest"] {
        assert!(!list.to_string().contains(secret));
    }
    let id = grants[0]["id"].as_str().expect("id");
    assert_eq!(access(&app, foreign, None).await.1["grants"], json!([]));
    assert_eq!(
        access(&app, foreign, Some(id)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(access(&app, grant, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        access(&app, grant, Some(id)).await.0,
        StatusCode::UNAUTHORIZED
    );
    set_pending(&server, &owner.b_session["device_id"]).await;
    for target in [None, Some(id)] {
        assert_eq!(access(&app, sibling, target).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        access(&app, parent, Some(id)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        access(&app, parent, Some(id)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        access(&app, parent, None).await.1["grants"]
            .as_array()
            .expect("remaining")
            .len(),
        1
    );
    let mut codes = [
        check(&internal, grant).await.0,
        check(&internal, survivor).await.0,
    ];
    codes.sort();
    assert_eq!(codes, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    let remaining = grants[1]["id"].as_str().expect("id");
    sqlx::query("UPDATE accounts SET deletion_scheduled_at=now()+interval '1 day' WHERE id=$1")
        .bind(owner.account_id)
        .execute(server.db.pool())
        .await
        .expect("schedule");
    assert_eq!(
        access(&app, parent, Some(remaining)).await.0,
        StatusCode::CONFLICT
    );
    sqlx::query("UPDATE accounts SET deletion_scheduled_at=NULL WHERE id=$1")
        .bind(owner.account_id)
        .execute(server.db.pool())
        .await
        .expect("cancel");
    sqlx::query("UPDATE oauth_grants SET expires_at=now() WHERE id=$1")
        .bind(uuid_of(&grants[1]["id"]))
        .execute(server.db.pool())
        .await
        .expect("expire");
    assert_eq!(access(&app, parent, None).await.1["grants"], json!([]));
    assert_eq!(
        access(&app, parent, Some(remaining)).await.0,
        StatusCode::NOT_FOUND
    );
    sqlx::query("UPDATE sessions SET revoked_at=now() WHERE device_id=$1")
        .bind(uuid_of(&owner.b_session["device_id"]))
        .execute(server.db.pool())
        .await
        .expect("revoke");
    assert_eq!(
        access(&app, parent, None).await.1["sessions"]
            .as_array()
            .expect("live sessions")
            .len(),
        1
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn inactive_parents_hide_grants_and_prevent_revocation_by_id() {
    let _turn = TURN.lock().await;
    let server = server_with(roomy()).await;
    let owner = pair(&server).await;
    let parent = token(&owner.a_session);
    let sibling = token(&owner.b_session);
    let secrets = AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("secrets");
    let state = AppState::new(Arc::new(Up))
        .with_accounts(Accounts::new(server.db.pool().clone(), secrets))
        .with_compute_web(WebClient::registered("staging", ACCOUNT, CALLBACK).expect("registered"));
    let app = router(state, &[ACCOUNT.to_owned(), COMPUTE.to_owned()]);
    assert_eq!(
        redeem(&app, &issue(&app, parent).await).await.0,
        StatusCode::OK
    );
    let original = access(&app, sibling, None).await.1;
    let id = original["grants"][0]["id"].as_str().expect("grant");
    for change in [
        "UPDATE sessions SET revoked_at=now() WHERE device_id=$1",
        "UPDATE sessions SET revoked_at=NULL, hard_expires_at=now() WHERE device_id=$1",
        "UPDATE sessions SET hard_expires_at=now()+interval '1 day', expires_at=now() WHERE device_id=$1",
        "UPDATE devices SET state='removed' WHERE id=$1",
    ] {
        let device = uuid_of(&owner.a_session["device_id"]);
        if change.starts_with("UPDATE devices") {
            sqlx::query("UPDATE sessions SET expires_at=now()+interval '1 day' WHERE device_id=$1")
                .bind(device)
                .execute(server.db.pool())
                .await
                .expect("restore");
        }
        sqlx::query(change)
            .bind(device)
            .execute(server.db.pool())
            .await
            .expect("deactivate parent");
        let (status, list) = access(&app, sibling, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["grants"], json!([]));
        assert_eq!(
            list["sessions"].as_array().expect("only the sibling").len(),
            1
        );
        assert_eq!(
            access(&app, sibling, Some(id)).await.0,
            StatusCode::NOT_FOUND
        );
    }
}
