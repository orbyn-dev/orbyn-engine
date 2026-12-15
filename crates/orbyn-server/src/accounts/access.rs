//! Account session and grant management.
use super::*;
use accounts::oauth::SCOPE;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/accounts/access", get(access))
        .route("/v1/accounts/grants/{id}", delete(revoke))
        .layer(axum::middleware::map_response(crate::oauth::no_store))
}

async fn access(
    State(state): State<AppState>,
    Authed(session): Authed,
) -> Answer<Json<wire::AccountAccess>> {
    let (sessions, grants) = service(&state)?
        .account_access(&session, state.compute_web)
        .await?;
    let origin = state.compute_web.map(|client| client.compute_origin());
    Ok(Json(wire::AccountAccess {
        sessions: sessions
            .into_iter()
            .map(|s| wire::AccountSession {
                id: s.id.to_string(),
                device_id: s.device_id.to_string(),
                current: s.id == session.id,
                last_seen_at: time(s.last_seen_at),
                expires_at: time(s.expires_at),
            })
            .collect(),
        grants: grants
            .into_iter()
            .map(|g| wire::AccountGrant {
                id: g.id.to_string(),
                device_id: g.device_id.to_string(),
                client_id: g.client_id,
                origin: origin.unwrap_or_default().to_owned(),
                scope: SCOPE.to_owned(),
                expires_at: time(g.expires_at),
            })
            .collect(),
    }))
}

async fn revoke(
    State(state): State<AppState>,
    Caller(caller): Caller,
    Authed(session): Authed,
    Path(grant): Path<String>,
) -> Answer<StatusCode> {
    service(&state)?
        .revoke_grant(&caller, &session, state.compute_web, id(&grant)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
