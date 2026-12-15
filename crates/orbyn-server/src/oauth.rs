//! Account owns navigation and state. Engine only returns a code to the registered origin.
use crate::AppState;
use crate::accounts::{Authed, Body, Failure, bearer, service};
use axum::{
    Form, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    routing::post,
};
use orbyn_contracts as wire;
use orbyn_core::accounts::oauth::{CLIENT, CODE_SECONDS, SCOPE, WebClient};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/oauth/authorize", post(authorize))
        .route("/v1/oauth/token", post(exchange))
        .route("/v1/oauth/revoke", post(revoke))
        .route("/v1/oauth/engineering-compute", post(engineering_compute))
        .layer(axum::middleware::map_response(no_store))
}

pub(crate) async fn no_store(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
    response
}

fn registered(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    account: bool,
) -> Result<WebClient, Failure> {
    let client = state.compute_web.ok_or(Failure::BadRequest)?;
    let expected = if account {
        client.account_origin
    } else {
        client.compute_origin()
    };
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if id != CLIENT
        || origins.next().and_then(|h| h.to_str().ok()) != Some(expected)
        || origins.next().is_some()
    {
        return Err(Failure::BadRequest);
    }
    Ok(client)
}

async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Authed(session): Authed,
    Body(req): Body<wire::WebAuthorize>,
) -> Result<Json<wire::WebAuthorized>, Failure> {
    let client = registered(&state, &headers, &req.client_id, true)?;
    if req.response_type != "code"
        || req.scope != SCOPE
        || req.redirect_uri != client.redirect_uri
        || req.code_challenge_method != "S256"
    {
        return Err(Failure::BadRequest);
    }
    let code = service(&state)?
        .authorize_web(&session, client, &req.code_challenge)
        .await?;
    Ok(Json(wire::WebAuthorized {
        code,
        expires_in: CODE_SECONDS,
    }))
}

async fn exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<wire::WebExchange>, axum::extract::rejection::FormRejection>,
) -> Result<Json<wire::WebToken>, Failure> {
    let Form(req) = form.map_err(|_| Failure::BadRequest)?;
    let client = registered(&state, &headers, &req.client_id, false)?;
    if req.grant_type != "authorization_code" || req.redirect_uri != client.redirect_uri {
        return Err(Failure::BadRequest);
    }
    let (access_token, expires_in) = service(&state)?
        .exchange_web(client, &req.code, &req.code_verifier)
        .await?;
    Ok(grant(access_token, expires_in))
}

async fn engineering_compute(
    State(state): State<AppState>,
    headers: HeaderMap,
    Body(body): Body<serde_json::Value>,
) -> Result<Json<wire::WebToken>, Failure> {
    if headers.contains_key(header::ORIGIN)
        || headers.get_all(header::AUTHORIZATION).iter().count() != 1
        || !body.as_object().is_some_and(|object| object.is_empty())
    {
        return Err(Failure::BadRequest);
    }
    let client = state.compute_web.ok_or(Failure::BadRequest)?;
    let (access_token, expires_in) = service(&state)?
        .engineering_compute(client, bearer(&headers)?)
        .await?;
    Ok(grant(access_token, expires_in))
}

fn grant(access_token: String, expires_in: i32) -> Json<wire::WebToken> {
    Json(wire::WebToken {
        access_token,
        token_type: "Bearer".into(),
        expires_in,
        scope: SCOPE.into(),
    })
}

async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<wire::WebRevoke>, axum::extract::rejection::FormRejection>,
) -> Result<StatusCode, Failure> {
    let Form(req) = form.map_err(|_| Failure::BadRequest)?;
    let client = registered(&state, &headers, &req.client_id, false)?;
    service(&state)?.revoke_web(client, &req.token).await?;
    Ok(StatusCode::OK)
}
