//! Private internal HTTP routes for sibling Orbyn services on the private
//! network (`ORBYN_INTERNAL_ADDR`). Never mounted on the public router.

use crate::accounts::{Failure, encode, service, wire_app, wire_state};
use crate::{AppState, error};
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use orbyn_contracts as wire;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

const INTERNAL_BODY_LIMIT: usize = 4 * 1024;
const INTERNAL_TOKEN_HEADER: &str = "x-orbyn-internal-token";

#[derive(Clone)]
struct InternalState {
    app: AppState,
    token: Option<Arc<String>>,
}

/// The private internal router. Only sibling services on the private network
/// should reach this listener.
pub fn router(state: AppState, internal_token: Option<String>) -> Router {
    let internal = InternalState {
        app: state,
        token: internal_token.map(Arc::new),
    };
    Router::new()
        .route("/internal/v1/sessions/check", post(check_session))
        .route("/internal/v1/sessions/check-compute-web", post(check_web))
        .fallback(super::not_found)
        .layer(DefaultBodyLimit::max(INTERNAL_BODY_LIMIT))
        .layer(TraceLayer::new_for_http())
        .with_state(internal)
}

async fn check_session(State(state): State<InternalState>, request: Request) -> Response {
    check(state, request, false).await
}

async fn check_web(State(state): State<InternalState>, request: Request) -> Response {
    if state
        .token
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
        || state.app.compute_web.is_none()
    {
        return Failure::Account(orbyn_core::accounts::AccountError::Unauthorized).into_response();
    }
    check(state, request, true).await
}

async fn check(state: InternalState, request: Request, web: bool) -> Response {
    if let Some(expected) = &state.token {
        let provided = request
            .headers()
            .get(INTERNAL_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok());
        let matches = provided.is_some_and(|given| {
            orbyn_crypto::constant_time_secret_eq(expected.as_bytes(), given.as_bytes())
        });
        if !matches {
            return error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "The internal credential is missing or invalid.",
            );
        }
    }
    let Json(req) = match Json::<wire::InternalSessionCheck>::from_request(request, &state).await {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "The request body is larger than 4 KiB.",
            );
        }
        Err(JsonRejection::BytesRejection(r)) if r.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "The request body is larger than 4 KiB.",
            );
        }
        Err(_) => return Failure::BadRequest.into_response(),
    };
    let accounts = match service(&state.app) {
        Ok(accounts) => accounts,
        Err(failure) => return failure.into_response(),
    };
    if web {
        let Some(client) = state.app.compute_web else {
            return Failure::BadRequest.into_response();
        };
        return match accounts.check_web(client, &req.token).await {
            Ok((account, expires_in)) => Json(wire::WebGrantChecked {
                account_id: account.to_string(),
                scope: orbyn_core::accounts::oauth::SCOPE.into(),
                expires_in,
            })
            .into_response(),
            Err(err) => Failure::from(err).into_response(),
        };
    }
    let checked = match accounts.check_session_with_device(&req.token).await {
        Ok(checked) => checked,
        Err(err) => return Failure::from(err).into_response(),
    };
    Json(wire::InternalSessionChecked {
        account_id: checked.account_id.to_string(),
        device_id: checked.device_id.to_string(),
        device_state: wire_state(checked.device_state),
        app: checked.app.map(wire_app),
        signing_key: encode(&checked.keys.signing),
        agreement_key: encode(&checked.keys.agreement),
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Readiness;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use std::future::Future;
    use std::pin::Pin;
    use tower::ServiceExt;

    struct Up;
    impl Readiness for Up {
        fn database_ready(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async { true })
        }
    }

    async fn post_check_raw(
        app: Router,
        token_header: Option<&str>,
        raw_body: Vec<u8>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder =
            Request::post("/internal/v1/sessions/check").header("content-type", "application/json");
        if let Some(value) = token_header {
            builder = builder.header(INTERNAL_TOKEN_HEADER, value);
        }
        let req = builder.body(Body::from(raw_body)).expect("request");
        let resp = app.oneshot(req).await.expect("response");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 16 * 1024).await.expect("body");
        let json = serde_json::from_slice(&bytes).expect("json");
        (status, json)
    }

    async fn post_check(
        app: Router,
        token_header: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        post_check_raw(app, token_header, br#"{"token":"dummy"}"#.to_vec()).await
    }

    #[tokio::test]
    async fn internal_router_requires_matching_token_when_configured() {
        let app = router(
            AppState::new(Arc::new(Up)),
            Some("expected-secret".to_owned()),
        );
        let (status, body) = post_check(app.clone(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "unauthorized");

        let (status, body) = post_check(app.clone(), Some("wrong-secret")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "unauthorized");

        let (status, body) = post_check(app, Some("expected-secret")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "accounts_unavailable");
    }

    #[tokio::test]
    async fn internal_router_checks_token_before_body_and_enforces_4_kib_limit() {
        let app = router(
            AppState::new(Arc::new(Up)),
            Some("expected-secret".to_owned()),
        );
        let oversized = format!(r#"{{"token":"{}"}}"#, "a".repeat(INTERNAL_BODY_LIMIT));

        // Missing or wrong token must still be 401 even for malformed or >4 KiB payloads.
        let (status, body) = post_check_raw(app.clone(), None, b"not json".to_vec()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "unauthorized");

        let (status, body) =
            post_check_raw(app.clone(), Some("wrong"), oversized.as_bytes().to_vec()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "unauthorized");

        // Valid token with >4 KiB body returns 413 naming 4 KiB.
        let (status, body) =
            post_check_raw(app, Some("expected-secret"), oversized.into_bytes()).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["code"], "payload_too_large");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|msg| msg.contains("4 KiB"))
        );
    }

    #[tokio::test]
    async fn internal_router_without_token_reaches_accounts_unavailable() {
        let app = router(AppState::new(Arc::new(Up)), None);
        let (status, body) = post_check(app, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "accounts_unavailable");
    }
}
