//! Private loopback-only transport, never included in the public router.
use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use orbyn_core::accounts::operator::{Error, Operators};
use std::{net::SocketAddr, sync::Arc};

pub fn router(operators: Operators) -> Router {
    Router::new()
        .route("/internal/v1/operator/{purpose}", post(read))
        .with_state(Arc::new(operators))
}

async fn read(
    State(ops): State<Arc<Operators>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let one = |name: &str| {
        let mut values = parts.headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    };
    // Reject remote and browser traffic before reading a body or opening an audit transaction.
    if !peer.ip().is_loopback() || parts.headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let token = one("authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let Ok(bytes) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        axum::body::to_bytes(body, 64),
    )
    .await
    else {
        return StatusCode::REQUEST_TIMEOUT.into_response();
    };
    let reference = bytes
        .as_ref()
        .ok()
        .and_then(|b| std::str::from_utf8(b).ok());
    let purpose = if reference.is_some() && parts.uri.query().is_none() {
        parts.uri.path().rsplit('/').next().unwrap_or("")
    } else {
        ""
    };
    let mut response = match ops
        .read(
            one("x-orbyn-environment").unwrap_or(""),
            token,
            purpose,
            reference.unwrap_or(""),
        )
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(Error::Denied) => StatusCode::FORBIDDEN.into_response(),
        Err(Error::Unknown) => StatusCode::NOT_FOUND.into_response(),
        Err(Error::Invalid) => StatusCode::BAD_REQUEST.into_response(),
        Err(Error::Unavailable) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
