//! Pending-device email approval, separate from signed SAS peer pairing.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Send {
    method: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Verify {
    code: String,
}

pub(super) async fn send(
    State(state): State<AppState>,
    Authed(session): Authed,
    Body(body): Body<Send>,
) -> Answer<Response> {
    let reference = service(&state)?
        .send_approval_email(&session, &body.method)
        .await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    if let Some(reference) = reference {
        let mut value = axum::http::HeaderValue::from_str(reference.expose())
            .map_err(|_| Failure::Unavailable)?;
        value.set_sensitive(true);
        response
            .headers_mut()
            .insert("x-orbyn-support-reference", value);
    }
    Ok(response)
}

pub(super) async fn verify(
    State(state): State<AppState>,
    Caller(client): Caller,
    Authed(session): Authed,
    Body(body): Body<Verify>,
) -> Answer<Json<serde_json::Value>> {
    let (email, trusted_devices) = service(&state)?
        .verify_approval_email(&client, &session, &body.code)
        .await?;
    Ok(Json(
        serde_json::json!({"email": email, "trusted_devices": trusted_devices}),
    ))
}
