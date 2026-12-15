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
) -> Answer<StatusCode> {
    service(&state)?
        .send_approval_email(&session, &body.method)
        .await?;
    Ok(StatusCode::NO_CONTENT)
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
