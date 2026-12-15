//! Authenticated enrollment and protocol discovery.
use super::*;

pub(super) async fn current_device(
    State(state): State<AppState>,
    Authed(session): Authed,
) -> Answer<Json<wire::CurrentDevice>> {
    let accounts = service(&state)?;
    let (device, approval) = accounts.current_device(&session).await?;
    let (totp_enabled, totp_pending) = accounts.totp_status(session.account_id).await?;
    let deletion_scheduled_at = accounts
        .deletion_scheduled_at(session.account_id)
        .await?
        .map(time);
    let active = deletion_scheduled_at.is_none();
    let pending = active && device.state == accounts::DeviceState::Pending;
    Ok(Json(wire::CurrentDevice {
        capabilities: Some(wire::DeviceCapabilities {
            version: 1,
            email_code: if pending {
                wire::EmailCodeAction::Approve
            } else {
                wire::EmailCodeAction::Unavailable
            },
            email_link: pending && accounts.approval_link_configured(),
            signed_pairing: active,
        }),
        device: wire_device(device, session.device_id),
        approval: approval.map(wire_approval),
        totp_enabled,
        totp_pending,
        deletion_scheduled_at,
    }))
}
