//! First-party web delegation. Secret-bearing responses intentionally omit Debug.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct WebAuthorize {
    pub response_type: String,
    pub client_id: String,
    pub scope: String,
    pub redirect_uri: String,
    pub code_challenge_method: String,
    pub code_challenge: String,
}

#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WebAuthorized {
    pub code: String,
    pub expires_in: i32,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct WebExchange {
    pub grant_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code: String,
    pub code_verifier: String,
}

#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WebToken {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i32,
    pub scope: String,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct WebRevoke {
    pub client_id: String,
    pub token: String,
}

#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct WebGrantChecked {
    pub account_id: String,
    pub expires_in: i32,
    pub scope: String,
}

/// Active account access, without bearer credentials or their digests.
#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AccountAccess {
    pub grants: Vec<AccountGrant>,
    pub sessions: Vec<AccountSession>,
}

#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AccountGrant {
    pub id: String,
    pub client_id: String,
    pub origin: String,
    pub scope: String,
    pub expires_at: String,
    pub device_id: String,
}

#[derive(Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AccountSession {
    pub id: String,
    pub device_id: String,
    pub current: bool,
    pub last_seen_at: String,
    pub expires_at: String,
}
