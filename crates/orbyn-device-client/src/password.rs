//! The password type.

use zeroize::Zeroizing;

/// A password. Wiped when dropped, and its `Debug` prints `Password(..)` whatever version of
/// `zeroize` a build resolves (older ones print the contents of a bare `Zeroizing<String>`).
#[derive(Clone)]
pub struct Password(Zeroizing<String>);

impl Password {
    pub fn new(text: impl Into<String>) -> Self {
        Self(Zeroizing::new(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for Password {
    fn from(text: String) -> Self {
        Self::new(text)
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(..)")
    }
}

/// Re-register only after OPAQUE has authenticated this sign-in.
pub(crate) fn rotate(
    registration: Option<(orbyn_auth_client::Registration, Vec<u8>)>,
    rotation: Option<orbyn_contracts::RotationChallenge>,
    password: &Password,
    login_id: &[u8; 16],
    keys: &orbyn_crypto::DeviceKeys,
) -> Result<Option<orbyn_contracts::RotationUpload>, crate::DeviceError> {
    use crate::DeviceError;
    use crate::client::{decode, encode};
    use orbyn_auth_client as auth;
    use orbyn_contracts as wire;
    let rotation = if let (Some((pending, _)), Some(rotation)) = (registration, rotation) {
        let record = pending
            .finish(
                password.as_bytes(),
                &decode(&rotation.registration_response)?,
            )
            .map_err(|_| DeviceError::Crypto)?;
        let msg = auth::rotation_message(login_id, rotation.version, &record.upload);
        Some(wire::RotationUpload {
            version: rotation.version,
            registration_upload: encode(&record.upload),
            signature: encode(&keys.sign(auth::ROTATION_CONTEXT, &msg)),
        })
    } else {
        None
    };

    Ok(rotation)
}
