//! Independent key versions for data at rest. Legacy ciphertext is nonce-prefixed.
use super::*;
use std::collections::BTreeMap;

const MAGIC: &[u8] = b"orbyn/seal/v1\0";

pub(super) struct SealRing {
    active: u32,
    keys: BTreeMap<u32, SymmetricKey>,
    legacy: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    active: u32,
    #[serde(default)]
    legacy: bool,
    #[serde(deserialize_with = "unique_versions")]
    keys: BTreeMap<String, String>,
}

impl SealRing {
    #[cfg(test)]
    fn parse(value: &serde_json::Value) -> Result<Self, SecretsError> {
        Self::from_config(serde_json::from_value(value.clone()).map_err(|_| SecretsError::Invalid)?)
    }

    pub(super) fn from_config(config: Config) -> Result<Self, SecretsError> {
        let Config {
            active,
            legacy,
            keys: entries,
        } = config;
        let mut keys = BTreeMap::new();
        for (label, encoded) in &entries {
            let version = label.parse::<u32>().map_err(|_| SecretsError::Invalid)?;
            if version == 0 || version.to_string() != *label {
                return Err(SecretsError::Invalid);
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            let length = URL_SAFE_NO_PAD
                .decode_slice(encoded.as_str(), raw.as_mut())
                .map_err(|_| SecretsError::Invalid)?;
            let key = SymmetricKey::from_bytes(*raw);
            if length != 32 || keys.values().any(|existing| existing == &key) {
                return Err(SecretsError::Invalid);
            }
            keys.insert(version, key);
        }
        if !keys.contains_key(&active) {
            return Err(SecretsError::Invalid);
        }
        Ok(Self {
            active,
            keys,
            legacy,
        })
    }
}

impl AuthSecrets {
    pub(super) fn seal_data(
        &self,
        legacy: &SymmetricKey,
        context: &str,
        aad: &[u8],
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let Some(ring) = &self.sealing else {
            return Some(legacy.seal(context, aad, data).ok()?.to_bytes());
        };
        let mut output = [MAGIC, &ring.active.to_be_bytes()].concat();
        let bound = [output.as_slice(), aad].concat();
        let key = SymmetricKey::derive(ring.keys.get(&ring.active)?.as_bytes(), context).ok()?;
        output.extend(key.seal(context, &bound, data).ok()?.to_bytes());
        Some(output)
    }

    pub(super) fn open_data(
        &self,
        legacy: &SymmetricKey,
        context: &str,
        aad: &[u8],
        data: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(ring) = &self.sealing {
            if let Some(versioned) = data.strip_prefix(MAGIC) {
                let version = u32::from_be_bytes(versioned.get(..4)?.try_into().ok()?);
                let key =
                    SymmetricKey::derive(ring.keys.get(&version)?.as_bytes(), context).ok()?;
                let bound = [&data[..MAGIC.len() + 4], aad].concat();
                let body = Sealed::from_bytes(&versioned[4..]).ok()?;
                return key.open(context, &bound, &body).ok().map(Zeroizing::new);
            }
            if !ring.legacy {
                return None;
            }
        }
        legacy
            .open(context, aad, &Sealed::from_bytes(data).ok()?)
            .ok()
            .map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key() -> String {
        URL_SAFE_NO_PAD.encode(SymmetricKey::generate().expect("random key").as_bytes())
    }

    #[test]
    fn configured_sealing_survives_a_password_setup_change() -> Result<(), SecretsError> {
        let original = AuthSecrets::generate();
        let support = AuthSecrets::support_key(&original)?;
        let sealing = json!({"active": 1, "keys": {"1": key()}});
        let ring = json!({"active":1, "setups":{"1":original.as_str()}, "support": support.as_str(), "sealing":sealing});
        let before = AuthSecrets::from_encoded(&ring.to_string())?;
        let id = Uuid::new_v4();
        let sealed = before.seal_totp(id, b"example").expect("sealed");
        assert!(sealed.starts_with(MAGIC));
        let next = json!({"active":2, "setups":{"2":AuthSecrets::generate().as_str()}, "support":support.as_str(), "sealing":sealing});
        let after = AuthSecrets::from_encoded(&next.to_string())?;
        assert_eq!(&**after.open_totp(id, &sealed).expect("opened"), b"example");
        Ok(())
    }

    #[test]
    fn refuses_missing_invalid_and_reused_versions() {
        let k = key();
        for config in [
            json!({"active": 1, "keys": {"2": k}}),
            json!({"active": 0, "keys": {"0": k}}),
            json!({"active": 1, "keys": {"01": k}}),
            json!({"active": 1, "keys": {"1": "AA"}}),
            json!({"active": 1, "keys": {"1": k, "2": k}}),
            json!({"active": 1, "keys": {"1": k}, "legacy": "true"}),
            json!({"active": 1, "keys": {"1": k}, "typo": true}),
        ] {
            assert!(SealRing::parse(&config).is_err());
        }
    }

    #[test]
    fn rotates_sealing_independently_and_enforces_retirement() -> Result<(), SecretsError> {
        let mut secrets = AuthSecrets::from_encoded(&AuthSecrets::generate())?;
        let id = Uuid::new_v4();
        let legacy = secrets.seal_totp(id, b"old").expect("legacy");
        let first = key();
        let second = key();
        secrets.sealing = Some(SealRing::parse(
            &json!({"active":1, "keys":{"1":first}, "legacy":true}),
        )?);
        assert_eq!(
            &**secrets.open_totp(id, &legacy).expect("legacy read"),
            b"old"
        );
        let mail = secrets.seal_mail(id.as_bytes(), b"mail").expect("mail");
        let token = secrets.seal_push_token(id, b"push").expect("token");
        let totp = secrets.seal_totp(id, b"totp").expect("totp");
        secrets.sealing = Some(SealRing::parse(
            &json!({"active":2, "keys":{"1":first,"2":second}}),
        )?);
        assert!(secrets.open_totp(id, &legacy).is_none());
        assert_eq!(
            &**secrets.open_mail(id.as_bytes(), &mail).expect("mail read"),
            b"mail"
        );
        assert_eq!(
            &**secrets.open_push_token(id, &token).expect("token read"),
            b"push"
        );
        assert_eq!(&**secrets.open_totp(id, &totp).expect("totp read"), b"totp");
        assert!(secrets.open_totp(Uuid::new_v4(), &totp).is_none());
        assert!(secrets.open_mail(id.as_bytes(), &token).is_none());
        let fresh = secrets.seal_totp(id, b"new").expect("new");
        let mut changed = fresh.clone();
        changed[MAGIC.len() + 3] = 1;
        assert!(secrets.open_totp(id, &changed).is_none());
        assert!(secrets.open_totp(id, MAGIC).is_none());
        let mut independent = AuthSecrets::from_encoded(&AuthSecrets::generate())?;
        independent.sealing = Some(SealRing::parse(&json!({"active":2, "keys":{"2":second}}))?);
        assert_eq!(
            &**independent.open_totp(id, &fresh).expect("new read"),
            b"new"
        );
        assert!(independent.open_totp(id, &totp).is_none());
        assert!(independent.open_mail(id.as_bytes(), &mail).is_none());
        assert!(independent.open_push_token(id, &token).is_none());
        Ok(())
    }
}
