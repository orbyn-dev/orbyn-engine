use super::*;

async fn generation(server: &Server, address: &str) -> i32 {
    orbyn_core::sqlx::query_scalar("SELECT setup_version FROM accounts WHERE email=$1")
        .bind(address)
        .fetch_one(server.db.pool())
        .await
        .expect("generation")
}

fn reconnect(server: &Server, previous: &Client) -> Client {
    let c = server.device("Laptop");
    c.store()
        .save(&previous.store().load().expect("keys").expect("identity"))
        .expect("restore");
    c
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn trusted_reauthentication_upgrades_once_and_cutoff_rejects_unmoved_records() {
    let old = Server::start().await;
    let address = email();
    let a = old.device("Laptop");
    sign_up(&old, &a, &address).await;
    let untouched = email();
    sign_up(&old, &old.device("Other"), &untouched).await;
    let legacy = SETUP.get().expect("legacy");
    let support = AuthSecrets::support_key(legacy).expect("support");
    let next = AuthSecrets::generate();
    let mut ring =
        json!({"support":support.as_str(),"active":2,"setups":{"1":legacy,"2":next.as_str()}});
    let window = Server::with_setup(orbyn_core::SignupMode::Open, &ring.to_string()).await;
    let b = reconnect(&window, &a);
    let wrong = Password::new(Uuid::new_v4().to_string());
    assert!(matches!(
        b.reauthenticate(&wrong).await,
        Err(DeviceError::LoginFailed)
    ));
    assert_eq!(generation(&window, &address).await, 1);
    assert!(matches!(
        window.device("New").sign_in(&untouched, &password()).await,
        Ok(SignInOutcome::NeedsApproval(_))
    ));
    assert_eq!(generation(&window, &untouched).await, 1);
    b.reauthenticate(&password()).await.expect("upgrade");
    assert_eq!(generation(&window, &address).await, 2);
    let new = email();
    sign_up(&window, &window.device("Fresh"), &new).await;
    assert_eq!(generation(&window, &new).await, 2);
    ring["setups"].as_object_mut().expect("setups").remove("1");
    let retired = Server::with_setup(orbyn_core::SignupMode::Open, &ring.to_string()).await;
    reconnect(&retired, &b)
        .reauthenticate(&password())
        .await
        .expect("migrated password");
    assert!(matches!(
        retired.device("New").sign_in(&untouched, &password()).await,
        Err(DeviceError::LoginFailed)
    ));
}

struct Altered(HttpApi);

impl DeviceApi for Altered {
    async fn send(
        &self,
        mut request: orbyn_device_client::Request,
    ) -> Result<orbyn_device_client::Response, DeviceError> {
        if request.path.ends_with("/finish") {
            let body = request.body.as_mut().expect("finish body");
            let mut fields: Value = serde_json::from_slice(body).expect("body");
            if request.path.ends_with("/register/finish") {
                assert_eq!(fields["setup_version"], 2);
                fields
                    .as_object_mut()
                    .expect("fields")
                    .remove("setup_version");
            } else {
                assert_eq!(fields["rotation"]["version"], 2);
                fields["rotation"]["signature"] = fields["device_signature"].clone();
            }
            **body = serde_json::to_vec(&fields).expect("body");
        }
        self.0.send(request).await
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn stale_signup_and_replaced_device_proof_cannot_write_a_password() {
    let original = Server::start().await;
    let address = email();
    let a = original.device("Laptop");
    sign_up(&original, &a, &address).await;
    let legacy = SETUP.get().expect("setup");
    let support = AuthSecrets::support_key(legacy).expect("support");
    let ring = json!({"support":support.as_str(),"active":2,"setups":{"1":legacy,"2":AuthSecrets::generate().as_str()}});
    let window = Server::with_setup(orbyn_core::SignupMode::Open, &ring.to_string()).await;
    let client = DeviceClient::new(
        Altered(HttpApi::new(&window.base).expect("loopback")),
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Laptop".into(),
            platform: wire::DevicePlatform::Linux,
            app: Some(wire::DeviceApp::Engineering),
        },
    );
    assert!(
        client
            .begin_sign_up(SignUpRequest {
                email: email(),
                password: password(),
                invite: None
            })
            .await
            .is_err()
    );
    client
        .store()
        .save(&a.store().load().expect("load").expect("identity"))
        .expect("restore");
    assert!(client.reauthenticate(&password()).await.is_err());
    assert_eq!(generation(&window, &address).await, 1);
}

#[test]
fn rejects_duplicate_missing_and_mismatched_setups() {
    let old = AuthSecrets::generate();
    let support = AuthSecrets::support_key(&old).expect("support");
    let other = AuthSecrets::generate();
    for setups in [
        json!({"1":old.as_str(),"2":old.as_str()}),
        json!({"1":old.as_str()}),
        json!({"1":other.as_str(),"2":old.as_str()}),
        json!({"2":old.as_str()}),
    ] {
        let ring = json!({"active":2,"support":support.as_str(),"setups":setups});
        assert!(AuthSecrets::from_encoded(&ring.to_string()).is_err());
    }
}

#[test]
fn rejects_ambiguous_version_labels_before_selecting_keys() {
    let setup = AuthSecrets::generate();
    let support = AuthSecrets::support_key(&setup).expect("support");
    let s = setup.as_str();
    let k = support.as_str();
    let duplicate = format!(r#"{{"active":1,"support":"{k}","setups":{{"1":"{s}","1":"{s}"}}}}"#);
    let nested = format!(
        r#"{{"active":1,"support":"{k}","setups":{{"1":"{s}"}},"sealing":{{"active":1,"keys":{{"1":"{k}","1":"{k}"}}}}}}"#
    );
    for input in [duplicate, nested] {
        assert!(AuthSecrets::from_encoded(&input).is_err());
    }
}
