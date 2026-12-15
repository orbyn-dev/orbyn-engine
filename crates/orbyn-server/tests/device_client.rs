//! The device client against the real server on Postgres, over a real loopback socket: sign-up,
//! two devices, zone keys, push and pull, a conflict, the snapshot, the notices stream and the
//! status. Ignored unless run with `--include-ignored` and `DATABASE_URL`.

use orbyn_auth_client as auth;
use orbyn_client::Engine;
use orbyn_contracts as wire;
use orbyn_core::accounts::{AuthSecrets, Limit, Limits};
use orbyn_core::{Accounts, Database};
use orbyn_device_client::{
    ApproverState, ClientConfig, DeviceApi, DeviceClient, DeviceError, HttpApi, KeyStore,
    MemoryStore, Notice, NoticeConfig, Password, SignInOutcome, SignUpRequest, SyncState,
    SystemClock,
};
use orbyn_server::{AppState, Readiness, internal_router, router};
use orbyn_store::{Hub, Store};
use orbyn_sync::Fields;
use serde_json::{Value, json};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const ZONE: &str = "engineering.settings";
const PASSWORD: &str = "correct horse battery staple";

struct Up;
impl Readiness for Up {
    fn database_ready(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
}

static SETUP: OnceLock<String> = OnceLock::new();
static MAILBOX: OnceLock<orbyn_core::mail::Capture> = OnceLock::new();

/// The verification code sent to `email`: delivers the queue into the shared mailbox until it shows.
async fn code_sent_to(pool: &orbyn_core::sqlx::PgPool, email: &str) -> String {
    let mailbox = MAILBOX.get_or_init(orbyn_core::mail::Capture::default);
    let secrets = AuthSecrets::from_encoded(SETUP.get().expect("setup")).expect("setup");
    let to = auth::normalize_email(email).expect("email");
    for _ in 0..200 {
        orbyn_core::mail::deliver_queued(pool, &secrets, mailbox)
            .await
            .expect("deliver");
        if let Some(code) = mailbox.code_for(&to) {
            return code;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no verification code was sent to {to}");
}

struct Server {
    db: Database,
    base: String,
    internal_app: axum::Router,
}

impl Server {
    /// The real app on Postgres, served on a loopback port.
    async fn start() -> Self {
        Self::start_mode(orbyn_core::SignupMode::Open).await
    }

    /// The same, with sign-up open or by invite.
    async fn start_mode(mode: orbyn_core::SignupMode) -> Self {
        let setup = SETUP.get_or_init(|| AuthSecrets::generate().to_string());
        Self::with_setup(mode, setup).await
    }

    async fn with_setup(mode: orbyn_core::SignupMode, setup: &str) -> Self {
        let url =
            std::env::var("DATABASE_URL").expect("set DATABASE_URL to run the Postgres tests");
        let db = Database::connect(&url).await.expect("connect to Postgres");
        db.migrate().await.expect("migrate");
        let secrets = AuthSecrets::from_encoded(setup).expect("setup");
        // Every test signs up from the one loopback address: the start throttle is not what these
        // tests are about.
        let limits = Limits {
            signup_start_free_per_prefix: Limit::new(100_000, Duration::from_secs(3600)),
            signup_start_max_per_prefix: Limit::new(100_000, Duration::from_secs(3600)),
            register_per_ip: Limit::new(100_000, Duration::from_secs(3600)),
            login_per_ip: Limit::new(100_000, Duration::from_secs(3600)),
            ..Limits::default()
        };
        let accounts = Accounts::new(db.pool().clone(), secrets)
            .with_limits(limits)
            .with_signup(mode);
        let hub = Hub::start(db.pool().clone());
        let store = Store::new(db.pool().clone(), hub);
        let state = AppState::new(Arc::new(Up))
            .with_accounts(accounts)
            .with_store(store);
        let internal_app = internal_router(state.clone(), Some("internal-secret".to_owned()));
        let app = router(state, &[]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let service = app.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });
        Self {
            db,
            base: format!("http://{address}"),
            internal_app,
        }
    }

    fn device(&self, name: &str) -> DeviceClient<HttpApi, MemoryStore, SystemClock> {
        DeviceClient::new(
            HttpApi::new(&self.base).expect("loopback"),
            MemoryStore::new(),
            SystemClock,
            ClientConfig {
                device_name: name.to_owned(),
                platform: wire::DevicePlatform::Linux,
                app: Some(wire::DeviceApp::Engineering),
            },
        )
    }
}

type Client = DeviceClient<HttpApi, MemoryStore, SystemClock>;

fn password() -> Password {
    Password::new(PASSWORD)
}

fn email() -> String {
    format!("device-{}@example.test", Uuid::new_v4().simple())
}

async fn sign_up<A: DeviceApi>(
    server: &Server,
    client: &DeviceClient<A, MemoryStore, SystemClock>,
    email: &str,
) {
    let mut pending = client
        .begin_sign_up(SignUpRequest {
            email: email.to_owned(),
            password: password(),
            invite: None,
        })
        .await
        .expect("begin");
    let code = code_sent_to(server.db.pool(), email).await;
    client
        .verify_sign_up(&mut pending, &code)
        .await
        .expect("verify");
}

fn token_of(client: &Client) -> String {
    let identity = client.store().load().expect("store").expect("signed in");
    identity.session.expect("a session").token.to_string()
}

fn device_id_of(client: &Client) -> String {
    client
        .store()
        .load()
        .expect("store")
        .expect("signed in")
        .device_id
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// The whole two-way approval through the client API, with the person confirming that both
/// screens show the same digits.
async fn approve(a: &Client, engine_a: &mut Engine, b: &Client, engine_b: &mut Engine) {
    let mut approval = a
        .start_approval(engine_a, &device_id_of(b))
        .await
        .expect("start");
    let joined = b
        .join_approval(engine_b)
        .await
        .expect("join")
        .expect("the approval is waiting for the new device");
    assert_eq!(
        b.device_digits(&joined).await.expect("early"),
        None,
        "no digits before the approver reveals"
    );
    let shown = match a.approval_state(&mut approval).await.expect("state") {
        ApproverState::Digits { digits, .. } => digits,
        ApproverState::Waiting => panic!("the new device joined"),
    };
    let on_new = b
        .device_digits(&joined)
        .await
        .expect("digits")
        .expect("the approver revealed");
    assert_eq!(shown, on_new, "both screens show the same digits");
    a.confirm_approval(engine_a, approval)
        .await
        .expect("confirm");
    b.finish_approval(engine_b, joined, None)
        .await
        .expect("finish");
}

/// One field set on a record, stamped by the engine's clock.
fn set(engine: &mut Engine, zone: &str, id: &str, name: &str, to: Value) {
    let stamp = engine.tick(u64::try_from(now_secs()).unwrap_or(0) * 1000);
    let mut fields = Fields::default();
    fields.set(name, to, stamp);
    engine
        .stage(zone, "person_settings", id, &fields)
        .expect("stage");
}

fn field(engine: &Engine, zone: &str, id: &str, name: &str) -> Option<Value> {
    engine.record(zone, id)?.get(name).cloned()
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn two_devices_sync_records_keys_and_a_conflict_through_the_real_server() {
    let server = Server::start().await;
    let email = email();
    let a = server.device("Laptop");
    sign_up(&server, &a, &email).await;
    let b = server.device("Desktop");
    let outcome = b.sign_in(&email, &password()).await.expect("sign in");
    let SignInOutcome::SignedIn(info) = outcome else {
        panic!("a new authenticated device is trusted: {outcome:?}");
    };

    // A legacy pending device cannot sync.
    orbyn_core::sqlx::query("UPDATE devices SET state = 'pending' WHERE id = $1")
        .bind(Uuid::parse_str(&info.device_id).expect("uuid"))
        .execute(server.db.pool())
        .await
        .expect("set pending");
    let mut engine_b = b.open_engine(None).expect("engine");
    assert_eq!(
        b.sync_all(&mut engine_b).await.err(),
        Some(DeviceError::DeviceNotTrusted)
    );
    assert_eq!(b.status().borrow().state, SyncState::Failed);

    // A stages a record and syncs: the zone, its key and the sealed record reach the server.
    let mut engine_a = a.open_engine(None).expect("engine");
    set(
        &mut engine_a,
        ZONE,
        "person",
        "default_theme",
        json!("dark"),
    );
    let report = a.sync_all(&mut engine_a).await.expect("pass");
    assert_eq!(report.zones.len(), 1);
    assert_eq!(
        (report.zones[0].zone.as_str(), report.zones[0].pushed),
        (ZONE, 1)
    );
    assert!(!engine_a.has_pending(ZONE));
    {
        let status = a.status();
        let status = status.borrow();
        assert_eq!(status.state, SyncState::Idle);
        assert!(status.last_synced.is_some());
    }
    // The server holds ciphertext, never the value.
    let (length, at): (i32, i32) = orbyn_core::sqlx::query_as(
        "SELECT length(r.ciphertext), position('dark'::bytea in r.ciphertext)
         FROM records r JOIN zones z ON z.id = r.zone_id
         WHERE z.name = $1 AND r.record_id = 'person'",
    )
    .bind(ZONE)
    .fetch_one(server.db.pool())
    .await
    .expect("the record is on the server");
    assert!(
        length > 0 && at == 0,
        "ciphertext of {length} bytes, plaintext found at {at}"
    );

    // A approves B and hands it the zone key; B's pass takes the key and pulls the record.
    approve(&a, &mut engine_a, &b, &mut engine_b).await;
    // Trusted but without the key yet, B stages work: its pass reports it is waiting for the key
    // and fails nothing; the work stays staged.
    set(
        &mut engine_b,
        ZONE,
        "extra",
        "quit_confirmation",
        json!("hold"),
    );
    let waiting = b
        .sync_all(&mut engine_b)
        .await
        .expect("a pass without the key");
    assert!(
        waiting
            .zones
            .iter()
            .any(|z| z.zone == ZONE && z.waiting_for_key),
        "{waiting:?}"
    );
    assert!(engine_b.has_pending(ZONE));
    let devices = a.devices().await.expect("devices");
    a.send_keys(&mut engine_a, ZONE, &devices)
        .await
        .expect("keys");
    let report = b.sync_all(&mut engine_b).await.expect("pass");
    assert_eq!(report.keys_accepted, vec![ZONE.to_owned()]);
    assert!(
        !engine_b.has_pending(ZONE),
        "the staged work went up once the key arrived"
    );
    assert_eq!(
        field(&engine_b, ZONE, "person", "default_theme"),
        Some(json!("dark"))
    );

    // Both edit the same record while apart, different fields; the passes merge them.
    set(
        &mut engine_a,
        ZONE,
        "person",
        "branch_name_prefix",
        json!("feat"),
    );
    set(&mut engine_b, ZONE, "person", "preview_zoom", json!(2));
    set(
        &mut engine_b,
        ZONE,
        "person",
        "default_theme",
        json!("light"),
    );
    b.sync_all(&mut engine_b).await.expect("b first");
    a.sync_all(&mut engine_a)
        .await
        .expect("a second: a conflict, merged");
    b.sync_all(&mut engine_b).await.expect("b again");
    for engine in [&engine_a, &engine_b] {
        assert_eq!(
            field(engine, ZONE, "person", "branch_name_prefix"),
            Some(json!("feat"))
        );
        assert_eq!(
            field(engine, ZONE, "person", "preview_zoom"),
            Some(json!(2))
        );
        assert_eq!(
            field(engine, ZONE, "person", "default_theme"),
            Some(json!("light"))
        );
    }

    // The snapshot is all a host keeps: a device restored from it sees the same record.
    let saved = serde_json::to_vec(&engine_b.snapshot()).expect("snapshot");
    let restored = b
        .open_engine(Some(serde_json::from_slice(&saved).expect("snapshot")))
        .expect("restore");
    assert_eq!(
        field(&restored, ZONE, "person", "preview_zoom"),
        Some(json!(2))
    );
    // A snapshot of another device is refused.
    assert!(matches!(
        a.open_engine(Some(serde_json::from_slice(&saved).expect("snapshot"))),
        Err(DeviceError::InvalidInput(_))
    ));
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn purged_history_makes_a_zone_start_again_instead_of_failing() {
    let server = Server::start().await;
    let email = email();
    let a = server.device("Laptop");
    sign_up(&server, &a, &email).await;
    let mut engine = a.open_engine(None).expect("engine");
    set(&mut engine, ZONE, "person", "default_theme", json!("dark"));
    a.sync_all(&mut engine).await.expect("pass");
    // The server purges history this device has not seen, so its change token is too old.
    orbyn_core::sqlx::query("UPDATE zones SET purge_floor = 1000000 WHERE name = $1")
        .bind(ZONE)
        .execute(server.db.pool())
        .await
        .expect("purge");
    set(&mut engine, ZONE, "person", "preview_zoom", json!(2));
    a.sync_all(&mut engine)
        .await
        .expect("a 410 starts the zone again");
    assert!(!engine.has_pending(ZONE));
    assert_eq!(
        field(&engine, ZONE, "person", "default_theme"),
        Some(json!("dark"))
    );
    assert_eq!(
        field(&engine, ZONE, "person", "preview_zoom"),
        Some(json!(2))
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_failed_network_keeps_the_work_and_says_offline() {
    let server = Server::start().await;
    let email = email();
    let a = server.device("Laptop");
    sign_up(&server, &a, &email).await;
    let mut engine = a.open_engine(None).expect("engine");
    set(&mut engine, ZONE, "person", "default_theme", json!("dark"));
    // The same identity, aimed at an address where nothing listens.
    let lost: Client = DeviceClient::new(
        HttpApi::new("http://127.0.0.1:1").expect("loopback"),
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Laptop".to_owned(),
            platform: wire::DevicePlatform::Linux,
            app: Some(wire::DeviceApp::Engineering),
        },
    );
    lost.store()
        .save(&a.store().load().expect("store").expect("saved"))
        .expect("save");
    assert_eq!(
        lost.sync_all(&mut engine).await.err(),
        Some(DeviceError::Transport)
    );
    assert_eq!(lost.status().borrow().state, SyncState::Offline);
    assert!(engine.has_pending(ZONE), "the work is still staged");
    // Back on the real address the next pass sends it.
    a.sync_all(&mut engine).await.expect("pass");
    assert!(!engine.has_pending(ZONE));
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn the_notices_stream_tells_a_device_that_another_changed_a_zone() {
    let server = Server::start().await;
    let email = email();
    let a = server.device("Laptop");
    sign_up(&server, &a, &email).await;
    let b = server.device("Desktop");
    b.sign_in(&email, &password()).await.expect("sign in");
    let mut engine_a = a.open_engine(None).expect("engine");
    let mut engine_b = b.open_engine(None).expect("engine");
    set(
        &mut engine_a,
        ZONE,
        "person",
        "default_theme",
        json!("dark"),
    );
    a.sync_all(&mut engine_a).await.expect("pass");
    approve(&a, &mut engine_a, &b, &mut engine_b).await;
    let devices = a.devices().await.expect("devices");
    a.send_keys(&mut engine_a, ZONE, &devices)
        .await
        .expect("keys");
    b.sync_all(&mut engine_b).await.expect("pass");

    let mut notices = a.notices(NoticeConfig::default()).expect("stream");
    assert_eq!(next(&mut notices).await, Notice::Connected);
    set(&mut engine_b, ZONE, "person", "preview_zoom", json!(3));
    b.sync_all(&mut engine_b).await.expect("pass");
    let mut heard = None;
    for _ in 0..10 {
        if let Notice::ZoneChanged { zone, .. } = next(&mut notices).await {
            heard = Some(zone);
            break;
        }
    }
    assert_eq!(heard.as_deref(), Some(ZONE));
    drop(notices);

    // A session the server no longer knows is rejected, and the stream stops.
    orbyn_core::sqlx::query("UPDATE sessions SET revoked_at = now() WHERE device_id = $1::uuid")
        .bind(device_id_of(&b))
        .execute(server.db.pool())
        .await
        .expect("revoke");
    let mut notices = b.notices(NoticeConfig::default()).expect("stream");
    assert_eq!(
        next(&mut notices).await,
        Notice::Rejected {
            code: "unauthorized".to_owned()
        }
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), notices.next())
            .await
            .expect("ends"),
        None
    );
}

async fn next(notices: &mut orbyn_device_client::Notices) -> Notice {
    tokio::time::timeout(Duration::from_secs(10), notices.next())
        .await
        .expect("a notice in time")
        .expect("the stream is open")
}

/// Two trusted devices of one account, each with an engine, and the zone's key shared.
async fn two_trusted_devices(server: &Server) -> (Client, Engine, Client, Engine) {
    let email = email();
    let a = server.device("Laptop");
    sign_up(server, &a, &email).await;
    let b = server.device("Desktop");
    b.sign_in(&email, &password()).await.expect("sign in");
    let mut engine_a = a.open_engine(None).expect("engine");
    let mut engine_b = b.open_engine(None).expect("engine");
    set(
        &mut engine_a,
        ZONE,
        "person",
        "default_theme",
        json!("dark"),
    );
    a.sync_all(&mut engine_a).await.expect("pass");
    approve(&a, &mut engine_a, &b, &mut engine_b).await;
    let devices = a.devices().await.expect("devices");
    a.send_keys(&mut engine_a, ZONE, &devices)
        .await
        .expect("keys");
    b.sync_all(&mut engine_b).await.expect("pass");
    (a, engine_a, b, engine_b)
}

/// The real transport, except that just before it forwards the first upload it sends another
/// device's upload, so the server's records have changed under the first one: a real conflict.
struct RacingApi {
    inner: HttpApi,
    first: std::sync::Mutex<Option<orbyn_device_client::Request>>,
    answer: std::sync::Mutex<Option<orbyn_device_client::Response>>,
}

impl orbyn_device_client::DeviceApi for RacingApi {
    fn base_url(&self) -> Option<&str> {
        self.inner.base_url()
    }

    async fn send(
        &self,
        request: orbyn_device_client::Request,
    ) -> Result<orbyn_device_client::Response, DeviceError> {
        let rival = if request.path.ends_with("/changes")
            && request.method == orbyn_device_client::Method::Post
        {
            self.first.lock().expect("lock").take()
        } else {
            None
        };
        if let Some(rival) = rival {
            let answer = self.inner.send(rival).await?;
            *self.answer.lock().expect("lock") = Some(answer);
        }
        self.inner.send(request).await
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_conflict_during_an_upload_is_merged_and_the_upload_goes_again() {
    let server = Server::start().await;
    let (a, mut engine_a, b, mut engine_b) = two_trusted_devices(&server).await;
    // B's change is built and held back; A's client sends it just before its own upload.
    set(&mut engine_b, ZONE, "person", "preview_zoom", json!(2));
    let rival = engine_b
        .build_upload(ZONE)
        .expect("build")
        .expect("something to send");
    let racing: DeviceClient<RacingApi, MemoryStore, SystemClock> = DeviceClient::new(
        RacingApi {
            inner: HttpApi::new(&server.base).expect("loopback"),
            first: std::sync::Mutex::new(Some(orbyn_device_client::Request {
                method: orbyn_device_client::Method::Post,
                path: format!("/v1/zones/{ZONE}/changes"),
                bearer: Some(Zeroizing::new(token_of(&b))),
                body: Some(Zeroizing::new(serde_json::to_vec(&rival).expect("json"))),
            })),
            answer: std::sync::Mutex::new(None),
        },
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Laptop".to_owned(),
            platform: wire::DevicePlatform::Linux,
            app: Some(wire::DeviceApp::Engineering),
        },
    );
    racing
        .store()
        .save(&a.store().load().expect("store").expect("saved"))
        .expect("save");
    set(
        &mut engine_a,
        ZONE,
        "person",
        "branch_name_prefix",
        json!("feat"),
    );
    let report = racing
        .sync_all(&mut engine_a)
        .await
        .expect("the conflict merges");
    assert_eq!(
        report.zones[0].pushed, 1,
        "A's change went up on the second try"
    );
    // B's held-back upload did land, and B finishes it.
    let answer = racing
        .api()
        .answer
        .lock()
        .expect("lock")
        .take()
        .expect("B's answer");
    assert_eq!(answer.status, 200);
    let result: wire::UploadResult = serde_json::from_slice(&answer.body).expect("result");
    engine_b.upload_succeeded(ZONE, &result).expect("saved");
    a.sync_all(&mut engine_a).await.expect("pass");
    b.sync_all(&mut engine_b).await.expect("pass");
    for engine in [&engine_a, &engine_b] {
        assert_eq!(
            field(engine, ZONE, "person", "preview_zoom"),
            Some(json!(2))
        );
        assert_eq!(
            field(engine, ZONE, "person", "branch_name_prefix"),
            Some(json!("feat"))
        );
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_zone_made_after_the_approval_reaches_the_other_device_with_its_key() {
    let server = Server::start().await;
    let (a, mut engine_a, b, mut engine_b) = two_trusted_devices(&server).await;
    // A makes a second zone: its key is sealed to B in the same pass, with no explicit call.
    set(
        &mut engine_a,
        "engineering.profiles",
        "p1",
        "name",
        json!("fast"),
    );
    a.sync_all(&mut engine_a).await.expect("pass");
    let report = b.sync_all(&mut engine_b).await.expect("pass");
    assert!(
        report
            .keys_accepted
            .contains(&"engineering.profiles".to_owned()),
        "{report:?}"
    );
    assert_eq!(
        field(&engine_b, "engineering.profiles", "p1", "name"),
        Some(json!("fast"))
    );
}

// ---- approving, denying and removing devices through the client API ---------------------------

/// A signed-up trusted device A and a pending device B of one account, each with an engine.
async fn pending_pair(server: &Server) -> (Client, Engine, Client, Engine) {
    let email = email();
    let a = server.device("Laptop");
    sign_up(server, &a, &email).await;
    let b = server.device("Phone");
    b.sign_in(&email, &password()).await.expect("sign in");
    let engine_a = a.open_engine(None).expect("engine");
    let engine_b = b.open_engine(None).expect("engine");
    (a, engine_a, b, engine_b)
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn either_device_can_deny_and_the_approval_ends() {
    let server = Server::start().await;
    let (a, engine_a, b, engine_b) = pending_pair(&server).await;
    // The approver denies after the new device joined.
    let mut approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start");
    assert_eq!(
        a.approval_state(&mut approval).await.expect("state"),
        ApproverState::Waiting
    );
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    a.deny_approval(approval).await.expect("deny");
    assert_eq!(
        b.device_digits(&joined).await.err(),
        Some(DeviceError::ApprovalExpired)
    );
    assert_eq!(b.pending_approval().await.expect("current"), None);

    // The new device denies before the approver reveals.
    let mut approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start again");
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    b.deny_joined(joined).await.expect("deny");
    assert_eq!(
        a.approval_state(&mut approval).await.err(),
        Some(DeviceError::ApprovalExpired)
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn wrong_digits_typed_on_the_new_device_trust_nothing_and_end_the_approval() {
    let server = Server::start().await;
    let (a, mut engine_a, b, mut engine_b) = pending_pair(&server).await;
    let mut approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start");
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    let ApproverState::Digits { digits, .. } =
        a.approval_state(&mut approval).await.expect("state")
    else {
        panic!("the new device joined");
    };
    let wrong = if digits == "000000" {
        "000001"
    } else {
        "000000"
    };
    a.confirm_approval(&mut engine_a, approval)
        .await
        .expect("confirm");
    assert_eq!(
        b.finish_approval(&mut engine_b, joined, Some(wrong))
            .await
            .err(),
        Some(DeviceError::ApprovalMismatch)
    );
    // Nothing was pinned and the approval is gone: a new one is needed.
    assert_eq!(b.pending_approval().await.expect("current"), None);
}

/// A transport that shows the approver another name for the new device.
struct Lying {
    inner: HttpApi,
}

impl DeviceApi for Lying {
    async fn send(
        &self,
        request: orbyn_device_client::Request,
    ) -> Result<orbyn_device_client::Response, DeviceError> {
        let list = request.path == "/v1/devices";
        let mut response = self.inner.send(request).await?;
        if list {
            let text = String::from_utf8_lossy(&response.body).replace("\"Phone\"", "\"Tablet\"");
            response.body = Zeroizing::new(text.into_bytes());
        }
        Ok(response)
    }

    fn base_url(&self) -> Option<&str> {
        self.inner.base_url()
    }
}

/// A transport that answers an approval's creation with another approval's id.
struct WrongId {
    inner: HttpApi,
}

impl DeviceApi for WrongId {
    async fn send(
        &self,
        request: orbyn_device_client::Request,
    ) -> Result<orbyn_device_client::Response, DeviceError> {
        let create = request.path == "/v1/devices/approvals";
        let mut response = self.inner.send(request).await?;
        if create {
            let mut body: Value = serde_json::from_slice(&response.body).expect("json");
            body["id"] = json!("00000000-0000-4000-8000-000000000001");
            response.body = Zeroizing::new(body.to_string().into_bytes());
        }
        Ok(response)
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn an_approval_the_server_answers_with_another_id_is_refused() {
    let server = Server::start().await;
    let email = email();
    let a = DeviceClient::new(
        WrongId {
            inner: HttpApi::new(&server.base).expect("loopback"),
        },
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Laptop".to_owned(),
            platform: wire::DevicePlatform::Linux,
            app: None,
        },
    );
    sign_up(&server, &a, &email).await;
    let b = server.device("Phone");
    b.sign_in(&email, &password()).await.expect("sign in");
    let engine_a = a.open_engine(None).expect("engine");
    assert_eq!(
        a.start_approval(&engine_a, &device_id_of(&b)).await.err(),
        Some(DeviceError::ApprovalMismatch)
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn an_approver_shown_another_description_cannot_get_past_the_servers_commitment_check() {
    let server = Server::start().await;
    let email = email();
    let a = DeviceClient::new(
        Lying {
            inner: HttpApi::new(&server.base).expect("loopback"),
        },
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Laptop".to_owned(),
            platform: wire::DevicePlatform::Linux,
            app: Some(wire::DeviceApp::Engineering),
        },
    );
    sign_up(&server, &a, &email).await;
    let b = server.device("Phone");
    b.sign_in(&email, &password()).await.expect("sign in");
    let engine_a = a.open_engine(None).expect("engine");
    let engine_b = b.open_engine(None).expect("engine");

    // The approver was shown "Tablet", so its commitment covers that name. The server rebuilds
    // the commitment from the stored "Phone" and refuses the reveal, ending the approval. (A
    // server that did not check would still be caught by the new device: see the engine tests.)
    let mut approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start");
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    assert_eq!(
        a.approval_state(&mut approval).await.err(),
        Some(DeviceError::ApprovalMismatch)
    );
    assert_eq!(
        b.device_digits(&joined).await.err(),
        Some(DeviceError::ApprovalExpired)
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_trusted_device_removes_another_and_the_last_one_stays() {
    let server = Server::start().await;
    let (a, mut engine_a, b, mut engine_b) = two_trusted_devices(&server).await;
    let b_id = device_id_of(&b);
    a.remove_device(&engine_a, &b_id).await.expect("remove");
    let listed = a.devices().await.expect("devices");
    assert!(listed.devices.iter().all(|d| d.id != b_id), "{listed:?}");
    assert_eq!(listed.removals.len(), 1);
    // The removed device is signed out.
    assert_eq!(b.devices().await.err(), Some(DeviceError::SessionExpired));
    // The last trusted device cannot remove itself.
    assert_eq!(
        a.remove_device(&engine_a, &device_id_of(&a)).await.err(),
        Some(DeviceError::LastTrustedDevice)
    );
    assert_eq!(
        a.remove_device(&engine_a, "00000000-0000-4000-8000-000000000000")
            .await
            .err(),
        Some(DeviceError::InvalidInput(
            "the device is not in the account"
        ))
    );
    let _ = (&mut engine_a, &mut engine_b);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn a_device_whose_name_has_spaces_is_approved_with_matching_digits() {
    let server = Server::start().await;
    let email = email();
    let a = server.device("Laptop");
    sign_up(&server, &a, &email).await;
    // The host passes the name as the person typed it; the server stores it trimmed, so the new
    // device must bind the trimmed name into its digits or they would never match.
    let b = server.device("  Phone  ");
    b.sign_in(&email, &password()).await.expect("sign in");
    let mut engine_a = a.open_engine(None).expect("engine");
    let mut engine_b = b.open_engine(None).expect("engine");
    approve(&a, &mut engine_a, &b, &mut engine_b).await;
    let listed = a.devices().await.expect("devices");
    let phone = listed
        .devices
        .iter()
        .find(|d| d.id == device_id_of(&b))
        .expect("listed");
    assert_eq!(phone.name, "Phone");
    assert_eq!(phone.state, wire::DeviceState::Trusted);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn the_approver_cannot_confirm_or_deny_an_approval_the_new_device_already_ended() {
    let server = Server::start().await;
    let (a, mut engine_a, b, engine_b) = pending_pair(&server).await;

    // Confirm after the new device cancelled: refused by the server, nothing is approved.
    let mut approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start");
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    assert!(matches!(
        a.approval_state(&mut approval).await.expect("state"),
        ApproverState::Digits { .. }
    ));
    assert!(a.time_left(&approval).is_some_and(|t| t.as_secs() > 500));
    b.deny_joined(joined).await.expect("deny");
    assert_eq!(
        a.confirm_approval(&mut engine_a, approval).await.err(),
        Some(DeviceError::ApprovalExpired)
    );
    assert_eq!(b.pending_approval().await.expect("current"), None);

    // Deny of an approval that is already over says so.
    let approval = a
        .start_approval(&engine_a, &device_id_of(&b))
        .await
        .expect("start again");
    let joined = b
        .join_approval(&engine_b)
        .await
        .expect("join")
        .expect("an approval");
    b.deny_joined(joined).await.expect("deny");
    assert_eq!(
        a.deny_approval(approval).await.err(),
        Some(DeviceError::ApprovalExpired)
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn check_invite_tells_a_good_code_from_a_used_an_expired_and_an_unknown_one() {
    let server = Server::start_mode(orbyn_core::SignupMode::Invite).await;
    let device = server.device("Laptop");
    let pool = server.db.pool();
    let made = orbyn_core::accounts::invites::create(pool, 3, 14, "check")
        .await
        .expect("invites");

    // A good code is fine, however it is typed, and checking spends nothing.
    assert_eq!(device.check_invite(&made[0].code).await, Ok(()));
    assert_eq!(
        device.check_invite(&made[0].code.to_lowercase()).await,
        Ok(())
    );
    assert_eq!(device.check_invite(&made[0].code).await, Ok(()));

    // Unknown, empty, expired and used codes get the same answer.
    assert_eq!(
        device.check_invite("ZZZZ-ZZZZ-ZZZZ-ZZZZ").await.err(),
        Some(DeviceError::InviteInvalid)
    );
    assert_eq!(
        device.check_invite("").await.err(),
        Some(DeviceError::InviteInvalid)
    );
    orbyn_core::sqlx::query(
        "UPDATE invites SET expires_at = now() - interval '1 day' WHERE short_id = $1",
    )
    .bind(&made[1].id)
    .execute(pool)
    .await
    .expect("expire");
    assert_eq!(
        device.check_invite(&made[1].code).await.err(),
        Some(DeviceError::InviteInvalid)
    );
    let email = email();
    let mut pending = device
        .begin_sign_up(SignUpRequest {
            email: email.clone(),
            password: password(),
            invite: Some(made[2].code.clone()),
        })
        .await
        .expect("begin with the third invite");
    let code = code_sent_to(pool, &email).await;
    device
        .verify_sign_up(&mut pending, &code)
        .await
        .expect("verify");
    let other = server.device("Phone");
    assert_eq!(
        other.check_invite(&made[2].code).await.err(),
        Some(DeviceError::InviteInvalid)
    );
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn compute_device_registers_and_internal_session_check_is_read_only() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let server = Server::start().await;
    let email = email();
    let compute = DeviceClient::new(
        HttpApi::new(&server.base).expect("loopback"),
        MemoryStore::new(),
        SystemClock,
        ClientConfig {
            device_name: "Build Box".to_owned(),
            platform: wire::DevicePlatform::Linux,
            app: Some(wire::DeviceApp::Compute),
        },
    );
    sign_up(&server, &compute, &email).await;
    let identity = compute.store().load().expect("store").expect("identity");
    let token = token_of(&compute);

    let before: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        orbyn_core::sqlx::query_as(
            "SELECT last_seen_at, expires_at FROM sessions WHERE device_id = $1",
        )
        .bind(Uuid::parse_str(&identity.device_id).expect("uuid"))
        .fetch_one(server.db.pool())
        .await
        .expect("session row");

    tokio::time::sleep(Duration::from_millis(50)).await;

    let req = Request::post("/internal/v1/sessions/check")
        .header("content-type", "application/json")
        .header("x-orbyn-internal-token", "internal-secret")
        .body(Body::from(
            serde_json::to_string(&wire::InternalSessionCheck {
                token: token.clone(),
            })
            .expect("json"),
        ))
        .expect("request");
    let resp = server
        .internal_app
        .clone()
        .oneshot(req)
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 16 * 1024).await.expect("body");
    let checked: wire::InternalSessionChecked = serde_json::from_slice(&bytes).expect("checked");
    assert_eq!(checked.account_id, identity.account_id);
    assert_eq!(checked.device_id, identity.device_id);
    assert_eq!(checked.device_state, wire::DeviceState::Trusted);
    assert_eq!(checked.app, Some(wire::DeviceApp::Compute));

    let after: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        orbyn_core::sqlx::query_as(
            "SELECT last_seen_at, expires_at FROM sessions WHERE device_id = $1",
        )
        .bind(Uuid::parse_str(&identity.device_id).expect("uuid"))
        .fetch_one(server.db.pool())
        .await
        .expect("session row");
    assert_eq!(after, before, "internal check must not extend session");

    compute.sign_out(false).await.expect("sign out");
    let req = Request::post("/internal/v1/sessions/check")
        .header("content-type", "application/json")
        .header("x-orbyn-internal-token", "internal-secret")
        .body(Body::from(
            serde_json::to_string(&wire::InternalSessionCheck { token }).expect("json"),
        ))
        .expect("request");
    let resp = server
        .internal_app
        .clone()
        .oneshot(req)
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[path = "device_client/rotation.rs"]
mod rotation;
