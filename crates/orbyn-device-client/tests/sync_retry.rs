//! Real device keys and record encryption, with transport interruptions at exact requests.
use base64::Engine as _;
use orbyn_client::{Engine, PinnedKeys};
use orbyn_contracts as wire;
use orbyn_crypto::DeviceKeys;
use orbyn_device_client::{
    ClientConfig, DeviceApi, DeviceClient, DeviceError, KeyStore, MemoryStore, Method, Request,
    Response, StoredIdentity, StoredSession, SystemClock,
};
use orbyn_sync::Fields;
use serde_json::{Value, json};
use std::{collections::VecDeque, sync::Mutex};
use zeroize::Zeroizing;
const Z: &str = "settings";

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<(Method, String, u16, Value)>>,
    envelopes: Mutex<Vec<wire::NewKeyEnvelope>>,
}
impl Script {
    fn expect(&self, method: Method, path: &str, status: u16, body: Value) {
        self.replies
            .lock()
            .expect("lock")
            .push_back((method, path.into(), status, body));
    }
    fn get(&self, path: &str, body: Value) {
        self.expect(Method::Get, path, 200, body);
    }
    fn pass(&self, devices: &wire::DeviceList, envelopes: Value, token: Option<&str>) {
        self.get("/v1/devices", json!(devices));
        self.get("/v1/keychain/envelopes", json!({"envelopes":envelopes}));
        let zones: Vec<_> = token
            .into_iter()
            .map(|t| json!({"zone":Z,"deleted":false,"token":t,"created_at":""}))
            .collect();
        self.get("/v1/zones", json!({"zones":zones,"next":null}));
    }
}
impl DeviceApi for Script {
    async fn send(&self, req: Request) -> Result<Response, DeviceError> {
        let (method, path, status, body) = self
            .replies
            .lock()
            .expect("lock")
            .pop_front()
            .expect("unexpected request");
        assert_eq!((req.method, req.path), (method, path.clone()));
        if path == "/v1/keychain/envelopes"
            && let Some(data) = req.body
        {
            let post: wire::PutKeyEnvelopes = serde_json::from_slice(&data).expect("keys");
            self.envelopes.lock().expect("lock").extend(post.envelopes);
        }
        if status == 0 {
            return Err(DeviceError::Transport);
        }
        Ok(Response {
            status,
            retry_after: None,
            body: Zeroizing::new(serde_json::to_vec(&body).expect("json")),
        })
    }
}
type Client = DeviceClient<Script, MemoryStore, SystemClock>;
fn pair() -> (Client, Engine, Engine, wire::DeviceList) {
    let account = uuid::Uuid::new_v4().to_string();
    let mut list = vec![];
    let mut make = || {
        let id = uuid::Uuid::new_v4().to_string();
        let keys = DeviceKeys::generate().expect("keys");
        let public = keys.public();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        list.push(json!({"id":id,"name":"test","platform":"linux","state":"trusted","signing_key":b64.encode(public.signing),"agreement_key":b64.encode(public.agreement),"created_at":"","current":false}));
        Engine::new(keys, &account, &id).expect("engine")
    };
    let a = make();
    let b = make();
    let devices: wire::DeviceList =
        serde_json::from_value(json!({"devices":list,"removals":[]})).expect("devices");
    let pin = |e: Engine, index: usize| {
        let mut snapshot = e.snapshot();
        let d = &devices.devices[index];
        snapshot.pinned.insert(
            d.id.clone(),
            PinnedKeys {
                signing_key: d.signing_key.clone(),
                agreement_key: d.agreement_key.clone(),
                parent: None,
            },
        );
        Engine::restore(
            DeviceKeys::from_bytes(e.device_keys().to_bytes().as_slice()).expect("copy"),
            snapshot,
            0,
        )
        .expect("pinned")
    };
    let a = pin(a, 1);
    let b = pin(b, 0);
    let store = MemoryStore::new();
    store
        .save(&StoredIdentity {
            device_keys: a.device_keys().to_bytes(),
            account_id: account,
            device_id: devices.devices[0].id.clone(),
            email: "device@example.test".into(),
            session: Some(StoredSession {
                token: Zeroizing::new("test".into()),
                expires_at: "2030-01-01T00:00:00Z".into(),
            }),
            vault_key: Zeroizing::new([0; 32]),
        })
        .expect("save");
    let client = DeviceClient::new(
        Script::default(),
        store,
        SystemClock,
        ClientConfig {
            device_name: "test".into(),
            platform: wire::DevicePlatform::Linux,
            app: None,
        },
    );
    (client, a, b, devices)
}
fn stage(e: &mut Engine, id: &str, value: &str) {
    let mut f = Fields::default();
    f.set("value", json!(value), e.tick(1));
    e.stage(Z, "settings", id, &f).expect("stage");
}
fn record(e: &mut Engine, version: i64) -> Value {
    let upload = e.build_upload(Z).expect("build").expect("upload");
    let mut r = json!(upload.changes[0]);
    r["version"] = json!(version);
    r["author_device_id"] = json!(e.snapshot().device_id);
    r["modified_at"] = json!("");
    r["deleted"] = json!(false);
    r
}
fn page(records: Value, token: &str, more: bool) -> Value {
    json!({"records":records,"token":token,"more":more,"zone_deleted":false})
}
const START: &str = "/v1/zones/settings/changes?limit=200";
fn delivered(sender: &Engine, env: &wire::NewKeyEnvelope) -> Value {
    json!({"zone":Z,"sender_device_id":sender.snapshot().device_id,"key_id":env.key_id,"envelope":env.envelope,"rotation":env.rotation,"created_at":""})
}
#[tokio::test]
async fn interrupted_page_is_reported_after_retry() {
    let (c, mut a, mut b, devices) = pair();
    b.create_zone_key(Z).expect("key");
    stage(&mut b, "r", "peer");
    let envelope = b.envelopes_for(Z, &devices).expect("keys");
    let record = record(&mut b, 1);
    c.api()
        .pass(&devices, json!([delivered(&b, &envelope[0])]), Some("end"));
    c.api().get(START, page(json!([record]), "first", true));
    let next = format!("{START}&since=first");
    c.api().expect(Method::Get, &next, 0, Value::Null);
    assert_eq!(c.sync_all(&mut a).await, Err(DeviceError::Transport));
    assert_eq!(a.token(Z), Some("first"));
    c.api().pass(&devices, json!([]), Some("end"));
    c.api().get(&next, page(json!([]), "end", false));
    let done = c.sync_all(&mut a).await.expect("retry");
    assert_eq!(done.zones[0].applied.changed, ["r"]);
    assert!(!done.zones[0].applied.more);
    assert!(!a.has_unreported_changes(Z));
}
#[tokio::test]
async fn key_alone_reports_a_quarantined_record() {
    let (c, mut a, mut b, devices) = pair();
    b.create_zone_key(Z).expect("key");
    stage(&mut b, "r", "peer");
    let envelope = b.envelopes_for(Z, &devices).expect("keys");
    c.api().pass(&devices, json!([]), Some("t"));
    c.api()
        .get(START, page(json!([record(&mut b, 1)]), "t", false));
    assert_eq!(
        c.sync_all(&mut a).await.expect("pass").zones[0]
            .applied
            .quarantined,
        ["r"]
    );
    c.api()
        .pass(&devices, json!([delivered(&b, &envelope[0])]), Some("t"));
    assert_eq!(
        c.sync_all(&mut a).await.expect("key").zones[0]
            .applied
            .changed,
        ["r"]
    );
    assert!(a.record(Z, "r").is_some());
}
#[tokio::test]
async fn interrupted_delivery_survives_snapshot_and_reuses_the_key() {
    let (c, mut a, mut b, devices) = pair();
    stage(&mut a, "r", "first");
    c.api().pass(&devices, json!([]), None);
    c.api()
        .expect(Method::Put, "/v1/zones/settings", 204, Value::Null);
    c.api()
        .expect(Method::Post, "/v1/keychain/envelopes", 0, Value::Null);
    assert_eq!(c.sync_all(&mut a).await, Err(DeviceError::Transport));
    let mut a = c.open_engine(Some(a.snapshot())).expect("restore");
    let encrypted = record(&mut a, 1);
    c.api().pass(&devices, json!([]), Some("empty"));
    c.api()
        .expect(Method::Post, "/v1/keychain/envelopes", 204, Value::Null);
    c.api().get(START, page(json!([]), "empty", false));
    c.api().expect(Method::Post,"/v1/zones/settings/changes",200,json!({"records":[{"record_id":"r","record_type":"settings","version":1,"deleted":false}],"modified_at":"","token":"t","replayed":false}));
    c.sync_all(&mut a).await.expect("retry");
    let sent = c.api().envelopes.lock().expect("lock");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].key_id, sent[1].key_id);
    b.accept_envelopes(
        &[serde_json::from_value(delivered(&a, &sent[1])).expect("env")],
        &devices,
    );
    let change = serde_json::from_value(page(json!([encrypted]), "t", false)).expect("page");
    assert_eq!(
        b.apply_changes(Z, &change, 10).expect("open").changed,
        ["r"]
    );
}

#[tokio::test]
async fn reused_name_can_restart_at_a_lower_version_and_preserves_unsent_edits() {
    let (c, mut a, mut b, devices) = pair();
    b.create_zone_key(Z).expect("key");
    let keys = b.envelopes_for(Z, &devices).expect("keys");
    stage(&mut b, "r", "old");
    let old = record(&mut b, 99);
    c.api()
        .pass(&devices, json!([delivered(&b, &keys[0])]), Some("old"));
    c.api().get(START, page(json!([old]), "old", false));
    c.sync_all(&mut a).await.expect("old incarnation");
    stage(&mut a, "r", "local");
    stage(&mut a, "unsent", "new here");
    let edited = a.record(Z, "r").expect("local").clone();
    let old_path = format!("{START}&since=old");
    let invalid = json!({"code":"invalid_change_token","message":"invalid"});
    c.api().expect(Method::Get, &old_path, 400, invalid.clone());
    c.api().expect(Method::Get, START, 0, Value::Null);
    assert_eq!(c.sync_zone(&mut a, Z).await, Err(DeviceError::Transport));
    assert_eq!(a.token(Z), Some("old"));
    assert_eq!(a.record(Z, "r"), Some(&edited));
    b.abandon_upload(Z).expect("abandon");
    stage(&mut b, "r", "replacement");
    let replacement = record(&mut b, 1);
    c.api().get("/v1/devices", json!(devices));
    c.api()
        .get("/v1/keychain/envelopes", json!({"envelopes":[]}));
    c.api().get("/v1/zones",json!({"zones":[{"zone":Z,"token":"new","deleted":false,"created_at":""},{"zone":"z","token":"later","deleted":false,"created_at":""}],"next":null}));
    c.api().expect(Method::Get, &old_path, 400, invalid);
    c.api().get(START, page(json!([replacement]), "new", false));
    c.api().get(
        "/v1/zones/z/changes?limit=200",
        page(json!([]), "later", false),
    );
    let report = c.sync_all(&mut a).await.expect("replacement");
    assert_eq!(report.zones.len(), 2);
    assert_eq!(report.zones[0].applied.changed, ["r"]);
    assert_eq!(report.zones[0].applied.removed, ["unsent"]);
    assert_eq!(a.token("z"), Some("later"));
    assert_eq!(a.record(Z, "r"), b.record(Z, "r"));
    assert_eq!(
        a.take_from_trash(Z, "r").expect("recover edits").fields,
        edited
    );
    assert!(a.take_from_trash(Z, "unsent").is_some());
    assert!(!a.has_pending(Z));
}
