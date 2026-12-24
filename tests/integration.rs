//! Cross-module, black-box integration tests.
//!
//! These exercise `zonemail` purely through its **public** API: each test spins
//! up a fresh, fully-isolated in-memory Turso database via
//! [`AppState::connect_in_memory`], builds the real router with
//! [`create_router`](zonemail::api::create_router), injects the state by value
//! (the handlers retrieve it with `depot.get_typed_mut::<AppState>()` and
//! affix-state keys the depot by the exact `TypeId` of the injected value, so
//! the two must agree — `AppState`, not `Arc<AppState>`), and drives real
//! requests through `salvo::test::TestClient`. No sockets, no on-disk state, no
//! external services, and the tests are parallel-safe by construction.

use salvo::affix_state;
use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};

use zonemail::api::{ApiResponse, create_router, MessageDTO, SendResult};
use zonemail::app::AppState;
use zonemail::services::{Service, ServiceManager, Status};

/// A freshly-built API service, each with its own in-memory database.
async fn api_service() -> salvo::Service {
     let state = AppState::connect_in_memory().await.expect("in-memory state");
     let router = create_router().hoop(affix_state::inject(state));
     salvo::Service::new(router)
}

/// Provision a single mailbox address so the send path clears the
/// "sender must be provisioned" gate. `create_mailbox` accepts a bare
/// `local@domain` id and provisions the domain and mailbox together.
async fn provision_mailbox(service: &salvo::Service, address: &str) {
     let res = TestClient::post("http://localhost/mailboxes")
       .json(&serde_json::json!({"id": address}))
       .send(service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "mailbox provisioned");
}

   #[tokio::test]
async fn domain_crud_roundtrip_through_public_router() {
     let service = api_service().await;

       // Create -> Get -> delete -> 404, all through the public router.
     let res = TestClient::post("http://localhost/domains")
       .json(&serde_json::json!({"id": "example.com"}))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "create");

       // A duplicate create 409s.
     let res = TestClient::post("http://localhost/domains")
       .json(&serde_json::json!({"id": "example.com"}))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "idempotent re-create confirms the existing row");

       // Delete succeeds, then the domain is gone.
     let res =
        TestClient::delete("http://localhost/domains/example.com").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "delete");

     let res = TestClient::get("http://localhost/domains/example.com").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND), "absent after delete");
}

   #[tokio::test]
async fn sending_mail_enqueues_jobs_and_stores_the_message() {
     let service = api_service().await;
     provision_mailbox(&service, "alice@example.com").await;

       // One message, two recipient jobs (to + cc), enqueued synchronously.
     let mut res = TestClient::post("http://localhost/mail")
       .json(&serde_json::json!({
            "from": "alice@example.com",
            "to": ["bob@ext.com"],
            "cc": ["carol@ext.com"],
            "subject": "Integration",
            "body": "hello world"
        }))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "send");

     let result: ApiResponse<SendResult> =
        res.take_json().await.expect("json body");
     assert!(result.ok, "send reported ok");
     assert_eq!(result.data.outbound_ids.len(), 2, "one job per recipient");

       // The message is then addressable by its id through the public router.
     let mut res =
        TestClient::get(&format!("http://localhost/messages/{}", result.data.message_id))
         .send(&service)
         .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "fetch message");
     let msg: ApiResponse<MessageDTO> = res.take_json().await.expect("json body");
     assert_eq!(msg.data.mail_from, "alice@example.com", "stored sender");
     assert_eq!(msg.data.subject.as_deref(), Some("Integration"), "stored subject");
}

   #[tokio::test]
async fn send_rejects_an_unprovisioned_sender() {
     let service = api_service().await;

       // `ghost@example.com` was never provisioned: the send is refused at the
       // preflight gate even though the recipient is well-formed.
     let res = TestClient::post("http://localhost/mail")
       .json(&serde_json::json!({
            "from": "ghost@example.com",
            "to": ["bob@ext.com"],
            "body": "never sent"
        }))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::CONFLICT), "unprovisioned sender");
}

   #[tokio::test]
async fn send_validates_recipients() {
     let service = api_service().await;
     provision_mailbox(&service, "alice@example.com").await;

       // A list with no recipients is a client error.
     let res = TestClient::post("http://localhost/mail")
       .json(&serde_json::json!({"from": "alice@example.com", "to": [], "body": "x"}))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST), "empty recipients");

       // A syntactically broken address is a client error.
     let res = TestClient::post("http://localhost/mail")
       .json(&serde_json::json!({
            "from": "alice@example.com",
            "to": ["not-an-email"],
            "body": "x"
        }))
       .send(&service)
       .await;
     assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST), "malformed recipient");
}

   #[tokio::test]
async fn health_probe_and_unmatched_route() {
     let service = api_service().await;

       // The readiness probe reports healthy.
     let res = TestClient::get("http://localhost/health").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "health");

       // An unregistered path surfaces as 404, proving the probe is not a
       // catch-all that swallows unmatched routes.
     let res = TestClient::get("http://localhost/does-not-exist").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND), "404 for unknown route");
}

// ---------------------------------------------------------------------------
// Service control (`/services/...`). These drive the real router with a
// `ServiceManager` built from `for_test()` — a spawner that never opens a real
// port — so the lifecycle endpoints are exercised end-to-end without needing
// root for :25/:53.
//
// Note the second injected state: the control handlers retrieve `Arc<ServiceManager>`
// by *reference*, so `get_typed_mut::<Arc<_>>` yields it as-is and the handler clones
// out the cheap `Arc`. Both `AppState` and `Arc<ServiceManager>` live in one depot
// (keyed by `TypeId`) exactly as production wires them in `main`.

/// An API service that also carries a test `ServiceManager` (no real sockets)
/// alongside the usual in-memory `AppState`.
async fn service_api_service() -> salvo::Service {
     let mgr = ServiceManager::for_test();
     let state = AppState::connect_in_memory().await.expect("in-memory state");
     let router = create_router()
        .hoop(affix_state::inject(state))
        .hoop(affix_state::inject(mgr));
     salvo::Service::new(router)
}

    #[tokio::test]
async fn services_list_reports_all_listeners_idle_by_default() {
     let service = service_api_service().await;

     let mut res = TestClient::get("http://localhost/services").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "list");
     let body: ApiResponse<Vec<zonemail::services::ServiceReport>> =
        res.take_json().await.expect("json body");
     assert!(body.ok, "list ok");
     assert_eq!(body.data.len(), 4, "one report per controllable service");
     assert!(body.data.iter().all(|r| r.status == Status::Idle), "all idle at boot");
     let has_api = body.data.iter().any(|r| r.service == Service::Api);
     let has_dns = body.data.iter().any(|r| r.service == Service::Dns);
     let has_smtp = body.data.iter().any(|r| r.service == Service::Smtp);
     let has_smtps = body.data.iter().any(|r| r.service == Service::Smtps);
     assert!(has_api, "a report for api");
     assert!(has_dns, "a report for dns");
     assert!(has_smtp, "a report for smtp");
     assert!(has_smtps, "a report for smtps");
}

    #[tokio::test]
async fn service_start_stop_is_idempotent_through_router() {
     let service = service_api_service().await;

        // First start is a real change.
     let mut res = TestClient::post("http://localhost/services/smtp/start").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "start");
     let r: ApiResponse<zonemail::services::ServiceResult> =
        res.take_json().await.expect("json body");
     assert!(r.data.changed, "first start");
     assert_eq!(r.data.status, Status::Running);
     assert_eq!(r.data.service, Service::Smtp);

        // The second start is a no-op.
     let mut res = TestClient::post("http://localhost/services/smtp/start").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "start again");
     let r: ApiResponse<zonemail::services::ServiceResult> =
        res.take_json().await.expect("json body");
     assert!(!r.data.changed, "idempotent start");

        // Stopping is a real change, then a no-op.
     let mut res = TestClient::post("http://localhost/services/smtp/stop").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "stop");
     let r: ApiResponse<zonemail::services::ServiceResult> =
        res.take_json().await.expect("json body");
     assert!(r.data.changed, "first stop");
     assert_eq!(r.data.status, Status::Idle);

     let mut res = TestClient::post("http://localhost/services/smtp/stop").send(&service).await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "stop again");
     let r: ApiResponse<zonemail::services::ServiceResult> =
        res.take_json().await.expect("json body");
     assert!(!r.data.changed, "idempotent stop");
}

    #[tokio::test]
async fn service_mode_switches_all_listeners() {
     let service = service_api_service().await;

        // DNS mode = API + DNS: SMTP must be Idle and DNS Running (the API stays up).
     let mut res =
        TestClient::post("http://localhost/services/mode")
          .json(&serde_json::json!({ "mode": "dns" }))
          .send(&service)
          .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "set mode");
     let body: ApiResponse<Vec<zonemail::services::ServiceReport>> =
        res.take_json().await.expect("json body");
     let dns = body.data.iter().find(|r| r.service == Service::Dns).unwrap();
     let smtp = body.data.iter().find(|r| r.service == Service::Smtp).unwrap();
     assert_eq!(dns.status, Status::Running, "dns up for dns-mode");
     assert_eq!(smtp.status, Status::Idle, "smtp down for dns-mode");

        // Full brings both up.
     let mut res =
        TestClient::post("http://localhost/services/mode")
          .json(&serde_json::json!({ "mode": "full" }))
          .send(&service)
          .await;
     assert_eq!(res.status_code, Some(StatusCode::OK), "set full mode");
     let body: ApiResponse<Vec<zonemail::services::ServiceReport>> =
        res.take_json().await.expect("json body");
         // SMTPS is config-gated (unconfigured in this fake harness) and so stays
         // idle even in full mode; every other service is up.
     let running = body.data
          .iter()
          .filter(|r| r.service != Service::Smtps)
          .all(|r| r.status == Status::Running);
     assert!(
        !body.data.is_empty() && running,
     "all non-SMTPS services running after full mode"
     );
     let smtps = body.data.iter().find(|r| r.service == Service::Smtps).unwrap();
     assert_eq!(smtps.status, Status::Idle, "smtps idle when unconfigured");

        // An unknown mode is a client error.
     let res =
        TestClient::post("http://localhost/services/mode")
          .json(&serde_json::json!({ "mode": "banana" }))
          .send(&service)
          .await;
     assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST), "unknown mode");
}

    #[tokio::test]
async fn service_control_rejects_non_controllable_names() {
     let service = service_api_service().await;

        // Only the outbound delivery worker has no control route: a lifecycle path for it
        // instead of silently no-oping (`api`/`smtp`/`dns` are the controllable services).
     for name in ["outbound"] {
        let res =
             TestClient::post(format!("http://localhost/services/{name}/start"))
               .send(&service)
               .await;
        assert_eq!(
             res.status_code,
             Some(StatusCode::BAD_REQUEST),
             "{name} is not controllable"
        );
     }
}

/// Idempotent mailbox create: re-creating the same (address, forward_to) returns 200;
/// a differing forward_to is a reconfiguration and must conflict with 409.
#[tokio::test]
async fn create_mailbox_is_idempotent_and_conflicts_on_config() {
    let service = api_service().await;
     
       // A re-create of the same (normalized) address with the same forward_to is
       // idempotent: it confirms the existing row and returns 200.
    for _ in 0..2 {
        let res = TestClient::post("http://localhost/mailboxes")
                .json(&serde_json::json!({"id": "alice@example.com", "forward_to": "bob@x.com"}))
                .send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK), "idempotent mailbox create");
       }
     
       // A re-create of the same address with a DIFFERENT forward_to is a genuine
       // reconfiguration, not an idempotent confirm, so it must be a 409.
    let res = TestClient::post("http://localhost/mailboxes")
            .json(&serde_json::json!({"id": "alice@example.com", "forward_to": "c@d.com"}))
            .send(&service).await;
    assert_eq!(res.status_code, Some(StatusCode::CONFLICT), "differing forward_to conflicts");
}

/// Idempotent record create: re-creating the same (type, value, ttl) tuple returns 200;
/// the same (type, value) with a different ttl is a reconfiguration (409).
#[tokio::test]
async fn create_record_is_idempotent_and_conflicts_on_ttl() {
    let service = api_service().await;
     
       // create_record validates the referent, so provision the owner first.
    TestClient::post("http://localhost/domains")
            .json(&serde_json::json!({"id": "example.com"}))
            .send(&service).await;
     
       // A re-create of the same (type, value, ttl) tuple is idempotent.
    for _ in 0..2 {
        let res = TestClient::post("http://localhost/records")
                .json(&serde_json::json!({
                  "domain_id": "example.com",
                  "record_type": "A",
                  "value": "1.2.3.4",
                  "ttl": 90,
               }))
                .send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK), "idempotent record create");
       }
     
       // The same (type, value) with a DIFFERENT ttl is a reconfiguration; the
       // pre-check resolves it as a 409 before the insert runs.
    let res = TestClient::post("http://localhost/records")
            .json(&serde_json::json!({
              "domain_id": "example.com",
              "record_type": "A",
              "value": "1.2.3.4",
              "ttl": 80,
            }))
            .send(&service).await;
    assert_eq!(res.status_code, Some(StatusCode::CONFLICT), "differing ttl is a re-config");
}

// ----- mail-records bundle endpoint -----

#[tokio::test]
async fn mail_records_bundle_endpoint() {
    let service = api_service().await;

    // Provision the demo domain.
    let res = TestClient::post("http://localhost/domains")
        .json(&serde_json::json!({"id": "example.com"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "domain created");

    // Manual mode (no provider): the record set comes back, nothing is written.
    let mut res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "manual mode");
    let body: serde_json::Value = serde_json::from_str(
        &res.take_string().await.expect("body text"),
    )
    .expect("json body");
    let data = &body["data"];
    assert_eq!(data["applied"], serde_json::json!(false));
    assert!(data["provider"].is_null(), "manual mode has no provider");
    let records = data["records"].as_array().expect("records array");
    assert!(records.iter().all(|r| r["status"] == "listed"));
    assert!(records.iter().any(
        |r| r["record"]["record_type"] == "MX"
            && r["record"]["value"] == "10 mail.example.com"
    ));
    assert!(records.iter().any(|r| r["record"]["name"] == "_dmarc.example.com"));
    assert_eq!(
        data["warnings"].as_array().map_or(0, |w| w.len()),
        2,
        "no-mail-host-addresses + no-DKIM-key warnings"
    );

    // Internal mode with a mail host address: applied, four records created
    // (MX + A + SPF + DMARC; no DKIM key in this harness).
    let mut res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({
            "provider": "internal",
            "mail_host_ips": ["192.0.2.1"]
        }))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "internal apply");
    let body: serde_json::Value = serde_json::from_str(
        &res.take_string().await.expect("body text"),
    )
    .expect("json body");
    let data = &body["data"];
    assert_eq!(data["applied"], serde_json::json!(true));
    assert_eq!(data["provider"], serde_json::json!("internal"));
    let created = data["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["status"] == "created")
        .count();
    assert_eq!(created, 4, "MX + A + SPF + DMARC created");

    // Re-run without IPs: the bundle shrank to MX+SPF+DMARC, all unchanged.
    let mut res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({"provider": "internal"}))
        .send(&service)
        .await;
    let body: serde_json::Value = serde_json::from_str(
        &res.take_string().await.expect("body text"),
    )
    .expect("json body");
    assert!(body["data"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["status"] == "unchanged"));

    // An unregistered provider name is a clear 400 (registry = phase 2).
    let res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({"provider": "cloudflare"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));

    // An unprovisioned domain is a 404.
    let res = TestClient::post("http://localhost/domains/nope.example/mail-records")
        .json(&serde_json::json!({}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
}

// ----- mail-records push to a registered DNS provider -----

#[tokio::test]
async fn mail_records_push_to_registered_provider() {
    use dns_update::{DnsRecord, DnsUpdater, NamedDnsRecord};
    use zonemail::dns_providers::DnsProviderRegistry;

    // A registry with dns-update's in-memory provider standing in for a real
    // one: no network, no credentials, same DnsUpdater enum dispatch.
    let store: std::sync::Arc<std::sync::Mutex<Vec<NamedDnsRecord>>> = Default::default();
    let mut state = AppState::connect_in_memory().await.expect("in-memory state");
    state.dns_providers = DnsProviderRegistry::from_updaters(vec![(
        "cf-test".to_string(),
        DnsUpdater::new_in_memory(store.clone()),
    )]);
    let router = create_router().hoop(affix_state::inject(state));
    let service = salvo::Service::new(router);

    let res = TestClient::post("http://localhost/domains")
        .json(&serde_json::json!({"id": "example.com"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "domain created");

    // Push the bundle to the registered provider.
    let mut res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({
            "provider": "cf-test",
            "mail_host_ips": ["192.0.2.1"]
        }))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "provider push");
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    let data = &body["data"];
    assert_eq!(data["provider"], serde_json::json!("cf-test"));
    assert_eq!(data["applied"], serde_json::json!(true));
    // InMemory cannot list ⇒ the documented additive fallback ("added"),
    // one warning about it.
    let records = data["records"].as_array().expect("records");
    let added = records
        .iter()
        .filter(|r| r["status"] == "added")
        .count();
    assert_eq!(added, 4, "MX + A + SPF + DMARC added");
    assert!(data["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap().contains("cannot list records")));
    // The store received FQDN-normalized records (trailing dot via IntoFqdn).
    // Scoped so the MutexGuard is provably gone before the next await.
    {
        let stored = store.lock().unwrap();
        assert!(stored
            .iter()
            .any(|r| r.name == "example.com." && matches!(r.record, DnsRecord::MX(_))));
        assert!(stored
            .iter()
            .any(|r| r.name == "_dmarc.example.com." && matches!(r.record, DnsRecord::TXT(_))));
    }

    // An unregistered provider name is still a clear 400, now listing what
    // IS registered.
    let res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({"provider": "nope"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));

    // "internal" keeps working alongside the provider target.
    let res = TestClient::post("http://localhost/domains/example.com/mail-records")
        .json(&serde_json::json!({"provider": "internal"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "internal still applies");
}

// ----- DNS migration endpoint -----

/// Deterministic stand-in for the live migration source: no RDAP HTTP, no
/// DNS queries (the unit tests in `crate::migrate` cover the orchestration
/// logic; these exercise the HTTP surface end to end).
struct FakeMigrationSource {
    rdap: zonemail::migrate::RdapInfo,
    ns: Vec<String>,
}

impl Default for FakeMigrationSource {
    fn default() -> Self {
        Self {
            rdap: zonemail::migrate::RdapInfo {
                reachable: true,
                not_found: false,
                registrar: Some("Example Registrar, Inc.".to_string()),
                expires: Some("2027-03-14T04:00:00Z".to_string()),
                signed: Some(false),
                hold: false,
            },
            ns: vec!["ns1.old-host.com".to_string(), "ns2.old-host.com".to_string()],
        }
    }
}

#[async_trait::async_trait]
impl zonemail::migrate::MigrationSource for FakeMigrationSource {
    async fn registrar(&self, _domain: &str) -> zonemail::migrate::RdapInfo {
        self.rdap.clone()
    }
    async fn nameservers(&self, _domain: &str) -> (Vec<String>, Option<String>) {
        (self.ns.clone(), None)
    }
    async fn probe(
        &self,
        _name: &str,
        _rtype: zonemail::db::RecordType,
    ) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// A service whose migration source is the fake above.
async fn api_service_with_migration(
    source: std::sync::Arc<dyn zonemail::migrate::MigrationSource>,
) -> salvo::Service {
    let mut state = AppState::connect_in_memory().await.expect("in-memory state");
    state.migration_source = source;
    let router = create_router().hoop(affix_state::inject(state));
    salvo::Service::new(router)
}

const MIGRATE_ZONE_FILE: &str = "\
$ORIGIN example.com.
$TTL 3600
@              IN  MX   10 mail.example.com.
@              IN  TXT  \"v=spf1 mx ~all\"
_dmarc         IN  TXT  \"v=DMARC1; p=none\"
mail           IN  A    192.0.2.1
";

#[tokio::test]
async fn migrate_copies_a_zone_file_and_returns_cutover_instructions() {
    let service =
        api_service_with_migration(std::sync::Arc::new(FakeMigrationSource::default())).await;

    // Precondition: the domain must be provisioned first.
    let res = TestClient::post("http://localhost/domains")
        .json(&serde_json::json!({"id": "example.com"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "domain created");

    let mut res = TestClient::post("http://localhost/domains/example.com/migrate")
        .json(&serde_json::json!({"zone_file": MIGRATE_ZONE_FILE}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK), "migrate");
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["ok"], serde_json::json!(true));
    let data = &body["data"];
    assert_eq!(data["status"], serde_json::json!("records_copied"));
    assert_eq!(data["applied"], serde_json::json!(true));
    assert_eq!(data["coverage"]["copied"], serde_json::json!(4));
    assert_eq!(data["coverage"]["conflicts"], serde_json::json!(0));
    assert_eq!(data["coverage"]["verified"], serde_json::json!(true));
    // The registrar was identified via RDAP and named in the instructions.
    assert_eq!(
        data["registrar"]["name"],
        serde_json::json!("Example Registrar, Inc.")
    );
    assert_eq!(data["checks"]["registered"], serde_json::json!(true));
    assert_eq!(
        data["checks"]["current_nameservers"],
        serde_json::json!(["ns1.old-host.com", "ns2.old-host.com"])
    );
    assert_eq!(data["cutover"]["automatic"], serde_json::json!(false));
    assert_eq!(
        data["cutover"]["nameservers_to_set"],
        serde_json::json!(["ns1.example.com", "ns2.example.com"])
    );
    assert!(data["cutover"]["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().contains("Example Registrar, Inc.")));

    // The records landed in zonemail's zone.
    let mut res = TestClient::get("http://localhost/records?domain_id=example.com")
        .send(&service)
        .await;
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 4);

    // Re-running is idempotent: everything reports unchanged.
    let mut res = TestClient::post("http://localhost/domains/example.com/migrate")
        .json(&serde_json::json!({"zone_file": MIGRATE_ZONE_FILE}))
        .send(&service)
        .await;
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["data"]["coverage"]["unchanged"], serde_json::json!(4));
}

#[tokio::test]
async fn migrate_requires_the_domain_to_be_provisioned() {
    let service =
        api_service_with_migration(std::sync::Arc::new(FakeMigrationSource::default())).await;
    let res = TestClient::post("http://localhost/domains/ghost.example/migrate")
        .json(&serde_json::json!({}))
        .send(&service)
        .await;
    assert_eq!(
        res.status_code,
        Some(StatusCode::NOT_FOUND),
        "unprovisioned domain is the documented precondition failure"
    );
}

#[tokio::test]
async fn migrate_reports_not_ready_for_an_unregistered_domain() {
    let source = FakeMigrationSource {
        rdap: zonemail::migrate::RdapInfo {
            reachable: true,
            not_found: true,
            ..Default::default()
        },
        ..FakeMigrationSource::default()
    };
    let service = api_service_with_migration(std::sync::Arc::new(source)).await;
    let res = TestClient::post("http://localhost/domains")
        .json(&serde_json::json!({"id": "example.com"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK));

    let mut res = TestClient::post("http://localhost/domains/example.com/migrate")
        .json(&serde_json::json!({"zone_file": MIGRATE_ZONE_FILE}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK));
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["data"]["status"], serde_json::json!("not_ready"));
    assert_eq!(body["data"]["applied"], serde_json::json!(false));
    assert!(body["data"]["records"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn migrate_dry_run_writes_nothing() {
    let service =
        api_service_with_migration(std::sync::Arc::new(FakeMigrationSource::default())).await;
    let res = TestClient::post("http://localhost/domains")
        .json(&serde_json::json!({"id": "example.com"}))
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::OK));

    let mut res = TestClient::post("http://localhost/domains/example.com/migrate")
        .json(&serde_json::json!({"zone_file": MIGRATE_ZONE_FILE, "dry_run": true}))
        .send(&service)
        .await;
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["data"]["applied"], serde_json::json!(false));
    assert_eq!(body["data"]["coverage"]["copied"], serde_json::json!(4));

    let mut res = TestClient::get("http://localhost/records?domain_id=example.com")
        .send(&service)
        .await;
    let body: serde_json::Value =
        serde_json::from_str(&res.take_string().await.expect("body text")).expect("json");
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 0);
}
