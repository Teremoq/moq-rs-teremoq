// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use moq_native_ietf::{quic, tls};
use moq_transport::{
    coding::{KeyValuePairs, TrackNamespace, TrackNamespacePrefix},
    message::SubscribeOptions,
    serve::{FullTrackName, Objects, Track, Tracks},
    session::{NamespaceEvent, Publisher, SessionConfig, Subscriber, Transport},
    setup,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use tokio::{sync::Semaphore, task::JoinHandle};
use url::Url;

use crate::{
    upstream_namespaces::UpstreamNamespaces, AuthenticatedSession, AuthorizationError, Consumer,
    Coordinator, CoordinatorContext, CoordinatorError, CoordinatorResult, Locals, NamespaceOrigin,
    NamespaceRegistration, Operation, Producer, Relay, RelayConfig, RelayPeerOperation,
    RemoteManager, RequestedConnectionPath, RequiredAuthorization, RequiredEffectProbe, ScopeInfo,
    ScopePermissions, SessionAuthorizer,
};

const CA_CERT: &[u8] = include_bytes!("../tests/data/i2/ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("../tests/data/i2/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("../tests/data/i2/server.key.der");
const CLIENT_CERT: &[u8] = include_bytes!("../tests/data/i2/client-a.cert.der");
const CLIENT_KEY: &[u8] = include_bytes!("../tests/data/i2/client-a.key.der");
const TEST_TIMEOUT: Duration = Duration::from_secs(10);
static MLOG_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestMlogDir(PathBuf);

impl TestMlogDir {
    fn new() -> Self {
        let sequence = MLOG_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("moq-relay-i2-{}-{sequence}", std::process::id()));
        fs::create_dir(&path).expect("create isolated synthetic mlog directory");
        Self(path)
    }

    fn is_empty(&self) -> bool {
        fs::read_dir(&self.0)
            .expect("read isolated synthetic mlog directory")
            .next()
            .is_none()
    }
}

impl Drop for TestMlogDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Route {
    RawQuic,
    WebTransport,
}

impl Route {
    fn url(self) -> Url {
        self.url_with_path("i2-test")
    }

    fn url_with_path(self, path: &str) -> Url {
        match self {
            Self::RawQuic => Url::parse(&format!("moqt://localhost/{path}"))
                .expect("valid synthetic raw QUIC test URL"),
            Self::WebTransport => Url::parse(&format!("https://localhost/{path}"))
                .expect("valid synthetic WebTransport test URL"),
        }
    }

    fn transport(self) -> Transport {
        match self {
            Self::RawQuic => Transport::RawQuic,
            Self::WebTransport => Transport::WebTransport,
        }
    }
}

fn certificate(bytes: &'static [u8]) -> CertificateDer<'static> {
    CertificateDer::from(bytes)
}

fn private_key(bytes: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(bytes.to_vec()).into()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(certificate(CA_CERT))
        .expect("synthetic CA is a valid trust anchor");
    roots
}

fn test_tls(require_client_certificate: bool, present_client_identity: bool) -> tls::Config {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is available");
    let server_builder = if require_client_certificate {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots()), provider.clone())
                .build()
                .expect("synthetic client verifier builds");
        server_builder.with_client_cert_verifier(verifier)
    } else {
        server_builder.with_no_client_auth()
    };
    let server = server_builder
        .with_single_cert(vec![certificate(SERVER_CERT)], private_key(SERVER_KEY))
        .expect("synthetic server identity is valid");

    let client_builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is available")
        .with_root_certificates(roots());
    let client = if present_client_identity {
        client_builder
            .with_client_auth_cert(vec![certificate(CLIENT_CERT)], private_key(CLIENT_KEY))
            .expect("synthetic client identity is valid")
    } else {
        client_builder.with_no_client_auth()
    };

    tls::Config {
        client,
        server: Some(server),
        fingerprints: Vec::new(),
    }
}

fn endpoint(tls: tls::Config) -> quic::Endpoint {
    let config = quic::Config::new(
        "127.0.0.1:0".parse().expect("valid loopback bind"),
        None,
        tls,
    )
    .expect("build synthetic QUIC config");
    quic::Endpoint::new(config).expect("build synthetic QUIC endpoint")
}

struct TestCoordinator {
    resolve_calls: AtomicUsize,
    register_namespace_calls: AtomicUsize,
    register_track_calls: AtomicUsize,
    lookup_calls: AtomicUsize,
    subscribe_namespace_calls: AtomicUsize,
    lookup_namespace_subscribers_calls: AtomicUsize,
    resolved: Semaphore,
}

impl Default for TestCoordinator {
    fn default() -> Self {
        Self {
            resolve_calls: AtomicUsize::new(0),
            register_namespace_calls: AtomicUsize::new(0),
            register_track_calls: AtomicUsize::new(0),
            lookup_calls: AtomicUsize::new(0),
            subscribe_namespace_calls: AtomicUsize::new(0),
            lookup_namespace_subscribers_calls: AtomicUsize::new(0),
            resolved: Semaphore::new(0),
        }
    }
}

#[async_trait]
impl Coordinator for TestCoordinator {
    async fn resolve_scope(
        &self,
        _connection_path: Option<&str>,
    ) -> CoordinatorResult<Option<ScopeInfo>> {
        self.resolve_calls.fetch_add(1, Ordering::Relaxed);
        self.resolved.add_permits(1);
        Ok(None)
    }

    async fn register_namespace(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
        _context: &CoordinatorContext,
    ) -> CoordinatorResult<NamespaceRegistration> {
        self.register_namespace_calls
            .fetch_add(1, Ordering::Relaxed);
        Ok(NamespaceRegistration::new(()))
    }

    async fn unregister_namespace(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
    ) -> CoordinatorResult<()> {
        Ok(())
    }

    async fn lookup(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
    ) -> CoordinatorResult<(NamespaceOrigin, Option<quic::Client>)> {
        self.lookup_calls.fetch_add(1, Ordering::Relaxed);
        Err(CoordinatorError::NamespaceNotFound)
    }

    async fn subscribe_namespace(
        &self,
        _scope: Option<&str>,
        _prefix: &TrackNamespacePrefix,
        _context: &CoordinatorContext,
    ) -> CoordinatorResult<crate::NamespaceSubscription> {
        self.subscribe_namespace_calls
            .fetch_add(1, Ordering::Relaxed);
        Ok(crate::NamespaceSubscription::default())
    }

    async fn lookup_namespace_subscribers(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
        _context: &CoordinatorContext,
    ) -> CoordinatorResult<Vec<crate::RelayInfo>> {
        self.lookup_namespace_subscribers_calls
            .fetch_add(1, Ordering::Relaxed);
        Ok(Vec::new())
    }

    async fn register_track(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
        _track: &str,
    ) -> CoordinatorResult<crate::TrackRegistration> {
        self.register_track_calls.fetch_add(1, Ordering::Relaxed);
        Ok(crate::TrackRegistration::default())
    }
}

#[derive(Clone, Copy)]
struct TestContext(u64);

#[derive(Clone, Debug, Eq, PartialEq)]
struct ObservedOperation {
    session: u64,
    kind: &'static str,
    namespace: String,
}

#[derive(Clone, Copy)]
enum Deny {
    None = 0,
    Scope = 1,
    Publish = 2,
    PublishNamespace = 3,
    Subscribe = 4,
    SubscribeNamespace = 5,
    DiscoverNamespace = 6,
    TrackStatus = 7,
    RelayPeer = 8,
}

struct RecordingAuthorizer {
    authenticate_calls: AtomicUsize,
    resolve_calls: AtomicUsize,
    authentication_rejected: AtomicBool,
    deny: AtomicU8,
    allowed_path: Mutex<Option<String>>,
    paths: Mutex<Vec<String>>,
    operations: Mutex<Vec<ObservedOperation>>,
    operation_seen: Semaphore,
    scope_seen: Semaphore,
    block_scope: AtomicBool,
    scope_release: Semaphore,
}

impl RecordingAuthorizer {
    fn new(deny: Deny) -> Self {
        Self {
            authenticate_calls: AtomicUsize::new(0),
            resolve_calls: AtomicUsize::new(0),
            authentication_rejected: AtomicBool::new(true),
            deny: AtomicU8::new(deny as u8),
            allowed_path: Mutex::new(Some("i2-test".to_string())),
            paths: Mutex::new(Vec::new()),
            operations: Mutex::new(Vec::new()),
            operation_seen: Semaphore::new(0),
            scope_seen: Semaphore::new(0),
            block_scope: AtomicBool::new(false),
            scope_release: Semaphore::new(0),
        }
    }

    fn accepting(deny: Deny, allowed_path: &str) -> Self {
        let authorizer = Self::new(deny);
        authorizer
            .authentication_rejected
            .store(false, Ordering::Relaxed);
        *authorizer
            .allowed_path
            .lock()
            .expect("test path mutex poisoned") = Some(allowed_path.to_string());
        authorizer
    }

    fn accepting_with_blocked_scope(deny: Deny, allowed_path: &str) -> Self {
        let authorizer = Self::accepting(deny, allowed_path);
        authorizer.block_scope.store(true, Ordering::Relaxed);
        authorizer
    }

    fn release_scope(&self) {
        self.scope_release.add_permits(1);
    }

    fn set_deny(&self, deny: Deny) {
        self.deny.store(deny as u8, Ordering::Relaxed);
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().expect("test path mutex poisoned").clone()
    }

    async fn wait_for_operations(&self, count: u32) {
        let permit = tokio::time::timeout(TEST_TIMEOUT, self.operation_seen.acquire_many(count))
            .await
            .expect("authorization observation timed out")
            .expect("authorization observation semaphore remains open");
        permit.forget();
    }

    async fn wait_for_scope(&self) {
        let permit = tokio::time::timeout(TEST_TIMEOUT, self.scope_seen.acquire())
            .await
            .expect("scope authorization observation timed out")
            .expect("scope authorization semaphore remains open");
        permit.forget();
    }

    fn operations(&self) -> Vec<ObservedOperation> {
        self.operations
            .lock()
            .expect("test operation mutex poisoned")
            .clone()
    }

    fn observe(
        &self,
        session: &AuthenticatedSession,
        operation: &Operation,
    ) -> Result<(), AuthorizationError> {
        let session = session
            .downcast_ref::<TestContext>()
            .ok_or(AuthorizationError::ContextTypeMismatch)?
            .0;
        let (kind, namespace) = match operation {
            Operation::Publish { namespace } => ("publish", namespace.to_utf8_path()),
            Operation::PublishNamespace { namespace } => {
                ("publish-namespace", namespace.to_utf8_path())
            }
            Operation::Subscribe { namespace } => ("subscribe", namespace.to_utf8_path()),
            Operation::SubscribeNamespace { namespace_prefix } => {
                ("subscribe-namespace", namespace_prefix.to_utf8_path())
            }
            Operation::DiscoverNamespace { namespace } => {
                ("discover-namespace", namespace.to_utf8_path())
            }
            Operation::TrackStatus { namespace } => ("track-status", namespace.to_utf8_path()),
            Operation::RelayPeer { operation } => match operation {
                RelayPeerOperation::Publish { namespace } => {
                    ("relay-peer-publish", namespace.to_utf8_path())
                }
                RelayPeerOperation::PublishNamespace { namespace } => {
                    ("relay-peer-publish-namespace", namespace.to_utf8_path())
                }
                RelayPeerOperation::Subscribe { namespace } => {
                    ("relay-peer-subscribe", namespace.to_utf8_path())
                }
                RelayPeerOperation::SubscribeNamespace { namespace_prefix } => (
                    "relay-peer-subscribe-namespace",
                    namespace_prefix.to_utf8_path(),
                ),
                RelayPeerOperation::DiscoverNamespace { namespace } => {
                    ("relay-peer-discover-namespace", namespace.to_utf8_path())
                }
                RelayPeerOperation::TrackStatus { namespace } => {
                    ("relay-peer-track-status", namespace.to_utf8_path())
                }
            },
        };
        self.operations
            .lock()
            .expect("test operation mutex poisoned")
            .push(ObservedOperation {
                session,
                kind,
                namespace,
            });
        self.operation_seen.add_permits(1);
        Ok(())
    }
}

#[async_trait]
impl SessionAuthorizer for RecordingAuthorizer {
    async fn authenticate(
        &self,
        _peer: &moq_native_ietf::quic::VerifiedPeerEvidence,
    ) -> Result<AuthenticatedSession, AuthorizationError> {
        self.authenticate_calls.fetch_add(1, Ordering::Relaxed);
        if self.authentication_rejected.load(Ordering::Relaxed) {
            Err(AuthorizationError::AuthenticationRejected)
        } else {
            Ok(AuthenticatedSession::new(TestContext(99)))
        }
    }

    async fn resolve_scope(
        &self,
        session: &AuthenticatedSession,
        path: &RequestedConnectionPath,
    ) -> Result<Option<ScopeInfo>, AuthorizationError> {
        self.resolve_calls.fetch_add(1, Ordering::Relaxed);
        self.paths
            .lock()
            .expect("test path mutex poisoned")
            .push(path.as_str().to_string());
        self.scope_seen.add_permits(1);
        if self.block_scope.load(Ordering::Relaxed) {
            let permit = self
                .scope_release
                .acquire()
                .await
                .map_err(|_| AuthorizationError::AuthorizationDenied)?;
            permit.forget();
        }
        let context = session
            .downcast_ref::<TestContext>()
            .ok_or(AuthorizationError::ContextTypeMismatch)?;
        if self.deny.load(Ordering::Relaxed) == Deny::Scope as u8 {
            return Err(AuthorizationError::AuthorizationDenied);
        }
        if self
            .allowed_path
            .lock()
            .expect("test path mutex poisoned")
            .as_deref()
            != Some(path.as_str())
        {
            return Err(AuthorizationError::AuthorizationDenied);
        }
        Ok(Some(ScopeInfo {
            scope_id: format!("synthetic-scope-{}", context.0),
            permissions: ScopePermissions::ReadWrite,
        }))
    }

    async fn authorize(
        &self,
        session: &AuthenticatedSession,
        operation: &Operation,
    ) -> Result<(), AuthorizationError> {
        self.observe(session, operation)?;
        let deny = self.deny.load(Ordering::Relaxed);
        let denied = matches!(operation, Operation::Publish { .. }) && deny == Deny::Publish as u8
            || matches!(operation, Operation::PublishNamespace { .. })
                && deny == Deny::PublishNamespace as u8
            || matches!(operation, Operation::Subscribe { .. }) && deny == Deny::Subscribe as u8;
        let denied = denied
            || matches!(operation, Operation::SubscribeNamespace { .. })
                && deny == Deny::SubscribeNamespace as u8
            || matches!(operation, Operation::DiscoverNamespace { .. })
                && deny == Deny::DiscoverNamespace as u8
            || matches!(operation, Operation::TrackStatus { .. })
                && deny == Deny::TrackStatus as u8
            || matches!(operation, Operation::RelayPeer { .. }) && deny == Deny::RelayPeer as u8;
        if denied {
            Err(AuthorizationError::AuthorizationDenied)
        } else {
            Ok(())
        }
    }
}

async fn connect_transport(
    route: Route,
) -> (
    (web_transport::Session, Transport),
    (web_transport::Session, Transport),
) {
    let mut endpoint = endpoint(test_tls(false, false));
    let client = endpoint.client.clone();
    let mut server = endpoint.server.take().expect("server identity configured");
    let address = server.local_addr().expect("server loopback address");
    let url = route.url();

    let connected = tokio::time::timeout(TEST_TIMEOUT, async {
        tokio::join!(client.connect(&url, Some(address)), server.accept())
    })
    .await
    .expect("QUINN/rustls connection timed out");
    let (client_session, _, client_transport) =
        connected.0.expect("synthetic client connection succeeds");
    let (server_session, info) = connected
        .1
        .expect("synthetic server endpoint remains available");
    assert_eq!(client_transport, route.transport());
    assert_eq!(info.transport, route.transport());

    (
        (client_session, client_transport),
        (server_session, info.transport),
    )
}

struct RunningSession {
    publisher: Publisher,
    subscriber: Subscriber,
    locals: Locals,
    coordinator: Arc<TestCoordinator>,
    effects: Arc<RequiredEffectProbe>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for RunningSession {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn start_required_session(
    route: Route,
    authorizer: Arc<RecordingAuthorizer>,
    authenticated: AuthenticatedSession,
) -> RunningSession {
    let ((client_transport, client_kind), (server_transport, server_kind)) =
        connect_transport(route).await;
    let session_config = SessionConfig::default();
    let (server_result, client_result) = tokio::time::timeout(TEST_TIMEOUT, async {
        tokio::join!(
            moq_transport::session::Session::accept_with_config(
                server_transport,
                None,
                server_kind,
                session_config,
            ),
            moq_transport::session::Session::connect_with_config(
                client_transport,
                None,
                client_kind,
                session_config,
            )
        )
    })
    .await
    .expect("MoQT setup timed out");
    let (server_session, publisher, subscriber) =
        server_result.expect("server MoQT setup succeeds");
    let (client_session, client_publisher, client_subscriber) =
        client_result.expect("client MoQT setup succeeds");

    let coordinator = Arc::new(TestCoordinator::default());
    let locals = Locals::new();
    let remotes = RemoteManager::new(coordinator.clone(), vec![]);
    let (upstream_namespaces, upstream_runner) =
        UpstreamNamespaces::new(locals.clone(), remotes.clone(), coordinator.clone());
    let required = RequiredAuthorization::new(authorizer, authenticated);
    let requested_path = RequestedConnectionPath::from_session(Some("i2-test"))
        .expect("synthetic requested path is present");
    let scope = required
        .resolve_scope(&requested_path)
        .await
        .expect("synthetic authenticated scope is allowed")
        .map(|scope| scope.scope_id);
    let context = required.session_context(scope);
    let effects = Arc::new(RequiredEffectProbe::default());
    let producer = Producer::new_required_with_upstream_namespaces(
        publisher.expect("publisher role available"),
        locals.clone(),
        remotes.clone(),
        upstream_namespaces,
        context.clone(),
        required.clone(),
    )
    .with_required_effect_probe(effects.clone());
    let consumer = Consumer::new_required(
        subscriber.expect("subscriber role available"),
        locals.clone(),
        coordinator.clone(),
        remotes,
        None,
        context,
        required,
    )
    .with_required_effect_probe(effects.clone());
    let relay_session = crate::Session {
        session: server_session,
        producer: Some(producer),
        consumer: Some(consumer),
        reject_publishes: None,
        reject_subscribes: None,
    };

    let client_task = tokio::spawn(async move {
        let _ = client_session.run().await;
    });
    let relay_task = tokio::spawn(async move {
        let _ = relay_session.run().await;
    });
    let upstream_task = tokio::spawn(upstream_runner.run());

    RunningSession {
        publisher: client_publisher,
        subscriber: client_subscriber,
        locals,
        coordinator,
        effects,
        tasks: vec![client_task, relay_task, upstream_task],
    }
}

fn relay_config(
    endpoint: quic::Endpoint,
    tls: tls::Config,
    coordinator: Arc<dyn Coordinator>,
) -> RelayConfig {
    RelayConfig {
        bind: None,
        endpoints: vec![endpoint],
        tls,
        qlog_dir: None,
        mlog_dir: None,
        announce: None,
        node: None,
        coordinator,
        session: SessionConfig::default(),
        connection_tagger: None,
    }
}

fn assert_no_coordinator_effects(coordinator: &TestCoordinator) {
    assert_eq!(coordinator.resolve_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        coordinator.register_namespace_calls.load(Ordering::Relaxed),
        0
    );
    assert_eq!(coordinator.register_track_calls.load(Ordering::Relaxed), 0);
    assert_eq!(coordinator.lookup_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        coordinator
            .subscribe_namespace_calls
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        coordinator
            .lookup_namespace_subscribers_calls
            .load(Ordering::Relaxed),
        0
    );
}

fn assert_no_relay_session_effects(effects: &RequiredEffectProbe) {
    assert_eq!(effects.producer_creations.load(Ordering::Relaxed), 0);
    assert_eq!(effects.consumer_creations.load(Ordering::Relaxed), 0);
    assert_eq!(
        effects.publish_reader_extractions.load(Ordering::Relaxed),
        0
    );
    assert_eq!(effects.local_track_registrations.load(Ordering::Relaxed), 0);
    assert_eq!(effects.positive_responses.load(Ordering::Relaxed), 0);
    assert_eq!(effects.track_lookups.load(Ordering::Relaxed), 0);
    assert_eq!(effects.namespace_leases.load(Ordering::Relaxed), 0);
    assert_eq!(effects.namespace_snapshots.load(Ordering::Relaxed), 0);
    assert_eq!(effects.namespace_events.load(Ordering::Relaxed), 0);
    assert_eq!(effects.publish_outputs.load(Ordering::Relaxed), 0);
    assert_eq!(effects.track_status_lookups.load(Ordering::Relaxed), 0);
    assert_eq!(effects.track_status_responses.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn verified_client_certificate_authentication_denial_is_pre_moq_and_effect_free() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let tls = test_tls(true, true);
        let endpoint = endpoint(tls.clone());
        let client = endpoint.client.clone();
        let address = endpoint
            .server
            .as_ref()
            .expect("server identity configured")
            .local_addr()
            .expect("server loopback address");
        let coordinator = Arc::new(TestCoordinator::default());
        let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
        let effects = Arc::new(RequiredEffectProbe::default());
        let relay = Relay::new_required(
            relay_config(endpoint, tls, coordinator.clone()),
            authorizer.clone(),
        )
        .expect("required relay builds")
        .with_required_effect_probe(effects.clone());
        let relay_task = tokio::spawn(relay.run());

        let (session, _, transport) =
            tokio::time::timeout(TEST_TIMEOUT, client.connect(&route.url(), Some(address)))
                .await
                .expect("mutually authenticated QUINN/rustls connection timed out")
                .expect("synthetic client certificate is verified");
        let result = tokio::time::timeout(
            TEST_TIMEOUT,
            moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                SessionConfig::default(),
            ),
        )
        .await
        .expect("authentication rejection timed out");

        assert!(
            result.is_err(),
            "authentication denial must precede MoQT setup"
        );
        assert_eq!(authorizer.authenticate_calls.load(Ordering::Relaxed), 1);
        assert_eq!(authorizer.resolve_calls.load(Ordering::Relaxed), 0);
        assert!(authorizer.paths().is_empty());
        assert!(authorizer.operations().is_empty());
        assert_no_coordinator_effects(&coordinator);
        assert_no_relay_session_effects(&effects);
        relay_task.abort();
    }
}

#[tokio::test]
async fn authenticated_context_and_exact_path_gate_raw_quic_and_webtransport() {
    for route in [Route::RawQuic, Route::WebTransport] {
        for (path, allowed) in [("allowed", true), ("denied", false)] {
            let tls = test_tls(true, true);
            let endpoint = endpoint(tls.clone());
            let client = endpoint.client.clone();
            let address = endpoint
                .server
                .as_ref()
                .expect("server identity configured")
                .local_addr()
                .expect("server loopback address");
            let coordinator = Arc::new(TestCoordinator::default());
            let deny = if allowed { Deny::None } else { Deny::Scope };
            let authorizer = Arc::new(RecordingAuthorizer::accepting_with_blocked_scope(
                deny, "/allowed",
            ));
            let effects = Arc::new(RequiredEffectProbe::default());
            let mlog = TestMlogDir::new();
            let mut config = relay_config(endpoint, tls, coordinator.clone());
            config.mlog_dir = Some(mlog.0.clone());
            let relay = Relay::new_required(config, authorizer.clone())
                .expect("required relay builds")
                .with_required_effect_probe(effects.clone());
            let relay_task = tokio::spawn(relay.run());

            let (session, _, transport) = tokio::time::timeout(
                TEST_TIMEOUT,
                client.connect(&route.url_with_path(path), Some(address)),
            )
            .await
            .expect("mutually authenticated transport timed out")
            .expect("synthetic client certificate is verified");
            let setup_task = tokio::spawn(moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                SessionConfig::default(),
            ));
            authorizer.wait_for_scope().await;

            assert!(
                !setup_task.is_finished(),
                "SERVER_SETUP must not precede the required path decision"
            );
            assert!(mlog.is_empty(), "mlog must not exist before authorization");
            assert_eq!(authorizer.authenticate_calls.load(Ordering::Relaxed), 1);
            assert_eq!(authorizer.resolve_calls.load(Ordering::Relaxed), 1);
            assert_eq!(authorizer.paths(), [format!("/{path}")]);
            assert_no_coordinator_effects(&coordinator);
            assert_no_relay_session_effects(&effects);
            authorizer.release_scope();
            let setup = tokio::time::timeout(TEST_TIMEOUT, setup_task)
                .await
                .expect("path decision did not complete")
                .expect("setup task did not panic");

            if allowed {
                let (session, _publisher, mut subscriber) =
                    setup.expect("allowed exact path completes setup");
                let session_task = tokio::spawn(async move {
                    let _ = session.run().await;
                });
                let namespace = TrackNamespace::from_utf8_path("public-fixture/path-allowed");
                let (writer, _reader) = Track::new(namespace, "video").produce();
                let _ = tokio::time::timeout(TEST_TIMEOUT, subscriber.subscribe_open(writer))
                    .await
                    .expect("allowed path operation timed out");
                authorizer.wait_for_operations(1).await;
                assert_eq!(effects.producer_creations.load(Ordering::Relaxed), 1);
                assert_eq!(effects.consumer_creations.load(Ordering::Relaxed), 1);
                session_task.abort();
            } else {
                assert!(setup.is_err(), "denied path must not receive SERVER_SETUP");
                assert!(mlog.is_empty(), "denied path must not create mlog");
                assert_no_relay_session_effects(&effects);
                assert!(authorizer.operations().is_empty());
            }

            relay_task.abort();
        }
    }
}

#[tokio::test]
async fn missing_required_path_closes_after_minimal_setup_without_relay_state() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let tls = test_tls(true, true);
        let endpoint = endpoint(tls.clone());
        let client = endpoint.client.clone();
        let address = endpoint
            .server
            .as_ref()
            .expect("server identity configured")
            .local_addr()
            .expect("server loopback address");
        let coordinator = Arc::new(TestCoordinator::default());
        let authorizer = Arc::new(RecordingAuthorizer::accepting(Deny::None, "/allowed"));
        let effects = Arc::new(RequiredEffectProbe::default());
        let mlog = TestMlogDir::new();
        let mut config = relay_config(endpoint, tls, coordinator.clone());
        config.mlog_dir = Some(mlog.0.clone());
        let relay = Relay::new_required(config, authorizer.clone())
            .expect("required relay builds")
            .with_required_effect_probe(effects.clone());
        let relay_task = tokio::spawn(relay.run());

        let (session, _, transport) = tokio::time::timeout(
            TEST_TIMEOUT,
            client.connect(&route.url_with_path(""), Some(address)),
        )
        .await
        .expect("mutually authenticated transport timed out")
        .expect("synthetic client certificate is verified");
        let setup = tokio::time::timeout(
            TEST_TIMEOUT,
            moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                SessionConfig::default(),
            ),
        )
        .await
        .expect("minimal path setup timed out");
        assert!(setup.is_err(), "missing path must not receive SERVER_SETUP");
        assert!(mlog.is_empty(), "missing path must not create mlog");
        assert_eq!(authorizer.authenticate_calls.load(Ordering::Relaxed), 1);
        assert_eq!(authorizer.resolve_calls.load(Ordering::Relaxed), 0);
        assert!(authorizer.paths().is_empty());
        assert_no_coordinator_effects(&coordinator);
        assert_no_relay_session_effects(&effects);
        relay_task.abort();
    }
}

#[tokio::test]
async fn required_absent_evidence_is_rejected_before_authentication_and_moq() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let tls = test_tls(false, false);
        let endpoint = endpoint(tls.clone());
        let client = endpoint.client.clone();
        let address = endpoint
            .server
            .as_ref()
            .expect("server identity configured")
            .local_addr()
            .expect("server loopback address");
        let coordinator = Arc::new(TestCoordinator::default());
        let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
        let relay = Relay::new_required(
            relay_config(endpoint, tls, coordinator.clone()),
            authorizer.clone(),
        )
        .expect("required relay builds additively");
        let relay_task = tokio::spawn(relay.run());

        let (session, _, transport) =
            tokio::time::timeout(TEST_TIMEOUT, client.connect(&route.url(), Some(address)))
                .await
                .expect("QUINN/rustls connection timed out")
                .expect("transport handshake succeeds without a client certificate");
        let result = tokio::time::timeout(
            TEST_TIMEOUT,
            moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                SessionConfig::default(),
            ),
        )
        .await
        .expect("required rejection timed out");

        assert!(result.is_err(), "absent evidence must not reach MoQT setup");
        assert_eq!(authorizer.authenticate_calls.load(Ordering::Relaxed), 0);
        assert_eq!(authorizer.resolve_calls.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.resolve_calls.load(Ordering::Relaxed), 0);
        relay_task.abort();
    }
}

#[tokio::test]
async fn legacy_accept_remains_available_on_raw_quic_and_webtransport() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let tls = test_tls(false, false);
        let endpoint = endpoint(tls.clone());
        let client = endpoint.client.clone();
        let address = endpoint
            .server
            .as_ref()
            .expect("server identity configured")
            .local_addr()
            .expect("server loopback address");
        let coordinator = Arc::new(TestCoordinator::default());
        let relay = Relay::new(relay_config(endpoint, tls, coordinator.clone()))
            .expect("legacy Relay::new remains source-compatible");
        let relay_task = tokio::spawn(relay.run());

        let (session, _, transport) =
            tokio::time::timeout(TEST_TIMEOUT, client.connect(&route.url(), Some(address)))
                .await
                .expect("legacy QUINN/rustls connection timed out")
                .expect("legacy transport connection succeeds");
        let (moq_session, _, _) = tokio::time::timeout(
            TEST_TIMEOUT,
            moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                SessionConfig::default(),
            ),
        )
        .await
        .expect("legacy MoQT setup timed out")
        .expect("legacy MoQT setup succeeds without client evidence");
        tokio::time::timeout(TEST_TIMEOUT, coordinator.resolved.acquire())
            .await
            .expect("legacy coordinator resolution timed out")
            .expect("legacy resolution semaphore remains open")
            .forget();

        assert_eq!(coordinator.resolve_calls.load(Ordering::Relaxed), 1);
        drop(moq_session);
        relay_task.abort();
    }
}

#[tokio::test]
async fn exact_publish_and_subscribe_namespaces_reach_the_authorizer() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
        let mut running = start_required_session(
            route,
            authorizer.clone(),
            AuthenticatedSession::new(TestContext(7)),
        )
        .await;
        let publish_namespace = TrackNamespace::from_utf8_path("public-fixture/publish");
        let subscribe_namespace = TrackNamespace::from_utf8_path("public-fixture/subscribe");

        let (_writer, reader) = Track::new(publish_namespace.clone(), "video").produce();
        let _published = tokio::time::timeout(
            TEST_TIMEOUT,
            running.publisher.publish(reader, KeyValuePairs::default()),
        )
        .await
        .expect("PUBLISH authorization timed out")
        .expect("authorized synthetic PUBLISH succeeds");

        let (writer, _reader) = Track::new(subscribe_namespace.clone(), "audio").produce();
        let subscribe =
            tokio::time::timeout(TEST_TIMEOUT, running.subscriber.subscribe_open(writer))
                .await
                .expect("SUBSCRIBE authorization timed out");
        assert!(subscribe.is_err(), "synthetic missing track is rejected");

        let operations = authorizer.operations();
        assert!(operations.contains(&ObservedOperation {
            session: 7,
            kind: "publish",
            namespace: publish_namespace.to_utf8_path(),
        }));
        assert!(operations.contains(&ObservedOperation {
            session: 7,
            kind: "subscribe",
            namespace: subscribe_namespace.to_utf8_path(),
        }));
        assert_eq!(running.coordinator.resolve_calls.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn denied_publish_namespace_precedes_registry_and_coordinator_mutation() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::PublishNamespace));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(11)),
    )
    .await;
    let namespace = TrackNamespace::from_utf8_path("public-fixture/denied");
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture");
    let (_writer, _requests, reader) = Tracks::new(namespace.clone()).produce();

    let result = tokio::time::timeout(TEST_TIMEOUT, running.publisher.publish_namespace(reader))
        .await
        .expect("denied PUBLISH_NAMESPACE timed out");

    assert!(
        result.is_err(),
        "authorization denial must be protocol-visible"
    );
    assert_eq!(
        running
            .coordinator
            .register_namespace_calls
            .load(Ordering::Relaxed),
        0
    );
    assert!(running
        .locals
        .list_namespaces_matching(None, &prefix)
        .is_empty());
    assert_eq!(
        authorizer.operations(),
        [ObservedOperation {
            session: 11,
            kind: "publish-namespace",
            namespace: namespace.to_utf8_path(),
        }]
    );
}

#[tokio::test]
async fn denied_publish_has_no_reader_extraction_registration_or_positive_response() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::Publish));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(41)),
    )
    .await;
    let namespace = TrackNamespace::from_utf8_path("public-fixture/denied-publish");
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture");
    let (_writer, reader) = Track::new(namespace.clone(), "video").produce();

    let result = tokio::time::timeout(
        TEST_TIMEOUT,
        running.publisher.publish(reader, KeyValuePairs::default()),
    )
    .await
    .expect("denied PUBLISH timed out");

    let mut published = result.expect("PUBLISH request is queued before its response");
    let response = tokio::time::timeout(TEST_TIMEOUT, published.ok())
        .await
        .expect("denied PUBLISH response timed out");
    assert!(
        response.is_err(),
        "denied PUBLISH must receive a protocol error"
    );
    assert_eq!(
        running
            .effects
            .publish_reader_extractions
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .effects
            .local_track_registrations
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running.effects.positive_responses.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .coordinator
            .register_track_calls
            .load(Ordering::Relaxed),
        0
    );
    assert!(running
        .locals
        .list_tracks_matching(Some("synthetic-scope-41"), &prefix)
        .is_empty());
}

#[tokio::test]
async fn denied_subscribe_to_existing_track_has_no_lookup_cache_or_serve() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::Subscribe));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer,
        AuthenticatedSession::new(TestContext(42)),
    )
    .await;
    let namespace = TrackNamespace::from_utf8_path("public-fixture/existing-track");
    let (_fixture_writer, reader) = Track::new(namespace.clone(), "video").produce();
    let (writer, _client_reader) = Track::new(namespace.clone(), "video").produce();
    let full_name = FullTrackName {
        namespace: namespace.clone(),
        name: reader.name.clone(),
    };
    let _registration = running
        .locals
        .register_track(Some("synthetic-scope-42"), reader)
        .await
        .expect("register public synthetic track fixture");

    let result = tokio::time::timeout(TEST_TIMEOUT, running.subscriber.subscribe_open(writer))
        .await
        .expect("denied SUBSCRIBE timed out");

    assert!(
        result.is_err(),
        "denied SUBSCRIBE must receive a protocol error"
    );
    assert_eq!(running.effects.track_lookups.load(Ordering::Relaxed), 0);
    assert_eq!(running.coordinator.lookup_calls.load(Ordering::Relaxed), 0);
    assert!(
        running
            .locals
            .retrieve_track(Some("synthetic-scope-42"), &full_name)
            .is_some(),
        "the independently registered fixture remains untouched"
    );
}

#[tokio::test]
async fn denied_subscribe_namespace_precedes_lease_snapshot_and_request_ok() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::SubscribeNamespace));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer,
        AuthenticatedSession::new(TestContext(43)),
    )
    .await;
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture/denied-discovery");

    let result = tokio::time::timeout(
        TEST_TIMEOUT,
        running.subscriber.subscribe_namespace(
            prefix,
            SubscribeOptions::Namespace,
            KeyValuePairs::default(),
        ),
    )
    .await
    .expect("denied SUBSCRIBE_NAMESPACE timed out");

    let subscription = result.expect("SUBSCRIBE_NAMESPACE opens before its response");
    let response = tokio::time::timeout(TEST_TIMEOUT, subscription.ok())
        .await
        .expect("denied SUBSCRIBE_NAMESPACE response timed out");
    assert!(
        response.is_err(),
        "denied SUBSCRIBE_NAMESPACE must receive REQUEST_ERROR"
    );
    assert_eq!(running.effects.namespace_leases.load(Ordering::Relaxed), 0);
    assert_eq!(
        running.effects.namespace_snapshots.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running.effects.positive_responses.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .coordinator
            .subscribe_namespace_calls
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn denied_namespace_added_emits_no_event_or_known_state_effect() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::DiscoverNamespace));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(44)),
    )
    .await;
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture/discovery-denied");
    let namespace = TrackNamespace::from_utf8_path("public-fixture/discovery-denied/exact");
    let _registration = running
        .locals
        .register_remote_namespace(Some("synthetic-scope-44"), namespace.clone())
        .expect("register public synthetic namespace fixture");

    let subscription = tokio::time::timeout(
        TEST_TIMEOUT,
        running.subscriber.subscribe_namespace(
            prefix,
            SubscribeOptions::Namespace,
            KeyValuePairs::default(),
        ),
    )
    .await
    .expect("namespace request timed out")
    .expect("base namespace gate is allowed");
    authorizer.wait_for_operations(2).await;
    let event = tokio::time::timeout(TEST_TIMEOUT, subscription.next())
        .await
        .expect("denied NAMESPACE stream did not terminate");

    assert!(
        !matches!(event, Ok(Some(NamespaceEvent::Added(_)))),
        "denied NAMESPACE must not reach the protocol stream"
    );
    assert_eq!(running.effects.namespace_events.load(Ordering::Relaxed), 0);
    assert_eq!(
        running
            .locals
            .list_namespaces_matching(Some("synthetic-scope-44"), &TrackNamespacePrefix::default()),
        [namespace]
    );
}

#[tokio::test]
async fn denied_namespace_done_emits_no_removal_event() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(45)),
    )
    .await;
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture/discovery-removal");
    let namespace = TrackNamespace::from_utf8_path("public-fixture/discovery-removal/exact");
    let registration = running
        .locals
        .register_remote_namespace(Some("synthetic-scope-45"), namespace.clone())
        .expect("register public synthetic namespace fixture");
    let subscription = tokio::time::timeout(
        TEST_TIMEOUT,
        running.subscriber.subscribe_namespace(
            prefix,
            SubscribeOptions::Namespace,
            KeyValuePairs::default(),
        ),
    )
    .await
    .expect("namespace request timed out")
    .expect("base namespace gate is allowed");
    let added = tokio::time::timeout(TEST_TIMEOUT, subscription.next())
        .await
        .expect("NAMESPACE event timed out")
        .expect("namespace stream remains valid");
    assert_eq!(added, Some(NamespaceEvent::Added(namespace.clone())));
    assert_eq!(running.effects.namespace_events.load(Ordering::Relaxed), 1);

    authorizer.set_deny(Deny::DiscoverNamespace);
    drop(registration);
    authorizer.wait_for_operations(3).await;
    let removed = tokio::time::timeout(TEST_TIMEOUT, subscription.next())
        .await
        .expect("denied NAMESPACE_DONE stream did not terminate");

    assert!(
        !matches!(removed, Ok(Some(NamespaceEvent::Removed(_)))),
        "denied NAMESPACE_DONE must not reach the protocol stream"
    );
    assert_eq!(running.effects.namespace_events.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn publish_discovery_second_gate_denial_emits_no_publish() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::Subscribe));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(46)),
    )
    .await;
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture/publish-discovery");
    let namespace = TrackNamespace::from_utf8_path("public-fixture/publish-discovery/exact");
    let (_writer, reader) = Track::new(namespace, "video").produce();
    let _registration = running
        .locals
        .register_track(Some("synthetic-scope-46"), reader)
        .await
        .expect("register public synthetic track fixture");

    let subscription = tokio::time::timeout(
        TEST_TIMEOUT,
        running.subscriber.subscribe_namespace(
            prefix,
            SubscribeOptions::Publish,
            KeyValuePairs::default(),
        ),
    )
    .await
    .expect("publish discovery request timed out")
    .expect("base namespace gate is allowed");
    authorizer.wait_for_operations(2).await;
    let _closed = tokio::time::timeout(TEST_TIMEOUT, subscription.closed())
        .await
        .expect("denied publish discovery stream did not terminate");

    assert_eq!(running.effects.publish_outputs.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn denied_track_status_to_existing_track_has_no_lookup_or_response() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::TrackStatus));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(47)),
    )
    .await;
    let namespace = TrackNamespace::from_utf8_path("public-fixture/status-denied");
    let (_writer, reader) = Track::new(namespace.clone(), "video").produce();
    let _registration = running
        .locals
        .register_track(Some("synthetic-scope-47"), reader)
        .await
        .expect("register public synthetic track fixture");

    running.subscriber.track_status(&namespace, "video");
    authorizer.wait_for_operations(1).await;

    assert_eq!(
        running.effects.track_status_lookups.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .effects
            .track_status_responses
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn relay_peer_second_gate_denial_precedes_all_publish_namespace_effects() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::RelayPeer));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new_relay_peer(TestContext(48), None),
    )
    .await;
    let namespace = TrackNamespace::from_utf8_path("public-fixture/relay-peer-denied");
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture");
    let (_writer, _requests, reader) = Tracks::new(namespace).produce();

    let result = tokio::time::timeout(TEST_TIMEOUT, running.publisher.publish_namespace(reader))
        .await
        .expect("relay-peer second gate timed out");

    assert!(
        result.is_err(),
        "relay-peer second gate denial must be protocol-visible"
    );
    assert_eq!(authorizer.operations().len(), 2);
    assert_eq!(
        running.effects.positive_responses.load(Ordering::Relaxed),
        0
    );
    assert_no_coordinator_effects(&running.coordinator);
    assert!(running
        .locals
        .list_namespaces_matching(Some("synthetic-scope-48"), &prefix)
        .is_empty());
}

#[tokio::test]
async fn subscribe_namespace_and_each_discovered_namespace_are_authorized_exactly() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
    let mut running = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(12)),
    )
    .await;
    let prefix = TrackNamespacePrefix::from_utf8_path("public-fixture/discovery");
    let discovered = TrackNamespace::from_utf8_path("public-fixture/discovery/exact");
    let _registration = running
        .locals
        .register_remote_namespace(Some("synthetic-scope-12"), discovered.clone())
        .expect("register synthetic discovered namespace");

    let subscription = tokio::time::timeout(
        TEST_TIMEOUT,
        running.subscriber.subscribe_namespace(
            prefix.clone(),
            SubscribeOptions::Namespace,
            KeyValuePairs::default(),
        ),
    )
    .await
    .expect("SUBSCRIBE_NAMESPACE authorization timed out")
    .expect("authorized synthetic SUBSCRIBE_NAMESPACE succeeds");
    let event = tokio::time::timeout(TEST_TIMEOUT, subscription.next())
        .await
        .expect("exact namespace discovery timed out")
        .expect("namespace discovery stream remains valid");

    assert_eq!(event, Some(NamespaceEvent::Added(discovered.clone())));
    let operations = authorizer.operations();
    assert!(operations.contains(&ObservedOperation {
        session: 12,
        kind: "subscribe-namespace",
        namespace: prefix.to_utf8_path(),
    }));
    assert!(operations.contains(&ObservedOperation {
        session: 12,
        kind: "discover-namespace",
        namespace: discovered.to_utf8_path(),
    }));
    assert_eq!(running.coordinator.resolve_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn authenticated_scope_denial_and_context_mismatch_are_fail_closed() {
    let denied = Arc::new(RecordingAuthorizer::new(Deny::Scope));
    let denied_required =
        RequiredAuthorization::new(denied, AuthenticatedSession::new(TestContext(13)));
    let requested_path = RequestedConnectionPath::from_session(Some("i2-test"))
        .expect("synthetic requested path is present");
    assert!(matches!(
        denied_required.resolve_scope(&requested_path).await,
        Err(AuthorizationError::AuthorizationDenied)
    ));

    let mismatch = Arc::new(RecordingAuthorizer::new(Deny::None));
    let mismatch_required =
        RequiredAuthorization::new(mismatch, AuthenticatedSession::new("wrong public type"));
    let error = mismatch_required
        .resolve_scope(&requested_path)
        .await
        .expect_err("type mismatch must deny required scope");
    assert_eq!(error, AuthorizationError::ContextTypeMismatch);
    assert_eq!(
        format!("{error:?}"),
        "AuthorizationError::ContextTypeMismatch"
    );
    assert!(!format!("{error:?}").contains("wrong public type"));
}

#[tokio::test]
async fn concurrent_authenticated_sessions_do_not_cross_contexts() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::Subscribe));
    let mut first = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(21)),
    )
    .await;
    let mut second = start_required_session(
        Route::RawQuic,
        authorizer.clone(),
        AuthenticatedSession::new(TestContext(22)),
    )
    .await;
    let first_namespace = TrackNamespace::from_utf8_path("public-fixture/peer-one");
    let second_namespace = TrackNamespace::from_utf8_path("public-fixture/peer-two");
    let (first_writer, _first_reader) = Track::new(first_namespace.clone(), "video").produce();
    let (second_writer, _second_reader) = Track::new(second_namespace.clone(), "video").produce();

    let (first_result, second_result) = tokio::join!(
        tokio::time::timeout(TEST_TIMEOUT, first.subscriber.subscribe_open(first_writer)),
        tokio::time::timeout(
            TEST_TIMEOUT,
            second.subscriber.subscribe_open(second_writer)
        )
    );
    assert!(first_result.expect("first denial timed out").is_err());
    assert!(second_result.expect("second denial timed out").is_err());

    let operations = authorizer.operations();
    assert!(operations.contains(&ObservedOperation {
        session: 21,
        kind: "subscribe",
        namespace: first_namespace.to_utf8_path(),
    }));
    assert!(operations.contains(&ObservedOperation {
        session: 22,
        kind: "subscribe",
        namespace: second_namespace.to_utf8_path(),
    }));
    assert!(!operations.contains(&ObservedOperation {
        session: 21,
        kind: "subscribe",
        namespace: second_namespace.to_utf8_path(),
    }));
    assert!(!operations.contains(&ObservedOperation {
        session: 22,
        kind: "subscribe",
        namespace: first_namespace.to_utf8_path(),
    }));
}

#[tokio::test]
async fn relay_peer_classification_comes_only_from_authenticated_context() {
    let authorizer = Arc::new(RecordingAuthorizer::new(Deny::None));
    let required = RequiredAuthorization::new(
        authorizer.clone(),
        AuthenticatedSession::new_relay_peer(TestContext(31), None),
    );
    let namespace = TrackNamespace::from_utf8_path("public-fixture/relay-peer");

    required
        .authorize(Operation::Subscribe {
            namespace: namespace.clone(),
        })
        .await
        .expect("synthetic authenticated relay peer is allowed");

    assert_eq!(
        authorizer.operations(),
        [
            ObservedOperation {
                session: 31,
                kind: "subscribe",
                namespace: namespace.to_utf8_path(),
            },
            ObservedOperation {
                session: 31,
                kind: "relay-peer-subscribe",
                namespace: namespace.to_utf8_path(),
            },
        ]
    );
}

#[test]
fn i2_does_not_change_wire_constants_or_object_types() {
    assert_eq!(setup::ALPN, b"moqt-16");
    assert_eq!(setup::Version::DRAFT_16.0, 0xff00_0010);
    let track = Arc::new(Track::new(
        TrackNamespace::from_utf8_path("public-fixture/objects"),
        "video",
    ));
    let (_writer, _reader) = Objects { track }.produce();
}
