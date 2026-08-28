// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

use std::{
    net,
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use tokio::{sync::mpsc, task::JoinHandle};

const CA_CERT: &[u8] = include_bytes!("../tests/data/c1/ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("../tests/data/c1/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("../tests/data/c1/server.key.der");
const WATCHDOG: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Route {
    RawQuic,
    WebTransport,
}

impl Route {
    fn url(self) -> Url {
        match self {
            Self::RawQuic => Url::parse("moqt://localhost/").expect("valid raw QUIC URL"),
            Self::WebTransport => Url::parse("https://localhost/").expect("valid WebTransport URL"),
        }
    }

    fn transport(self) -> Transport {
        match self {
            Self::RawQuic => Transport::RawQuic,
            Self::WebTransport => Transport::WebTransport,
        }
    }
}

fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("test limit is non-zero")
}

fn handshake_admission(pending: usize) -> HandshakeAdmission {
    HandshakeAdmission::new(nonzero(pending)).expect("valid handshake admission limit")
}

fn watchdog_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(WATCHDOG)
        .expect("test watchdog fits monotonic clock")
}

fn admission_config(
    buffered: usize,
    pending: usize,
    timeout: Duration,
    policy: HandshakeCapacityPolicy,
) -> ServerAdmissionConfig {
    ServerAdmissionConfig::new(nonzero(buffered), nonzero(pending), timeout, policy)
        .expect("valid bounded admission configuration")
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
        .expect("synthetic CA must be a valid trust anchor");
    roots
}

fn client_tls(trusted: bool) -> rustls::ClientConfig {
    let roots = if trusted {
        roots()
    } else {
        RootCertStore::empty()
    };
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be supported")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn tls_config(server: bool, trusted_client: bool) -> tls::Config {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = server.then(|| {
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 must be supported")
            .with_no_client_auth()
            .with_single_cert(vec![certificate(SERVER_CERT)], private_key(SERVER_KEY))
            .expect("synthetic server identity must be valid")
    });
    tls::Config {
        client: client_tls(trusted_client),
        server,
        fingerprints: Vec::new(),
    }
}

fn bounded_server(
    limits: ServerAdmissionConfig,
    admission: HandshakeAdmission,
    qlog_dir: Option<PathBuf>,
    hooks: Option<Arc<TestHooks>>,
) -> Server {
    let config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        qlog_dir,
        tls_config(true, true),
    )
    .expect("test server socket must bind");
    let mut server = Endpoint::new_bounded_with_admission(config, limits, admission)
        .expect("bounded endpoint must build")
        .server
        .expect("server TLS configuration is present");
    server.test_hooks = hooks;
    server
}

fn client(trusted: bool) -> Client {
    let config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls_config(false, trusted),
    )
    .expect("test client socket must bind");
    Endpoint::new(config)
        .expect("test client endpoint must build")
        .client
}

fn spawn_connect(
    client: Client,
    route: Route,
    server_address: net::SocketAddr,
) -> JoinHandle<anyhow::Result<(web_transport::Session, String, Transport)>> {
    tokio::spawn(async move { client.connect(&route.url(), Some(server_address)).await })
}

async fn next_stage(
    receiver: &mut mpsc::UnboundedReceiver<AcceptStage>,
    deadline: tokio::time::Instant,
    expected: AcceptStage,
) {
    loop {
        let stage = tokio::time::timeout_at(deadline, receiver.recv())
            .await
            .expect("accept stage watchdog elapsed")
            .expect("accept stage channel closed");
        if stage == expected {
            return;
        }
    }
}

async fn wait_for_snapshot(
    admission: &HandshakeAdmission,
    deadline: tokio::time::Instant,
    expected: &'static str,
    predicate: impl Fn(HandshakeAdmissionSnapshot) -> bool,
) -> HandshakeAdmissionSnapshot {
    tokio::time::timeout_at(deadline, async {
        loop {
            let snapshot = admission.snapshot();
            if predicate(snapshot) {
                return snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect(expected)
}

async fn accept_n(
    mut server: Server,
    count: usize,
) -> (Server, Vec<(web_transport::Session, ConnInfo)>) {
    let mut accepted = Vec::with_capacity(count);
    for _ in 0..count {
        accepted.push(
            tokio::time::timeout(WATCHDOG, server.accept())
                .await
                .expect("server accept watchdog elapsed")
                .expect("server endpoint closed unexpectedly"),
        );
    }
    (server, accepted)
}

async fn join_client(
    task: JoinHandle<anyhow::Result<(web_transport::Session, String, Transport)>>,
) -> anyhow::Result<(web_transport::Session, String, Transport)> {
    tokio::time::timeout(WATCHDOG, task)
        .await
        .expect("client watchdog elapsed")
        .expect("client task must not panic")
}

#[test]
fn c1_configuration_is_explicit_validated_and_redacted() {
    assert!(ServerAdmissionConfig::new(
        nonzero(1),
        nonzero(1),
        Duration::ZERO,
        HandshakeCapacityPolicy::Refuse,
    )
    .is_err());

    let limits = admission_config(7, 3, Duration::from_secs(2), HandshakeCapacityPolicy::Retry);
    assert_eq!(limits.max_buffered_incoming().get(), 7);
    assert_eq!(limits.max_pending_handshakes().get(), 3);
    assert_eq!(limits.capacity_policy(), HandshakeCapacityPolicy::Retry);

    let rendered = format!("{limits:?}");
    for forbidden in ["ip=", "cid=", "sni=", "certificate", "namespace"] {
        assert!(!rendered.to_ascii_lowercase().contains(forbidden));
    }
}

#[test]
fn c1_semaphore_bound_is_accepted_and_excess_is_rejected_without_panic() {
    let maximum = nonzero(Semaphore::MAX_PERMITS);
    assert!(HandshakeAdmission::new(maximum).is_ok());
    assert!(ServerAdmissionConfig::new(
        nonzero(1),
        maximum,
        Duration::from_secs(1),
        HandshakeCapacityPolicy::Refuse,
    )
    .is_ok());

    let excessive = nonzero(Semaphore::MAX_PERMITS + 1);
    let controller = std::panic::catch_unwind(|| HandshakeAdmission::new(excessive));
    let controller_error = match controller.expect("excessive controller limit must not panic") {
        Ok(_) => panic!("excessive controller limit must fail closed"),
        Err(error) => error,
    };
    assert_eq!(
        controller_error,
        HandshakeAdmissionConfigError::TooManyPendingHandshakes {
            requested: Semaphore::MAX_PERMITS + 1,
            maximum: Semaphore::MAX_PERMITS,
        }
    );

    let server = std::panic::catch_unwind(|| {
        ServerAdmissionConfig::new(
            nonzero(1),
            excessive,
            Duration::from_secs(1),
            HandshakeCapacityPolicy::Refuse,
        )
    });
    let server_error = server
        .expect("excessive server limit must not panic")
        .expect_err("excessive server limit must fail closed");
    assert_eq!(server_error, controller_error);

    // This module can construct the otherwise-private invalid state and prove
    // that the endpoint boundary propagates the same typed error rather than
    // reaching Tokio's panicking semaphore constructor.
    let invalid_limits = ServerAdmissionConfig {
        max_buffered_incoming: nonzero(1),
        max_pending_handshakes: excessive,
        handshake_timeout: Duration::from_secs(1),
        capacity_policy: HandshakeCapacityPolicy::Refuse,
    };
    let endpoint_config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls_config(true, true),
    )
    .expect("test server socket must bind");
    let endpoint_error = match Endpoint::new_bounded(endpoint_config, invalid_limits) {
        Ok(_) => panic!("bounded endpoint must reject an excessive controller limit"),
        Err(error) => error,
    };
    assert_eq!(
        endpoint_error.downcast_ref::<HandshakeAdmissionConfigError>(),
        Some(&controller_error)
    );
}

#[test]
fn c1_cancelled_terminal_is_observed_after_capacity_recovery_exactly_once() {
    let admission = handshake_admission(1);
    let guard = admission.try_admit().expect("initial permit is available");
    assert_eq!(admission.snapshot().pending_handshakes, 1);

    drop(guard);
    let observed = admission.clone();
    std::thread::spawn(move || {
        let snapshot = observed.snapshot();
        assert_eq!(snapshot.cancelled_total, 1);
        assert_eq!(snapshot.pending_handshakes, 0);

        let recovered = observed
            .try_admit()
            .expect("capacity is available after cancellation is observable");
        assert_eq!(observed.snapshot().pending_handshakes, 1);
        drop(recovered);
        let final_snapshot = observed.snapshot();
        assert_eq!(final_snapshot.pending_handshakes, 0);
        assert_eq!(final_snapshot.cancelled_total, 2);
    })
    .join()
    .expect("capacity observer thread must not panic");
}

#[tokio::test]
async fn c1_legacy_is_explicitly_unbounded_and_bounded_snapshot_exposes_caps() {
    let legacy_config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls_config(true, true),
    )
    .expect("legacy server socket must bind");
    let legacy = Endpoint::new(legacy_config)
        .expect("legacy endpoint must build")
        .server
        .expect("server is present");
    assert_eq!(
        legacy.admission_mode(),
        ServerAdmissionMode::LegacyUnbounded
    );
    assert!(legacy.admission_snapshot().is_none());

    let limits = admission_config(
        5,
        2,
        Duration::from_secs(2),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(2);
    let bounded = bounded_server(limits, admission, None, None);
    assert_eq!(bounded.admission_mode(), ServerAdmissionMode::Bounded);
    let snapshot = bounded
        .admission_snapshot()
        .expect("bounded snapshot is available");
    assert_eq!(snapshot.controller.schema_version, 1);
    assert_eq!(snapshot.controller.limit, 2);
    assert_eq!(snapshot.max_buffered_incoming_configured, 5);
    assert_eq!(snapshot.quinn_incoming_buffer_size_bytes, 10 << 20);
    assert_eq!(snapshot.quinn_incoming_buffer_size_total_bytes, 100 << 20);
    assert_eq!(snapshot.inflight_futures, 0);
}

#[tokio::test]
async fn c1_shared_controller_limit_must_match_each_server() {
    let limits = admission_config(
        2,
        2,
        Duration::from_secs(2),
        HandshakeCapacityPolicy::Refuse,
    );
    let config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls_config(true, true),
    )
    .expect("server socket must bind");
    let result = Endpoint::new_bounded_with_admission(config, limits, handshake_admission(1));
    assert!(result.is_err());
}

#[tokio::test]
async fn c1_raw_and_webtransport_complete_and_release_before_session_lifetime() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let limits = admission_config(
            4,
            1,
            Duration::from_secs(5),
            HandshakeCapacityPolicy::Refuse,
        );
        let admission = handshake_admission(1);
        let server = bounded_server(limits, admission.clone(), None, None);
        let address = server.local_addr().expect("server address");
        let client_task = spawn_connect(client(true), route, address);
        let (_server, accepted) = accept_n(server, 1).await;
        let client_session = join_client(client_task)
            .await
            .expect("trusted client must connect");

        assert_eq!(accepted[0].1.transport, route.transport());
        assert_eq!(client_session.2, route.transport());
        let snapshot = admission.snapshot();
        assert_eq!(snapshot.pending_handshakes, 0);
        assert_eq!(snapshot.admitted_total, 1);
        assert_eq!(snapshot.completed_total, 1);
        assert_eq!(snapshot.transport_error_total, 0);
        assert_eq!(snapshot.timeout_total, 0);
        assert_eq!(snapshot.cancelled_total, 0);

        // Both established sessions remain live while the C1 permit is free.
        assert_eq!(admission.inner.permits.available_permits(), 1);
        drop((accepted, client_session));
    }
}

#[tokio::test]
async fn c1_stage_order_uses_incoming_before_permit_and_covers_connect() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let limits = admission_config(
            2,
            1,
            Duration::from_secs(5),
            HandshakeCapacityPolicy::Refuse,
        );
        let admission = handshake_admission(1);
        let (hooks, mut stages) = TestHooks::new(None);
        let server = bounded_server(limits, admission, None, Some(hooks));
        let address = server.local_addr().expect("server address");
        let client_task = spawn_connect(client(true), route, address);
        let (_server, accepted) = accept_n(server, 1).await;
        let client_session = join_client(client_task)
            .await
            .expect("trusted client must connect");

        let mut observed = Vec::new();
        while let Ok(stage) = stages.try_recv() {
            observed.push(stage);
        }
        let expected = match route {
            Route::RawQuic => vec![
                AcceptStage::IncomingReceived,
                AcceptStage::PermitAcquired,
                AcceptStage::AcceptStarted,
                AcceptStage::TransportEstablished,
                AcceptStage::PhaseCompleted,
            ],
            Route::WebTransport => vec![
                AcceptStage::IncomingReceived,
                AcceptStage::PermitAcquired,
                AcceptStage::AcceptStarted,
                AcceptStage::TransportEstablished,
                AcceptStage::WebtransportConnectWaiting,
                AcceptStage::PhaseCompleted,
            ],
        };
        assert_eq!(observed, expected);
        drop((accepted, client_session));
    }
}

#[tokio::test]
async fn c1_n_plus_one_is_refused_without_pending_future_and_capacity_recovers() {
    let limits = admission_config(
        8,
        2,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(2);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let server = bounded_server(limits, admission.clone(), None, Some(hooks.clone()));
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(accept_n(server, 2));

    let first = spawn_connect(client(true), Route::RawQuic, address);
    let admission_deadline = watchdog_deadline();
    next_stage(&mut stages, admission_deadline, AcceptStage::PermitAcquired).await;
    let second = spawn_connect(client(true), Route::RawQuic, address);
    next_stage(&mut stages, admission_deadline, AcceptStage::PermitAcquired).await;
    let rejected = spawn_connect(client(true), Route::RawQuic, address);

    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "refusal counter watchdog elapsed",
        |snapshot| snapshot.rejected_refuse_total == 1,
    )
    .await;
    assert_eq!(snapshot.pending_handshakes, 2);
    assert_eq!(snapshot.admitted_total, 2);
    assert!(join_client(rejected).await.is_err());

    hooks.release(2);
    let (server, accepted) = tokio::time::timeout(WATCHDOG, server_task)
        .await
        .expect("server task watchdog elapsed")
        .expect("server task must not panic");
    let first_session = join_client(first)
        .await
        .expect("first admitted client must connect");
    let second_session = join_client(second)
        .await
        .expect("second admitted client must connect");
    assert_eq!(admission.snapshot().pending_handshakes, 0);

    let recovery = spawn_connect(client(true), Route::RawQuic, address);
    let recovery_server = tokio::spawn(accept_n(server, 1));
    next_stage(
        &mut stages,
        watchdog_deadline(),
        AcceptStage::PermitAcquired,
    )
    .await;
    hooks.release(1);
    let (_server, recovered) = tokio::time::timeout(WATCHDOG, recovery_server)
        .await
        .expect("recovery server watchdog elapsed")
        .expect("recovery server task must not panic");
    let recovery_session = join_client(recovery)
        .await
        .expect("capacity must recover after completed handshakes");

    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.admitted_total, 3);
    assert_eq!(snapshot.rejected_refuse_total, 1);
    assert_eq!(snapshot.completed_total, 3);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    assert_eq!(snapshot.cancelled_total, 0);
    drop((
        accepted,
        recovered,
        first_session,
        second_session,
        recovery_session,
    ));
}

#[tokio::test]
async fn c1_cancelled_phase_releases_capacity_for_a_new_real_incoming() {
    let limits = admission_config(
        8,
        2,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(2);
    let server = bounded_server(limits, admission.clone(), None, None);
    let address = server.local_addr().expect("server address");

    let first_client = spawn_connect(client(true), Route::RawQuic, address);
    let first_incoming = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("first Incoming watchdog elapsed")
        .expect("first real Incoming must arrive");
    let first_guard = admission.try_admit().expect("first permit");
    let second_client = spawn_connect(client(true), Route::RawQuic, address);
    let second_incoming = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("second Incoming watchdog elapsed")
        .expect("second real Incoming must arrive");
    let second_guard = admission.try_admit().expect("second permit");
    let rejected_client = spawn_connect(client(true), Route::RawQuic, address);
    let rejected_incoming = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("N+1 Incoming watchdog elapsed")
        .expect("N+1 real Incoming must arrive");
    Server::dispose_capacity(rejected_incoming, limits, &admission);
    assert_eq!(admission.snapshot().pending_handshakes, 2);
    assert!(join_client(rejected_client).await.is_err());

    first_incoming.refuse();
    drop(first_guard);
    assert_eq!(admission.snapshot().cancelled_total, 1);
    assert_eq!(admission.snapshot().pending_handshakes, 1);

    let recovery_client = spawn_connect(client(true), Route::RawQuic, address);
    let recovery_incoming = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("recovery Incoming watchdog elapsed")
        .expect("recovery real Incoming must arrive");
    let recovery_guard = admission
        .try_admit()
        .expect("cancelled phase must return one permit");
    assert_eq!(admission.snapshot().pending_handshakes, 2);
    second_incoming.refuse();
    drop(second_guard);
    let deadline = tokio::time::Instant::now()
        .checked_add(limits.handshake_timeout())
        .expect("recovery timeout fits monotonic clock");
    let accepted = Server::accept_session_bounded(
        recovery_incoming,
        server.qlog_dir.clone(),
        server.base_server_config.clone(),
        deadline,
        recovery_guard,
        None,
    )
    .await
    .expect("recovery Incoming must complete");
    let recovery_session = join_client(recovery_client)
        .await
        .expect("recovery client must connect");
    assert!(join_client(first_client).await.is_err());
    assert!(join_client(second_client).await.is_err());

    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.admitted_total, 3);
    assert_eq!(snapshot.rejected_refuse_total, 1);
    assert_eq!(snapshot.completed_total, 1);
    assert_eq!(snapshot.cancelled_total, 2);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    drop((accepted, recovery_session));
}

#[tokio::test]
async fn c1_external_accept_cancellation_keeps_owned_handshake_alive() {
    let limits = admission_config(
        4,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let mut server = bounded_server(limits, admission.clone(), None, Some(hooks.clone()));
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(true), Route::RawQuic, address);

    let mut accept = Box::pin(server.accept());
    tokio::time::timeout_at(watchdog_deadline(), async {
        loop {
            tokio::select! {
                _ = &mut accept => panic!("accept completed before the test seam"),
                stage = stages.recv() => {
                    if stage == Some(AcceptStage::PermitAcquired) {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("external cancellation stage watchdog elapsed");
    drop(accept);
    assert_eq!(admission.snapshot().pending_handshakes, 1);
    assert_eq!(admission.snapshot().cancelled_total, 0);

    hooks.release(1);
    let accepted = tokio::time::timeout(WATCHDOG, server.accept())
        .await
        .expect("resumed accept watchdog elapsed")
        .expect("server endpoint remains available");
    let client_session = join_client(client_task)
        .await
        .expect("owned handshake must survive outer accept cancellation");
    assert_eq!(admission.snapshot().completed_total, 1);
    assert_eq!(admission.snapshot().cancelled_total, 0);
    drop((accepted, client_session));
}

#[tokio::test]
async fn c1_server_drop_cancels_and_releases_all_owned_handshakes() {
    let limits = admission_config(
        4,
        2,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(2);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let mut server = bounded_server(limits, admission.clone(), None, Some(hooks));
    let address = server.local_addr().expect("server address");
    let first = spawn_connect(client(true), Route::RawQuic, address);
    let second = spawn_connect(client(true), Route::RawQuic, address);

    let mut accept = Box::pin(server.accept());
    let mut permits_seen = 0;
    tokio::time::timeout_at(watchdog_deadline(), async {
        while permits_seen < 2 {
            tokio::select! {
                _ = &mut accept => panic!("accept completed before the drop seam"),
                stage = stages.recv() => {
                    if stage == Some(AcceptStage::PermitAcquired) {
                        permits_seen += 1;
                    }
                }
            }
        }
    })
    .await
    .expect("server drop stages watchdog elapsed");
    drop(accept);
    assert_eq!(admission.snapshot().pending_handshakes, 2);
    drop(server);

    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.cancelled_total, 2);
    assert_eq!(snapshot.completed_total, 0);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    assert!(join_client(first).await.is_err());
    assert!(join_client(second).await.is_err());
}

async fn assert_server_drop_at_stage(stage: AcceptStage, route: Route) {
    let limits = admission_config(
        4,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let (hooks, mut stages) = TestHooks::new(Some(stage));
    let mut server = bounded_server(limits, admission.clone(), None, Some(hooks));
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(true), route, address);

    let mut accept = Box::pin(server.accept());
    tokio::time::timeout_at(watchdog_deadline(), async {
        loop {
            tokio::select! {
                _ = &mut accept => panic!("accept completed before the requested drop stage"),
                observed = stages.recv() => {
                    if observed == Some(stage) {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("requested server drop stage watchdog elapsed");
    drop(accept);
    drop(server);
    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.cancelled_total, 1);
    assert_eq!(snapshot.completed_total, 0);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    // Raw QUIC can already have yielded its client-side session once transport
    // is established; C1's invariant is the server-side terminal and permit.
    let _ = join_client(client_task).await;
}

#[tokio::test]
async fn c1_server_drop_cancels_each_observable_owned_stage_once() {
    assert_server_drop_at_stage(AcceptStage::PermitAcquired, Route::RawQuic).await;
    assert_server_drop_at_stage(AcceptStage::AcceptStarted, Route::RawQuic).await;
    assert_server_drop_at_stage(AcceptStage::TransportEstablished, Route::RawQuic).await;
    assert_server_drop_at_stage(AcceptStage::WebtransportConnectWaiting, Route::WebTransport).await;
}

#[tokio::test]
async fn c1_shared_controller_lifetime_has_no_arc_cycle() {
    let limits = admission_config(
        2,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let weak = Arc::downgrade(&admission.inner);
    let server_a = bounded_server(limits, admission.clone(), None, None);
    let server_b = bounded_server(limits, admission.clone(), None, None);
    drop(admission);
    assert!(weak.upgrade().is_some());
    drop(server_a);
    assert!(weak.upgrade().is_some());
    drop(server_b);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn c1_single_absolute_deadline_times_out_before_transport() {
    let limits = admission_config(
        2,
        1,
        Duration::from_millis(100),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let (hooks, _stages) = TestHooks::new(Some(AcceptStage::AcceptStarted));
    let server = bounded_server(limits, admission.clone(), None, Some(hooks));
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(true), Route::RawQuic, address);
    let server_task = tokio::spawn(async move {
        let mut server = server;
        let _ = server.accept().await;
    });

    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "pre-transport timeout counter watchdog elapsed",
        |snapshot| snapshot.timeout_total == 1,
    )
    .await;
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.timeout_total, 1);
    assert_eq!(snapshot.completed_total, 0);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.cancelled_total, 0);
    assert!(join_client(client_task).await.is_err());
    server_task.abort();
}

#[tokio::test]
async fn c1_single_absolute_deadline_covers_webtransport_connect() {
    let limits = admission_config(
        2,
        1,
        Duration::from_millis(200),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::WebtransportConnectWaiting));
    let server = bounded_server(limits, admission.clone(), None, Some(hooks));
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(true), Route::WebTransport, address);
    let server_task = tokio::spawn(async move {
        let mut server = server;
        let _ = server.accept().await;
    });

    next_stage(
        &mut stages,
        watchdog_deadline(),
        AcceptStage::WebtransportConnectWaiting,
    )
    .await;
    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "WebTransport timeout counter watchdog elapsed",
        |snapshot| snapshot.timeout_total == 1,
    )
    .await;
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.timeout_total, 1);
    assert_eq!(snapshot.completed_total, 0);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.cancelled_total, 0);
    assert!(join_client(client_task).await.is_err());
    server_task.abort();
}

#[tokio::test]
async fn c1_tls_failure_is_typed_as_transport_error_and_releases_capacity() {
    let limits = admission_config(
        2,
        1,
        Duration::from_secs(3),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let server = bounded_server(limits, admission.clone(), None, None);
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(false), Route::RawQuic, address);
    let server_task = tokio::spawn(async move {
        let mut server = server;
        let _ = server.accept().await;
    });

    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "transport error counter watchdog elapsed",
        |snapshot| snapshot.transport_error_total == 1,
    )
    .await;
    assert!(join_client(client_task).await.is_err());
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.transport_error_total, 1);
    assert_eq!(snapshot.completed_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    assert_eq!(snapshot.cancelled_total, 0);
    server_task.abort();
}

#[tokio::test]
async fn c1_shared_capacity_is_global_only_when_controller_is_shared() {
    let limits = admission_config(
        4,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let shared = handshake_admission(1);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let server_a = bounded_server(limits, shared.clone(), None, Some(hooks.clone()));
    let server_b = bounded_server(limits, shared.clone(), None, None);
    let address_a = server_a.local_addr().expect("server A address");
    let address_b = server_b.local_addr().expect("server B address");
    let task_a = tokio::spawn(accept_n(server_a, 1));
    let task_b = tokio::spawn(async move {
        let mut server = server_b;
        let _ = server.accept().await;
    });

    let client_a = spawn_connect(client(true), Route::RawQuic, address_a);
    next_stage(
        &mut stages,
        watchdog_deadline(),
        AcceptStage::PermitAcquired,
    )
    .await;
    let client_b = spawn_connect(client(true), Route::RawQuic, address_b);
    wait_for_snapshot(
        &shared,
        watchdog_deadline(),
        "shared refusal counter watchdog elapsed",
        |snapshot| snapshot.rejected_refuse_total == 1,
    )
    .await;
    assert!(join_client(client_b).await.is_err());
    hooks.release(1);
    let (_server_a, accepted_a) = tokio::time::timeout(WATCHDOG, task_a)
        .await
        .expect("server A watchdog elapsed")
        .expect("server A task must not panic");
    let session_a = join_client(client_a)
        .await
        .expect("server A client must connect");
    assert_eq!(shared.snapshot().completed_total, 1);
    assert_eq!(shared.snapshot().pending_handshakes, 0);
    task_b.abort();
    drop((accepted_a, session_a));
}

#[tokio::test]
async fn c1_default_capacity_is_local_to_each_server() {
    let limits = admission_config(
        4,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission_a = handshake_admission(1);
    let admission_b = handshake_admission(1);
    let (hooks_a, mut stages_a) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let (hooks_b, mut stages_b) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let server_a = bounded_server(limits, admission_a.clone(), None, Some(hooks_a.clone()));
    let server_b = bounded_server(limits, admission_b.clone(), None, Some(hooks_b.clone()));
    let address_a = server_a.local_addr().expect("server A address");
    let address_b = server_b.local_addr().expect("server B address");
    let task_a = tokio::spawn(accept_n(server_a, 1));
    let task_b = tokio::spawn(accept_n(server_b, 1));
    let client_a = spawn_connect(client(true), Route::RawQuic, address_a);
    let client_b = spawn_connect(client(true), Route::RawQuic, address_b);

    let stage_deadline = watchdog_deadline();
    next_stage(&mut stages_a, stage_deadline, AcceptStage::PermitAcquired).await;
    next_stage(&mut stages_b, stage_deadline, AcceptStage::PermitAcquired).await;
    assert_eq!(admission_a.snapshot().pending_handshakes, 1);
    assert_eq!(admission_b.snapshot().pending_handshakes, 1);
    hooks_a.release(1);
    hooks_b.release(1);
    let (_server_a, accepted_a) = task_a.await.expect("server A task must not panic");
    let (_server_b, accepted_b) = task_b.await.expect("server B task must not panic");
    let session_a = join_client(client_a)
        .await
        .expect("server A client must connect");
    let session_b = join_client(client_b)
        .await
        .expect("server B client must connect");
    assert_eq!(admission_a.snapshot().completed_total, 1);
    assert_eq!(admission_b.snapshot().completed_total, 1);
    drop((accepted_a, accepted_b, session_a, session_b));
}

#[tokio::test]
async fn c1_retry_legal_progresses_after_capacity_is_released() {
    let limits = admission_config(8, 1, Duration::from_secs(5), HandshakeCapacityPolicy::Retry);
    let admission = handshake_admission(1);
    let server = bounded_server(limits, admission.clone(), None, None);
    let address = server.local_addr().expect("server address");

    let occupying_client = spawn_connect(client(true), Route::RawQuic, address);
    let occupying_incoming = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("first Incoming watchdog elapsed")
        .expect("first real Incoming must arrive");
    let occupying_guard = admission
        .try_admit()
        .expect("first Incoming must occupy capacity");

    let retried_client = spawn_connect(client(true), Route::RawQuic, address);
    let first_attempt = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("retry candidate watchdog elapsed")
        .expect("retry candidate real Incoming must arrive");
    assert!(first_attempt.may_retry());
    Server::dispose_capacity(first_attempt, limits, &admission);
    assert_eq!(admission.snapshot().rejected_retry_total, 1);
    assert_eq!(admission.snapshot().rejected_refuse_total, 0);

    let validated_attempt = tokio::time::timeout(WATCHDOG, server.quic.accept())
        .await
        .expect("validated retry watchdog elapsed")
        .expect("validated retry real Incoming must arrive");
    assert!(!validated_attempt.may_retry());
    occupying_incoming.refuse();
    drop(occupying_guard);
    assert_eq!(admission.snapshot().pending_handshakes, 0);

    let guard = admission
        .try_admit()
        .expect("released capacity must admit validated retry");
    let deadline = tokio::time::Instant::now()
        .checked_add(limits.handshake_timeout())
        .expect("validated timeout fits monotonic clock");
    let accepted = Server::accept_session_bounded(
        validated_attempt,
        server.qlog_dir.clone(),
        server.base_server_config.clone(),
        deadline,
        guard,
        None,
    )
    .await
    .expect("validated retry must complete after capacity release");
    let retried_session = join_client(retried_client)
        .await
        .expect("retried client must connect");
    assert!(join_client(occupying_client).await.is_err());
    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.rejected_retry_total, 1);
    assert_eq!(snapshot.retry_not_applicable_total, 0);
    assert_eq!(snapshot.rejected_refuse_total, 0);
    assert_eq!(snapshot.cancelled_total, 1);
    assert_eq!(snapshot.completed_total, 1);
    drop((accepted, retried_session));
}

#[tokio::test]
async fn c1_retry_illegal_refuses_token_bearing_overload() {
    let limits = admission_config(8, 1, Duration::from_secs(5), HandshakeCapacityPolicy::Retry);
    let admission = handshake_admission(1);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let server = bounded_server(limits, admission.clone(), None, Some(hooks.clone()));
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(accept_n(server, 1));
    let admitted = spawn_connect(client(true), Route::RawQuic, address);
    next_stage(
        &mut stages,
        watchdog_deadline(),
        AcceptStage::PermitAcquired,
    )
    .await;
    let overloaded = spawn_connect(client(true), Route::RawQuic, address);

    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "Retry fallback counters watchdog elapsed",
        |snapshot| snapshot.retry_not_applicable_total == 1,
    )
    .await;
    assert_eq!(snapshot.rejected_retry_total, 1);
    assert_eq!(snapshot.rejected_refuse_total, 1);
    assert!(join_client(overloaded).await.is_err());
    hooks.release(1);
    let (_server, accepted) = server_task.await.expect("server task must not panic");
    let admitted_session = join_client(admitted)
        .await
        .expect("admitted client must connect");
    assert_eq!(admission.snapshot().completed_total, 1);
    drop((accepted, admitted_session));
}

#[tokio::test]
async fn c1_legacy_accept_preserves_raw_and_webtransport_behavior() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let config = Config::new(
            "127.0.0.1:0".parse().expect("valid bind address"),
            None,
            tls_config(true, true),
        )
        .expect("legacy server socket must bind");
        let mut server = Endpoint::new(config)
            .expect("legacy endpoint must build")
            .server
            .expect("legacy server must exist");
        let address = server.local_addr().expect("legacy server address");
        let client_task = spawn_connect(client(true), route, address);
        let accepted = tokio::time::timeout(WATCHDOG, server.accept())
            .await
            .expect("legacy accept watchdog elapsed")
            .expect("legacy server must accept");
        let client_session = join_client(client_task)
            .await
            .expect("legacy client must connect");
        assert_eq!(accepted.1.transport, route.transport());
        assert_eq!(client_session.2, route.transport());
        assert_eq!(
            server.admission_mode(),
            ServerAdmissionMode::LegacyUnbounded
        );
        drop((accepted, client_session));
    }
}

#[tokio::test]
async fn c1_moqt_setup_begins_only_after_c1_capacity_is_released() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let limits = admission_config(
            4,
            1,
            Duration::from_secs(5),
            HandshakeCapacityPolicy::Refuse,
        );
        let admission = handshake_admission(1);
        let server = bounded_server(limits, admission.clone(), None, None);
        let address = server.local_addr().expect("server address");
        let client_task = spawn_connect(client(true), route, address);
        let (_server, mut accepted) = accept_n(server, 1).await;
        let (client_webtransport, _, client_transport) = join_client(client_task)
            .await
            .expect("native client must connect");
        let (server_webtransport, info) = accepted.pop().expect("one accepted session");

        assert_eq!(admission.snapshot().pending_handshakes, 0);
        assert_eq!(admission.snapshot().completed_total, 1);
        let (server_setup, client_setup) = tokio::time::timeout_at(watchdog_deadline(), async {
            tokio::join!(
                moq_transport::session::Session::accept(server_webtransport, None, info.transport,),
                moq_transport::session::Session::connect(
                    client_webtransport,
                    None,
                    client_transport,
                ),
            )
        })
        .await
        .expect("draft-16 setup watchdog elapsed");
        let server_handles = server_setup.expect("server draft-16 setup must succeed");
        let client_handles = client_setup.expect("client draft-16 setup must succeed");
        assert_eq!(admission.snapshot().pending_handshakes, 0);
        drop((server_handles, client_handles));
    }
}

#[tokio::test]
async fn c1_burst_keeps_pending_at_n_and_rejects_the_rest() {
    const N: usize = 2;
    const M: usize = 32;
    let limits = admission_config(
        M,
        N,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(N);
    let (hooks, mut stages) = TestHooks::new(Some(AcceptStage::PermitAcquired));
    let server = bounded_server(limits, admission.clone(), None, Some(hooks.clone()));
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(accept_n(server, N));
    let clients: Vec<_> = (0..M)
        .map(|_| spawn_connect(client(true), Route::RawQuic, address))
        .collect();

    let stage_deadline = watchdog_deadline();
    next_stage(&mut stages, stage_deadline, AcceptStage::PermitAcquired).await;
    next_stage(&mut stages, stage_deadline, AcceptStage::PermitAcquired).await;
    let snapshot = wait_for_snapshot(
        &admission,
        watchdog_deadline(),
        "burst refusal counter watchdog elapsed",
        |snapshot| {
            assert!(snapshot.pending_handshakes <= N);
            snapshot.rejected_refuse_total == (M - N) as u64
        },
    )
    .await;
    assert_eq!(snapshot.pending_handshakes, N);
    hooks.release(N);
    let (_server, accepted) = server_task.await.expect("server task must not panic");

    let mut succeeded = 0;
    let mut failed = 0;
    let mut sessions = Vec::new();
    for task in clients {
        match join_client(task).await {
            Ok(session) => {
                succeeded += 1;
                sessions.push(session);
            }
            Err(_) => failed += 1,
        }
    }
    assert_eq!(succeeded, N);
    assert_eq!(failed, M - N);
    let snapshot = admission.snapshot();
    assert_eq!(snapshot.pending_handshakes, 0);
    assert_eq!(snapshot.admitted_total, N as u64);
    assert_eq!(snapshot.completed_total, N as u64);
    assert_eq!(snapshot.rejected_refuse_total, (M - N) as u64);
    assert_eq!(snapshot.transport_error_total, 0);
    assert_eq!(snapshot.timeout_total, 0);
    assert_eq!(snapshot.cancelled_total, 0);
    drop((accepted, sessions));
}

static QLOG_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TempQlog(PathBuf);

impl TempQlog {
    fn new() -> Self {
        let sequence = QLOG_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "moq-native-ietf-c1-qlog-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("temporary qlog directory must be created");
        Self(path)
    }
}

impl Drop for TempQlog {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn c1_qlog_accept_with_obeys_the_same_lifecycle() {
    let qlog = TempQlog::new();
    let limits = admission_config(
        2,
        1,
        Duration::from_secs(5),
        HandshakeCapacityPolicy::Refuse,
    );
    let admission = handshake_admission(1);
    let server = bounded_server(limits, admission.clone(), Some(qlog.0.clone()), None);
    let address = server.local_addr().expect("server address");
    let client_task = spawn_connect(client(true), Route::RawQuic, address);
    let (_server, accepted) = accept_n(server, 1).await;
    let client_session = join_client(client_task)
        .await
        .expect("qlog client must connect");
    assert_eq!(admission.snapshot().completed_total, 1);
    assert_eq!(admission.snapshot().pending_handshakes, 0);
    assert!(
        std::fs::read_dir(&qlog.0)
            .expect("qlog directory must be readable")
            .next()
            .is_some(),
        "the baseline qlog path must remain active"
    );
    drop((accepted, client_session));
}

#[test]
fn c1_wire_constants_are_unchanged() {
    assert_eq!(moq_transport::setup::ALPN, b"moqt-16");
    assert_eq!(moq_transport::setup::Version::DRAFT_16.0, 0xff00_0010);
    assert_ne!(
        web_transport_quinn::ALPN.as_bytes(),
        moq_transport::setup::ALPN
    );
}
