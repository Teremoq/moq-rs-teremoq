// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::ConnectionTags;

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::Poll,
};

use moq_transport::{
    coding::{Encode, KeyValuePairs, TrackNamespace, TrackNamespacePrefix},
    session::Transport,
    setup,
};

const WATCHDOG: Duration = Duration::from_secs(10);
static TEST_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct TestCoordinator {
    shutdown_total: AtomicU64,
    resolve_scope_total: AtomicU64,
    register_namespace_total: AtomicU64,
    tag_total: AtomicU64,
    fail_scope: AtomicBool,
}

impl ConnectionTagger for TestCoordinator {
    fn tag(&self, _meta: &ConnectionMeta) -> ConnectionTags {
        self.tag_total.fetch_add(1, Ordering::Relaxed);
        ConnectionTags::new()
    }
}

#[async_trait::async_trait]
impl Coordinator for TestCoordinator {
    async fn resolve_scope(
        &self,
        _connection_path: Option<&str>,
    ) -> crate::CoordinatorResult<Option<crate::ScopeInfo>> {
        self.resolve_scope_total.fetch_add(1, Ordering::Relaxed);
        if self.fail_scope.load(Ordering::Acquire) {
            return Err(crate::CoordinatorError::NamespaceNotFound);
        }
        Ok(None)
    }

    async fn register_namespace(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
        _context: &crate::CoordinatorContext,
    ) -> crate::CoordinatorResult<crate::NamespaceRegistration> {
        self.register_namespace_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(crate::NamespaceRegistration::new(()))
    }

    async fn unregister_namespace(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
    ) -> crate::CoordinatorResult<()> {
        Ok(())
    }

    async fn lookup(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
    ) -> crate::CoordinatorResult<(crate::NamespaceOrigin, Option<quic::Client>)> {
        Err(crate::CoordinatorError::NamespaceNotFound)
    }

    async fn shutdown(&self) -> crate::CoordinatorResult<()> {
        self.shutdown_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        let ordinal = TEST_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "moq-relay-c2-mlog-{}-{ordinal}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("isolated C2 mlog directory must be created");
        Self { path }
    }

    fn is_empty(&self) -> bool {
        fs::read_dir(&self.path)
            .expect("isolated C2 mlog directory must be readable")
            .next()
            .is_none()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy)]
enum C2WireRoute {
    RawQuic,
    WebTransport,
}

impl C2WireRoute {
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

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/c2")
        .join(name)
}

fn tls_config() -> moq_native_ietf::tls::Config {
    moq_native_ietf::tls::Args {
        cert: vec![fixture("server.cert.pem")],
        key: vec![fixture("server.key.pem")],
        root: vec![fixture("ca.cert.pem")],
        disable_verify: false,
    }
    .load()
    .expect("synthetic C2 TLS configuration must load")
}

fn endpoint() -> quic::Endpoint {
    let config = quic::Config::new(
        "127.0.0.1:0".parse().expect("valid loopback bind"),
        None,
        tls_config(),
    )
    .expect("test endpoint configuration must build");
    quic::Endpoint::new(config).expect("test endpoint must build")
}

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(WATCHDOG)
        .expect("test watchdog fits monotonic clock")
}

async fn wait_for_inbound_snapshot(
    monitor: &RelayInboundSessionMonitor,
    watchdog: tokio::time::Instant,
    predicate: impl Fn(crate::RelayInboundSessionSnapshot) -> bool,
) -> crate::RelayInboundSessionSnapshot {
    tokio::time::timeout_at(watchdog, async {
        loop {
            let snapshot = monitor.snapshot();
            if predicate(snapshot) {
                return snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("C2 inbound snapshot watchdog elapsed")
}

async fn accept_moq(
    server: &mut quic::Server,
) -> anyhow::Result<(
    moq_transport::session::Session,
    Option<moq_transport::session::Publisher>,
    Option<moq_transport::session::Subscriber>,
)> {
    let (native, info) = server
        .accept()
        .await
        .ok_or_else(|| anyhow::anyhow!("test server stopped accepting"))?;
    Ok(moq_transport::session::Session::accept(native, None, info.transport).await?)
}

async fn send_client_setup_and_expect_capacity_close(
    native: web_transport::Session,
    route: C2WireRoute,
    release_gate: Arc<C2TestAcceptGate>,
    watchdog: tokio::time::Instant,
) {
    let error = tokio::time::timeout_at(watchdog, async {
        let (mut send, mut recv) = native
            .open_bi()
            .await
            .expect("N+1 must open a real MoQT control stream");
        let mut params = KeyValuePairs::default();
        params.set_intvalue(setup::ParameterType::MaxRequestId.into(), 100);
        let setup = setup::Client { params };
        let mut encoded = Vec::new();
        setup
            .encode(&mut encoded)
            .expect("official CLIENT_SETUP encoder must succeed");
        let mut written = 0;
        while written < encoded.len() {
            let count = send
                .write(&encoded[written..])
                .await
                .expect("CLIENT_SETUP write must reach the transport");
            assert!(count > 0, "CLIENT_SETUP write must make progress");
            written += count;
        }
        // Poll the official SERVER_SETUP read to Pending and signal that exact
        // observation before allowing the relay to make its capacity decision.
        let (pending_tx, pending_rx) = tokio::sync::oneshot::channel();
        let mut pending_tx = Some(pending_tx);
        let mut raw_server_setup = Box::pin(recv.read(4096));
        let mut server_setup =
            Box::pin(std::future::poll_fn(move |context| match raw_server_setup
                .as_mut()
                .poll(context)
            {
                Poll::Pending => {
                    if let Some(pending_tx) = pending_tx.take() {
                        let _ = pending_tx.send(());
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => Poll::Ready(result),
            }));
        let observe_close = async {
            tokio::select! {
                biased;
                result = &mut server_setup => {
                    if matches!(result, Ok(Some(_))) {
                        panic!("N+1 must not receive SERVER_SETUP bytes");
                    }
                    native.closed().await
                }
                error = native.closed() => {
                    if matches!(server_setup.await, Ok(Some(_))) {
                        panic!("N+1 must not buffer SERVER_SETUP bytes before close");
                    }
                    error
                }
            }
        };
        let release_after_pending = async {
            pending_rx
                .await
                .expect("SERVER_SETUP read must first be observed Pending");
            release_gate.release();
        };
        let (error, ()) = tokio::join!(observe_close, release_after_pending);
        error
    })
    .await
    .expect("N+1 MoQT wire rejection watchdog elapsed");

    match route {
        C2WireRoute::RawQuic => match error {
            web_transport::Error::Session(web_transport::quinn::SessionError::ConnectionError(
                web_transport::quinn::quinn::ConnectionError::ApplicationClosed(close),
            )) => {
                assert_eq!(
                    close.error_code.into_inner(),
                    SESSION_CAPACITY_CLOSE_CODE as u64
                );
                assert_eq!(
                    close.reason.as_ref(),
                    SESSION_CAPACITY_CLOSE_REASON.as_bytes()
                );
            }
            _ => panic!("raw QUIC N+1 must expose the fixed application close"),
        },
        C2WireRoute::WebTransport => match error {
            web_transport::Error::Session(
                web_transport::quinn::SessionError::WebTransportError(
                    web_transport::quinn::WebTransportError::Closed(code, reason),
                ),
            ) => {
                assert_eq!(code, SESSION_CAPACITY_CLOSE_CODE);
                assert_eq!(reason, SESSION_CAPACITY_CLOSE_REASON);
            }
            _ => panic!("WebTransport N+1 must expose the fixed session close"),
        },
    }
}

fn build_test_relay(
    relay_endpoint: quic::Endpoint,
    coordinator: Arc<TestCoordinator>,
) -> BoundedRelay {
    build_test_relay_with_announce(relay_endpoint, coordinator, None)
}

fn build_test_relay_with_announce(
    relay_endpoint: quic::Endpoint,
    coordinator: Arc<TestCoordinator>,
    announce: Option<Url>,
) -> BoundedRelay {
    RelayConfig {
        bind: None,
        endpoints: vec![relay_endpoint],
        tls: tls_config(),
        qlog_dir: None,
        mlog_dir: None,
        announce,
        node: None,
        coordinator,
        session: SessionConfig::default(),
        connection_tagger: None,
    }
    .build_bounded(1, 1, Duration::from_secs(1))
    .expect("bounded C2 test relay must build")
}

async fn run_injected_inbound_panic(stage: C2TestPanicStage, watchdog: tokio::time::Instant) {
    let relay_endpoint = endpoint();
    let address = relay_endpoint
        .server
        .as_ref()
        .expect("relay server exists")
        .local_addr()
        .expect("relay address");
    let client = relay_endpoint.client.clone();
    let coordinator = Arc::new(TestCoordinator::default());
    let mut relay = build_test_relay(relay_endpoint, coordinator);
    relay.test_hooks = C2TestHooks::panic_once(stage);
    let inbound = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown));

    let (native, _, transport) = tokio::time::timeout_at(
        watchdog,
        client.connect(
            &Url::parse("moqt://localhost/").expect("valid raw URL"),
            Some(address),
        ),
    )
    .await
    .expect("injected-panic native connect watchdog elapsed")
    .expect("injected-panic native transport must connect");

    let client_session = if stage == C2TestPanicStage::Run {
        // The server-side setup has completed before the injected run-barrier
        // panic. The resulting close may race delivery of SERVER_SETUP to the
        // client, so either client observation is valid and neither is used as
        // the terminal/accounting oracle.
        tokio::time::timeout_at(
            watchdog,
            moq_transport::session::Session::connect(native, None, transport),
        )
        .await
        .expect("run-barrier MoQT setup watchdog elapsed")
        .ok()
    } else {
        drop(native);
        None
    };

    let error = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("injected-panic relay watchdog elapsed")
        .expect("relay owner task must contain the caught panic")
        .expect_err("an injected session panic must not report success");
    assert_eq!(error.to_string(), "inbound session panicked");
    let snapshot = inbound.snapshot();
    assert_eq!(snapshot.admitted_total, 1);
    assert_eq!(snapshot.panicked_total, 1);
    assert_eq!(snapshot.terminal_total, 1);
    assert_eq!(snapshot.active_inbound_sessions, 0);
    assert_eq!(snapshot.inflight_inbound_futures, 0);
    assert_eq!(snapshot.available_inbound_sessions, 1);
    drop(client_session);
}

#[tokio::test]
async fn c2_rec_06_setup_panic_is_caught_and_releases_once() {
    let watchdog = deadline();
    run_injected_inbound_panic(C2TestPanicStage::Setup, watchdog).await;
}

#[tokio::test]
async fn c2_rec_06_run_panic_is_caught_and_releases_once() {
    let watchdog = deadline();
    run_injected_inbound_panic(C2TestPanicStage::Run, watchdog).await;
}

#[tokio::test]
async fn c2_scope_and_ordinary_run_errors_release_roots_and_recover_capacity() {
    let watchdog = deadline();
    let relay_endpoint = endpoint();
    let address = relay_endpoint
        .server
        .as_ref()
        .expect("relay server exists")
        .local_addr()
        .expect("relay address");
    let client = relay_endpoint.client.clone();
    let coordinator = Arc::new(TestCoordinator::default());
    coordinator.fail_scope.store(true, Ordering::Release);
    let relay = build_test_relay(relay_endpoint, coordinator.clone());
    let test_hooks = relay.test_hooks.clone();
    let locals = relay.relay.locals.clone();
    let inbound = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));

    let (first_native, _, first_transport) = tokio::time::timeout_at(
        watchdog,
        client.connect(
            &Url::parse("moqt://localhost/scope-error").expect("valid scope-error URL"),
            Some(address),
        ),
    )
    .await
    .expect("scope-error native watchdog elapsed")
    .expect("scope-error native transport must connect");
    let first_client = tokio::time::timeout_at(
        watchdog,
        moq_transport::session::Session::connect(first_native, None, first_transport),
    )
    .await
    .expect("scope-error client setup watchdog elapsed");
    let after_scope = wait_for_inbound_snapshot(&inbound, watchdog, |snapshot| {
        snapshot.setup_error_total == 1 && snapshot.active_inbound_sessions == 0
    })
    .await;
    assert_eq!(after_scope.terminal_total, 1);
    assert_eq!(after_scope.available_inbound_sessions, 1);
    assert_eq!(coordinator.resolve_scope_total.load(Ordering::Acquire), 1);
    assert_eq!(coordinator.tag_total.load(Ordering::Acquire), 0);
    assert_eq!(test_hooks.inbound_roots_active.load(Ordering::Acquire), 0);
    assert_eq!(
        coordinator.register_namespace_total.load(Ordering::Acquire),
        0
    );
    let all_namespaces = TrackNamespacePrefix::new();
    assert!(locals
        .list_namespaces_matching(None, &all_namespaces)
        .is_empty());
    assert!(locals
        .list_tracks_matching(None, &all_namespaces)
        .is_empty());
    drop(first_client);

    coordinator.fail_scope.store(false, Ordering::Release);
    let (second_native, _, second_transport) = tokio::time::timeout_at(
        watchdog,
        client.connect(
            &Url::parse("moqt://localhost/run-error").expect("valid run-error URL"),
            Some(address),
        ),
    )
    .await
    .expect("run-error native watchdog elapsed")
    .expect("run-error native transport must connect");
    let second_control = second_native.clone();
    let second_client = tokio::time::timeout_at(
        watchdog,
        moq_transport::session::Session::connect(second_native, None, second_transport),
    )
    .await
    .expect("run-error client setup watchdog elapsed")
    .expect("run-error client setup must complete");
    wait_for_inbound_snapshot(&inbound, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == 1
    })
    .await;
    second_control.close(0x41, "synthetic C2 ordinary run error");
    let after_run = wait_for_inbound_snapshot(&inbound, watchdog, |snapshot| {
        snapshot.run_error_total == 1 && snapshot.active_inbound_sessions == 0
    })
    .await;
    assert_eq!(after_run.setup_error_total, 1);
    assert_eq!(after_run.run_error_total, 1);
    assert_eq!(after_run.terminal_total, 2);
    assert_eq!(after_run.available_inbound_sessions, 1);
    assert_eq!(test_hooks.inbound_roots_inserted.load(Ordering::Acquire), 2);
    assert_eq!(test_hooks.inbound_roots_active.load(Ordering::Acquire), 0);
    assert_eq!(
        coordinator.register_namespace_total.load(Ordering::Acquire),
        0
    );
    assert!(locals
        .list_namespaces_matching(None, &all_namespaces)
        .is_empty());
    assert!(locals
        .list_tracks_matching(None, &all_namespaces)
        .is_empty());
    drop(second_client);

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("ordinary-error shutdown watchdog elapsed")
        .expect("ordinary-error relay task must not panic")
        .expect("ordinary-error relay must stop cleanly");
    assert_eq!(report.inbound.terminal_total, 2);
    assert_eq!(report.inbound.active_inbound_sessions, 0);
    assert_eq!(report.inbound.inflight_inbound_futures, 0);
    assert_eq!(coordinator.shutdown_total.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn c2_race_03_accept_completion_before_shutdown_never_admits_after_observation() {
    let watchdog = deadline();
    let relay_endpoint = endpoint();
    let address = relay_endpoint
        .server
        .as_ref()
        .expect("relay server exists")
        .local_addr()
        .expect("relay address");
    let client = relay_endpoint.client.clone();
    let coordinator = Arc::new(TestCoordinator::default());
    let mut relay = build_test_relay(relay_endpoint, coordinator.clone());
    let (gate, accepted) = C2TestAcceptGate::new();
    relay.test_hooks = C2TestHooks::at_accept_gate(gate.clone());
    let inbound = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));
    let connect = tokio::spawn(async move {
        client
            .connect(
                &Url::parse("moqt://localhost/").expect("valid raw URL"),
                Some(address),
            )
            .await
    });

    tokio::time::timeout_at(watchdog, accepted)
        .await
        .expect("post-accept barrier watchdog elapsed")
        .expect("post-accept barrier must be observed");
    shutdown.cancel();
    gate.release();

    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("accept-vs-shutdown relay watchdog elapsed")
        .expect("accept-vs-shutdown relay task must not panic")
        .expect("accept-vs-shutdown must close cleanly");
    assert_eq!(report.inbound.admitted_total, 0);
    assert_eq!(report.inbound.rejected_capacity_total, 0);
    assert_eq!(report.inbound.terminal_total, 0);
    assert_eq!(report.inbound.active_inbound_sessions, 0);
    assert_eq!(report.inbound.inflight_inbound_futures, 0);
    assert_eq!(report.inbound.available_inbound_sessions, 1);
    assert_eq!(inbound.snapshot(), report.inbound);
    assert_eq!(coordinator.shutdown_total.load(Ordering::Relaxed), 1);

    let connected = tokio::time::timeout_at(watchdog, connect)
        .await
        .expect("accept-vs-shutdown client watchdog elapsed")
        .expect("accept-vs-shutdown client task must not panic");
    drop(connected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_startup_pre_cancelled_token_has_zero_announce_effects() {
    let watchdog = deadline();
    let mut upstream = endpoint();
    let mut upstream_server = upstream.server.take().expect("upstream server exists");
    let upstream_address = upstream_server
        .local_addr()
        .expect("upstream server address");
    let peer_accepts = Arc::new(AtomicU64::new(0));
    let peer_accepts_task = peer_accepts.clone();
    let peer = tokio::spawn(async move {
        let accepted = upstream_server.accept().await;
        if accepted.is_some() {
            peer_accepts_task.fetch_add(1, Ordering::AcqRel);
        }
        drop(accepted);
    });

    let relay_endpoint = endpoint();
    let coordinator = Arc::new(TestCoordinator::default());
    let relay = build_test_relay_with_announce(
        relay_endpoint,
        coordinator,
        Some(
            Url::parse(&format!(
                "moqt://localhost:{}/announce",
                upstream_address.port()
            ))
            .expect("valid announce URL"),
        ),
    );
    let test_hooks = relay.test_hooks.clone();
    let shutdown = CancellationToken::new();
    shutdown.cancel();

    let report = tokio::time::timeout_at(watchdog, relay.run_until(shutdown))
        .await
        .expect("pre-cancelled startup watchdog elapsed")
        .expect("pre-cancelled relay must stop cleanly");
    assert_eq!(report.outbound.admitted_total, 0);
    assert_eq!(report.outbound.rejected_capacity_total, 0);
    assert_eq!(report.outbound.terminal_total, 0);
    assert_eq!(report.outbound.active_outbound_sessions, 0);
    assert_eq!(report.outbound.inflight_outbound_futures, 0);
    assert_eq!(
        test_hooks.announce_roots_inserted.load(Ordering::Acquire),
        0
    );
    assert_eq!(test_hooks.announce_dial_attempts.load(Ordering::Acquire), 0);
    assert_eq!(peer_accepts.load(Ordering::Acquire), 0);

    peer.abort();
    let peer_error = tokio::time::timeout_at(watchdog, peer)
        .await
        .expect("pre-cancelled peer cleanup watchdog elapsed")
        .expect_err("pending peer accept must be cancelled by test cleanup");
    assert!(peer_error.is_cancelled());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_startup_announce_stop_and_admit_orders_are_discriminating() {
    for stop_first in [true, false] {
        let watchdog = deadline();
        let mut upstream = endpoint();
        let mut upstream_server = upstream.server.take().expect("upstream server exists");
        let upstream_address = upstream_server
            .local_addr()
            .expect("upstream server address");
        let peer_accepts = Arc::new(AtomicU64::new(0));
        let peer_accepts_task = peer_accepts.clone();
        let peer = tokio::spawn(async move {
            let accepted = upstream_server.accept().await;
            if accepted.is_some() {
                peer_accepts_task.fetch_add(1, Ordering::AcqRel);
            }
            drop(accepted);
        });

        let relay_endpoint = endpoint();
        let coordinator = Arc::new(TestCoordinator::default());
        let mut relay = build_test_relay_with_announce(
            relay_endpoint,
            coordinator,
            Some(
                Url::parse(&format!(
                    "moqt://localhost:{}/announce",
                    upstream_address.port()
                ))
                .expect("valid announce URL"),
            ),
        );
        let (gate, entered, root_owned) = C2TestStartupGate::new();
        let test_hooks = C2TestHooks::at_startup_gate(gate.clone());
        relay.test_hooks = test_hooks.clone();
        let shutdown = CancellationToken::new();
        let run = tokio::spawn(relay.run_until(shutdown.clone()));

        tokio::time::timeout_at(watchdog, entered)
            .await
            .expect("startup boundary watchdog elapsed")
            .expect("startup boundary must be reached");
        if stop_first {
            shutdown.cancel();
            gate.release_admission();
        } else {
            gate.release_admission();
            tokio::time::timeout_at(watchdog, root_owned)
                .await
                .expect("announce root-owned watchdog elapsed")
                .expect("announce root must be owned before cancellation");
            shutdown.cancel();
        }

        let report = tokio::time::timeout_at(watchdog, run)
            .await
            .expect("startup ordering relay watchdog elapsed")
            .expect("startup ordering relay task must not panic")
            .expect("startup ordering relay must stop cleanly");
        assert_eq!(report.outbound.rejected_capacity_total, 0);
        assert_eq!(report.outbound.active_outbound_sessions, 0);
        assert_eq!(report.outbound.inflight_outbound_futures, 0);
        if stop_first {
            assert_eq!(report.outbound.admitted_total, 0);
            assert_eq!(report.outbound.terminal_total, 0);
            assert_eq!(
                test_hooks.announce_roots_inserted.load(Ordering::Acquire),
                0
            );
            assert_eq!(test_hooks.announce_dial_attempts.load(Ordering::Acquire), 0);
            assert_eq!(peer_accepts.load(Ordering::Acquire), 0);
        } else {
            assert_eq!(report.outbound.admitted_total, 1);
            assert_eq!(report.outbound.cancelled_total, 1);
            assert_eq!(report.outbound.terminal_total, 1);
            assert_eq!(
                test_hooks.announce_roots_inserted.load(Ordering::Acquire),
                1
            );
        }

        peer.abort();
        let peer_result = tokio::time::timeout_at(watchdog, peer)
            .await
            .expect("startup ordering peer cleanup watchdog elapsed");
        if let Err(error) = peer_result {
            assert!(error.is_cancelled());
        }
    }
}

#[tokio::test]
async fn c2_n_plus_one_real_moq_setup_observes_exact_raw_and_webtransport_close() {
    const RETAINED_ROOTS: usize = 2;

    for route in [C2WireRoute::RawQuic, C2WireRoute::WebTransport] {
        let watchdog = deadline();
        let mlog = TestDirectory::new();
        let relay_endpoint = endpoint();
        let address = relay_endpoint
            .server
            .as_ref()
            .expect("relay server exists")
            .local_addr()
            .expect("relay address");
        let client = relay_endpoint.client.clone();
        let coordinator = Arc::new(TestCoordinator::default());
        let mut relay = RelayConfig {
            bind: None,
            endpoints: vec![relay_endpoint],
            tls: tls_config(),
            qlog_dir: None,
            mlog_dir: Some(mlog.path.clone()),
            announce: None,
            node: None,
            coordinator: coordinator.clone(),
            session: SessionConfig::default(),
            connection_tagger: Some(coordinator.clone()),
        }
        .build_bounded(RETAINED_ROOTS, 1, Duration::from_secs(1))
        .expect("bounded wire test relay must build");
        let (gate, accepted) = C2TestAcceptGate::new();
        let test_hooks = C2TestHooks::at_accept_gate(gate.clone());
        relay.test_hooks = test_hooks.clone();
        let locals = relay.relay.locals.clone();
        let monitor = relay.inbound_session_monitor();

        // Retain N root permits through the private unit-test seam. Existing
        // integration coverage retains N real native sessions; this seam keeps
        // the relay mlog directory isolated so every file/effect would belong
        // solely to N+1.
        let mut retained = Vec::new();
        for _ in 0..RETAINED_ROOTS {
            let mut permit = match relay.inbound_admission.try_admit() {
                SessionAdmissionDecision::Admitted(permit) => permit,
                SessionAdmissionDecision::Capacity | SessionAdmissionDecision::Closed => {
                    panic!("test root capacity must be available")
                }
            };
            permit.mark_root_started();
            retained.push(permit);
        }

        let shutdown = CancellationToken::new();
        let run = tokio::spawn(relay.run_until(shutdown.clone()));
        let (native, _, transport) =
            tokio::time::timeout_at(watchdog, client.connect(&route.url(), Some(address)))
                .await
                .expect("N+1 native connection watchdog elapsed")
                .expect("N+1 must establish the real native transport");
        assert_eq!(transport, route.transport());
        tokio::time::timeout_at(watchdog, accepted)
            .await
            .expect("N+1 post-accept gate watchdog elapsed")
            .expect("N+1 post-accept gate must be observed");

        send_client_setup_and_expect_capacity_close(native, route, gate, watchdog).await;
        assert!(mlog.is_empty(), "N+1 must not create an mlog file");
        assert_eq!(coordinator.resolve_scope_total.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.tag_total.load(Ordering::Relaxed), 0);
        let all_namespaces = TrackNamespacePrefix::new();
        assert!(locals
            .list_namespaces_matching(None, &all_namespaces)
            .is_empty());
        assert!(locals
            .list_tracks_matching(None, &all_namespaces)
            .is_empty());
        let saturated = monitor.snapshot();
        assert_eq!(saturated.admitted_total, RETAINED_ROOTS as u64);
        assert_eq!(saturated.rejected_capacity_total, 1);
        assert_eq!(saturated.active_inbound_sessions, RETAINED_ROOTS);
        assert_eq!(
            test_hooks.inbound_roots_inserted.load(Ordering::Acquire),
            0,
            "N+1 must not reach the independent session-root insertion probe"
        );
        assert_eq!(
            test_hooks.inbound_roots_active.load(Ordering::Acquire),
            0,
            "N+1 must not leave an independent session-root probe active"
        );

        for permit in retained {
            permit.finish(SessionTerminal::Cancelled);
        }
        shutdown.cancel();
        let report = tokio::time::timeout_at(watchdog, run)
            .await
            .expect("wire test relay shutdown watchdog elapsed")
            .expect("wire test relay task must not panic")
            .expect("wire test relay must shut down cleanly");
        assert_eq!(report.inbound.admitted_total, RETAINED_ROOTS as u64);
        assert_eq!(report.inbound.rejected_capacity_total, 1);
        assert_eq!(report.inbound.cancelled_total, RETAINED_ROOTS as u64);
        assert_eq!(report.inbound.terminal_total, RETAINED_ROOTS as u64);
        assert_eq!(coordinator.shutdown_total.load(Ordering::Relaxed), 1);
        assert!(mlog.is_empty(), "shutdown must not add an N+1 mlog file");
    }
}

#[tokio::test]
async fn c2_out_06_announce_and_remote_roots_share_shutdown_ownership() {
    let watchdog = deadline();
    let relay_endpoint = endpoint();

    let mut announce_endpoint = endpoint();
    let mut announce_server = announce_endpoint
        .server
        .take()
        .expect("announce server exists");
    let announce_address = announce_server
        .local_addr()
        .expect("announce server address");
    let announce_url = Url::parse(&format!(
        "moqt://localhost:{}/announce",
        announce_address.port()
    ))
    .expect("valid announce URL");

    let mut remote_endpoint = endpoint();
    let mut remote_server = remote_endpoint.server.take().expect("remote server exists");
    let remote_address = remote_server.local_addr().expect("remote server address");
    let remote_url = Url::parse("moqt://localhost/remote").expect("valid remote URL");

    let coordinator = Arc::new(TestCoordinator::default());
    let relay = RelayConfig {
        bind: None,
        endpoints: vec![relay_endpoint],
        tls: tls_config(),
        qlog_dir: None,
        mlog_dir: None,
        announce: Some(announce_url),
        node: None,
        coordinator: coordinator.clone(),
        session: SessionConfig::default(),
        connection_tagger: None,
    }
    .build_bounded(1, 2, Duration::from_secs(1))
    .expect("bounded relay must build");
    let remotes = relay.relay.remotes.clone();
    let outbound = relay.outbound_session_monitor();

    let (remote_result, remote_peer) = tokio::time::timeout_at(watchdog, async {
        tokio::join!(
            remotes.c2_connect_for_test(remote_url, remote_address),
            accept_moq(&mut remote_server),
        )
    })
    .await
    .expect("remote setup watchdog elapsed");
    remote_result.expect("remote root must connect");
    let remote_peer = remote_peer.expect("remote peer must complete draft-16 setup");
    assert_eq!(outbound.snapshot().active_outbound_sessions, 1);

    let (announce_ready_tx, announce_ready_rx) = tokio::sync::oneshot::channel();
    let announce_cancel = CancellationToken::new();
    let announce_stop = announce_cancel.clone();
    let announce_peer = tokio::spawn(async move {
        let (session, publisher, subscriber) = accept_moq(&mut announce_server)
            .await
            .expect("announce peer must complete draft-16 setup");
        let _ = announce_ready_tx.send(());
        tokio::select! {
            _ = announce_stop.cancelled() => {},
            _ = session.run() => {},
        }
        drop((publisher, subscriber));
    });

    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));
    tokio::time::timeout_at(watchdog, announce_ready_rx)
        .await
        .expect("announce setup watchdog elapsed")
        .expect("announce ready signal must be delivered");
    tokio::time::timeout_at(watchdog, async {
        loop {
            let snapshot = outbound.snapshot();
            if snapshot.active_outbound_sessions == 2 && snapshot.inflight_outbound_futures == 2 {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("combined outbound monitor watchdog elapsed");

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("bounded relay shutdown watchdog elapsed")
        .expect("bounded relay task must not panic")
        .expect("bounded relay must shut down cleanly");
    assert_eq!(report.outbound.admitted_total, 2);
    assert_eq!(report.outbound.active_outbound_sessions, 0);
    assert_eq!(report.outbound.inflight_outbound_futures, 0);
    assert_eq!(report.outbound.available_outbound_sessions, 2);
    assert_eq!(report.outbound.terminal_total, 2);
    assert_eq!(coordinator.shutdown_total.load(Ordering::Relaxed), 1);

    announce_cancel.cancel();
    tokio::time::timeout_at(watchdog, announce_peer)
        .await
        .expect("announce peer shutdown watchdog elapsed")
        .expect("announce peer task must not panic");
    drop(remote_peer);
}

#[tokio::test]
async fn c2_sd_04_one_deadline_forces_noncooperative_owned_remote_root() {
    let watchdog = deadline();
    let coordinator = Arc::new(TestCoordinator::default());
    let relay_endpoint = endpoint();
    let address = relay_endpoint
        .server
        .as_ref()
        .expect("relay server exists")
        .local_addr()
        .expect("relay address");
    let client = relay_endpoint.client.clone();
    let mut relay = RelayConfig {
        bind: None,
        endpoints: vec![relay_endpoint],
        tls: tls_config(),
        qlog_dir: None,
        mlog_dir: None,
        announce: None,
        node: None,
        coordinator,
        session: SessionConfig::default(),
        connection_tagger: None,
    }
    .build_bounded(1, 1, Duration::from_millis(1))
    .expect("bounded relay must build");
    let outbound = relay.outbound_session_monitor();
    assert!(
        relay.relay.remotes.c2_insert_noncooperative_root_for_test(),
        "test seam must insert one owned non-cooperative root"
    );
    assert_eq!(outbound.snapshot().active_outbound_sessions, 1);

    let (gate, accepted) = C2TestAcceptGate::new();
    relay.test_hooks = C2TestHooks::at_accept_gate(gate.clone());
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));
    let native = tokio::time::timeout_at(
        watchdog,
        client.connect(
            &Url::parse("moqt://localhost/forced-root").expect("valid forced-root URL"),
            Some(address),
        ),
    )
    .await
    .expect("forced-root native connect watchdog elapsed")
    .expect("forced-root native transport must connect");
    tokio::time::timeout_at(watchdog, accepted)
        .await
        .expect("forced-root accept boundary watchdog elapsed")
        .expect("forced-root accept boundary must be reached");
    shutdown.cancel();
    gate.release();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("forced shutdown watchdog elapsed")
        .expect("forced shutdown relay task must not panic")
        .expect("forced shutdown must return a report");
    assert!(report.deadline_elapsed);
    assert_eq!(report.sessions_forced, 1);
    assert_eq!(report.outbound.forced_shutdown_total, 1);
    assert_eq!(report.outbound.active_outbound_sessions, 0);
    assert_eq!(report.outbound.inflight_outbound_futures, 0);
    assert_eq!(report.outbound.available_outbound_sessions, 1);
    assert_eq!(
        report.outbound.shutdown_state,
        crate::RelayShutdownState::Stopped
    );
    drop(native);
}
