// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use futures::{stream::FuturesUnordered, StreamExt};
use moq_native_ietf::quic;
use moq_relay_ietf::{
    BoundedRelay, ConnectionMeta, ConnectionTagger, ConnectionTags, Coordinator,
    CoordinatorContext, CoordinatorError, CoordinatorResult, NamespaceOrigin,
    NamespaceRegistration, Relay, RelayConfig, RelayInboundSessionMonitor, RelaySessionLimitsError,
    RelayShutdownReport, RelayShutdownState, SessionConfig,
};
use moq_transport::coding::TrackNamespace;
use tokio_util::sync::CancellationToken;
use url::Url;

const WATCHDOG: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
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
}

#[derive(Default)]
struct CountingCoordinator {
    resolve_scope: AtomicU64,
    register_namespace: AtomicU64,
    lookup: AtomicU64,
    shutdown: AtomicU64,
    tag: AtomicU64,
}

impl ConnectionTagger for CountingCoordinator {
    fn tag(&self, _meta: &ConnectionMeta) -> ConnectionTags {
        self.tag.fetch_add(1, Ordering::Relaxed);
        ConnectionTags::new()
    }
}

#[async_trait::async_trait]
impl Coordinator for CountingCoordinator {
    async fn resolve_scope(
        &self,
        _connection_path: Option<&str>,
    ) -> CoordinatorResult<Option<moq_relay_ietf::ScopeInfo>> {
        self.resolve_scope.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }

    async fn register_namespace(
        &self,
        _scope: Option<&str>,
        _namespace: &TrackNamespace,
        _context: &CoordinatorContext,
    ) -> CoordinatorResult<NamespaceRegistration> {
        self.register_namespace.fetch_add(1, Ordering::Relaxed);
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
        self.lookup.fetch_add(1, Ordering::Relaxed);
        Err(CoordinatorError::NamespaceNotFound)
    }

    async fn shutdown(&self) -> CoordinatorResult<()> {
        self.shutdown.fetch_add(1, Ordering::Relaxed);
        Ok(())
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
    .expect("synthetic test TLS configuration must load")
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

fn bounded_handshake_endpoint() -> (quic::Endpoint, quic::HandshakeAdmission) {
    let config = quic::Config::new(
        "127.0.0.1:0".parse().expect("valid loopback bind"),
        None,
        tls_config(),
    )
    .expect("test endpoint configuration must build");
    let admission =
        quic::HandshakeAdmission::new(NonZeroUsize::new(2).expect("non-zero handshake limit"))
            .expect("C1 admission must build");
    let limits = quic::ServerAdmissionConfig::new(
        NonZeroUsize::new(4).expect("non-zero incoming buffer"),
        NonZeroUsize::new(2).expect("non-zero handshake limit"),
        Duration::from_secs(5),
        quic::HandshakeCapacityPolicy::Refuse,
    )
    .expect("C1 server limits must build");
    let endpoint = quic::Endpoint::new_bounded_with_admission(config, limits, admission.clone())
        .expect("bounded C1 endpoint must build");
    (endpoint, admission)
}

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(WATCHDOG)
        .expect("test watchdog fits monotonic clock")
}

fn build_bounded(
    endpoint_count: usize,
    max_inbound: usize,
) -> (
    BoundedRelay,
    Vec<(quic::Client, SocketAddr)>,
    Arc<CountingCoordinator>,
) {
    build_bounded_with_announce(endpoint_count, max_inbound, 2, None)
}

fn build_bounded_with_announce(
    endpoint_count: usize,
    max_inbound: usize,
    max_outbound: usize,
    announce: Option<Url>,
) -> (
    BoundedRelay,
    Vec<(quic::Client, SocketAddr)>,
    Arc<CountingCoordinator>,
) {
    let mut endpoints = Vec::with_capacity(endpoint_count);
    let mut clients = Vec::with_capacity(endpoint_count);
    for _ in 0..endpoint_count {
        let endpoint = endpoint();
        let address = endpoint
            .server
            .as_ref()
            .expect("test server exists")
            .local_addr()
            .expect("test server has local address");
        clients.push((endpoint.client.clone(), address));
        endpoints.push(endpoint);
    }
    let coordinator = Arc::new(CountingCoordinator::default());
    let relay = RelayConfig {
        bind: None,
        endpoints,
        tls: tls_config(),
        qlog_dir: None,
        mlog_dir: None,
        announce,
        node: None,
        coordinator: coordinator.clone(),
        session: SessionConfig::default(),
        connection_tagger: Some(coordinator.clone()),
    }
    .build_bounded(max_inbound, max_outbound, Duration::from_secs(1))
    .expect("bounded relay must build");
    (relay, clients, coordinator)
}

fn announce_url(address: SocketAddr) -> Url {
    Url::parse(&format!("moqt://localhost:{}/announce", address.port()))
        .expect("valid announce URL")
}

async fn wait_for_inbound(
    monitor: &RelayInboundSessionMonitor,
    watchdog: tokio::time::Instant,
    predicate: impl Fn(moq_relay_ietf::RelayInboundSessionSnapshot) -> bool,
) -> moq_relay_ietf::RelayInboundSessionSnapshot {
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
    .expect("C2 snapshot watchdog elapsed")
}

async fn connect_native(
    client: &quic::Client,
    address: SocketAddr,
    route: Route,
    watchdog: tokio::time::Instant,
) -> anyhow::Result<(
    web_transport::Session,
    String,
    moq_transport::session::Transport,
)> {
    tokio::time::timeout_at(watchdog, client.connect(&route.url(), Some(address)))
        .await
        .expect("native connect watchdog elapsed")
}

fn assert_quiescent(report: RelayShutdownReport) {
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.inbound.active_inbound_sessions, 0);
    assert_eq!(report.inbound.inflight_inbound_futures, 0);
    assert_eq!(
        report.inbound.available_inbound_sessions,
        report.inbound.limit
    );
    assert_eq!(report.outbound.active_outbound_sessions, 0);
    assert_eq!(report.outbound.inflight_outbound_futures, 0);
    assert_eq!(
        report.outbound.available_outbound_sessions,
        report.outbound.limit
    );
    assert_eq!(report.inbound.shutdown_state, RelayShutdownState::Stopped);
    assert_eq!(report.outbound.shutdown_state, RelayShutdownState::Stopped);
    assert_eq!(
        report.inbound.admitted_total,
        report.inbound.clean_close_total
            + report.inbound.setup_error_total
            + report.inbound.run_error_total
            + report.inbound.cancelled_total
            + report.inbound.panicked_total
            + report.inbound.forced_shutdown_total
    );
}

#[tokio::test]
async fn c2_inbound_n_plus_one_is_immediate_for_raw_and_webtransport() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let watchdog = deadline();
        let (relay, clients, coordinator) = build_bounded(1, 2);
        let monitor = relay.inbound_session_monitor();
        let shutdown = CancellationToken::new();
        let run = tokio::spawn(relay.run_until(shutdown.clone()));

        let first = connect_native(&clients[0].0, clients[0].1, route, watchdog)
            .await
            .expect("first native session must connect");
        let second = connect_native(&clients[0].0, clients[0].1, route, watchdog)
            .await
            .expect("second native session must connect");
        let full = wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.active_inbound_sessions == 2 && snapshot.inflight_inbound_futures == 2
        })
        .await;
        assert_eq!(full.high_watermark_inbound_sessions, 2);

        let rejected = connect_native(&clients[0].0, clients[0].1, route, watchdog).await;
        drop(rejected);
        let saturated = wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.rejected_capacity_total == 1
        })
        .await;
        assert_eq!(saturated.active_inbound_sessions, 2);
        assert_eq!(coordinator.resolve_scope.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.register_namespace.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.lookup.load(Ordering::Relaxed), 0);

        shutdown.cancel();
        let report = tokio::time::timeout_at(watchdog, run)
            .await
            .expect("bounded relay shutdown watchdog elapsed")
            .expect("bounded relay task must not panic")
            .expect("bounded relay must shut down cleanly");
        assert_quiescent(report);
        assert_eq!(coordinator.shutdown.load(Ordering::Relaxed), 1);
        drop((first, second));
    }
}

#[tokio::test]
async fn c2_one_global_limit_is_shared_by_raw_and_webtransport_endpoints() {
    let watchdog = deadline();
    let (relay, clients, coordinator) = build_bounded(2, 2);
    let monitor = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));

    let raw = connect_native(&clients[0].0, clients[0].1, Route::RawQuic, watchdog)
        .await
        .expect("raw session must connect");
    let webtransport = connect_native(&clients[1].0, clients[1].1, Route::WebTransport, watchdog)
        .await
        .expect("WebTransport session must connect");
    wait_for_inbound(&monitor, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == 2
    })
    .await;

    let raw_rejected = connect_native(&clients[0].0, clients[0].1, Route::RawQuic, watchdog).await;
    let webtransport_rejected =
        connect_native(&clients[1].0, clients[1].1, Route::WebTransport, watchdog).await;
    drop((raw_rejected, webtransport_rejected));
    let snapshot = wait_for_inbound(&monitor, watchdog, |snapshot| {
        snapshot.rejected_capacity_total == 2
    })
    .await;
    assert_eq!(snapshot.active_inbound_sessions, 2);
    assert_eq!(snapshot.high_watermark_inbound_sessions, 2);
    assert_eq!(coordinator.resolve_scope.load(Ordering::Relaxed), 0);

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("bounded relay shutdown watchdog elapsed")
        .expect("bounded relay task must not panic")
        .expect("bounded relay must shut down cleanly");
    assert_quiescent(report);
    drop((raw, webtransport));
}

#[tokio::test]
async fn c2_wait_01_burst_m32_rejects_without_releasing_n() {
    const N: usize = 2;
    const M: usize = 32;

    let watchdog = deadline();
    let (relay, clients, coordinator) = build_bounded(1, N);
    let monitor = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));

    let first = connect_native(&clients[0].0, clients[0].1, Route::RawQuic, watchdog)
        .await
        .expect("first retained native session must connect");
    let second = connect_native(&clients[0].0, clients[0].1, Route::WebTransport, watchdog)
        .await
        .expect("second retained native session must connect");
    wait_for_inbound(&monitor, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == N
            && snapshot.inflight_inbound_futures == N
            && snapshot.available_inbound_sessions == 0
    })
    .await;

    let mut burst = FuturesUnordered::new();
    for ordinal in 0..M {
        let client = clients[0].0.clone();
        let address = clients[0].1;
        let route = if ordinal % 2 == 0 {
            Route::RawQuic
        } else {
            Route::WebTransport
        };
        burst.push(async move { connect_native(&client, address, route, watchdog).await });
    }
    tokio::time::timeout_at(watchdog, async {
        while let Some(result) = burst.next().await {
            drop(result);
        }
    })
    .await
    .expect("finite overload burst watchdog elapsed");

    let saturated = wait_for_inbound(&monitor, watchdog, |snapshot| {
        snapshot.rejected_capacity_total == M as u64
    })
    .await;
    assert_eq!(saturated.admitted_total, N as u64);
    assert_eq!(saturated.active_inbound_sessions, N);
    assert_eq!(saturated.inflight_inbound_futures, N);
    assert_eq!(saturated.available_inbound_sessions, 0);
    assert_eq!(saturated.high_watermark_inbound_sessions, N);
    assert_eq!(coordinator.resolve_scope.load(Ordering::Relaxed), 0);
    assert_eq!(coordinator.register_namespace.load(Ordering::Relaxed), 0);
    assert_eq!(coordinator.lookup.load(Ordering::Relaxed), 0);
    assert_eq!(coordinator.tag.load(Ordering::Relaxed), 0);

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("bounded relay shutdown watchdog elapsed")
        .expect("bounded relay task must not panic")
        .expect("bounded relay must shut down cleanly");
    assert_quiescent(report);
    drop((first, second));
}

#[tokio::test]
async fn c2_sd_06_retained_public_c1_monitors_are_zero_after_shutdown() {
    let watchdog = deadline();
    let (first_endpoint, first_c1) = bounded_handshake_endpoint();
    let (second_endpoint, second_c1) = bounded_handshake_endpoint();
    let first_address = first_endpoint
        .server
        .as_ref()
        .expect("first bounded server")
        .local_addr()
        .expect("first bounded address");
    let second_address = second_endpoint
        .server
        .as_ref()
        .expect("second bounded server")
        .local_addr()
        .expect("second bounded address");
    let first_client = first_endpoint.client.clone();
    let second_client = second_endpoint.client.clone();
    let coordinator = Arc::new(CountingCoordinator::default());
    let relay = RelayConfig {
        bind: None,
        endpoints: vec![first_endpoint, second_endpoint],
        tls: tls_config(),
        qlog_dir: None,
        mlog_dir: None,
        announce: None,
        node: None,
        coordinator: coordinator.clone(),
        session: SessionConfig::default(),
        connection_tagger: Some(coordinator),
    }
    .build_bounded(2, 1, Duration::from_secs(1))
    .expect("C1/C2 composed relay must build");
    let inbound = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));

    let first = connect_native(&first_client, first_address, Route::RawQuic, watchdog)
        .await
        .expect("first C1-composed native session must connect");
    let second = connect_native(
        &second_client,
        second_address,
        Route::WebTransport,
        watchdog,
    )
    .await
    .expect("second C1-composed native session must connect");
    wait_for_inbound(&inbound, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == 2
    })
    .await;

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("composed shutdown watchdog elapsed")
        .expect("composed relay task must not panic")
        .expect("composed bounded relay must shut down cleanly");
    assert_quiescent(report);

    for c1 in [&first_c1, &second_c1] {
        let snapshot = c1.snapshot();
        assert_eq!(snapshot.pending_handshakes, 0);
        assert_eq!(
            snapshot.admitted_total,
            snapshot.completed_total
                + snapshot.transport_error_total
                + snapshot.timeout_total
                + snapshot.cancelled_total
        );
    }
    drop((first, second));
}

#[tokio::test]
async fn c2_out_01_pending_announce_does_not_starve_inbound_and_is_cancelled() {
    let watchdog = deadline();
    let mut upstream = endpoint();
    let mut upstream_server = upstream.server.take().expect("upstream server exists");
    let upstream_address = upstream_server
        .local_addr()
        .expect("upstream server address");
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let upstream_cancel = CancellationToken::new();
    let upstream_stop = upstream_cancel.clone();
    let upstream_task = tokio::spawn(async move {
        let accepted = upstream_server
            .accept()
            .await
            .expect("announce native transport must reach upstream");
        let _ = accepted_tx.send(());
        upstream_stop.cancelled().await;
        drop(accepted);
    });

    let (relay, clients, coordinator) =
        build_bounded_with_announce(1, 1, 1, Some(announce_url(upstream_address)));
    let inbound = relay.inbound_session_monitor();
    let outbound = relay.outbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));

    tokio::time::timeout_at(watchdog, accepted_rx)
        .await
        .expect("announce native accept watchdog elapsed")
        .expect("announce native accept signal must be delivered");
    let outbound_setup = tokio::time::timeout_at(watchdog, async {
        loop {
            let snapshot = outbound.snapshot();
            if snapshot.active_outbound_sessions == 1 && snapshot.inflight_outbound_futures == 1 {
                return snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("announce monitor watchdog elapsed");
    assert_eq!(outbound_setup.admitted_total, 1);

    let inbound_native = connect_native(&clients[0].0, clients[0].1, Route::RawQuic, watchdog)
        .await
        .expect("inbound accept must progress while announce setup is pending");
    wait_for_inbound(&inbound, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == 1
    })
    .await;
    assert_eq!(coordinator.resolve_scope.load(Ordering::Relaxed), 0);

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("bounded relay shutdown watchdog elapsed")
        .expect("bounded relay task must not panic")
        .expect("bounded relay must shut down cleanly");
    assert_quiescent(report);
    assert_eq!(report.outbound.cancelled_total, 1);
    upstream_cancel.cancel();
    tokio::time::timeout_at(watchdog, upstream_task)
        .await
        .expect("upstream fixture shutdown watchdog elapsed")
        .expect("upstream fixture task must not panic");
    drop(inbound_native);
}

#[tokio::test]
async fn c2_out_02_established_announce_is_owned_until_shutdown() {
    let watchdog = deadline();
    let mut upstream = endpoint();
    let mut upstream_server = upstream.server.take().expect("upstream server exists");
    let upstream_address = upstream_server
        .local_addr()
        .expect("upstream server address");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let upstream_cancel = CancellationToken::new();
    let upstream_stop = upstream_cancel.clone();
    let upstream_task = tokio::spawn(async move {
        let (native, info) = upstream_server
            .accept()
            .await
            .expect("announce native transport must reach upstream");
        let (session, publisher, subscriber) =
            moq_transport::session::Session::accept(native, None, info.transport)
                .await
                .expect("announce draft-16 setup must complete");
        let _ = ready_tx.send(());
        tokio::select! {
            _ = upstream_stop.cancelled() => {},
            _ = session.run() => {},
        }
        drop((publisher, subscriber));
    });

    let (relay, _clients, _coordinator) =
        build_bounded_with_announce(1, 1, 1, Some(announce_url(upstream_address)));
    let outbound = relay.outbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown.clone()));
    tokio::time::timeout_at(watchdog, ready_rx)
        .await
        .expect("announce draft-16 setup watchdog elapsed")
        .expect("announce ready signal must be delivered");
    let established = tokio::time::timeout_at(watchdog, async {
        loop {
            let snapshot = outbound.snapshot();
            if snapshot.active_outbound_sessions == 1 {
                return snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("established announce monitor watchdog elapsed");
    assert_eq!(established.admitted_total, 1);

    shutdown.cancel();
    let report = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("bounded relay shutdown watchdog elapsed")
        .expect("bounded relay task must not panic")
        .expect("bounded relay must shut down cleanly");
    assert_quiescent(report);
    assert_eq!(report.outbound.terminal_total, 1);
    upstream_cancel.cancel();
    tokio::time::timeout_at(watchdog, upstream_task)
        .await
        .expect("upstream fixture shutdown watchdog elapsed")
        .expect("upstream fixture task must not panic");
}

#[tokio::test]
async fn c2_setup_error_and_established_close_recover_capacity() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let watchdog = deadline();
        let (relay, clients, _coordinator) = build_bounded(1, 1);
        let monitor = relay.inbound_session_monitor();
        let shutdown = CancellationToken::new();
        let run = tokio::spawn(relay.run_until(shutdown.clone()));

        let incomplete = connect_native(&clients[0].0, clients[0].1, route, watchdog)
            .await
            .expect("incomplete native session must connect");
        wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.active_inbound_sessions == 1
        })
        .await;
        drop(incomplete);
        let recovered = wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.active_inbound_sessions == 0 && snapshot.setup_error_total == 1
        })
        .await;
        assert_eq!(recovered.available_inbound_sessions, 1);

        let (native, _, transport) = connect_native(&clients[0].0, clients[0].1, route, watchdog)
            .await
            .expect("established native session must connect");
        let client_session = tokio::time::timeout_at(
            watchdog,
            moq_transport::session::Session::connect(native, None, transport),
        )
        .await
        .expect("client draft-16 setup watchdog elapsed")
        .expect("client draft-16 setup must complete");
        wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.active_inbound_sessions == 1
        })
        .await;
        drop(client_session);
        let closed = wait_for_inbound(&monitor, watchdog, |snapshot| {
            snapshot.active_inbound_sessions == 0 && snapshot.terminal_total == 2
        })
        .await;
        assert_eq!(closed.available_inbound_sessions, 1);

        shutdown.cancel();
        let report = tokio::time::timeout_at(watchdog, run)
            .await
            .expect("bounded relay shutdown watchdog elapsed")
            .expect("bounded relay task must not panic")
            .expect("bounded relay must shut down cleanly");
        assert_quiescent(report);
    }
}

#[tokio::test]
async fn c2_owner_drop_synchronously_releases_inbound_root() {
    let watchdog = deadline();
    let (relay, clients, _coordinator) = build_bounded(1, 1);
    let monitor = relay.inbound_session_monitor();
    let shutdown = CancellationToken::new();
    let run = tokio::spawn(relay.run_until(shutdown));
    let native = connect_native(&clients[0].0, clients[0].1, Route::RawQuic, watchdog)
        .await
        .expect("native session must connect");
    wait_for_inbound(&monitor, watchdog, |snapshot| {
        snapshot.active_inbound_sessions == 1
    })
    .await;

    run.abort();
    let join_error = tokio::time::timeout_at(watchdog, run)
        .await
        .expect("relay owner-drop watchdog elapsed")
        .expect_err("aborted owner task must not report success");
    assert!(join_error.is_cancelled());
    let snapshot = monitor.snapshot();
    assert_eq!(snapshot.active_inbound_sessions, 0);
    assert_eq!(snapshot.inflight_inbound_futures, 0);
    assert_eq!(snapshot.available_inbound_sessions, 1);
    assert_eq!(snapshot.cancelled_total, 1);
    drop(native);
}

#[tokio::test]
async fn c2_public_limits_and_drop_before_run_are_fail_closed() {
    assert!(matches!(
        moq_relay_ietf::RelaySessionLimits::new(0, 1, Duration::from_secs(1)),
        Err(RelaySessionLimitsError::ZeroInboundSessions)
    ));
    assert!(matches!(
        moq_relay_ietf::RelaySessionLimits::new(1, 0, Duration::from_secs(1)),
        Err(RelaySessionLimitsError::ZeroOutboundSessions)
    ));
    assert!(matches!(
        moq_relay_ietf::RelaySessionLimits::new(1, 1, Duration::ZERO),
        Err(RelaySessionLimitsError::ZeroShutdownTimeout)
    ));

    let (relay, _clients, _coordinator) = build_bounded(1, 1);
    let inbound = relay.inbound_session_monitor();
    let outbound = relay.outbound_session_monitor();
    drop(relay);
    assert_eq!(inbound.snapshot().active_inbound_sessions, 0);
    assert_eq!(outbound.snapshot().active_outbound_sessions, 0);
}

#[test]
fn c2_legacy_constructor_and_run_signature_remain_available() {
    let relay_constructor: fn(RelayConfig) -> anyhow::Result<Relay> = Relay::new;
    let _ = relay_constructor;
    fn accepts_legacy_run_future(relay: Relay) {
        drop(relay.run());
    }
    let _ = accepts_legacy_run_future;
}
