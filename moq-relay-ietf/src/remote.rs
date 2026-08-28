// SPDX-FileCopyrightText: 2024-2026 Cloudflare Inc., Luke Curley, Mike English and contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::task::Poll;
use std::time::Duration;

use futures::{stream::FuturesUnordered, FutureExt, Stream};
use moq_native_ietf::quic;
use moq_transport::coding::{KeyValuePairs, TrackName, TrackNamespace, TrackNamespacePrefix};
use moq_transport::message::SubscribeOptions;
use moq_transport::serve::{Track, TrackReader, TracksReader};
use moq_transport::session::{Publisher, SessionConfig, SubscribeNamespace};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::interest::{TrackInterest, TrackInterestGuard};
use crate::local::DEFAULT_CACHE_IDLE_TIMEOUT;
use crate::session_admission::{
    SessionAdmission, SessionAdmissionDecision, SessionPermitGuard, SessionTerminal,
};
use crate::{
    metrics::GaugeGuard, Coordinator, CoordinatorError, RelayInfo, RelayOutboundCapacityError,
    SessionContext,
};

/// Cache key for upstream relay-to-relay connections.
///
/// Keyed by both URL and destination address so that connections are reused
/// only when both match.
type RemoteCacheKey = (Url, Option<SocketAddr>);
type RemoteSlot = Arc<Mutex<Option<Remote>>>;
type TrackCacheKey = (TrackNamespace, TrackName);
type TrackSlot = Arc<Mutex<Option<CachedTrack>>>;
type RemoteTask = Pin<Box<dyn Future<Output = ()> + Send>>;

#[derive(Debug, thiserror::Error)]
#[error("outbound relay admission is closed")]
struct RelayOutboundAdmissionClosedError;

#[derive(Debug, thiserror::Error)]
#[error("remote cache slot invariant failed")]
struct RemoteCacheSlotInvariantError;

#[derive(Clone)]
enum RemoteTaskOwner {
    DetachedLegacy,
    Owned(OwnedRemoteTasks),
}

impl RemoteTaskOwner {
    fn submit(&self, task: RemoteTask) -> Result<(), RemoteTask> {
        match self {
            Self::DetachedLegacy => {
                drop(tokio::spawn(task));
                Ok(())
            }
            Self::Owned(tasks) => tasks.push(task),
        }
    }

    fn close(&self) {
        if let Self::Owned(tasks) = self {
            tasks.close();
        }
    }
}

#[derive(Clone)]
struct OwnedRemoteTasks {
    inner: Arc<OwnedRemoteTasksInner>,
}

struct OwnedRemoteTasksInner {
    tasks: StdMutex<FuturesUnordered<RemoteTask>>,
    notify: Notify,
    closed: AtomicBool,
}

impl OwnedRemoteTasks {
    fn new() -> (Self, RemoteTaskRunner) {
        let tasks = Self {
            inner: Arc::new(OwnedRemoteTasksInner {
                tasks: StdMutex::new(FuturesUnordered::new()),
                notify: Notify::new(),
                closed: AtomicBool::new(false),
            }),
        };
        (tasks.clone(), RemoteTaskRunner { tasks })
    }

    fn push(&self, task: RemoteTask) -> Result<(), RemoteTask> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(task);
        }
        let Ok(tasks) = self.inner.tasks.lock() else {
            return Err(task);
        };
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(task);
        }
        tasks.push(task);
        drop(tasks);
        self.inner.notify.notify_one();
        Ok(())
    }

    fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    fn is_empty(&self) -> bool {
        match self.inner.tasks.lock() {
            Ok(tasks) => tasks.is_empty(),
            Err(_) => true,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        match self.inner.tasks.lock() {
            Ok(tasks) => tasks.len(),
            Err(_) => 0,
        }
    }

    async fn next(&self) -> Option<()> {
        poll_fn(|context| {
            let Ok(mut tasks) = self.inner.tasks.lock() else {
                return Poll::Ready(None);
            };
            Pin::new(&mut *tasks).poll_next(context)
        })
        .await
    }
}

pub(crate) struct RemoteTaskRunner {
    tasks: OwnedRemoteTasks,
}

impl RemoteTaskRunner {
    pub(crate) async fn run(self) {
        loop {
            let notified = self.tasks.inner.notify.notified();
            if self.tasks.inner.closed.load(Ordering::Acquire) && self.tasks.is_empty() {
                return;
            }
            if self.tasks.is_empty() {
                notified.await;
                continue;
            }
            let _ = self.tasks.next().await;
        }
    }
}

/// A cached cross-relay track reader plus the downstream interest in it.
#[derive(Clone)]
struct CachedTrack {
    reader: TrackReader,

    /// Interest in this cached reader. When it goes idle for the configured
    /// grace period the upstream subscription to the peer relay is released.
    interest: TrackInterest,
}

/// Manages connections to remote relays.
///
/// When a subscription request comes in for a namespace that isn't local,
/// RemoteManager uses the coordinator to find which remote relay serves it,
/// establishes a connection if needed, and subscribes to the track.
#[derive(Clone)]
pub struct RemoteManager {
    coordinator: Arc<dyn Coordinator>,
    clients: Vec<quic::Client>,
    session_config: SessionConfig,
    remotes: Arc<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
    task_owner: RemoteTaskOwner,
    outbound_admission: Option<SessionAdmission>,

    #[cfg(test)]
    dial_attempts: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    slot_wait_attempts: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    reconnect_effects: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    stale_generation_retries: Arc<std::sync::atomic::AtomicU64>,

    /// How long an unwatched cross-relay cache entry is retained before its
    /// upstream subscription is released. Zero disables eviction.
    cache_idle_timeout: Duration,
}

/// Metadata for removing one exact cache generation while its slot stays locked.
struct ReservedRemoteGeneration {
    remotes: Arc<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
    cache_key: RemoteCacheKey,
    slot: RemoteSlot,
}

/// Cancellation-safe ownership of a slot lock and its optional map reservation.
///
/// `Drop` removes the exact map generation before the owned Tokio mutex guard
/// is released. A same-key waiter can therefore acquire the old slot only
/// after it is no longer discoverable and must retry against the current map.
struct RemoteSlotReservation {
    guard: OwnedMutexGuard<Option<Remote>>,
    generation: Option<ReservedRemoteGeneration>,
}

impl RemoteSlotReservation {
    fn existing(guard: OwnedMutexGuard<Option<Remote>>) -> Self {
        Self {
            guard,
            generation: None,
        }
    }

    fn reserved(
        guard: OwnedMutexGuard<Option<Remote>>,
        remotes: Arc<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
        cache_key: RemoteCacheKey,
        slot: RemoteSlot,
    ) -> Self {
        Self {
            guard,
            generation: Some(ReservedRemoteGeneration {
                remotes,
                cache_key,
                slot,
            }),
        }
    }

    fn arm(
        &mut self,
        remotes: Arc<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
        cache_key: RemoteCacheKey,
        slot: RemoteSlot,
    ) {
        if self.generation.is_none() {
            self.generation = Some(ReservedRemoteGeneration {
                remotes,
                cache_key,
                slot,
            });
        }
    }

    fn cached(&self) -> &Option<Remote> {
        &self.guard
    }

    fn cached_mut(&mut self) -> &mut Option<Remote> {
        &mut self.guard
    }

    fn commit(&mut self) {
        self.generation = None;
    }
}

impl Drop for RemoteSlotReservation {
    fn drop(&mut self) {
        let Some(generation) = self.generation.take() else {
            return;
        };
        let Ok(mut remotes) = generation.remotes.lock() else {
            return;
        };
        if matches!(
            remotes.get(&generation.cache_key),
            Some(current) if Arc::ptr_eq(current, &generation.slot)
        ) {
            remotes.remove(&generation.cache_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const C2_WATCHDOG: Duration = Duration::from_secs(10);

    struct NoopCoordinator;

    fn c2_fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/c2")
            .join(name)
    }

    fn c2_tls_config() -> moq_native_ietf::tls::Config {
        moq_native_ietf::tls::Args {
            cert: vec![c2_fixture("server.cert.pem")],
            key: vec![c2_fixture("server.key.pem")],
            root: vec![c2_fixture("ca.cert.pem")],
            disable_verify: false,
        }
        .load()
        .expect("synthetic C2 TLS configuration must load")
    }

    fn c2_endpoint() -> quic::Endpoint {
        let config = quic::Config::new(
            "127.0.0.1:0".parse().expect("valid loopback bind"),
            None,
            c2_tls_config(),
        )
        .expect("test endpoint configuration must build");
        quic::Endpoint::new(config).expect("test endpoint must build")
    }

    fn c2_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now()
            .checked_add(C2_WATCHDOG)
            .expect("test watchdog fits monotonic clock")
    }

    async fn c2_accept_moq(
        server: &mut quic::Server,
    ) -> anyhow::Result<(
        moq_transport::session::Session,
        Option<Publisher>,
        Option<moq_transport::session::Subscriber>,
    )> {
        let (session, info) = server
            .accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("test server stopped accepting"))?;
        Ok(moq_transport::session::Session::accept(session, None, info.transport).await?)
    }

    async fn c2_shutdown_owned_manager(
        manager: &RemoteManager,
        runner: RemoteTaskRunner,
        watchdog: tokio::time::Instant,
    ) {
        tokio::time::timeout_at(watchdog, async {
            manager.shutdown().await;
            runner.run().await;
        })
        .await
        .expect("owned RemoteManager shutdown watchdog elapsed");
    }

    #[async_trait::async_trait]
    impl Coordinator for NoopCoordinator {
        async fn register_namespace(
            &self,
            _scope: Option<&str>,
            _namespace: &TrackNamespace,
            _context: &crate::CoordinatorContext,
        ) -> crate::CoordinatorResult<crate::NamespaceRegistration> {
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
    }

    #[test]
    fn new_uses_default_session_config() {
        let manager = RemoteManager::new(Arc::new(NoopCoordinator), vec![]);

        assert_eq!(manager.session_config, SessionConfig::default());
    }

    #[test]
    fn new_with_session_config_stores_custom_config() {
        let config = SessionConfig { max_request_id: 7 };
        let manager =
            RemoteManager::new_with_session_config(Arc::new(NoopCoordinator), vec![], config);

        assert_eq!(manager.session_config, config);
    }

    #[test]
    fn remote_endpoint_context_is_internal() {
        let url = Url::parse("https://relay.example.com/live").unwrap();
        let addr = "127.0.0.1:4433".parse().unwrap();

        let context = Remote::context_for_endpoint(url.clone(), Some(addr));

        assert_eq!(context.interface, crate::SessionInterface::Internal);
        assert!(context.scope().is_none());
        let peer = context.peer.unwrap();
        assert_eq!(peer.url, url);
        assert_eq!(peer.addr, Some(addr));
    }

    #[tokio::test]
    async fn subscribe_namespace_without_clients_errors() {
        // No QUIC clients configured, so get_or_connect() fails before any
        // network activity. This exercises the new forwarding entry point's
        // connect + error plumbing without needing a live peer.
        let manager = RemoteManager::new(Arc::new(NoopCoordinator), vec![]);
        let relay = RelayInfo::new(Url::parse("https://relay.example.com/live").unwrap());

        let result = manager
            .subscribe_namespace(
                &relay,
                TrackNamespacePrefix::from_utf8_path("example.com"),
                SubscribeOptions::Namespace,
            )
            .await;

        // `SubscribeNamespace` is not `Debug`, so match rather than expect_err.
        let err = match result {
            Ok(_) => panic!("expected connect failure with no clients"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("no QUIC clients configured"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn publish_namespace_without_clients_errors() {
        let manager = RemoteManager::new(Arc::new(NoopCoordinator), vec![]);
        let relay = RelayInfo::new(Url::parse("https://relay.example.com/live").unwrap());
        let (_writer, _request, reader) =
            moq_transport::serve::Tracks::new(TrackNamespace::from_utf8_path("example.com"))
                .produce();

        let result = manager.publish_namespace(&relay, reader).await;

        let err = result.expect_err("expected connect failure with no clients");
        assert!(
            err.to_string().contains("no QUIC clients configured"),
            "unexpected error: {err}"
        );
    }

    fn cached_track() -> (TrackSlot, TrackInterest) {
        let (_writer, reader) = moq_transport::serve::Track::new(
            TrackNamespace::from_utf8_path("example.com"),
            "video",
        )
        .produce();
        let interest = TrackInterest::new();
        let slot: TrackSlot = Arc::new(Mutex::new(Some(CachedTrack {
            reader,
            interest: interest.clone(),
        })));
        (slot, interest)
    }

    const GRACE: Duration = Duration::from_secs(30);

    /// The slot must be cleared before the caller drops its peer subscription, so
    /// a later subscriber re-subscribes instead of attaching to a dying reader.
    #[tokio::test(start_paused = true)]
    async fn evict_when_idle_clears_the_slot_once_unwatched() {
        let (slot, interest) = cached_track();

        evict_when_idle(&slot, &interest, GRACE).await;

        assert!(
            slot.lock().await.is_none(),
            "slot must be cleared before the subscription is released"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn evict_when_idle_waits_for_the_last_subscriber() {
        let (slot, interest) = cached_track();
        let guard = interest.guard();

        let evict = evict_when_idle(&slot, &interest, GRACE);
        tokio::pin!(evict);

        tokio::select! {
            _ = &mut evict => panic!("evicted a track that still has a subscriber"),
            _ = tokio::time::sleep(GRACE * 4) => {}
        }
        assert!(slot.lock().await.is_some());

        drop(guard);
        evict.await;
        assert!(slot.lock().await.is_none());
    }

    /// A replacement generation owns the slot now, so this subscription is stale:
    /// it should be released without disturbing the new entry.
    #[tokio::test(start_paused = true)]
    async fn evict_when_idle_leaves_a_replacement_generation_alone() {
        let (slot, interest) = cached_track();
        let (_replacement_slot, replacement_interest) = cached_track();

        {
            let mut cached = slot.lock().await;
            let reader = cached.as_ref().unwrap().reader.clone();
            *cached = Some(CachedTrack {
                reader,
                interest: replacement_interest.clone(),
            });
        }

        // Resolves (so the stale subscription is dropped) but must not clear the
        // slot the replacement is using.
        evict_when_idle(&slot, &interest, GRACE).await;

        assert!(
            slot.lock().await.is_some(),
            "a stale lease must not evict the replacement entry"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn evict_when_idle_is_disabled_by_a_zero_timeout() {
        let (slot, interest) = cached_track();

        tokio::select! {
            _ = evict_when_idle(&slot, &interest, Duration::ZERO) => {
                panic!("a zero timeout must disable eviction")
            }
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
        }

        assert!(slot.lock().await.is_some());
    }

    #[test]
    fn c2_test_helpers_cannot_reset_their_callers_absolute_deadline() {
        let remote_source = include_str!("remote.rs");
        let shutdown_helper = remote_source
            .split("async fn c2_shutdown_owned_manager")
            .nth(1)
            .expect("shutdown helper must exist")
            .split("#[async_trait::async_trait]")
            .next()
            .expect("shutdown helper boundary must exist");
        assert!(!shutdown_helper.contains("c2_deadline()"));

        let relay_test_source = include_str!("relay_c2_tests.rs");
        let panic_helper = relay_test_source
            .split("async fn run_injected_inbound_panic")
            .nth(1)
            .expect("panic helper must exist")
            .split("#[tokio::test]")
            .next()
            .expect("panic helper boundary must exist");
        assert!(!panic_helper.contains("deadline()"));
    }

    #[tokio::test]
    async fn c2_out_stop_before_admit_has_no_remote_side_effects() {
        let watchdog = c2_deadline();
        tokio::time::timeout_at(watchdog, async {
            let mut endpoint = c2_endpoint();
            let client = endpoint.client.clone();
            let server = endpoint.server.take().expect("test server exists");
            let address = server.local_addr().expect("test server address");
            let admission = SessionAdmission::new(1);
            let monitor = admission.outbound_monitor();
            let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                Arc::new(NoopCoordinator),
                vec![client],
                SessionConfig::default(),
                admission.clone(),
            );

            admission.begin_shutdown();
            let result = manager
                .get_or_connect(
                    (
                        Url::parse("moqt://localhost/stopped").expect("valid stopped URL"),
                        Some(address),
                    ),
                    None,
                )
                .await;
            let error = match result {
                Ok(_) => panic!("stopped admission must fail closed"),
                Err(error) => error,
            };
            assert_eq!(error.to_string(), "outbound relay admission is closed");
            assert!(error
                .downcast_ref::<RelayOutboundAdmissionClosedError>()
                .is_some());
            assert!(manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .is_empty());
            assert_eq!(manager.dial_attempts.load(Ordering::Relaxed), 0);
            match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => assert!(tasks.is_empty()),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            }
            let snapshot = monitor.snapshot();
            assert_eq!(snapshot.admitted_total, 0);
            assert_eq!(snapshot.rejected_capacity_total, 0);
            assert_eq!(snapshot.active_outbound_sessions, 0);
            assert_eq!(snapshot.inflight_outbound_futures, 0);
            assert_eq!(snapshot.terminal_total, 0);

            manager.shutdown().await;
            runner.run().await;
            drop(server);
        })
        .await
        .expect("stop-before-admit watchdog elapsed");
    }

    #[tokio::test]
    async fn c2_out_closed_existing_empty_and_dead_slots_have_zero_effects() {
        let watchdog = c2_deadline();
        tokio::time::timeout_at(watchdog, async {
            // An existing empty generation is left byte-for-byte in the map.
            let mut endpoint = c2_endpoint();
            let client = endpoint.client.clone();
            let server = endpoint.server.take().expect("test server exists");
            let address = server.local_addr().expect("test server address");
            let admission = SessionAdmission::new(2);
            let monitor = admission.outbound_monitor();
            let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                Arc::new(NoopCoordinator),
                vec![client],
                SessionConfig::default(),
                admission.clone(),
            );
            let empty_key = (
                Url::parse("moqt://localhost/existing-empty").expect("valid empty URL"),
                Some(address),
            );
            let empty_slot = Arc::new(Mutex::new(None));
            manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .insert(empty_key.clone(), empty_slot.clone());
            admission.begin_shutdown();

            let before = monitor.snapshot();
            let before_dials = manager.dial_attempts.load(Ordering::Acquire);
            let before_effects = manager.reconnect_effects.load(Ordering::Acquire);
            let before_tasks = match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => tasks.len(),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            };
            let result = manager.get_or_connect(empty_key.clone(), None).await;
            let error = match result {
                Ok(_) => panic!("closed existing empty slot must fail closed"),
                Err(error) => error,
            };
            assert!(error
                .downcast_ref::<RelayOutboundAdmissionClosedError>()
                .is_some());
            let current = manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .get(&empty_key)
                .cloned()
                .expect("empty generation must remain mapped");
            assert!(Arc::ptr_eq(&current, &empty_slot));
            assert_eq!(manager.dial_attempts.load(Ordering::Acquire), before_dials);
            assert_eq!(
                manager.reconnect_effects.load(Ordering::Acquire),
                before_effects
            );
            assert_eq!(monitor.snapshot(), before);
            match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => assert_eq!(tasks.len(), before_tasks),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            }
            c2_shutdown_owned_manager(&manager, runner, watchdog).await;
            drop(server);

            // A connected generation marked dead also remains untouched when
            // stop wins before replacement admission.
            let mut endpoint = c2_endpoint();
            let client = endpoint.client.clone();
            let mut server = endpoint.server.take().expect("test server exists");
            let address = server.local_addr().expect("test server address");
            let admission = SessionAdmission::new(2);
            let monitor = admission.outbound_monitor();
            let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                Arc::new(NoopCoordinator),
                vec![client],
                SessionConfig::default(),
                admission.clone(),
            );
            let dead_key = (
                Url::parse("moqt://localhost/existing-dead").expect("valid dead URL"),
                Some(address),
            );
            let (remote, peer) = tokio::join!(
                manager.get_or_connect(dead_key.clone(), None),
                c2_accept_moq(&mut server),
            );
            let remote = remote.expect("dead-slot fixture must connect");
            let peer = peer.expect("dead-slot peer must complete setup");
            remote.connected.store(false, Ordering::Release);
            let dead_slot = manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .get(&dead_key)
                .cloned()
                .expect("dead generation must be mapped");
            admission.begin_shutdown();

            let before = monitor.snapshot();
            let before_dials = manager.dial_attempts.load(Ordering::Acquire);
            let before_effects = manager.reconnect_effects.load(Ordering::Acquire);
            let before_tasks = match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => tasks.len(),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            };
            let result = manager.get_or_connect(dead_key.clone(), None).await;
            let error = match result {
                Ok(_) => panic!("closed existing dead slot must fail closed"),
                Err(error) => error,
            };
            assert!(error
                .downcast_ref::<RelayOutboundAdmissionClosedError>()
                .is_some());
            let current = manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .get(&dead_key)
                .cloned()
                .expect("dead generation must remain mapped");
            assert!(Arc::ptr_eq(&current, &dead_slot));
            assert!(current
                .lock()
                .await
                .as_ref()
                .is_some_and(|cached| cached.is_same_connection(&remote)));
            assert_eq!(manager.dial_attempts.load(Ordering::Acquire), before_dials);
            assert_eq!(
                manager.reconnect_effects.load(Ordering::Acquire),
                before_effects
            );
            assert_eq!(monitor.snapshot(), before);
            match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => assert_eq!(tasks.len(), before_tasks),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            }

            c2_shutdown_owned_manager(&manager, runner, watchdog).await;
            drop((remote, peer));
        })
        .await
        .expect("existing-slot closed-admission watchdog elapsed");
    }

    #[tokio::test]
    async fn c2_out_cancelled_new_slots_are_removed_by_raii_and_capacity_recovers() {
        const CANCELLED_SETUPS: u64 = 4;

        let watchdog = c2_deadline();
        tokio::time::timeout_at(watchdog, async {
            let mut endpoint = c2_endpoint();
            let client = endpoint.client.clone();
            let mut server = endpoint.server.take().expect("test server exists");
            let address = server.local_addr().expect("test server address");
            let admission = SessionAdmission::new(1);
            let monitor = admission.outbound_monitor();
            let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                Arc::new(NoopCoordinator),
                vec![client],
                SessionConfig::default(),
                admission,
            );
            let original_cardinality = manager.remotes.lock().expect("remote cache lock").len();

            for ordinal in 0..CANCELLED_SETUPS {
                let pending_manager = manager.clone();
                let pending = tokio::spawn(async move {
                    pending_manager
                        .get_or_connect(
                            (
                                Url::parse(&format!("moqt://localhost/cancel-{ordinal}"))
                                    .expect("valid cancellation URL"),
                                Some(address),
                            ),
                            None,
                        )
                        .await
                });
                let accepted = server
                    .accept()
                    .await
                    .expect("pending setup must reach the real QUIC peer");
                pending.abort();
                let join = pending
                    .await
                    .expect_err("cancelled setup task must not complete");
                assert!(join.is_cancelled());
                drop(accepted);

                assert_eq!(
                    manager.remotes.lock().expect("remote cache lock").len(),
                    original_cardinality
                );
                let snapshot = monitor.snapshot();
                assert_eq!(snapshot.admitted_total, ordinal + 1);
                assert_eq!(snapshot.cancelled_total, ordinal + 1);
                assert_eq!(snapshot.terminal_total, ordinal + 1);
                assert_eq!(snapshot.active_outbound_sessions, 0);
                assert_eq!(snapshot.inflight_outbound_futures, 0);
                assert_eq!(snapshot.available_outbound_sessions, 1);
            }

            let recovered_key = (
                Url::parse("moqt://localhost/recovered").expect("valid recovery URL"),
                Some(address),
            );
            let (recovered, accepted) = tokio::join!(
                manager.get_or_connect(recovered_key, None),
                c2_accept_moq(&mut server),
            );
            let recovered = recovered.expect("admission after cancellations must recover");
            let accepted = accepted.expect("recovery peer must complete MoQT setup");
            let snapshot = monitor.snapshot();
            assert_eq!(snapshot.admitted_total, CANCELLED_SETUPS + 1);
            assert_eq!(snapshot.active_outbound_sessions, 1);

            drop(recovered);
            manager.shutdown().await;
            runner.run().await;
            let snapshot = monitor.snapshot();
            assert_eq!(snapshot.active_outbound_sessions, 0);
            assert_eq!(snapshot.inflight_outbound_futures, 0);
            assert_eq!(snapshot.terminal_total, CANCELLED_SETUPS + 1);
            drop(accepted);
        })
        .await
        .expect("remote cancellation-safety watchdog elapsed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_out_same_key_waiter_retries_only_after_cancelled_generation_is_retired() {
        let watchdog = c2_deadline();
        tokio::time::timeout_at(watchdog, async {
            let mut endpoint = c2_endpoint();
            let client = endpoint.client.clone();
            let mut server = endpoint.server.take().expect("test server exists");
            let address = server.local_addr().expect("test server address");
            let admission = SessionAdmission::new(2);
            let monitor = admission.outbound_monitor();
            let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                Arc::new(NoopCoordinator),
                vec![client],
                SessionConfig::default(),
                admission,
            );
            let key = (
                Url::parse("moqt://localhost/same-key-cancel").expect("valid same-key URL"),
                Some(address),
            );

            let creator_manager = manager.clone();
            let creator_key = key.clone();
            let creator =
                tokio::spawn(
                    async move { creator_manager.get_or_connect(creator_key, None).await },
                );
            let first_native = server
                .accept()
                .await
                .expect("creator setup must reach the real QUIC peer");
            let first_generation = manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .get(&key)
                .cloned()
                .expect("creator generation must be published");

            let waiter_manager = manager.clone();
            let waiter_key = key.clone();
            let waiter =
                tokio::spawn(async move { waiter_manager.get_or_connect(waiter_key, None).await });
            while manager.slot_wait_attempts.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }

            creator.abort();
            let creator_error = creator
                .await
                .expect_err("creator cancellation must not complete successfully");
            assert!(creator_error.is_cancelled());
            drop(first_native);
            assert!(!matches!(
                manager
                    .remotes
                    .lock()
                    .expect("remote cache lock")
                    .get(&key),
                Some(current) if Arc::ptr_eq(current, &first_generation)
            ));

            let (waiter, second_peer) = tokio::join!(waiter, c2_accept_moq(&mut server));
            let waiter = waiter
                .expect("same-key waiter task must not panic")
                .expect("same-key waiter must establish the replacement root");
            let second_peer = second_peer.expect("replacement peer must complete MoQT setup");
            let current_generation = manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .get(&key)
                .cloned()
                .expect("replacement generation must be mapped");
            assert!(!Arc::ptr_eq(&current_generation, &first_generation));
            assert!(current_generation
                .lock()
                .await
                .as_ref()
                .is_some_and(|current| current.is_same_connection(&waiter)));
            assert_eq!(manager.stale_generation_retries.load(Ordering::Acquire), 1);
            assert_eq!(manager.dial_attempts.load(Ordering::Acquire), 2);
            assert_eq!(manager.remotes.lock().expect("remote cache lock").len(), 1);
            match &manager.task_owner {
                RemoteTaskOwner::Owned(tasks) => assert_eq!(tasks.len(), 1),
                RemoteTaskOwner::DetachedLegacy => panic!("bounded manager must own tasks"),
            }
            let replacement = monitor.snapshot();
            assert_eq!(replacement.admitted_total, 2);
            assert_eq!(replacement.cancelled_total, 1);
            assert_eq!(replacement.terminal_total, 1);
            assert_eq!(replacement.active_outbound_sessions, 1);
            assert_eq!(replacement.available_outbound_sessions, 1);

            drop(waiter);
            c2_shutdown_owned_manager(&manager, runner, watchdog).await;
            let stopped = monitor.snapshot();
            assert_eq!(stopped.admitted_total, 2);
            assert_eq!(stopped.cancelled_total, 2);
            assert_eq!(stopped.terminal_total, 2);
            assert_eq!(stopped.active_outbound_sessions, 0);
            assert_eq!(stopped.inflight_outbound_futures, 0);
            assert_eq!(stopped.available_outbound_sessions, 2);
            assert!(manager
                .remotes
                .lock()
                .expect("remote cache lock")
                .is_empty());
            drop(second_peer);
        })
        .await
        .expect("same-key cancellation handoff watchdog elapsed");
    }

    #[tokio::test]
    async fn c2_out_03_distinct_key_capacity_rejects_without_cache_residue() {
        let watchdog = c2_deadline();
        let mut endpoint = c2_endpoint();
        let client = endpoint.client.clone();
        let mut server = endpoint.server.take().expect("test server exists");
        let address = server.local_addr().expect("test server address");
        let admission = SessionAdmission::new(1);
        let monitor = admission.outbound_monitor();
        let (manager, runner) = RemoteManager::new_bounded_with_session_config(
            Arc::new(NoopCoordinator),
            vec![client],
            SessionConfig::default(),
            admission,
        );
        let first_key = (
            Url::parse("moqt://localhost/first").expect("valid first URL"),
            Some(address),
        );

        let (first, accepted) = tokio::time::timeout_at(watchdog, async {
            tokio::join!(
                manager.get_or_connect(first_key, None),
                c2_accept_moq(&mut server)
            )
        })
        .await
        .expect("first outbound setup watchdog elapsed");
        let first = first.expect("first outbound root must connect");
        let accepted = accepted.expect("upstream must accept first root");
        assert_eq!(monitor.snapshot().active_outbound_sessions, 1);

        let second_key = (
            Url::parse("moqt://localhost/second").expect("valid second URL"),
            Some(address),
        );
        let error =
            match tokio::time::timeout_at(watchdog, manager.get_or_connect(second_key, None))
                .await
                .expect("N+1 outbound admission watchdog elapsed")
            {
                Ok(_) => panic!("N+1 distinct key must reject immediately"),
                Err(error) => error,
            };
        assert_eq!(error.to_string(), "outbound relay session capacity reached");
        assert!(error.downcast_ref::<RelayOutboundCapacityError>().is_some());
        assert_eq!(manager.remotes.lock().expect("remote cache lock").len(), 1);
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.admitted_total, 1);
        assert_eq!(snapshot.rejected_capacity_total, 1);
        assert_eq!(snapshot.active_outbound_sessions, 1);

        drop(first);
        c2_shutdown_owned_manager(&manager, runner, watchdog).await;
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.active_outbound_sessions, 0);
        assert_eq!(snapshot.inflight_outbound_futures, 0);
        assert_eq!(snapshot.terminal_total, 1);
        drop(accepted);
    }

    #[tokio::test]
    async fn c2_out_04_same_key_callers_share_one_permit_and_connection() {
        let watchdog = c2_deadline();
        let mut endpoint = c2_endpoint();
        let client = endpoint.client.clone();
        let mut server = endpoint.server.take().expect("test server exists");
        let address = server.local_addr().expect("test server address");
        let admission = SessionAdmission::new(2);
        let monitor = admission.outbound_monitor();
        let (manager, runner) = RemoteManager::new_bounded_with_session_config(
            Arc::new(NoopCoordinator),
            vec![client],
            SessionConfig::default(),
            admission,
        );
        let key = (
            Url::parse("moqt://localhost/shared").expect("valid shared URL"),
            Some(address),
        );

        let (first, second, accepted) = tokio::time::timeout_at(watchdog, async {
            tokio::join!(
                manager.get_or_connect(key.clone(), None),
                manager.get_or_connect(key, None),
                c2_accept_moq(&mut server),
            )
        })
        .await
        .expect("same-key setup watchdog elapsed");
        let first = first.expect("first caller must connect");
        let second = second.expect("second caller must share connection");
        let accepted = accepted.expect("upstream must accept one root");
        assert!(first.is_same_connection(&second));
        assert_eq!(manager.remotes.lock().expect("remote cache lock").len(), 1);
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.admitted_total, 1);
        assert_eq!(snapshot.active_outbound_sessions, 1);
        assert_eq!(snapshot.rejected_capacity_total, 0);

        drop((first, second));
        c2_shutdown_owned_manager(&manager, runner, watchdog).await;
        assert_eq!(monitor.snapshot().active_outbound_sessions, 0);
        drop(accepted);
    }

    #[tokio::test]
    async fn c2_out_05_setup_error_removes_slot_and_retry_progresses() {
        let watchdog = c2_deadline();
        let mut endpoint = c2_endpoint();
        let client = endpoint.client.clone();
        let mut server = endpoint.server.take().expect("test server exists");
        let address = server.local_addr().expect("test server address");
        let admission = SessionAdmission::new(1);
        let monitor = admission.outbound_monitor();
        let (manager, runner) = RemoteManager::new_bounded_with_session_config(
            Arc::new(NoopCoordinator),
            vec![client],
            SessionConfig::default(),
            admission,
        );
        let key = (
            Url::parse("moqt://localhost/retry").expect("valid retry URL"),
            Some(address),
        );

        let (first, ()) = tokio::time::timeout_at(watchdog, async {
            tokio::join!(manager.get_or_connect(key.clone(), None), async {
                let accepted = server.accept().await.expect("native setup must reach peer");
                drop(accepted);
            })
        })
        .await
        .expect("failing setup watchdog elapsed");
        assert!(first.is_err());
        assert_eq!(manager.remotes.lock().expect("remote cache lock").len(), 0);
        let failed = monitor.snapshot();
        assert_eq!(failed.setup_error_total, 1);
        assert_eq!(failed.active_outbound_sessions, 0);

        let (retried, accepted) = tokio::time::timeout_at(watchdog, async {
            tokio::join!(
                manager.get_or_connect(key, None),
                c2_accept_moq(&mut server)
            )
        })
        .await
        .expect("retry setup watchdog elapsed");
        let retried = retried.expect("retry must establish a new outbound root");
        let accepted = accepted.expect("upstream must accept retry");
        assert_eq!(monitor.snapshot().admitted_total, 2);
        assert_eq!(monitor.snapshot().active_outbound_sessions, 1);

        drop(retried);
        c2_shutdown_owned_manager(&manager, runner, watchdog).await;
        assert_eq!(monitor.snapshot().active_outbound_sessions, 0);
        drop(accepted);
    }

    #[test]
    fn c2_out_06_forced_owner_drop_releases_non_cooperative_root() {
        let admission = SessionAdmission::new(1);
        let monitor = admission.outbound_monitor();
        let mut permit = match admission.try_admit() {
            SessionAdmissionDecision::Admitted(permit) => permit,
            SessionAdmissionDecision::Capacity | SessionAdmissionDecision::Closed => {
                panic!("outbound permit available")
            }
        };
        permit.mark_root_started();
        let (tasks, runner) = OwnedRemoteTasks::new();
        assert!(
            tasks
                .push(
                    async move {
                        let _permit = permit;
                        std::future::pending::<()>().await;
                    }
                    .boxed(),
                )
                .is_ok(),
            "owned task set must accept root"
        );

        admission.begin_forced_shutdown();
        drop(runner);
        drop(tasks);

        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.active_outbound_sessions, 0);
        assert_eq!(snapshot.inflight_outbound_futures, 0);
        assert_eq!(snapshot.forced_shutdown_total, 1);
        assert_eq!(snapshot.terminal_total, 1);
    }
}

impl RemoteManager {
    /// Create a new RemoteManager.
    pub fn new(coordinator: Arc<dyn Coordinator>, clients: Vec<quic::Client>) -> Self {
        Self::new_with_session_config(coordinator, clients, SessionConfig::default())
    }

    /// Create a new RemoteManager with explicit MoQT session configuration.
    pub fn new_with_session_config(
        coordinator: Arc<dyn Coordinator>,
        clients: Vec<quic::Client>,
        session_config: SessionConfig,
    ) -> Self {
        Self {
            coordinator,
            clients,
            session_config,
            remotes: Arc::new(StdMutex::new(HashMap::new())),
            task_owner: RemoteTaskOwner::DetachedLegacy,
            outbound_admission: None,
            #[cfg(test)]
            dial_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            slot_wait_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            reconnect_effects: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            stale_generation_retries: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cache_idle_timeout: DEFAULT_CACHE_IDLE_TIMEOUT,
        }
    }

    pub(crate) fn new_bounded_with_session_config(
        coordinator: Arc<dyn Coordinator>,
        clients: Vec<quic::Client>,
        session_config: SessionConfig,
        outbound_admission: SessionAdmission,
    ) -> (Self, RemoteTaskRunner) {
        let (owned_tasks, runner) = OwnedRemoteTasks::new();
        (
            Self {
                coordinator,
                clients,
                session_config,
                remotes: Arc::new(StdMutex::new(HashMap::new())),
                task_owner: RemoteTaskOwner::Owned(owned_tasks),
                outbound_admission: Some(outbound_admission),
                #[cfg(test)]
                dial_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                #[cfg(test)]
                slot_wait_attempts: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                #[cfg(test)]
                reconnect_effects: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                #[cfg(test)]
                stale_generation_retries: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                cache_idle_timeout: DEFAULT_CACHE_IDLE_TIMEOUT,
            },
            runner,
        )
    }

    /// Override how long an unwatched cross-relay cache entry is retained before
    /// its upstream subscription is released.
    ///
    /// A zero timeout disables idle eviction, holding subscriptions to peer
    /// relays for as long as the peer session lives.
    pub fn with_cache_idle_timeout(mut self, cache_idle_timeout: Duration) -> Self {
        self.cache_idle_timeout = cache_idle_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn cache_idle_timeout(&self) -> Duration {
        self.cache_idle_timeout
    }

    /// Subscribe to a track from a remote relay.
    ///
    /// `scope` is the resolved scope identity from `Coordinator::resolve_scope()`,
    /// passed through to the coordinator's `lookup()` to scope the search.
    ///
    /// Returns None if the namespace isn't found in any remote relay.
    pub async fn subscribe(
        &self,
        scope: Option<&str>,
        namespace: &TrackNamespace,
        track_name: impl Into<TrackName>,
    ) -> anyhow::Result<Option<(TrackReader, TrackInterestGuard)>> {
        let track_name = track_name.into();

        // Coordinator::lookup_track is the ergonomic routing entry point: it
        // tries exact PUBLISH track registrations first, then falls back to
        // PUBLISH_NAMESPACE namespace routing.
        let (origin, client) = match self
            .coordinator
            .lookup_track(scope, namespace, &track_name.to_string())
            .await
        {
            Ok(result) => result,
            Err(CoordinatorError::NamespaceNotFound) => return Ok(None),
            Err(err) => return Err(err.into()),
        };

        let url = origin.url();
        let cache_key = (url.clone(), origin.addr());

        let remote = match self
            .get_or_connect(cache_key.clone(), client.as_ref())
            .await
        {
            Ok(remote) => remote,
            Err(err) => {
                if err
                    .downcast_ref::<RelayOutboundAdmissionClosedError>()
                    .is_none()
                {
                    tracing::error!(
                        source = "remote",
                        stage = "connect",
                        "relay operation failed"
                    );
                }
                return Err(err);
            }
        };

        match remote.subscribe(namespace.clone(), track_name).await {
            Ok(reader) => Ok(reader),
            Err(err) => {
                tracing::warn!(
                    operation = "subscribe",
                    source = "remote",
                    stage = "serve",
                    "relay operation failed"
                );
                self.remove_if_same_remote(&cache_key, &remote).await;

                Err(err)
            }
        }
    }

    /// Forward a `SUBSCRIBE_NAMESPACE` to a specific relay peer.
    ///
    /// Connects to (or reuses a connection to) `relay` and opens a namespace
    /// subscription for `prefix`, returning the [`SubscribeNamespace`] handle.
    ///
    /// The target `relay` is supplied explicitly by the caller (from a
    /// coordinator lookup result). This is the namespace-level counterpart of
    /// [`Self::subscribe`], which instead resolves a single origin internally
    /// via [`Coordinator::lookup_track`].
    pub async fn subscribe_namespace(
        &self,
        relay: &RelayInfo,
        prefix: TrackNamespacePrefix,
        options: SubscribeOptions,
    ) -> anyhow::Result<SubscribeNamespace> {
        let cache_key = (relay.url.clone(), relay.addr);

        let remote = match self.get_or_connect(cache_key.clone(), None).await {
            Ok(remote) => remote,
            Err(err) => {
                if err
                    .downcast_ref::<RelayOutboundAdmissionClosedError>()
                    .is_none()
                {
                    tracing::error!(
                        source = "remote",
                        stage = "connect",
                        "relay operation failed"
                    );
                }
                return Err(err);
            }
        };

        // A namespace request owns a dedicated bidirectional stream. Its
        // rejection or reset must not evict the pooled session, which may still
        // carry exact-track subscriptions and other non-overlapping requests.
        remote.subscribe_namespace(prefix, options).await
    }

    /// Forward a `PUBLISH_NAMESPACE` to a specific relay peer.
    ///
    /// Connects to (or reuses a connection to) `relay` and advertises
    /// `tracks.namespace`, serving its tracks from `tracks`. The target `relay`
    /// is supplied explicitly by the caller (from a coordinator lookup result).
    /// Blocks until the namespace is unannounced or the session errors (see
    /// [`Remote::publish_namespace`]), so callers typically drive it from a
    /// dedicated task.
    pub async fn publish_namespace(
        &self,
        relay: &RelayInfo,
        tracks: TracksReader,
    ) -> anyhow::Result<()> {
        let cache_key = (relay.url.clone(), relay.addr);

        let remote = match self.get_or_connect(cache_key.clone(), None).await {
            Ok(remote) => remote,
            Err(err) => {
                if err
                    .downcast_ref::<RelayOutboundAdmissionClosedError>()
                    .is_none()
                {
                    tracing::error!(
                        source = "remote",
                        stage = "connect",
                        "relay operation failed"
                    );
                }
                return Err(err);
            }
        };

        match remote.publish_namespace(tracks).await {
            Ok(()) => Ok(()),
            Err(err) => {
                tracing::warn!(
                    operation = "publish_namespace",
                    source = "remote",
                    stage = "serve",
                    "relay operation failed"
                );
                self.remove_if_same_remote(&cache_key, &remote).await;
                Err(err)
            }
        }
    }

    /// Get an existing remote connection or create a new one.
    async fn get_or_connect(
        &self,
        cache_key: RemoteCacheKey,
        client: Option<&quic::Client>,
    ) -> anyhow::Result<Remote> {
        let client = match client {
            Some(client) => client,
            None => self.clients.first().ok_or_else(|| {
                anyhow::anyhow!("no QUIC clients configured for remote connections")
            })?,
        };

        loop {
            // The manager lock only protects the map. The per-key slot lock protects
            // that key's connection state, so unrelated remotes can connect in parallel.
            let (slot, reserved_permit, reserved_lease) = {
                let mut remotes = self
                    .remotes
                    .lock()
                    .map_err(|_| anyhow::anyhow!("remote cache lock poisoned"))?;
                match remotes.get(&cache_key) {
                    Some(slot) => (slot.clone(), None, None),
                    None => {
                        let slot = Arc::new(Mutex::new(None));
                        // This lock is uncontended because the slot is private
                        // and unpublished. Fail with a fixed internal error if
                        // that invariant is ever violated; never panic while
                        // holding the shared map lock.
                        let slot_guard = match slot.clone().try_lock_owned() {
                            Ok(slot_guard) => slot_guard,
                            Err(_) => return Err(RemoteCacheSlotInvariantError.into()),
                        };
                        let permit = match self.outbound_admission.as_ref() {
                            Some(admission) => match admission.try_admit() {
                                SessionAdmissionDecision::Admitted(permit) => Some(permit),
                                SessionAdmissionDecision::Capacity => {
                                    return Err(RelayOutboundCapacityError.into());
                                }
                                SessionAdmissionDecision::Closed => {
                                    return Err(RelayOutboundAdmissionClosedError.into());
                                }
                            },
                            None => None,
                        };
                        remotes.insert(cache_key.clone(), slot.clone());
                        let lease = RemoteSlotReservation::reserved(
                            slot_guard,
                            self.remotes.clone(),
                            cache_key.clone(),
                            slot.clone(),
                        );
                        (slot, permit, Some(lease))
                    }
                }
            };

            let mut lease = match reserved_lease {
                Some(lease) => lease,
                None => {
                    #[cfg(test)]
                    self.slot_wait_attempts.fetch_add(1, Ordering::AcqRel);
                    RemoteSlotReservation::existing(slot.clone().lock_owned().await)
                }
            };

            let is_current_slot = {
                let remotes = self
                    .remotes
                    .lock()
                    .map_err(|_| anyhow::anyhow!("remote cache lock poisoned"))?;
                matches!(remotes.get(&cache_key), Some(current) if Arc::ptr_eq(current, &slot))
            };

            if !is_current_slot {
                #[cfg(test)]
                self.stale_generation_retries.fetch_add(1, Ordering::AcqRel);
                continue;
            }

            if let Some(remote) = lease.cached() {
                if remote.is_connected() {
                    return Ok(remote.clone());
                }
            }

            // Existing empty/dead generations acquire their replacement root
            // before any log, shutdown, mutation, dial, or task effect. A
            // closed controller therefore leaves the generation untouched and
            // publishes no capacity or terminal accounting.
            let mut permit = match reserved_permit {
                Some(permit) => Some(permit),
                None => match self.outbound_admission.as_ref() {
                    Some(admission) => match admission.try_admit() {
                        SessionAdmissionDecision::Admitted(permit) => Some(permit),
                        SessionAdmissionDecision::Capacity => {
                            return Err(RelayOutboundCapacityError.into());
                        }
                        SessionAdmissionDecision::Closed => {
                            return Err(RelayOutboundAdmissionClosedError.into());
                        }
                    },
                    None => None,
                },
            };
            if let Some(permit) = permit.as_mut() {
                // The caller owns outbound setup until it transfers this guard
                // into the Remote task. Count setup as part of the same root;
                // cancellation or drop of this future therefore releases it.
                permit.mark_root_started();
            }

            // From here cancellation or setup failure must retire this exact
            // generation while the slot stays locked. This also covers an
            // existing empty/dead slot selected for replacement.
            lease.arm(self.remotes.clone(), cache_key.clone(), slot.clone());

            #[cfg(test)]
            self.reconnect_effects.fetch_add(1, Ordering::AcqRel);
            if let Some(remote) = lease.cached_mut().take() {
                tracing::info!(
                    source = "remote",
                    stage = "replace",
                    "updating relay connection"
                );
                remote.shutdown().await;
            }

            tracing::info!(
                source = "remote",
                stage = "connect",
                "opening relay connection"
            );
            #[cfg(test)]
            self.dial_attempts.fetch_add(1, Ordering::Relaxed);
            let remote = match Remote::connect(
                cache_key.0.clone(),
                cache_key.1,
                client,
                self.session_config,
                self.cache_idle_timeout,
                RemoteLifecycle {
                    cache: RemoteCacheHandle {
                        remotes: Arc::downgrade(&self.remotes),
                        key: cache_key.clone(),
                        slot: Arc::downgrade(&slot),
                    },
                    task_owner: self.task_owner.clone(),
                    permit,
                },
            )
            .await
            {
                Ok(remote) => remote,
                Err(err) => return Err(err),
            };

            *lease.cached_mut() = Some(remote.clone());
            lease.commit();
            return Ok(remote);
        }
    }

    async fn remove_if_same_remote(&self, cache_key: &RemoteCacheKey, remote: &Remote) {
        let slot = {
            let Ok(remotes) = self.remotes.lock() else {
                return;
            };
            remotes.get(cache_key).cloned()
        };

        if let Some(slot) = slot {
            let removed = {
                let mut cached = slot.lock().await;
                match cached.as_ref() {
                    Some(current) if current.is_same_connection(remote) => cached.take(),
                    _ => None,
                }
            };

            if let Some(remote) = removed {
                remote.shutdown().await;
                remove_empty_remote_slot(&self.remotes, cache_key, &slot).await;
            }
        }
    }

    /// Shutdown all remote connections.
    pub(crate) async fn shutdown(&self) {
        let remotes = {
            let Ok(mut remotes) = self.remotes.lock() else {
                self.task_owner.close();
                return;
            };
            remotes.drain().collect::<Vec<_>>()
        };

        for (_cache_key, slot) in remotes {
            tracing::info!(
                source = "remote",
                stage = "shutdown",
                "closing relay connection"
            );
            let mut remote = slot.lock().await;
            if let Some(remote) = remote.take() {
                remote.shutdown().await;
            }
        }
        self.task_owner.close();
    }

    #[cfg(test)]
    pub(crate) async fn c2_connect_for_test(
        &self,
        url: Url,
        address: SocketAddr,
    ) -> anyhow::Result<()> {
        self.get_or_connect((url, Some(address)), None).await?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn c2_insert_noncooperative_root_for_test(&self) -> bool {
        let Some(admission) = self.outbound_admission.as_ref() else {
            return false;
        };
        let mut permit = match admission.try_admit() {
            SessionAdmissionDecision::Admitted(permit) => permit,
            SessionAdmissionDecision::Capacity | SessionAdmissionDecision::Closed => return false,
        };
        permit.mark_root_started();
        self.task_owner
            .submit(
                async move {
                    let _permit = permit;
                    std::future::pending::<()>().await;
                }
                .boxed(),
            )
            .is_ok()
    }
}

async fn remove_empty_remote_slot(
    remotes: &Arc<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
    cache_key: &RemoteCacheKey,
    slot: &RemoteSlot,
) {
    let cached = slot.lock().await;
    if cached.is_some() {
        return;
    }

    let Ok(mut remotes) = remotes.lock() else {
        return;
    };
    if matches!(remotes.get(cache_key), Some(current) if Arc::ptr_eq(current, slot)) {
        remotes.remove(cache_key);
    }
}

/// Clear a cached cross-relay track once it has been unwatched for `timeout`.
///
/// Resolving means the caller should drop its subscription to the peer relay. The
/// slot is cleared *before* returning, while the lock is still held, so a
/// subscriber arriving afterwards misses the cache and re-subscribes instead of
/// attaching to a reader whose upstream subscription is being torn down.
///
/// The idle re-check happens under the slot lock, which is also where interest
/// guards are created, so a subscriber racing eviction is either counted here
/// (and we keep waiting) or misses the slot entirely.
///
/// Never resolves when `timeout` is zero, preserving the previous behaviour of
/// holding the subscription for as long as the peer session lives.
async fn evict_when_idle(slot: &TrackSlot, interest: &TrackInterest, timeout: Duration) {
    if timeout.is_zero() {
        // Idle eviction disabled.
        std::future::pending::<()>().await;
    }

    loop {
        interest.idle_for(timeout).await;

        let mut cached = slot.lock().await;

        // A different generation now owns the slot; it has its own idle timer, so
        // this subscription is no longer serving anything and must not clear it.
        let ours = matches!(
            cached.as_ref(),
            Some(current) if current.interest.same_generation(interest)
        );

        if !ours {
            return;
        }

        if interest.is_idle() {
            cached.take();
            return;
        }

        // Interest returned between the timer firing and taking the lock, so keep
        // serving and start waiting again.
        drop(cached);
    }
}

async fn remove_empty_track_slot(
    tracks: &Arc<Mutex<HashMap<TrackCacheKey, TrackSlot>>>,
    key: &TrackCacheKey,
    slot: &TrackSlot,
) {
    let cached = slot.lock().await;
    if cached.is_some() {
        return;
    }

    let mut tracks = tracks.lock().await;
    if matches!(tracks.get(key), Some(current) if Arc::ptr_eq(current, slot)) {
        tracks.remove(key);
    }
}

/// A connection to a single remote relay with its own QUIC client.
#[derive(Clone)]
struct Remote {
    context: SessionContext,
    /// Subscriber role: exact-track `SUBSCRIBE` and `SUBSCRIBE_NAMESPACE`.
    subscriber: moq_transport::session::Subscriber,
    /// Publisher role: outbound `PUBLISH_NAMESPACE` to advertise namespaces
    /// to this peer.
    publisher: Publisher,
    /// Track subscriptions keyed by full track name.
    tracks: Arc<Mutex<HashMap<TrackCacheKey, TrackSlot>>>,
    /// Flag indicating if the connection is still alive.
    connected: Arc<AtomicBool>,
    /// Cancellation token for the session task.
    cancel: CancellationToken,
    /// Owns every cleanup future spawned below this remote session in bounded
    /// mode. Legacy mode preserves the original detached behavior.
    task_owner: RemoteTaskOwner,
    /// Idle timeout applied to this peer's cached track readers.
    cache_idle_timeout: Duration,
}

/// Where a connection caches itself, so the session task can evict its own slot
/// from the pool once the connection closes.
struct RemoteCacheHandle {
    remotes: Weak<StdMutex<HashMap<RemoteCacheKey, RemoteSlot>>>,
    key: RemoteCacheKey,
    slot: Weak<Mutex<Option<Remote>>>,
}

struct RemoteLifecycle {
    cache: RemoteCacheHandle,
    task_owner: RemoteTaskOwner,
    permit: Option<SessionPermitGuard>,
}

impl Remote {
    /// Connect to a remote relay with a dedicated QUIC client.
    async fn connect(
        url: Url,
        addr: Option<SocketAddr>,
        client: &quic::Client,
        session_config: SessionConfig,
        cache_idle_timeout: Duration,
        lifecycle: RemoteLifecycle,
    ) -> anyhow::Result<Self> {
        let RemoteLifecycle {
            cache,
            task_owner,
            mut permit,
        } = lifecycle;
        let RemoteCacheHandle {
            remotes,
            key: cache_key,
            slot: cache_slot,
        } = cache;
        let (session, _quic_client_initial_cid, transport) =
            match AssertUnwindSafe(client.connect(&url, addr))
                .catch_unwind()
                .await
            {
                Ok(Ok(session)) => session,
                Ok(Err(err)) => {
                    if let Some(permit) = permit.take() {
                        permit.finish(SessionTerminal::SetupError);
                    }
                    metrics::counter!("moq_relay_upstream_errors_total", "stage" => "connect")
                        .increment(1);
                    return Err(err);
                }
                Err(_) => {
                    if let Some(permit) = permit.take() {
                        permit.finish(SessionTerminal::Panicked);
                    }
                    anyhow::bail!("outbound relay transport setup panicked");
                }
            };

        // Establish a full relay-to-relay MoQT session so this connection can
        // act in both roles: Subscriber (exact-track SUBSCRIBE and
        // SUBSCRIBE_NAMESPACE discovery) and Publisher (outbound
        // PUBLISH_NAMESPACE). This mirrors the `--announce` forward path in
        // relay.rs rather than the subscriber-only upstream pull it replaces.
        let moqt_setup = moq_transport::session::Session::connect_with_config(
            session,
            None,
            transport,
            session_config,
        );
        let (session, publisher, subscriber) =
            match AssertUnwindSafe(moqt_setup).catch_unwind().await {
                Ok(Ok(parts)) => parts,
                Ok(Err(err)) => {
                    if let Some(permit) = permit.take() {
                        permit.finish(SessionTerminal::SetupError);
                    }
                    metrics::counter!("moq_relay_upstream_errors_total", "stage" => "session")
                        .increment(1);
                    return Err(err.into());
                }
                Err(_) => {
                    if let Some(permit) = permit.take() {
                        permit.finish(SessionTerminal::Panicked);
                    }
                    anyhow::bail!("outbound relay MoQT setup panicked");
                }
            };

        let connected = Arc::new(AtomicBool::new(true));
        let cancel = CancellationToken::new();
        let upstream_guard = GaugeGuard::new("moq_relay_upstream_connections");
        let context = Self::context_for_endpoint(url.clone(), addr);

        let session_connected = connected.clone();
        let session_cancel = cancel.clone();

        let task = async move {
            let _upstream_guard = upstream_guard;
            let terminal = tokio::select! {
                result = AssertUnwindSafe(session.run()).catch_unwind() => {
                    match result {
                        Ok(Ok(())) => {
                            tracing::info!(source = "remote", stage = "closed", disposition = "completed", "relay session closed");
                            SessionTerminal::Completed
                        }
                        Ok(Err(_err)) => {
                            tracing::warn!(source = "remote", stage = "closed", disposition = "run_error", "relay session closed");
                            SessionTerminal::RunError
                        }
                        Err(_) => {
                            tracing::error!(source = "remote", stage = "closed", disposition = "panicked", "relay session closed");
                            SessionTerminal::Panicked
                        }
                    }
                }
                _ = session_cancel.cancelled() => {
                    tracing::info!(source = "remote", stage = "closed", disposition = "cancelled", "relay session closed");
                    SessionTerminal::Cancelled
                }
            };

            session_connected.store(false, Ordering::Release);

            if let Some(cache_slot) = cache_slot.upgrade() {
                let mut cleared = false;
                let mut cached = cache_slot.lock().await;
                if matches!(cached.as_ref(), Some(remote) if Arc::ptr_eq(&remote.connected, &session_connected))
                {
                    cached.take();
                    cleared = true;
                    tracing::info!(source = "remote", stage = "cache_remove", "relay connection removed");
                }
                drop(cached);

                if cleared {
                    if let Some(remotes) = remotes.upgrade() {
                        remove_empty_remote_slot(&remotes, &cache_key, &cache_slot).await;
                    }
                }
            }
            if let Some(permit) = permit {
                permit.finish(terminal);
            }
        }
        .boxed();
        if task_owner.submit(task).is_err() {
            connected.store(false, Ordering::Release);
            anyhow::bail!("outbound relay session owner is stopping");
        }

        Ok(Self {
            context,
            subscriber,
            publisher,
            tracks: Arc::new(Mutex::new(HashMap::new())),
            connected,
            cancel,
            task_owner,
            cache_idle_timeout,
        })
    }

    /// Check if the connection is still alive.
    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    fn is_same_connection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.connected, &other.connected)
    }

    /// Build the [`SessionContext`] for an outbound connection dialed by the
    /// [`RemoteManager`].
    ///
    /// Every connection originated here targets a relay-mesh peer resolved via
    /// the coordinator for relay-to-relay routing, so it is always tagged
    /// [`SessionContext::internal`]. Inbound classification (public vs internal)
    /// is handled separately in `relay.rs` via the connection tagger.
    ///
    /// This label is local to this relay and is **not** sent over the wire: the
    /// relay on the accepting end sees only the raw connection and classifies it
    /// independently with its own [`ConnectionTagger`]. To have the peer treat
    /// this link as internal, dial it on an address/SNI/path its tagger
    /// recognizes.
    ///
    /// [`ConnectionTagger`]: crate::ConnectionTagger
    fn context_for_endpoint(url: Url, addr: Option<SocketAddr>) -> SessionContext {
        let endpoint = match addr {
            Some(addr) => RelayInfo::with_addr(url, addr),
            None => RelayInfo::new(url),
        };

        SessionContext::internal(None, Some(endpoint))
    }

    /// Shutdown the remote connection.
    async fn shutdown(&self) {
        self.cancel.cancel();
        self.connected.store(false, Ordering::Release);
        self.tracks.lock().await.clear();
    }

    /// Subscribe to a track on this remote relay.
    async fn subscribe(
        &self,
        namespace: TrackNamespace,
        track_name: TrackName,
    ) -> anyhow::Result<Option<(TrackReader, TrackInterestGuard)>> {
        let key = (namespace.clone(), track_name.clone());

        loop {
            if !self.is_connected() {
                anyhow::bail!("remote connection is closed");
            }

            let slot = {
                let mut tracks = self.tracks.lock().await;
                tracks
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(None)))
                    .clone()
            };

            let mut cached = slot.lock().await;

            let is_current_slot = {
                let tracks = self.tracks.lock().await;
                matches!(tracks.get(&key), Some(current) if Arc::ptr_eq(current, &slot))
            };

            if !is_current_slot {
                continue;
            }

            if let Some(entry) = cached.as_ref() {
                if !entry.reader.is_closed() {
                    // Register interest while still holding the slot lock, which
                    // is the same lock idle eviction re-checks under.
                    return Ok(Some((entry.reader.clone(), entry.interest.guard())));
                }

                tracing::debug!(
                    operation = "subscribe",
                    source = "remote",
                    stage = "cache_remove",
                    "relay track cache updated"
                );
            }

            cached.take();

            let mut subscriber = self.subscriber.clone();
            let tracks = Arc::downgrade(&self.tracks);
            let cancel = self.cancel.clone();

            tracing::info!(
                operation = "subscribe",
                source = "remote",
                stage = "open",
                "opening relay operation"
            );

            let (writer, reader) = Track::new(namespace.clone(), track_name.clone()).produce();
            let subscribe_result = tokio::select! {
                result = subscriber.subscribe_open(writer) => result,
                _ = cancel.cancelled() => {
                    drop(cached);
                    remove_empty_track_slot(&self.tracks, &key, &slot).await;
                    anyhow::bail!("remote subscribe cancelled");
                }
            };

            let subscribe = match subscribe_result {
                Ok(subscribe) => subscribe,
                Err(err) => {
                    drop(cached);
                    remove_empty_track_slot(&self.tracks, &key, &slot).await;
                    return Err(err.into());
                }
            };

            if !self.is_connected() {
                drop(cached);
                remove_empty_track_slot(&self.tracks, &key, &slot).await;
                anyhow::bail!("remote connection is closed");
            }

            let interest = TrackInterest::new();

            // Take this caller's guard before the entry becomes visible, so the
            // cleanup task cannot see a brand new entry as idle.
            let guard = interest.guard();

            *cached = Some(CachedTrack {
                reader: reader.clone(),
                interest: interest.clone(),
            });
            drop(cached);

            let cleanup_key = key.clone();
            let cleanup_reader = reader.clone();
            let cleanup_slot = slot.clone();
            let idle_timeout = self.cache_idle_timeout;
            let cleanup = async move {
                tokio::select! {
                    result = subscribe.closed() => {
                        match result {
                            Ok(()) => {
                                tracing::debug!(operation = "subscribe", source = "remote", stage = "closed", disposition = "completed", "relay operation closed");
                            }
                            Err(_err) => {
                                tracing::warn!(operation = "subscribe", source = "remote", stage = "closed", disposition = "error", "relay operation closed");
                            }
                        }
                    }
                    _ = cancel.cancelled() => {
                        tracing::debug!(operation = "subscribe", source = "remote", stage = "closed", disposition = "cancelled", "relay operation closed");
                    }
                    // Nobody downstream is watching this cross-relay track any
                    // more, so stop pulling it from the peer relay. The slot is
                    // already cleared by the time this resolves, so a later
                    // subscriber re-subscribes rather than attaching to a reader
                    // that is about to go silent.
                    _ = evict_when_idle(&cleanup_slot, &interest, idle_timeout) => {
                        tracing::info!(operation = "subscribe", source = "remote", stage = "idle_release", "relay operation closed");
                        metrics::counter!("moq_relay_cache_idle_evictions_total", "source" => "remote").increment(1);
                    }
                }

                // Sends UNSUBSCRIBE to the peer relay if it is still open.
                drop(subscribe);

                if let Some(tracks) = tracks.upgrade() {
                    let mut cached = cleanup_slot.lock().await;
                    if matches!(cached.as_ref(), Some(current) if Arc::ptr_eq(&current.reader.info, &cleanup_reader.info))
                    {
                        cached.take();
                    }
                    drop(cached);

                    remove_empty_track_slot(&tracks, &cleanup_key, &cleanup_slot).await;
                }
            }
            .boxed();
            // Bounded relay mode retains this future in the same owned task
            // collection as its Remote root. Closing that owner drops it
            // synchronously at the shared shutdown deadline. Legacy retains
            // the pre-C2 detached behavior through RemoteTaskOwner.
            drop(self.task_owner.submit(cleanup));

            return Ok(Some((reader, guard)));
        }
    }

    /// Forward a `SUBSCRIBE_NAMESPACE` to this peer (Subscriber role).
    ///
    /// Opens a namespace subscription for `prefix` and returns the
    /// [`SubscribeNamespace`] handle; the caller drives it via
    /// [`SubscribeNamespace::next`] / [`SubscribeNamespace::closed`], the same
    /// way [`Self::subscribe`] returns a [`TrackReader`] for the caller to read.
    ///
    /// Unlike [`Self::subscribe`], namespace subscriptions are not cached or
    /// deduplicated here: per-session prefix aggregation (to avoid draft-16
    /// `PREFIX_OVERLAP` on reused sessions) is deferred to the multi-relay
    /// routing work.
    async fn subscribe_namespace(
        &self,
        prefix: TrackNamespacePrefix,
        options: SubscribeOptions,
    ) -> anyhow::Result<SubscribeNamespace> {
        if !self.is_connected() {
            anyhow::bail!("remote connection is closed");
        }

        tracing::info!(
            operation = "subscribe_namespace",
            source = "remote",
            stage = "forward",
            "forwarding relay operation"
        );

        let mut subscriber = self.subscriber.clone();
        let subscribe_namespace = tokio::select! {
            result = subscriber.subscribe_namespace(prefix, options, KeyValuePairs::default()) => result?,
            _ = self.cancel.cancelled() => {
                anyhow::bail!("remote subscribe_namespace cancelled");
            }
        };

        Ok(subscribe_namespace)
    }

    /// Forward a `PUBLISH_NAMESPACE` to this peer (Publisher role).
    ///
    /// Advertises `tracks.namespace` to the peer and serves its tracks from the
    /// provided [`TracksReader`]. Like [`moq_transport::session::Publisher::publish_namespace`]
    /// this blocks until the namespace is unannounced or the session errors, so
    /// callers typically drive it from a dedicated task (mirroring the
    /// `--announce` forward path in `consumer.rs`).
    async fn publish_namespace(&self, tracks: TracksReader) -> anyhow::Result<()> {
        if !self.is_connected() {
            anyhow::bail!("remote connection is closed");
        }

        tracing::info!(
            operation = "publish_namespace",
            source = "remote",
            stage = "forward",
            "forwarding relay operation"
        );

        let mut publisher = self.publisher.clone();
        tokio::select! {
            result = publisher.publish_namespace(tracks) => result?,
            _ = self.cancel.cancelled() => {
                anyhow::bail!("remote publish_namespace cancelled");
            }
        }

        Ok(())
    }
}

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote")
            .field("url", &"<redacted>")
            .field("interface", &self.context.interface)
            .field("connected", &self.is_connected())
            .finish()
    }
}
