// SPDX-FileCopyrightText: 2024-2026 Cloudflare Inc., Luke Curley, Mike English and contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    future::Future,
    net,
    panic::AssertUnwindSafe,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use anyhow::Context;

use futures::{stream::FuturesUnordered, FutureExt, StreamExt};
use moq_native_ietf::quic::{self, Endpoint, PeerEvidence, PeerEvidenceError};
use moq_transport::session::SessionConfig;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::remote::RemoteTaskRunner;
use crate::session_admission::{
    SessionAdmission, SessionAdmissionDecision, SessionPermitGuard, SessionTerminal,
};
use crate::upstream_namespaces::{UpstreamNamespaces, UpstreamNamespacesRunner};
use crate::{
    metrics::GaugeGuard, ConnectionMeta, ConnectionTagger, Consumer, Coordinator, Locals, Producer,
    RelayInboundSessionMonitor, RelayInfo, RelayOutboundCapacityError, RelayOutboundSessionMonitor,
    RelaySessionLimits, RelaySessionLimitsError, RelayShutdownReport, RemoteManager,
    RequestedConnectionPath, RequiredAuthorization, Session, SessionAuthorizer, SessionContext,
    DEFAULT_CACHE_IDLE_TIMEOUT,
};

#[cfg(test)]
use crate::RequiredEffectProbe;

enum RelayMode {
    Legacy,
    Required(Arc<dyn SessionAuthorizer>),
}

enum InboundServer {
    Legacy(quic::Server),
    Required(quic::PeerEvidenceServer),
}

impl InboundServer {
    fn local_addr(&self) -> anyhow::Result<net::SocketAddr> {
        match self {
            Self::Legacy(server) => server.local_addr(),
            Self::Required(server) => server.local_addr(),
        }
    }
}

enum InboundConnection {
    Legacy(web_transport::Session, quic::ConnInfo),
    Required(quic::AcceptedSession),
}

enum InboundAcceptError {
    EndpointClosed,
    PeerEvidence,
}

type ServerFuture = Pin<
    Box<dyn Future<Output = (Result<InboundConnection, InboundAcceptError>, InboundServer)> + Send>,
>;

async fn accept_once(
    mut server: InboundServer,
) -> (Result<InboundConnection, InboundAcceptError>, InboundServer) {
    let accepted = match &mut server {
        InboundServer::Legacy(server) => server
            .accept()
            .await
            .map(|(session, info)| InboundConnection::Legacy(session, info))
            .ok_or(InboundAcceptError::EndpointClosed),
        InboundServer::Required(server) => map_required_accept(server.accept().await),
    };

    (accepted, server)
}

fn map_required_accept(
    accepted: Option<Result<quic::AcceptedSession, PeerEvidenceError>>,
) -> Result<InboundConnection, InboundAcceptError> {
    match accepted {
        Some(Ok(accepted)) => Ok(InboundConnection::Required(accepted)),
        Some(Err(_error)) => Err(InboundAcceptError::PeerEvidence),
        None => Err(InboundAcceptError::EndpointClosed),
    }
}

type RelayTask = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

const SESSION_CAPACITY_CLOSE_CODE: u32 = 0x3;
const SESSION_CAPACITY_CLOSE_REASON: &str = "relay session capacity reached";
const SESSION_SHUTDOWN_CLOSE_CODE: u32 = 0x0;
const SESSION_SHUTDOWN_CLOSE_REASON: &str = "relay shutting down";

impl InboundConnection {
    fn close(&self, code: u32, reason: &str) {
        match self {
            Self::Legacy(session, _) => session.close(code, reason),
            Self::Required(accepted) => accepted.session().close(code, reason),
        }
    }
}

/// Configuration for the relay.
pub struct RelayConfig {
    /// Listen on this address
    pub bind: Option<net::SocketAddr>,

    /// Optional list of endpoints if provided, we won't use bind
    pub endpoints: Vec<Endpoint>,

    /// The TLS configuration.
    pub tls: moq_native_ietf::tls::Config,

    /// Directory to write qlog files (one per connection)
    pub qlog_dir: Option<PathBuf>,

    /// Directory to write mlog files (one per connection)
    pub mlog_dir: Option<PathBuf>,

    /// Forward all PUBLISH_NAMESPACE messages to the (optional) upstream URL.
    pub announce: Option<Url>,

    /// Our hostname which we advertise to other origins.
    /// We use QUIC, so the certificate must be valid for this address.
    pub node: Option<Url>,

    /// The coordinator for namespace/track registration and discovery.
    pub coordinator: Arc<dyn Coordinator>,

    /// MoQT session configuration used for inbound and relay-to-relay sessions.
    pub session: SessionConfig,

    /// Classifies inbound connections as public clients or internal relay
    /// peers via connection tags (the well-known `interface` tag). Consulted
    /// once per accepted connection with the peer's socket address and
    /// connection path.
    ///
    /// When `None`, every inbound connection is treated as a public client.
    /// Outbound connections the relay dials itself (`--announce`,
    /// [`RemoteManager`]) are always tagged internal and bypass this.
    pub connection_tagger: Option<Arc<dyn ConnectionTagger>>,
}

impl RelayConfig {
    /// Build a relay from this configuration.
    pub fn build(self) -> anyhow::Result<Relay> {
        Relay::new(self)
    }

    /// Build a fail-closed relay that requires verified peer evidence and an
    /// embedder-supplied authentication/authorization policy.
    pub fn build_required(self, authorizer: Arc<dyn SessionAuthorizer>) -> anyhow::Result<Relay> {
        Relay::new_required(self, authorizer)
    }

    /// Build a relay with a custom pull-through cache idle timeout.
    ///
    /// See [`Relay::new_with_cache_idle_timeout`]. This is a separate
    /// constructor rather than a `RelayConfig` field so that adding it does not
    /// break existing struct-literal construction of [`RelayConfig`].
    pub fn build_with_cache_idle_timeout(
        self,
        cache_idle_timeout: Duration,
    ) -> anyhow::Result<Relay> {
        Relay::new_with_cache_idle_timeout(self, cache_idle_timeout)
    }

    /// Build an explicitly bounded relay.
    ///
    /// Unlike [`Self::build`], this validates a relay-global inbound session
    /// limit and requires callers to drive shutdown through
    /// [`BoundedRelay::run_until`]. Existing endpoints all share the same C2
    /// controller. Outbound `announce` and [`RemoteManager`] sessions are not
    /// counted as inbound capacity.
    pub fn build_bounded(
        self,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        Relay::new_bounded(
            self,
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
        )
    }

    /// Build an explicitly bounded, fail-closed relay that requires verified
    /// peer evidence and embedder-supplied authentication/authorization.
    pub fn build_required_bounded(
        self,
        authorizer: Arc<dyn SessionAuthorizer>,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        Relay::new_required_bounded(
            self,
            authorizer,
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
        )
    }

    /// Build a required, bounded relay with an explicit pull-through cache
    /// idle timeout.
    ///
    /// This preserves all validation, admission, authorization, and shutdown
    /// semantics of [`Self::build_required_bounded`]. The timeout is forwarded
    /// unchanged to both local and remote pull-through caches. A zero timeout
    /// retains the existing upstream zero-means-disabled behavior.
    pub fn build_required_bounded_with_cache_idle_timeout(
        self,
        authorizer: Arc<dyn SessionAuthorizer>,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
        cache_idle_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        Relay::new_required_bounded_with_cache_idle_timeout(
            self,
            authorizer,
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
            cache_idle_timeout,
        )
    }
}

/// MoQ Relay server.
pub struct Relay {
    config: RelayConfig,
    mode: RelayMode,
    locals: Locals,
    remotes: RemoteManager,
    upstream_namespaces: UpstreamNamespaces,
    upstream_namespaces_runner: UpstreamNamespacesRunner,
    remote_tasks_runner: Option<RemoteTaskRunner>,
    #[cfg(test)]
    required_effect_probe: Option<Arc<RequiredEffectProbe>>,
}

/// Relay mode with one immediate, relay-global bound for inbound sessions.
pub struct BoundedRelay {
    relay: Relay,
    limits: RelaySessionLimits,
    inbound_admission: SessionAdmission,
    outbound_admission: SessionAdmission,
    #[cfg(test)]
    test_hooks: C2TestHooks,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum C2TestPanicStage {
    Setup = 1,
    Run = 2,
}

#[cfg(test)]
#[derive(Clone, Default)]
struct C2TestHooks {
    accept_gate: Option<Arc<C2TestAcceptGate>>,
    startup_gate: Option<Arc<C2TestStartupGate>>,
    panic_stage: Arc<std::sync::atomic::AtomicU8>,
    inbound_roots_inserted: Arc<std::sync::atomic::AtomicU64>,
    inbound_roots_active: Arc<std::sync::atomic::AtomicU64>,
    announce_roots_inserted: Arc<std::sync::atomic::AtomicU64>,
    announce_dial_attempts: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(test)]
struct C2TestAcceptGate {
    entered: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Notify,
}

#[cfg(test)]
struct C2TestStartupGate {
    entered: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Notify,
    root_owned: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

#[cfg(test)]
struct C2TestRootProbeGuard {
    active: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(test)]
impl Drop for C2TestRootProbeGuard {
    fn drop(&mut self) {
        self.active
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(test)]
impl C2TestAcceptGate {
    fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (entered, observed) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                entered: StdMutex::new(Some(entered)),
                release: Notify::new(),
            }),
            observed,
        )
    }

    async fn wait(&self) {
        if let Ok(mut entered) = self.entered.lock() {
            if let Some(entered) = entered.take() {
                let _ = entered.send(());
            }
        }
        self.release.notified().await;
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

#[cfg(test)]
impl C2TestStartupGate {
    fn new() -> (
        Arc<Self>,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (root_owned, root_owned_rx) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                entered: StdMutex::new(Some(entered)),
                release: Notify::new(),
                root_owned: StdMutex::new(Some(root_owned)),
            }),
            entered_rx,
            root_owned_rx,
        )
    }

    async fn wait_before_admission(&self) {
        if let Ok(mut entered) = self.entered.lock() {
            if let Some(entered) = entered.take() {
                let _ = entered.send(());
            }
        }
        self.release.notified().await;
    }

    fn release_admission(&self) {
        self.release.notify_one();
    }

    fn root_owned(&self) {
        if let Ok(mut root_owned) = self.root_owned.lock() {
            if let Some(root_owned) = root_owned.take() {
                let _ = root_owned.send(());
            }
        }
    }
}

#[cfg(test)]
impl C2TestHooks {
    fn at_accept_gate(gate: Arc<C2TestAcceptGate>) -> Self {
        Self {
            accept_gate: Some(gate),
            ..Self::default()
        }
    }

    fn panic_once(stage: C2TestPanicStage) -> Self {
        Self {
            panic_stage: Arc::new(std::sync::atomic::AtomicU8::new(stage as u8)),
            ..Self::default()
        }
    }

    fn at_startup_gate(gate: Arc<C2TestStartupGate>) -> Self {
        Self {
            startup_gate: Some(gate),
            ..Self::default()
        }
    }

    async fn accepted(&self) {
        if let Some(gate) = &self.accept_gate {
            gate.wait().await;
        }
    }

    async fn before_announce_admission(&self) {
        if let Some(gate) = &self.startup_gate {
            gate.wait_before_admission().await;
        }
    }

    fn announce_root_owned(&self) {
        self.announce_roots_inserted
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Some(gate) = &self.startup_gate {
            gate.root_owned();
        }
    }

    fn inbound_root_owned(&self) -> C2TestRootProbeGuard {
        self.inbound_roots_inserted
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.inbound_roots_active
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        C2TestRootProbeGuard {
            active: self.inbound_roots_active.clone(),
        }
    }

    fn maybe_panic(&self, stage: C2TestPanicStage) {
        if self
            .panic_stage
            .compare_exchange(
                stage as u8,
                0,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            panic!("injected C2 session-stage panic");
        }
    }
}

/// Failure while constructing an explicitly bounded relay.
#[derive(Debug, thiserror::Error)]
pub enum BoundedRelayBuildError {
    #[error(transparent)]
    Limits(#[from] RelaySessionLimitsError),
    #[error("relay configuration is invalid")]
    Relay(#[source] anyhow::Error),
}

impl Relay {
    /// Create a relay with the existing legacy acceptance and scope behavior.
    pub fn new(config: RelayConfig) -> anyhow::Result<Self> {
        Self::new_with_cache_idle_timeout(config, DEFAULT_CACHE_IDLE_TIMEOUT)
    }

    /// Create a relay whose inbound sessions require connection-bound verified
    /// evidence and explicit embedder authorization.
    pub fn new_required(
        config: RelayConfig,
        authorizer: Arc<dyn SessionAuthorizer>,
    ) -> anyhow::Result<Self> {
        Self::new_inner(
            config,
            DEFAULT_CACHE_IDLE_TIMEOUT,
            RelayMode::Required(authorizer),
            None,
        )
    }

    /// Create an explicitly bounded relay without changing legacy [`Self::new`].
    pub fn new_bounded(
        config: RelayConfig,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        let limits = RelaySessionLimits::new(
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
        )?;
        let inbound_admission = SessionAdmission::new(limits.max_inbound_sessions());
        let outbound_admission = SessionAdmission::new(limits.max_outbound_sessions());
        Self::new_bounded_with_mode(
            config,
            limits,
            inbound_admission,
            outbound_admission,
            RelayMode::Legacy,
            DEFAULT_CACHE_IDLE_TIMEOUT,
        )
    }

    /// Create an explicitly bounded relay whose inbound sessions also require
    /// connection-bound verified evidence and embedder authorization.
    pub fn new_required_bounded(
        config: RelayConfig,
        authorizer: Arc<dyn SessionAuthorizer>,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        Self::new_required_bounded_with_cache_idle_timeout(
            config,
            authorizer,
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
            DEFAULT_CACHE_IDLE_TIMEOUT,
        )
    }

    /// Create an explicitly bounded, fail-closed relay with a custom
    /// pull-through cache idle timeout.
    ///
    /// The timeout does not alter C1/C2 admission, authorization, or the
    /// coordinated shutdown budget. Existing required/bounded constructors
    /// continue to use [`DEFAULT_CACHE_IDLE_TIMEOUT`].
    pub fn new_required_bounded_with_cache_idle_timeout(
        config: RelayConfig,
        authorizer: Arc<dyn SessionAuthorizer>,
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
        cache_idle_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        Self::validate_required_bounded_endpoints(&config)
            .map_err(BoundedRelayBuildError::Relay)?;
        let limits = RelaySessionLimits::new(
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
        )?;
        let inbound_admission = SessionAdmission::new(limits.max_inbound_sessions());
        let outbound_admission = SessionAdmission::new(limits.max_outbound_sessions());
        Self::new_bounded_with_mode(
            config,
            limits,
            inbound_admission,
            outbound_admission,
            RelayMode::Required(authorizer),
            cache_idle_timeout,
        )
    }

    fn validate_required_bounded_endpoints(config: &RelayConfig) -> anyhow::Result<()> {
        anyhow::ensure!(
            config.bind.is_none(),
            "required bounded relay needs explicit C1-bounded endpoints"
        );
        anyhow::ensure!(
            !config.endpoints.is_empty(),
            "required bounded relay needs at least one C1-bounded endpoint"
        );

        let mut shared = None;
        for endpoint in &config.endpoints {
            let server = endpoint
                .server
                .as_ref()
                .context("required bounded relay endpoint is missing a TLS server")?;
            let admission = server
                .handshake_admission()
                .context("required bounded relay endpoint is not C1-bounded")?;
            if let Some(expected) = &shared {
                anyhow::ensure!(
                    admission.shares_capacity_with(expected),
                    "required bounded relay endpoints do not share one C1 controller"
                );
            } else {
                shared = Some(admission);
            }
        }
        Ok(())
    }

    fn new_bounded_with_mode(
        config: RelayConfig,
        limits: RelaySessionLimits,
        inbound_admission: SessionAdmission,
        outbound_admission: SessionAdmission,
        mode: RelayMode,
        cache_idle_timeout: Duration,
    ) -> Result<BoundedRelay, BoundedRelayBuildError> {
        let relay = Self::new_inner(
            config,
            cache_idle_timeout,
            mode,
            Some(outbound_admission.clone()),
        )
        .map_err(BoundedRelayBuildError::Relay)?;
        Ok(BoundedRelay {
            relay,
            limits,
            inbound_admission,
            outbound_admission,
            #[cfg(test)]
            test_hooks: C2TestHooks::default(),
        })
    }

    /// Create a relay that releases upstream subscriptions for cached tracks that
    /// have had no downstream subscribers for `cache_idle_timeout`.
    ///
    /// The relay caches tracks it does not publish itself so multiple downstream
    /// subscribers can share one upstream subscription. Without a timeout that
    /// subscription outlives the last subscriber and the relay keeps receiving a
    /// track nobody is watching. A zero timeout restores that behaviour.
    pub fn new_with_cache_idle_timeout(
        config: RelayConfig,
        cache_idle_timeout: Duration,
    ) -> anyhow::Result<Self> {
        Self::new_inner(config, cache_idle_timeout, RelayMode::Legacy, None)
    }

    fn new_inner(
        mut config: RelayConfig,
        cache_idle_timeout: Duration,
        mode: RelayMode,
        outbound_admission: Option<SessionAdmission>,
    ) -> anyhow::Result<Self> {
        if config.bind.is_some() && !config.endpoints.is_empty() {
            anyhow::bail!("cannot specify both bind and endpoints");
        }

        if let Some(bind) = config.bind.take() {
            let endpoint = quic::Endpoint::new(quic::Config::new(
                bind,
                config.qlog_dir.clone(),
                config.tls.clone(),
            )?)?;
            config.endpoints = vec![endpoint];
        }

        if config.endpoints.is_empty() {
            anyhow::bail!("no endpoints available to start the server");
        }

        // Validate mlog directory if provided
        if let Some(mlog_dir) = &config.mlog_dir {
            if !mlog_dir.exists() {
                anyhow::bail!("mlog directory does not exist");
            }
            if !mlog_dir.is_dir() {
                anyhow::bail!("mlog path is not a directory");
            }
            tracing::info!(stage = "configured", "mlog output enabled");
        }

        let locals = Locals::with_cache_idle_timeout(cache_idle_timeout);

        // FIXME(itzmanish): have a generic filter to find endpoints for forward, remote etc.
        let remote_clients = config
            .endpoints
            .iter()
            .map(|endpoint| endpoint.client.clone())
            .collect::<Vec<_>>();

        // Create remote manager - uses coordinator for namespace lookups
        let (remotes, remote_tasks_runner) = match outbound_admission {
            Some(admission) => {
                let (manager, runner) = RemoteManager::new_bounded_with_session_config(
                    config.coordinator.clone(),
                    remote_clients,
                    config.session,
                    admission,
                );
                (
                    manager.with_cache_idle_timeout(cache_idle_timeout),
                    Some(runner),
                )
            }
            None => (
                RemoteManager::new_with_session_config(
                    config.coordinator.clone(),
                    remote_clients,
                    config.session,
                )
                .with_cache_idle_timeout(cache_idle_timeout),
                None,
            ),
        };
        let (upstream_namespaces, upstream_namespaces_runner) =
            UpstreamNamespaces::new(locals.clone(), remotes.clone(), config.coordinator.clone());

        Ok(Self {
            config,
            mode,
            locals,
            remotes,
            upstream_namespaces,
            upstream_namespaces_runner,
            remote_tasks_runner,
            #[cfg(test)]
            required_effect_probe: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_required_effect_probe(mut self, probe: Arc<RequiredEffectProbe>) -> Self {
        self.required_effect_probe = Some(probe);
        self
    }

    /// Run the relay server.
    ///
    /// This legacy entry point remains intentionally unbounded by C2. Use
    /// [`Relay::new_bounded`] and [`BoundedRelay::run_until`] for immediate
    /// relay-global admission and coordinated shutdown.
    pub async fn run(self) -> anyhow::Result<()> {
        let Self {
            config,
            mode,
            locals,
            remotes,
            upstream_namespaces,
            upstream_namespaces_runner,
            remote_tasks_runner: _,
            #[cfg(test)]
            required_effect_probe,
        } = self;

        let required_authorizer = match mode {
            RelayMode::Legacy => None,
            RelayMode::Required(authorizer) => Some(authorizer),
        };

        let RelayConfig {
            endpoints: quic_endpoints,
            announce: announce_url,
            mlog_dir,
            coordinator,
            session: session_config,
            connection_tagger,
            ..
        } = config;

        let run_result = async {
            let mut tasks = FuturesUnordered::new();
            tasks.push(
                async move {
                    upstream_namespaces_runner.run().await;
                    Ok::<(), anyhow::Error>(())
                }
                .boxed(),
            );

            // Use the remote manager for routing to remote relays.
            let remote_manager = remotes.clone();

            // Start the forwarder, if any
            let forward_producer = if let Some(url) = &announce_url {
                tracing::info!(operation = "publish_namespace", source = "configured_upstream", stage = "forward", "forwarding relay operation");

                // Establish a QUIC connection to the forward URL
                let (session, _quic_client_initial_cid, transport) = quic_endpoints[0]
                    .client
                    .connect(url, None)
                    .await
                    .context("failed to establish forward connection")?;

                // Create the MoQ session over the connection
                let (session, publisher, subscriber) = moq_transport::session::Session::connect_with_config(
                    session,
                    None,
                    transport,
                    session_config,
                )
                .await
                .context("failed to establish forward session")?;

                // Use the connection path already validated and stored by Session::connect().
                // The forward session is scoped to whatever path the announce URL specifies.
                //
                // Note: the forward connection intentionally does not call
                // coordinator.resolve_scope(). The announce URL is operator-configured
                // (via --announce), not client-supplied, so it doesn't need the same
                // auth/permission checks that incoming client connections get. The
                // forward session always gets both Producer and Consumer (full
                // read-write) since it's acting as a relay peer, not a client.
                //
                // Limitation: all incoming scopes are forwarded to this single upstream scope.
                // Multi-scope forwarding (routing different incoming scopes to different
                // upstream paths) would require per-scope forward connections.
                let forward_scope = session.connection_path().map(|s| s.to_string());
                let forward_context = SessionContext::internal(
                    forward_scope,
                    Some(RelayInfo::new(url.clone())),
                );

                let forward_coordinator = coordinator.clone();
                let session = Session {
                    session,
                    producer: Some(Producer::new_with_upstream_namespaces(
                        publisher,
                        locals.clone(),
                        remote_manager.clone(),
                        upstream_namespaces.clone(),
                        forward_context.clone(),
                    )),
                    consumer: Some(Consumer::new(
                        subscriber,
                        locals.clone(),
                        forward_coordinator,
                        remote_manager.clone(),
                        None,
                        forward_context,
                    )),
                    // Forward connections are always full read-write relay peers,
                    // so no reject loops needed.
                    reject_publishes: None,
                    reject_subscribes: None,
                };

                let forward_producer = session.producer.clone();

                tasks.push(async move { session.run().await.context("forwarding failed") }.boxed());

                forward_producer
            } else {
                None
            };

            let servers: Vec<quic::Server> = quic_endpoints
                .into_iter()
                .map(|endpoint| endpoint.server.context("missing TLS certificate for server"))
                .collect::<anyhow::Result<_>>()?;

            // Required mode consumes every clean server into I1's
            // lifetime-stable evidence-aware acceptor before any accept future
            // is created. Legacy and required futures can never share a server.
            let servers: Vec<InboundServer> = if required_authorizer.is_some() {
                servers
                    .into_iter()
                    .map(|server| {
                        server
                            .with_peer_evidence()
                            .map(InboundServer::Required)
                            .context("failed to enable required peer evidence")
                    })
                    .collect::<anyhow::Result<_>>()?
            } else {
                servers.into_iter().map(InboundServer::Legacy).collect()
            };

            // This will hold the futures for all our listening servers.
            let mut accepts: FuturesUnordered<ServerFuture> = FuturesUnordered::new();
            for server in servers {
                server.local_addr()?;
                tracing::info!(stage = "listen", "relay endpoint ready");
                accepts.push(accept_once(server).boxed());
            }

            loop {
                tokio::select! {
                    // This branch polls all the `accept` futures concurrently.
                    Some((conn_result, server)) = accepts.next() => {
                        // An accept operation has completed.
                        // First, immediately queue up the next accept() call for this server.
                        accepts.push(accept_once(server).boxed());

                        let inbound = match conn_result {
                            Ok(inbound) => inbound,
                            Err(InboundAcceptError::PeerEvidence) => {
                                tracing::warn!("verified peer evidence extraction failed");
                                metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence").increment(1);
                                continue;
                            }
                            Err(InboundAcceptError::EndpointClosed) => {
                                anyhow::bail!("QUIC accept endpoint closed");
                            }
                        };

                        let info = match &inbound {
                            InboundConnection::Legacy(_, info) => info,
                            InboundConnection::Required(accepted) => accepted.info(),
                        };
                        let connection_id = info.id.clone();
                        let transport = info.transport;
                        let remote_addr = info.remote_address;
                        let local_ip = info.local_ip;
                        let server_name = info.server_name.clone();

                        metrics::counter!("moq_relay_connections_total").increment(1);

                        // Construct mlog path from connection ID if mlog directory is configured
                        let mlog_path = mlog_dir.as_ref()
                            .map(|dir| dir.join(format!("{}_server.mlog", connection_id)));

                        let locals = locals.clone();
                        let remotes = remote_manager.clone();
                        let forward = forward_producer.clone();
                        let coordinator = coordinator.clone();
                        let upstream_namespaces = upstream_namespaces.clone();
                        let connection_tagger = connection_tagger.clone();
                        let required_authorizer = required_authorizer.clone();
                        #[cfg(test)]
                        let required_effect_probe = required_effect_probe.clone();

                        // Spawn a new task to handle the connection
                        tasks.push(async move {
                            // Track active connections - decrements when task completes
                            let _conn_guard = GaugeGuard::new("moq_relay_active_connections");

                            // Required mode authenticates the borrowed I1 evidence before
                            // MoQT setup. The opaque context cannot retain evidence unless
                            // the embedder deliberately violates the authorizer contract.
                            let (conn, required_authorization) = match inbound {
                                InboundConnection::Legacy(conn, _info) => {
                                    if required_authorizer.is_some() {
                                        anyhow::bail!("required relay received a legacy connection");
                                    }
                                    (conn, None)
                                }
                                InboundConnection::Required(accepted) => {
                                    let authorizer = match required_authorizer {
                                        Some(authorizer) => authorizer,
                                        None => anyhow::bail!("legacy relay received a required connection"),
                                    };
                                    let (conn, _info, evidence) = accepted.into_parts();
                                    let authenticated = match &evidence {
                                        PeerEvidence::Rustls(peer) => {
                                            match authorizer.authenticate(peer).await {
                                                Ok(authenticated) => authenticated,
                                                Err(_error) => {
                                                    conn.close(0x3, "authentication failed");
                                                    tracing::warn!("required session authentication failed");
                                                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "authentication").increment(1);
                                                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                                    return Ok(());
                                                }
                                            }
                                        }
                                        PeerEvidence::Absent => {
                                            conn.close(0x3, "client certificate required");
                                            tracing::warn!("required session has no verified peer evidence");
                                            metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence_absent").increment(1);
                                            metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                            return Ok(());
                                        }
                                        _ => {
                                            conn.close(0x3, "unsupported peer evidence");
                                            tracing::warn!("required session has unsupported peer evidence");
                                            metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence_unsupported").increment(1);
                                            metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                            return Ok(());
                                        }
                                    };
                                    drop(evidence);
                                    let authorization =
                                        RequiredAuthorization::new(authorizer, authenticated);
                                    (conn, Some(authorization))
                                }
                            };

                            // Clone the raw connection so we can close it with a proper
                            // error code if scope resolution fails after the MoQ handshake.
                            let raw_conn = conn.clone();

                            // Required mode decodes only CLIENT_SETUP before authorizing its
                            // canonical path. The pending guard has not created mlog or any
                            // MoQT application state and has not sent SERVER_SETUP.
                            let (moq_session, publisher, subscriber, scope_info) =
                                match &required_authorization {
                                    Some(authorization) => {
                                        let pending = match moq_transport::session::Session::accept_pending_with_config(
                                            conn,
                                            transport,
                                            session_config,
                                        )
                                        .await
                                        {
                                            Ok(pending) => pending,
                                            Err(_err) => {
                                                tracing::warn!(stage = "session_accept", "required MoQ setup failed");
                                                metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                                                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                                return Ok(());
                                            }
                                        };
                                        let requested_path = match RequestedConnectionPath::from_session(
                                            pending.connection_path(),
                                        ) {
                                        Ok(path) => path,
                                        Err(_error) => {
                                            raw_conn.close(0x3, "connection path required");
                                            tracing::warn!("required session has no connection path");
                                            metrics::counter!("moq_relay_connection_errors_total", "stage" => "path_authorization").increment(1);
                                            metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                            return Ok(());
                                        }
                                        };
                                        let scope_info = match authorization.resolve_scope(&requested_path).await {
                                            Ok(scope_info) => scope_info,
                                            Err(_error) => {
                                            raw_conn.close(0x3, "connection path not authorized");
                                            tracing::warn!("required session path authorization failed");
                                            metrics::counter!("moq_relay_connection_errors_total", "stage" => "path_authorization").increment(1);
                                            metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                            return Ok(());
                                            }
                                        };
                                        // Required mode disables post-auth mlog until a
                                        // resource-redacted event format is reviewed.
                                        let (session, publisher, subscriber) = match pending.finish(None).await {
                                            Ok(session) => session,
                                            Err(_err) => {
                                                tracing::warn!(stage = "session_accept", "required MoQ setup failed");
                                                metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                                                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                                return Ok(());
                                            }
                                        };
                                        (session, publisher, subscriber, scope_info)
                                    }
                                    None => {
                                        let (session, publisher, subscriber) = match moq_transport::session::Session::accept_with_config(
                                            conn,
                                            mlog_path,
                                            transport,
                                            session_config,
                                        )
                                        .await
                                        {
                                            Ok(session) => session,
                                            Err(err) => {
                                                tracing::warn!(error = %err, "failed to accept MoQ session: {}", err);
                                                metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                                                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                                return Ok(());
                                            }
                                        };
                                        let scope_info = match coordinator.resolve_scope(session.connection_path()).await {
                                            Ok(scope_info) => scope_info,
                                            Err(err) => {
                                        tracing::warn!(
                                            connection_path = session.connection_path(),
                                            error = %err,
                                            "scope resolution failed, rejecting session"
                                        );
                                    // Close with PROTOCOL_VIOLATION (0x3) so the client
                                    // gets a meaningful error instead of an abrupt reset.
                                    // This is a QUIC APPLICATION_CLOSE, not a MoQT SESSION_CLOSE
                                    // control message. Sending a proper SESSION_CLOSE would require
                                    // running the MoQ session's send loop, which is not warranted
                                    // for a pre-session rejection. The QUIC close code and reason
                                    // string are visible to the client's transport layer.
                                    raw_conn.close(0x3, "scope resolution failed");
                                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "scope_resolve").increment(1);
                                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                    return Ok(());
                                            }
                                        };
                                        (session, publisher, subscriber, scope_info)
                                    }
                                };

                            let can_publish = scope_info.as_ref().is_none_or(|s| s.permissions.can_publish());
                            let can_subscribe = scope_info.as_ref().is_none_or(|s| s.permissions.can_subscribe());

                            let scope = scope_info.as_ref().map(|info| info.scope_id.clone());
                            let context = match &required_authorization {
                                Some(authorization) => authorization.session_context(scope),
                                None => {
                                    match connection_tagger.as_ref() {
                                        Some(tagger) => {
                                            let meta = ConnectionMeta::new(
                                                Some(remote_addr),
                                                server_name,
                                                moq_session.connection_path().map(str::to_string),
                                            )
                                            .with_local_ip(local_ip);
                                            let tags = tagger.tag(&meta);
                                            SessionContext::from_tags(scope, &tags, Some(remote_addr))
                                        }
                                        None => SessionContext::public(scope),
                                    }
                                }
                            };

                            if let Some(ref info) = scope_info {
                                if required_authorization.is_some() {
                                    tracing::debug!("required session scope authorized");
                                } else {
                                    tracing::debug!(
                                        connection_path = moq_session.connection_path(),
                                        scope_id = %info.scope_id,
                                        permissions = ?info.permissions,
                                        "scope resolved"
                                    );
                                }
                            }

                            // Gate Producer/Consumer creation on permissions.
                            // Note the intentional inversion:
                            // - Producer serves SUBSCRIBEs → gated on can_subscribe
                            // - Consumer handles PUBLISH_NAMESPACEs → gated on can_publish
                            //
                            // When a half is disabled, we pass its transport counterpart
                            // to the Session's reject fields so unauthorized messages get
                            // an explicit error response instead of being silently ignored.
                            let (producer, reject_subscribes) = if can_subscribe {
                                let producer = publisher.map(|publisher| {
                                    match &required_authorization {
                                        Some(authorization) => {
                                            #[cfg(test)]
                                            if let Some(probe) = &required_effect_probe {
                                                probe.producer_creations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            }
                                            let producer = Producer::new_required_with_upstream_namespaces(
                                                publisher,
                                                locals.clone(),
                                                remotes.clone(),
                                                upstream_namespaces.clone(),
                                                context.clone(),
                                                authorization.clone(),
                                            );
                                            #[cfg(test)]
                                            let producer = match &required_effect_probe {
                                                Some(probe) => producer.with_required_effect_probe(probe.clone()),
                                                None => producer,
                                            };
                                            producer
                                        },
                                        None => Producer::new_with_upstream_namespaces(
                                            publisher,
                                            locals.clone(),
                                            remotes.clone(),
                                            upstream_namespaces.clone(),
                                            context.clone(),
                                        ),
                                    }
                                });
                                (producer, None)
                            } else {
                                (None, publisher)
                            };

                            let (consumer, reject_publishes) = if can_publish {
                                let consumer = subscriber.map(|subscriber| {
                                    match &required_authorization {
                                        Some(authorization) => {
                                            #[cfg(test)]
                                            if let Some(probe) = &required_effect_probe {
                                                probe.consumer_creations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            }
                                            let consumer = Consumer::new_required(
                                                subscriber,
                                                locals,
                                                coordinator,
                                                remotes.clone(),
                                                forward,
                                                context,
                                                authorization.clone(),
                                            );
                                            #[cfg(test)]
                                            let consumer = match &required_effect_probe {
                                                Some(probe) => consumer.with_required_effect_probe(probe.clone()),
                                                None => consumer,
                                            };
                                            consumer
                                        },
                                        None => Consumer::new(
                                            subscriber,
                                            locals,
                                            coordinator,
                                            remotes.clone(),
                                            forward,
                                            context,
                                        ),
                                    }
                                });
                                (consumer, None)
                            } else {
                                (None, subscriber)
                            };

                            let session = Session {
                                session: moq_session,
                                producer,
                                consumer,
                                reject_publishes,
                                reject_subscribes,
                            };

                            let required_session = required_authorization.is_some();
                            match session.run().await {
                                Ok(()) => {
                                    // Session ended cleanly (uncommon - usually ends via close)
                                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                }
                                Err(err) if err.is_graceful_close() => {
                                    // Graceful close - peer sent APPLICATION_CLOSE with code 0
                                    tracing::debug!("MoQ session closed gracefully");
                                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                }
                                Err(err) => {
                                    // Actual error - protocol violation, timeout, etc.
                                    if required_session {
                                        tracing::warn!(stage = "session_run", "required MoQ session failed");
                                    } else {
                                        tracing::warn!(error = %err, "MoQ session error: {}", err);
                                    }
                                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_run").increment(1);
                                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                                }
                            }

                            Ok(())
                        }.boxed());
                    },
                    res = tasks.next(), if !tasks.is_empty() => res.unwrap()?,
                }
            }
        }
        .await;

        remotes.shutdown().await;
        run_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_peer_identity_type_never_yields_an_inbound_session() {
        let accepted = map_required_accept(Some(Err(PeerEvidenceError::UnexpectedIdentityType)));

        assert!(matches!(accepted, Err(InboundAcceptError::PeerEvidence)));
    }
}

#[derive(Clone)]
struct InboundServices {
    locals: Locals,
    remotes: RemoteManager,
    forward: Option<BoundedForwardState>,
    coordinator: Arc<dyn Coordinator>,
    upstream_namespaces: UpstreamNamespaces,
    connection_tagger: Option<Arc<dyn ConnectionTagger>>,
    required_authorizer: Option<Arc<dyn SessionAuthorizer>>,
    #[cfg(test)]
    required_effect_probe: Option<Arc<RequiredEffectProbe>>,
}

#[derive(Clone)]
struct BoundedForwardState {
    inner: Arc<BoundedForwardStateInner>,
}

struct BoundedForwardStateInner {
    value: StdMutex<BoundedForwardStatus>,
    changed: Notify,
}

struct BoundedAnnounce {
    url: Url,
    client: quic::Client,
    session_config: SessionConfig,
    locals: Locals,
    remotes: RemoteManager,
    upstream_namespaces: UpstreamNamespaces,
    coordinator: Arc<dyn Coordinator>,
    state: BoundedForwardState,
    cancel: CancellationToken,
    #[cfg(test)]
    dial_attempts: Arc<std::sync::atomic::AtomicU64>,
}

enum BoundedForwardStatus {
    Pending,
    Ready(Box<Producer>),
    Closed,
}

impl BoundedForwardState {
    fn new() -> Self {
        Self {
            inner: Arc::new(BoundedForwardStateInner {
                value: StdMutex::new(BoundedForwardStatus::Pending),
                changed: Notify::new(),
            }),
        }
    }

    fn set_ready(&self, producer: Producer) {
        if let Ok(mut value) = self.inner.value.lock() {
            *value = BoundedForwardStatus::Ready(Box::new(producer));
        }
        self.inner.changed.notify_waiters();
    }

    fn close(&self) {
        if let Ok(mut value) = self.inner.value.lock() {
            *value = BoundedForwardStatus::Closed;
        }
        self.inner.changed.notify_waiters();
    }

    async fn producer(&self) -> Option<Producer> {
        loop {
            let notified = self.inner.changed.notified();
            let state = match self.inner.value.lock() {
                Ok(value) => match &*value {
                    BoundedForwardStatus::Pending => BoundedForwardStatus::Pending,
                    BoundedForwardStatus::Ready(producer) => {
                        BoundedForwardStatus::Ready(Box::new((**producer).clone()))
                    }
                    BoundedForwardStatus::Closed => BoundedForwardStatus::Closed,
                },
                Err(_) => BoundedForwardStatus::Closed,
            };
            match state {
                BoundedForwardStatus::Pending => notified.await,
                BoundedForwardStatus::Ready(producer) => return Some(*producer),
                BoundedForwardStatus::Closed => return None,
            }
        }
    }
}

fn finish_unstarted_bounded_shutdown(
    inbound_admission: &SessionAdmission,
    outbound_admission: &SessionAdmission,
) -> RelayShutdownReport {
    // No owner or accept future exists at this boundary. Closing both
    // semaphores is therefore the complete stop linearization, with no root to
    // drain and no reason to consume the configured shutdown budget.
    inbound_admission.begin_shutdown();
    outbound_admission.begin_shutdown();
    inbound_admission.finish_shutdown();
    outbound_admission.finish_shutdown();
    RelayShutdownReport {
        schema_version: 1,
        deadline_elapsed: false,
        sessions_forced: 0,
        inbound: inbound_admission.inbound_monitor().snapshot(),
        outbound: outbound_admission.outbound_monitor().snapshot(),
    }
}

impl Relay {
    async fn run_bounded(
        self,
        limits: RelaySessionLimits,
        inbound_admission: SessionAdmission,
        outbound_admission: SessionAdmission,
        shutdown: CancellationToken,
        #[cfg(test)] test_hooks: C2TestHooks,
    ) -> anyhow::Result<RelayShutdownReport> {
        // A cancellation observable on the first poll wins before this relay
        // constructs an accept, control, announce, dial, or task root.
        if shutdown.is_cancelled() {
            return Ok(finish_unstarted_bounded_shutdown(
                &inbound_admission,
                &outbound_admission,
            ));
        }

        let Self {
            config,
            mode,
            locals,
            remotes,
            upstream_namespaces,
            upstream_namespaces_runner,
            remote_tasks_runner,
            #[cfg(test)]
            required_effect_probe,
        } = self;

        let required_authorizer = match mode {
            RelayMode::Legacy => None,
            RelayMode::Required(authorizer) => Some(authorizer),
        };

        let RelayConfig {
            endpoints: quic_endpoints,
            announce: announce_url,
            mlog_dir,
            coordinator,
            session: session_config,
            connection_tagger,
            ..
        } = config;

        let remote_manager = remotes.clone();
        let forward_state = announce_url.as_ref().map(|_| BoundedForwardState::new());
        let announce_root = if let (Some(url), Some(state)) = (announce_url, forward_state.clone())
        {
            let admission = async {
                #[cfg(test)]
                test_hooks.before_announce_admission().await;
                outbound_admission.try_admit()
            };
            let decision = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    state.close();
                    return Ok(finish_unstarted_bounded_shutdown(
                        &inbound_admission,
                        &outbound_admission,
                    ));
                }
                decision = admission => decision,
            };
            let mut permit = match decision {
                SessionAdmissionDecision::Admitted(permit) => permit,
                SessionAdmissionDecision::Capacity => {
                    state.close();
                    return Err(RelayOutboundCapacityError.into());
                }
                SessionAdmissionDecision::Closed => {
                    state.close();
                    anyhow::bail!("outbound relay admission is closed");
                }
            };
            permit.mark_root_started();
            #[cfg(test)]
            test_hooks.announce_root_owned();
            Some((url, state, permit))
        } else {
            None
        };

        let session_cancel = CancellationToken::new();
        let control_cancel = CancellationToken::new();
        let mut controls: FuturesUnordered<RelayTask> = FuturesUnordered::new();
        let runner_cancel = control_cancel.clone();
        controls.push(
            async move {
                tokio::select! {
                    _ = runner_cancel.cancelled() => Ok(()),
                    _ = upstream_namespaces_runner.run() => Ok(()),
                }
            }
            .boxed(),
        );
        if let Some(remote_tasks_runner) = remote_tasks_runner {
            controls.push(
                async move {
                    remote_tasks_runner.run().await;
                    Ok(())
                }
                .boxed(),
            );
        }

        if let Some((url, state, permit)) = announce_root {
            tracing::info!(
                operation = "publish_namespace",
                source = "configured_upstream",
                stage = "forward",
                "forwarding relay operation"
            );
            let announce_cancel = control_cancel.clone();
            let announce_client = quic_endpoints[0].client.clone();
            let announce_locals = locals.clone();
            let announce_remotes = remote_manager.clone();
            let announce_upstream_namespaces = upstream_namespaces.clone();
            let announce_coordinator = coordinator.clone();
            controls.push(
                run_bounded_announce(
                    BoundedAnnounce {
                        url,
                        client: announce_client,
                        session_config,
                        locals: announce_locals,
                        remotes: announce_remotes,
                        upstream_namespaces: announce_upstream_namespaces,
                        coordinator: announce_coordinator,
                        state,
                        cancel: announce_cancel,
                        #[cfg(test)]
                        dial_attempts: test_hooks.announce_dial_attempts.clone(),
                    },
                    permit,
                )
                .boxed(),
            );
        }

        let servers: Vec<quic::Server> = quic_endpoints
            .into_iter()
            .map(|endpoint| {
                endpoint
                    .server
                    .context("missing TLS certificate for server")
            })
            .collect::<anyhow::Result<_>>()?;
        let servers: Vec<InboundServer> = if required_authorizer.is_some() {
            servers
                .into_iter()
                .map(|server| {
                    server
                        .with_peer_evidence()
                        .map(InboundServer::Required)
                        .context("failed to enable required peer evidence")
                })
                .collect::<anyhow::Result<_>>()?
        } else {
            servers.into_iter().map(InboundServer::Legacy).collect()
        };
        let mut accepts: FuturesUnordered<ServerFuture> = FuturesUnordered::new();
        for server in servers {
            server.local_addr()?;
            tracing::info!(stage = "listen", "relay endpoint ready");
            accepts.push(accept_once(server).boxed());
        }

        let services = InboundServices {
            locals,
            remotes: remote_manager,
            forward: forward_state,
            coordinator,
            upstream_namespaces,
            connection_tagger,
            required_authorizer,
            #[cfg(test)]
            required_effect_probe,
        };
        let mut sessions: FuturesUnordered<RelayTask> = FuturesUnordered::new();
        let mut run_error = None;

        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                Some((conn_result, server)) = accepts.next() => {
                    let inbound = match conn_result {
                        Ok(accepted) => accepted,
                        Err(InboundAcceptError::PeerEvidence) => {
                            tracing::warn!("verified peer evidence extraction failed");
                            metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence").increment(1);
                            if inbound_admission.is_running() && !shutdown.is_cancelled() {
                                accepts.push(accept_once(server).boxed());
                                continue;
                            }
                            inbound_admission.begin_shutdown();
                            break;
                        }
                        Err(InboundAcceptError::EndpointClosed) => {
                            run_error = Some(anyhow::anyhow!("QUIC accept endpoint closed"));
                            break;
                        }
                    };

                    #[cfg(test)]
                    test_hooks.accepted().await;

                    // The shutdown branch is biased, but cancellation can be
                    // signalled by another runtime worker after this accept
                    // branch is selected. Once observed here, close the
                    // transport without admission and never requeue the
                    // endpoint.
                    if shutdown.is_cancelled() || !inbound_admission.is_running() {
                        inbound_admission.begin_shutdown();
                        inbound.close(SESSION_SHUTDOWN_CLOSE_CODE, SESSION_SHUTDOWN_CLOSE_REASON);
                        break;
                    }

                    let mut permit = match inbound_admission.try_admit() {
                        SessionAdmissionDecision::Admitted(permit) => permit,
                        SessionAdmissionDecision::Capacity => {
                            inbound.close(SESSION_CAPACITY_CLOSE_CODE, SESSION_CAPACITY_CLOSE_REASON);

                            // Capacity disposition is complete before the endpoint
                            // can accept again. Requeue only while bounded mode is
                            // still observably running.
                            if inbound_admission.is_running() && !shutdown.is_cancelled() {
                                accepts.push(accept_once(server).boxed());
                            } else {
                                inbound_admission.begin_shutdown();
                                break;
                            }
                            continue;
                        }
                        SessionAdmissionDecision::Closed => {
                            inbound.close(SESSION_SHUTDOWN_CLOSE_CODE, SESSION_SHUTDOWN_CLOSE_REASON);
                            break;
                        }
                    };

                    // This permit linearized before admission closed and remains
                    // an owned root. A concurrently observed shutdown will stop
                    // requeueing below and cancel this root during bounded drain.
                    permit.mark_root_started();

                    metrics::counter!("moq_relay_connections_total").increment(1);
                    let task_services = services.clone();
                    let task_cancel = session_cancel.clone();
                    let task_mlog_dir = mlog_dir.clone();
                    #[cfg(test)]
                    let root_probe = test_hooks.inbound_root_owned();
                    sessions.push(
                        run_bounded_inbound_session(BoundedInboundSession {
                            inbound,
                            mlog_dir: task_mlog_dir,
                            session_config,
                            services: task_services,
                            cancel: task_cancel,
                            permit,
                            #[cfg(test)]
                            test_hooks: test_hooks.clone(),
                            #[cfg(test)]
                            root_probe,
                        })
                        .boxed(),
                    );

                    // Admission and session-root ownership are established
                    // before the next accept for this endpoint is requeued.
                    if inbound_admission.is_running() && !shutdown.is_cancelled() {
                        accepts.push(accept_once(server).boxed());
                    } else {
                        inbound_admission.begin_shutdown();
                        break;
                    }
                },
                result = sessions.next(), if !sessions.is_empty() => {
                    if let Some(Err(error)) = result {
                        run_error = Some(error);
                        break;
                    }
                },
                result = controls.next(), if !controls.is_empty() => {
                    if let Some(Err(error)) = result {
                        run_error = Some(error);
                        break;
                    }
                },
            }
        }

        let Some(deadline) = tokio::time::Instant::now().checked_add(limits.shutdown_timeout())
        else {
            inbound_admission.begin_forced_shutdown();
            outbound_admission.begin_forced_shutdown();
            drop(accepts);
            drop(sessions);
            drop(controls);
            drop(services);
            drop(remotes);
            anyhow::bail!("validated shutdown timeout no longer fits the monotonic clock");
        };

        // No new inbound work can enter once the accept futures (and therefore
        // their Servers) are dropped. Existing session futures own every permit.
        inbound_admission.begin_shutdown();
        outbound_admission.begin_shutdown();
        drop(accepts);
        session_cancel.cancel();
        control_cancel.cancel();

        let shutdown_remotes = remotes.clone();
        controls.push(
            async move {
                shutdown_remotes.shutdown().await;
                Ok(())
            }
            .boxed(),
        );
        let shutdown_coordinator = services.coordinator.clone();
        controls.push(
            async move {
                shutdown_coordinator
                    .shutdown()
                    .await
                    .context("coordinator shutdown failed")
            }
            .boxed(),
        );

        let drain = async {
            let mut first_error = None;
            while !sessions.is_empty() || !controls.is_empty() {
                tokio::select! {
                    result = sessions.next(), if !sessions.is_empty() => {
                        if let Some(Err(error)) = result {
                            if first_error.is_none() {
                                first_error = Some(error);
                            }
                        }
                    },
                    result = controls.next(), if !controls.is_empty() => {
                        if let Some(Err(error)) = result {
                            if first_error.is_none() {
                                first_error = Some(error);
                            }
                        }
                    },
                }
            }
            first_error
        };
        let drained = tokio::time::timeout_at(deadline, drain).await;
        let deadline_elapsed = drained.is_err();
        let shutdown_error = drained.ok().flatten();
        let forced_inbound_before = inbound_admission
            .inbound_monitor()
            .snapshot()
            .forced_shutdown_total;
        let forced_outbound_before = outbound_admission
            .outbound_monitor()
            .snapshot()
            .forced_shutdown_total;
        if deadline_elapsed {
            inbound_admission.begin_forced_shutdown();
            outbound_admission.begin_forced_shutdown();
        }
        drop(sessions);
        drop(controls);
        drop(services);
        drop(remotes);

        inbound_admission.finish_shutdown();
        outbound_admission.finish_shutdown();
        let inbound = inbound_admission.inbound_monitor().snapshot();
        let outbound = outbound_admission.outbound_monitor().snapshot();
        anyhow::ensure!(
            inbound.active_inbound_sessions == 0
                && inbound.inflight_inbound_futures == 0
                && inbound.available_inbound_sessions == inbound.limit,
            "bounded relay returned before releasing all inbound session capacity"
        );
        anyhow::ensure!(
            outbound.active_outbound_sessions == 0
                && outbound.inflight_outbound_futures == 0
                && outbound.available_outbound_sessions == outbound.limit,
            "bounded relay returned before releasing all outbound session capacity"
        );
        let report = RelayShutdownReport {
            schema_version: 1,
            deadline_elapsed,
            sessions_forced: inbound
                .forced_shutdown_total
                .saturating_sub(forced_inbound_before)
                .saturating_add(
                    outbound
                        .forced_shutdown_total
                        .saturating_sub(forced_outbound_before),
                ),
            inbound,
            outbound,
        };

        if let Some(error) = run_error.or(shutdown_error) {
            return Err(error);
        }
        Ok(report)
    }
}

async fn run_bounded_announce(
    announce: BoundedAnnounce,
    permit: SessionPermitGuard,
) -> anyhow::Result<()> {
    let BoundedAnnounce {
        url,
        client,
        session_config,
        locals,
        remotes,
        upstream_namespaces,
        coordinator,
        state,
        cancel,
        #[cfg(test)]
        dial_attempts,
    } = announce;
    let mut permit = Some(permit);
    let setup = async {
        #[cfg(test)]
        dial_attempts.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let (session, _quic_client_initial_cid, transport) = client
            .connect(&url, None)
            .await
            .context("failed to establish forward connection")?;
        let (session, publisher, subscriber) =
            moq_transport::session::Session::connect_with_config(
                session,
                None,
                transport,
                session_config,
            )
            .await
            .context("failed to establish forward session")?;
        Ok::<_, anyhow::Error>((session, publisher, subscriber))
    };

    let (session, publisher, subscriber) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            state.close();
            if let Some(permit) = permit.take() {
                permit.finish(SessionTerminal::Cancelled);
            }
            return Ok(());
        }
        result = AssertUnwindSafe(setup).catch_unwind() => match result {
            Ok(Ok(parts)) => parts,
            Ok(Err(error)) => {
                state.close();
                if let Some(permit) = permit.take() {
                    permit.finish(SessionTerminal::SetupError);
                }
                return Err(error);
            }
            Err(_) => {
                state.close();
                if let Some(permit) = permit.take() {
                    permit.finish(SessionTerminal::Panicked);
                }
                anyhow::bail!("forward setup panicked");
            }
        },
    };

    let forward_scope = session.connection_path().map(str::to_string);
    let forward_context =
        SessionContext::internal(forward_scope, Some(RelayInfo::new(url.clone())));
    let producer = Producer::new_with_upstream_namespaces(
        publisher,
        locals.clone(),
        remotes.clone(),
        upstream_namespaces,
        forward_context.clone(),
    );
    let relay_session = Session {
        session,
        producer: Some(producer.clone()),
        consumer: Some(Consumer::new(
            subscriber,
            locals,
            coordinator,
            remotes,
            None,
            forward_context,
        )),
        reject_publishes: None,
        reject_subscribes: None,
    };
    state.set_ready(producer);

    let (terminal, result) = tokio::select! {
        result = AssertUnwindSafe(relay_session.run()).catch_unwind() => match result {
            Ok(Ok(())) => (SessionTerminal::Completed, Ok(())),
            Ok(Err(error)) => (
                SessionTerminal::RunError,
                Err(anyhow::Error::new(error).context("forwarding failed")),
            ),
            Err(_) => (
                SessionTerminal::Panicked,
                Err(anyhow::anyhow!("forward session panicked")),
            ),
        },
        _ = cancel.cancelled() => (SessionTerminal::Cancelled, Ok(())),
    };
    state.close();
    if let Some(permit) = permit.take() {
        permit.finish(terminal);
    }
    result
}

struct BoundedInboundSession {
    inbound: InboundConnection,
    mlog_dir: Option<PathBuf>,
    session_config: SessionConfig,
    services: InboundServices,
    cancel: CancellationToken,
    permit: SessionPermitGuard,
    #[cfg(test)]
    test_hooks: C2TestHooks,
    #[cfg(test)]
    root_probe: C2TestRootProbeGuard,
}

async fn run_bounded_inbound_session(inbound: BoundedInboundSession) -> anyhow::Result<()> {
    let BoundedInboundSession {
        inbound,
        mlog_dir,
        session_config,
        services,
        cancel,
        permit,
        #[cfg(test)]
        test_hooks,
        #[cfg(test)]
            root_probe: _root_probe,
    } = inbound;
    let close_session = match &inbound {
        InboundConnection::Legacy(session, _) => session.clone(),
        InboundConnection::Required(accepted) => accepted.session().clone(),
    };
    let (terminal, result) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            close_session.close(SESSION_SHUTDOWN_CLOSE_CODE, SESSION_SHUTDOWN_CLOSE_REASON);
            (SessionTerminal::Cancelled, Ok(()))
        }
        result = AssertUnwindSafe(run_bounded_inbound_session_inner(
            inbound,
            mlog_dir,
            session_config,
            services,
            #[cfg(test)]
            test_hooks,
        )).catch_unwind() => match result {
            Ok(terminal) => (terminal, Ok(())),
            Err(_) => (
                SessionTerminal::Panicked,
                Err(anyhow::anyhow!("inbound session panicked")),
            ),
        }
    };
    permit.finish(terminal);
    result
}

async fn run_bounded_inbound_session_inner(
    inbound: InboundConnection,
    mlog_dir: Option<PathBuf>,
    session_config: SessionConfig,
    services: InboundServices,
    #[cfg(test)] test_hooks: C2TestHooks,
) -> SessionTerminal {
    let _conn_guard = GaugeGuard::new("moq_relay_active_connections");

    #[cfg(test)]
    test_hooks.maybe_panic(C2TestPanicStage::Setup);

    // C2 owns the session permit before this function is polled. Required mode
    // then consumes only the I1 evidence from this same established connection;
    // capacity never grants identity or authorization.
    let (conn, info, required_authorization) = match inbound {
        InboundConnection::Legacy(conn, info) => {
            if services.required_authorizer.is_some() {
                conn.close(0x3, "required peer evidence unavailable");
                tracing::warn!("required relay received a legacy connection");
                metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence")
                    .increment(1);
                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                return SessionTerminal::SetupError;
            }
            (conn, info, None)
        }
        InboundConnection::Required(accepted) => {
            let Some(authorizer) = services.required_authorizer.clone() else {
                accepted
                    .session()
                    .close(0x3, "required authorization unavailable");
                tracing::warn!("legacy relay received a required connection");
                metrics::counter!("moq_relay_connection_errors_total", "stage" => "authentication")
                    .increment(1);
                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                return SessionTerminal::SetupError;
            };
            let (conn, info, evidence) = accepted.into_parts();
            let authenticated = match &evidence {
                PeerEvidence::Rustls(peer) => match authorizer.authenticate(peer).await {
                    Ok(authenticated) => authenticated,
                    Err(_error) => {
                        conn.close(0x3, "authentication failed");
                        tracing::warn!("required session authentication failed");
                        metrics::counter!("moq_relay_connection_errors_total", "stage" => "authentication").increment(1);
                        metrics::counter!("moq_relay_connections_closed_total").increment(1);
                        return SessionTerminal::SetupError;
                    }
                },
                PeerEvidence::Absent => {
                    conn.close(0x3, "client certificate required");
                    tracing::warn!("required session has no verified peer evidence");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence_absent").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
                _ => {
                    conn.close(0x3, "unsupported peer evidence");
                    tracing::warn!("required session has unsupported peer evidence");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "peer_evidence_unsupported").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            drop(evidence);
            let authorization = RequiredAuthorization::new(authorizer, authenticated);
            (conn, info, Some(authorization))
        }
    };

    let raw_conn = conn.clone();
    let quic::ConnInfo {
        id: connection_id,
        transport,
        remote_address: remote_addr,
        local_ip,
        server_name,
    } = info;
    let mlog_path = mlog_dir.map(|dir| dir.join(format!("{connection_id}_server.mlog")));

    let (session, publisher, subscriber, scope_info) = match &required_authorization {
        Some(authorization) => {
            let pending = match moq_transport::session::Session::accept_pending_with_config(
                conn,
                transport,
                session_config,
            )
            .await
            {
                Ok(pending) => pending,
                Err(_err) => {
                    tracing::warn!(stage = "session_accept", "required MoQ setup failed");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            let requested_path = match RequestedConnectionPath::from_session(
                pending.connection_path(),
            ) {
                Ok(path) => path,
                Err(_error) => {
                    raw_conn.close(0x3, "connection path required");
                    tracing::warn!("required session has no connection path");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "path_authorization").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            let scope_info = match authorization.resolve_scope(&requested_path).await {
                Ok(scope_info) => scope_info,
                Err(_error) => {
                    raw_conn.close(0x3, "connection path not authorized");
                    tracing::warn!("required session path authorization failed");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "path_authorization").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            tracing::debug!(
                stage = "scope_authorization",
                disposition = "authorized",
                "required session scope authorized"
            );
            // Required mode disables post-auth mlog until a resource-redacted
            // event format is reviewed.
            let (session, publisher, subscriber) = match pending.finish(None).await {
                Ok(session) => session,
                Err(_err) => {
                    tracing::warn!(stage = "session_accept", "required MoQ setup failed");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            (session, publisher, subscriber, scope_info)
        }
        None => {
            let (session, publisher, subscriber) =
                match moq_transport::session::Session::accept_with_config(
                    conn,
                    mlog_path,
                    transport,
                    session_config,
                )
                .await
                {
                    Ok(session) => session,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to accept MoQ session");
                        metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_accept").increment(1);
                        metrics::counter!("moq_relay_connections_closed_total").increment(1);
                        return SessionTerminal::SetupError;
                    }
                };
            let scope_info = match services
                .coordinator
                .resolve_scope(session.connection_path())
                .await
            {
                Ok(info) => info,
                Err(err) => {
                    tracing::warn!(error = %err, "scope resolution failed, rejecting session");
                    raw_conn.close(0x3, "scope resolution failed");
                    metrics::counter!("moq_relay_connection_errors_total", "stage" => "scope_resolve").increment(1);
                    metrics::counter!("moq_relay_connections_closed_total").increment(1);
                    return SessionTerminal::SetupError;
                }
            };
            (session, publisher, subscriber, scope_info)
        }
    };

    // Bounded announce setup runs concurrently with endpoint acceptance so an
    // uncooperative upstream cannot starve the accept loop. An admitted inbound
    // root waits here, before coordinator or relay state, so bounded mode still
    // preserves the legacy invariant that forwarding is ready before a session
    // can publish. Shutdown drops this wait with the root future.
    let forward = match services.forward.as_ref() {
        Some(state) => match state.producer().await {
            Some(producer) => Some(producer),
            None => {
                raw_conn.close(0x3, "forward session unavailable");
                metrics::counter!(
                    "moq_relay_connection_errors_total",
                    "stage" => "forward_setup"
                )
                .increment(1);
                metrics::counter!("moq_relay_connections_closed_total").increment(1);
                return SessionTerminal::SetupError;
            }
        },
        None => None,
    };

    let can_publish = scope_info
        .as_ref()
        .is_none_or(|scope| scope.permissions.can_publish());
    let can_subscribe = scope_info
        .as_ref()
        .is_none_or(|scope| scope.permissions.can_subscribe());
    let scope = scope_info.as_ref().map(|info| info.scope_id.clone());
    let context = match &required_authorization {
        Some(authorization) => authorization.session_context(scope),
        None => match services.connection_tagger.as_ref() {
            Some(tagger) => {
                let meta = ConnectionMeta::new(
                    Some(remote_addr),
                    server_name,
                    session.connection_path().map(str::to_string),
                )
                .with_local_ip(local_ip);
                let tags = tagger.tag(&meta);
                SessionContext::from_tags(scope, &tags, Some(remote_addr))
            }
            None => SessionContext::public(scope),
        },
    };

    let (producer, reject_subscribes) = if can_subscribe {
        let producer = publisher.map(|publisher| match &required_authorization {
            Some(authorization) => {
                #[cfg(test)]
                if let Some(probe) = &services.required_effect_probe {
                    probe
                        .producer_creations
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let producer = Producer::new_required_with_upstream_namespaces(
                    publisher,
                    services.locals.clone(),
                    services.remotes.clone(),
                    services.upstream_namespaces.clone(),
                    context.clone(),
                    authorization.clone(),
                );
                #[cfg(test)]
                let producer = match &services.required_effect_probe {
                    Some(probe) => producer.with_required_effect_probe(probe.clone()),
                    None => producer,
                };
                producer
            }
            None => Producer::new_with_upstream_namespaces(
                publisher,
                services.locals.clone(),
                services.remotes.clone(),
                services.upstream_namespaces.clone(),
                context.clone(),
            ),
        });
        (producer, None)
    } else {
        (None, publisher)
    };
    let (consumer, reject_publishes) = if can_publish {
        let consumer = subscriber.map(|subscriber| match &required_authorization {
            Some(authorization) => {
                #[cfg(test)]
                if let Some(probe) = &services.required_effect_probe {
                    probe
                        .consumer_creations
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let consumer = Consumer::new_required(
                    subscriber,
                    services.locals,
                    services.coordinator,
                    services.remotes,
                    forward,
                    context,
                    authorization.clone(),
                );
                #[cfg(test)]
                let consumer = match &services.required_effect_probe {
                    Some(probe) => consumer.with_required_effect_probe(probe.clone()),
                    None => consumer,
                };
                consumer
            }
            None => Consumer::new(
                subscriber,
                services.locals,
                services.coordinator,
                services.remotes,
                forward,
                context,
            ),
        });
        (consumer, None)
    } else {
        (None, subscriber)
    };
    let session = Session {
        session,
        producer,
        consumer,
        reject_publishes,
        reject_subscribes,
    };

    #[cfg(test)]
    test_hooks.maybe_panic(C2TestPanicStage::Run);

    let required_session = required_authorization.is_some();
    match session.run().await {
        Ok(()) => {
            metrics::counter!("moq_relay_connections_closed_total").increment(1);
            SessionTerminal::Completed
        }
        Err(err) if err.is_graceful_close() => {
            tracing::debug!("MoQ session closed gracefully");
            metrics::counter!("moq_relay_connections_closed_total").increment(1);
            SessionTerminal::Completed
        }
        Err(err) => {
            if required_session {
                tracing::warn!(stage = "session_run", "required MoQ session failed");
            } else {
                tracing::warn!(error = %err, "MoQ session error");
            }
            metrics::counter!("moq_relay_connection_errors_total", "stage" => "session_run")
                .increment(1);
            metrics::counter!("moq_relay_connections_closed_total").increment(1);
            SessionTerminal::RunError
        }
    }
}

impl BoundedRelay {
    #[cfg(test)]
    pub(crate) fn with_required_effect_probe(mut self, probe: Arc<RequiredEffectProbe>) -> Self {
        self.relay = self.relay.with_required_effect_probe(probe);
        self
    }

    #[cfg(test)]
    pub(crate) fn cache_idle_timeouts(&self) -> (Duration, Duration) {
        (
            self.relay.locals.cache_idle_timeout(),
            self.relay.remotes.cache_idle_timeout(),
        )
    }

    /// Read-only inbound monitor retained while [`Self::run_until`] owns the relay.
    pub fn inbound_session_monitor(&self) -> RelayInboundSessionMonitor {
        self.inbound_admission.inbound_monitor()
    }

    /// Read-only outbound monitor for `announce` and pooled remote sessions.
    pub fn outbound_session_monitor(&self) -> RelayOutboundSessionMonitor {
        self.outbound_admission.outbound_monitor()
    }

    /// Validated limits applied by this bounded relay.
    pub fn limits(&self) -> RelaySessionLimits {
        self.limits
    }

    /// Run until cancellation, then drain all declared relay-owned roots against one deadline.
    ///
    /// Inbound and outbound sessions have separate explicit limits. Outbound
    /// covers the optional singleton `announce` session and every distinct-key
    /// [`RemoteManager`] session. Child requests within one admitted session are
    /// outside these root-session limits.
    pub async fn run_until(
        self,
        shutdown: CancellationToken,
    ) -> anyhow::Result<RelayShutdownReport> {
        let Self {
            relay,
            limits,
            inbound_admission,
            outbound_admission,
            #[cfg(test)]
            test_hooks,
        } = self;
        relay
            .run_bounded(
                limits,
                inbound_admission,
                outbound_admission,
                shutdown,
                #[cfg(test)]
                test_hooks,
            )
            .await
    }
}

#[cfg(test)]
#[path = "relay_c2_tests.rs"]
mod c2_tests;
