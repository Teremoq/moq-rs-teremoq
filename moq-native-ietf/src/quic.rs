// SPDX-FileCopyrightText: 2024-2026 Cloudflare Inc., Luke Curley, Mike English and contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    collections::HashSet,
    fmt,
    fs::File,
    io::BufWriter,
    net::{self, IpAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time,
};

use anyhow::Context;
use clap::Parser;
use socket2::{Domain, Protocol, Socket, Type};
use url::Url;

use moq_transport::session::Transport;

use crate::tls;

use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use futures::FutureExt;

/// Represents the address family of the local QUIC socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
    /// IPv6 with dual-stack support (IPV6_V6ONLY=false)
    Ipv6DualStack,
}

pub enum Host {
    Ip(IpAddr),
    Name(String),
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressFamily::Ipv4 => write!(f, "IPv4"),
            AddressFamily::Ipv6 => write!(f, "IPv6"),
            AddressFamily::Ipv6DualStack => write!(f, "IPv6 (dual stack)"),
        }
    }
}

/// Bind a UDP socket, attempting dual-stack if the address is IPv6.
///
/// For IPv6 addresses, attempts to set `IPV6_V6ONLY = false` to enable
/// dual-stack operation (accepting both IPv4 and IPv6 traffic). This is
/// the default on Linux but must be explicitly requested on macOS/Windows.
///
/// Returns `(socket, is_dual_stack)` where `is_dual_stack` indicates
/// whether the socket can handle both IPv4 and IPv6 destinations.
fn bind_smart(addr: net::SocketAddr) -> anyhow::Result<(net::UdpSocket, bool)> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("failed to create UDP socket")?;

    let mut is_dual_stack = false;

    if addr.is_ipv6() {
        match socket.set_only_v6(false) {
            Ok(()) => {
                is_dual_stack = true;
                tracing::debug!(addr = %addr, "IPv6 dual-stack enabled (IPV6_V6ONLY=false)");
            }
            Err(e) => {
                tracing::warn!(
                    addr = %addr,
                    error = %e,
                    "Could not enable dual-stack on IPv6 socket; \
                     IPv4-only destinations may be unreachable"
                );
            }
        }
    }

    socket
        .bind(&addr.into())
        .with_context(|| format!("failed to bind UDP socket to {}", addr))?;

    let local_addr = match socket.local_addr() {
        Ok(a) => a
            .as_socket()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "<non-IP address>".to_string()),
        Err(e) => {
            tracing::warn!(error = %e, "failed to get local address after successful bind");
            "<unknown>".to_string()
        }
    };

    tracing::info!(
        bind = %addr,
        local = %local_addr,
        dual_stack = is_dual_stack,
        "UDP socket bound"
    );

    Ok((socket.into(), is_dual_stack))
}

/// Build a TransportConfig with our standard settings
///
/// This is used both for the base endpoint config and when creating
/// per-connection configs with qlog enabled.
fn build_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(time::Duration::from_secs(10).try_into().unwrap()));
    transport.keep_alive_interval(Some(time::Duration::from_secs(4))); // TODO make this smarter
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.mtu_discovery_config(None); // Disable MTU discovery
    transport
}

#[derive(Parser, Clone)]
pub struct Args {
    /// Listen for UDP packets on the given address.
    ///
    /// Defaults to [::]:0 (IPv6 with dual-stack). If the default IPv6 bind
    /// fails, automatically falls back to 0.0.0.0 (IPv4-only) with a warning.
    /// Explicitly provided IPv6 addresses will not fall back.
    #[arg(long, default_value = Args::DEFAULT_BIND)]
    pub bind: net::SocketAddr,

    /// Directory to write qlog files (one per connection)
    #[arg(long)]
    pub qlog_dir: Option<PathBuf>,

    #[command(flatten)]
    pub tls: tls::Args,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            bind: Self::DEFAULT_BIND.parse().unwrap(),
            qlog_dir: None,
            tls: Default::default(),
        }
    }
}

impl Args {
    /// The default bind address used when `--bind` is not explicitly provided.
    const DEFAULT_BIND: &str = "[::]:0";

    pub fn load(&self) -> anyhow::Result<Config> {
        let tls = self.tls.load()?;

        match Config::new(self.bind, self.qlog_dir.clone(), tls.clone()) {
            Ok(config) => Ok(config),
            Err(e) if self.bind.to_string() == Self::DEFAULT_BIND => {
                // IPv6 default bind failed -- try falling back to IPv4.
                // Only do this for the default; if the user explicitly
                // requested an IPv6 address, respect that and propagate
                // the error.
                let fallback = net::SocketAddr::new(
                    net::IpAddr::V4(net::Ipv4Addr::UNSPECIFIED),
                    self.bind.port(),
                );
                tracing::warn!(
                    requested = %self.bind,
                    fallback = %fallback,
                    error = %e,
                    "IPv6 bind failed, falling back to IPv4"
                );
                Config::new(fallback, self.qlog_dir.clone(), tls).with_context(|| {
                    format!("IPv4 fallback also failed (original IPv6 error: {})", e)
                })
            }
            Err(e) => Err(e),
        }
    }
}

/// A hook to wrap the endpoint's [`quinn::AsyncUdpSocket`] before it is handed
/// to quinn.
///
/// This lets callers interpose custom socket behavior — for example,
/// byte-counting for metrics — without this crate depending on the caller's
/// instrumentation. The closure receives the runtime-wrapped socket and
/// returns the socket quinn should actually use (typically the input wrapped
/// in a decorator).
///
/// Construct one via [`Config::with_socket_wrapper`], which accepts any
/// matching closure; this boxed alias is the stored form. `Box` (rather than
/// `Arc`) is sufficient because `Config` is not `Clone` and the wrapper is
/// invoked exactly once, during [`Endpoint::new`].
pub type SocketWrapperFn = Box<
    dyn Fn(Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket>
        + Send
        + Sync
        + 'static,
>;

pub struct Config {
    pub bind: Option<net::SocketAddr>,
    pub socket: net::UdpSocket,
    pub is_dual_stack: bool,
    pub qlog_dir: Option<PathBuf>,
    pub tls: tls::Config,
    pub tags: HashSet<String>,
    /// Optional hook to wrap the [`quinn::AsyncUdpSocket`] before endpoint
    /// creation. Defaults to `None` (no wrapping). See [`SocketWrapperFn`].
    pub socket_wrapper: Option<SocketWrapperFn>,
}

impl Config {
    pub fn new(
        bind: net::SocketAddr,
        qlog_dir: Option<PathBuf>,
        tls: tls::Config,
    ) -> anyhow::Result<Self> {
        let (socket, is_dual_stack) = bind_smart(bind)?;
        Ok(Self {
            bind: Some(bind),
            socket,
            is_dual_stack,
            qlog_dir,
            tls,
            tags: HashSet::new(),
            socket_wrapper: None,
        })
    }

    pub fn with_socket(
        socket: net::UdpSocket,
        qlog_dir: Option<PathBuf>,
        tls: tls::Config,
    ) -> Self {
        // Probe the socket to detect dual-stack capability rather than assuming.
        let is_dual_stack = socket.local_addr().is_ok_and(|addr| {
            addr.is_ipv6() && {
                let sock_ref = socket2::SockRef::from(&socket);
                sock_ref.only_v6().map(|v6only| !v6only).unwrap_or(false)
            }
        });

        Self {
            bind: None,
            socket,
            is_dual_stack,
            qlog_dir,
            tls,
            tags: HashSet::new(),
            socket_wrapper: None,
        }
    }

    pub fn with_tag(mut self, tag: String) -> Self {
        self.tags.insert(tag);
        self
    }

    /// Attach a closure that wraps the endpoint's [`quinn::AsyncUdpSocket`]
    /// before it is handed to quinn. See [`SocketWrapperFn`].
    pub fn with_socket_wrapper<F>(mut self, wrapper: F) -> Self
    where
        F: Fn(Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket>
            + Send
            + Sync
            + 'static,
    {
        self.socket_wrapper = Some(Box::new(wrapper));
        self
    }
}

pub struct Endpoint {
    pub client: Client,
    pub server: Option<Server>,
    /// Tags associated with this endpoint
    /// These are used to filter endpoints for different purposes, for eg-
    /// "server" tag is used to filter endpoints for relay server
    /// "forward" tag is used to filter endpoints for forwarder
    /// This is upto the user to define and use
    pub tags: HashSet<String>,
}

impl Endpoint {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        // Validate qlog directory if provided

        if let Some(qlog_dir) = &config.qlog_dir {
            if !qlog_dir.exists() {
                anyhow::bail!("qlog directory does not exist: {}", qlog_dir.display());
            }
            if !qlog_dir.is_dir() {
                anyhow::bail!("qlog path is not a directory: {}", qlog_dir.display());
            }
            tracing::info!("qlog output enabled: {}", qlog_dir.display());
        }

        // Build transport config with our standard settings
        let transport = Arc::new(build_transport_config());

        let mut server_config = None;

        if let Some(mut config) = config.tls.server {
            config.alpn_protocols = vec![
                web_transport_quinn::ALPN.as_bytes().to_vec(),
                moq_transport::setup::ALPN.to_vec(),
            ];
            config.key_log = Arc::new(rustls::KeyLogFile::new());

            let config: quinn::crypto::rustls::QuicServerConfig = config.try_into()?;
            let mut config = quinn::ServerConfig::with_crypto(Arc::new(config));
            config.transport_config(transport.clone());

            server_config = Some(config);
        }

        // There's a bit more boilerplate to make a generic endpoint.
        let runtime = quinn::default_runtime().context("no async runtime")?;
        let endpoint_config = quinn::EndpointConfig::default();
        let socket = config.socket;

        // Create the generic QUIC endpoint. When a socket wrapper is configured,
        // wrap the std socket into quinn's AsyncUdpSocket and let the caller
        // interpose (e.g. for byte-counting metrics) before quinn takes it.
        let quic = match config.socket_wrapper {
            Some(wrap) => {
                let async_socket = runtime
                    .wrap_udp_socket(socket)
                    .context("failed to wrap UDP socket")?;
                let wrapped = wrap(async_socket);
                quinn::Endpoint::new_with_abstract_socket(
                    endpoint_config,
                    server_config.clone(),
                    wrapped,
                    runtime,
                )
                .context("failed to create QUIC endpoint")?
            }
            None => quinn::Endpoint::new(endpoint_config, server_config.clone(), socket, runtime)
                .context("failed to create QUIC endpoint")?,
        };

        let server = server_config.map(|base_server_config| Server {
            quic: quic.clone(),
            accept: Default::default(),
            accept_started: false,
            qlog_dir: config.qlog_dir.map(Arc::new),
            base_server_config: Arc::new(base_server_config),
        });

        let client = Client {
            quic,
            config: config.tls.client,
            transport,
            is_dual_stack: config.is_dual_stack,
        };

        Ok(Self {
            client,
            server,
            tags: config.tags,
        })
    }
}

/// Metadata about a connection accepted by [`Server::accept`].
///
/// Returned alongside the [`web_transport::Session`] so the embedder can
/// correlate logs (via [`ConnInfo::id`]) and classify the connection interface
/// — public client vs internal relay peer — from the peer address and TLS SNI.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    /// Original destination connection ID (hex), used for qlog/mlog correlation.
    pub id: String,

    /// Negotiated application transport (WebTransport or raw QUIC).
    pub transport: Transport,

    /// Peer socket address.
    pub remote_address: net::SocketAddr,

    /// Local IP the peer connected to: the destination IP the peer's packets
    /// targeted (the port is always our fixed listening port, so it is omitted).
    ///
    /// On a wildcard bind (`0.0.0.0` / `[::]`) this identifies which local
    /// address/interface (e.g. an anycast VIP) actually received the
    /// connection — something neither [`remote_address`](Self::remote_address)
    /// nor the wildcard [`Server::local_addr`] can tell you. `None` when the
    /// platform does not expose the destination address (see
    /// `quinn::Connection::local_ip`).
    pub local_ip: Option<IpAddr>,

    /// TLS SNI server name sent by the peer, if any.
    pub server_name: Option<String>,
}

/// Client-certificate evidence verified by the TLS backend for one established
/// QUIC connection.
///
/// This type deliberately does not interpret certificate contents. Embedders
/// can inspect the owned rustls chain through [`Self::certificates`] and apply
/// their own identity policy outside this crate. Derive the authenticated
/// principal while borrowing this value; do not retain DER in authorization
/// context, logs, or metrics.
pub struct VerifiedPeerEvidence {
    certificates: Arc<[rustls::pki_types::CertificateDer<'static>]>,
}

impl VerifiedPeerEvidence {
    /// Return the connection-bound certificate chain verified by rustls.
    pub fn certificates(&self) -> &[rustls::pki_types::CertificateDer<'static>] {
        &self.certificates
    }
}

impl fmt::Debug for VerifiedPeerEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedPeerEvidence(<redacted>)")
    }
}

/// Result of inspecting the established QUIC connection for verified client
/// evidence.
#[non_exhaustive]
pub enum PeerEvidence {
    /// The TLS peer did not present a client certificate.
    Absent,
    /// rustls supplied an owned, verified certificate chain.
    Rustls(VerifiedPeerEvidence),
}

impl PeerEvidence {
    fn from_peer_identity(
        identity: Option<Box<dyn std::any::Any>>,
    ) -> Result<Self, PeerEvidenceError> {
        let Some(identity) = identity else {
            return Ok(Self::Absent);
        };

        let certificates = identity
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .map_err(|_| PeerEvidenceError::UnexpectedIdentityType)?;

        if certificates.is_empty() {
            return Err(PeerEvidenceError::EmptyCertificateChain);
        }

        Ok(Self::Rustls(VerifiedPeerEvidence {
            certificates: (*certificates).into(),
        }))
    }
}

impl fmt::Debug for PeerEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("PeerEvidence::Absent"),
            Self::Rustls(_) => f.write_str("PeerEvidence::Rustls(<redacted>)"),
        }
    }
}

/// A non-sensitive failure while converting QUINN's dynamic peer identity.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerEvidenceError {
    /// The rustls backend returned a certificate chain with no certificates.
    EmptyCertificateChain,
    /// The configured QUINN crypto backend returned a type other than the
    /// rustls certificate-chain type documented by QUINN.
    UnexpectedIdentityType,
}

impl fmt::Debug for PeerEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyCertificateChain => "PeerEvidenceError::EmptyCertificateChain",
            Self::UnexpectedIdentityType => "PeerEvidenceError::UnexpectedIdentityType",
        })
    }
}

impl fmt::Display for PeerEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyCertificateChain => "verified peer certificate chain is empty",
            Self::UnexpectedIdentityType => "unsupported verified peer identity type",
        })
    }
}

impl std::error::Error for PeerEvidenceError {}

/// A native session accepted together with evidence from the same established
/// QUIC connection.
#[non_exhaustive]
pub struct AcceptedSession {
    session: web_transport::Session,
    info: ConnInfo,
    peer_evidence: PeerEvidence,
}

impl AcceptedSession {
    /// Borrow the accepted WebTransport/raw-QUIC session.
    pub fn session(&self) -> &web_transport::Session {
        &self.session
    }

    /// Borrow the existing connection metadata.
    pub fn info(&self) -> &ConnInfo {
        &self.info
    }

    /// Inspect the verified evidence state without interpreting certificates.
    pub fn peer_evidence(&self) -> &PeerEvidence {
        &self.peer_evidence
    }

    /// Consume the connection-owned wrapper into its three explicit parts.
    pub fn into_parts(self) -> (web_transport::Session, ConnInfo, PeerEvidence) {
        (self.session, self.info, self.peer_evidence)
    }
}

impl fmt::Debug for AcceptedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcceptedSession(<redacted>)")
    }
}

/// A non-sensitive failure to select evidence-aware acceptance after legacy
/// acceptance has already started.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerEvidenceModeError {
    /// Legacy acceptance has been polled, whether or not a connection future
    /// is already pending.
    AcceptanceAlreadyStarted,
}

impl fmt::Debug for PeerEvidenceModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerEvidenceModeError::AcceptanceAlreadyStarted")
    }
}

impl fmt::Display for PeerEvidenceModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("legacy acceptance has already started")
    }
}

impl std::error::Error for PeerEvidenceModeError {}

trait EvidenceCaptureMode {
    type Evidence;
    type Error;

    fn capture<T, F>(resource: T, extract: F) -> Result<(T, Self::Evidence), Self::Error>
    where
        F: FnOnce(&T) -> Option<Box<dyn std::any::Any>>;
}

struct LegacyEvidenceMode;

impl EvidenceCaptureMode for LegacyEvidenceMode {
    type Evidence = ();
    type Error = std::convert::Infallible;

    fn capture<T, F>(resource: T, _extract: F) -> Result<(T, Self::Evidence), Self::Error>
    where
        F: FnOnce(&T) -> Option<Box<dyn std::any::Any>>,
    {
        Ok((resource, ()))
    }
}

struct CapturePeerEvidenceMode;

impl EvidenceCaptureMode for CapturePeerEvidenceMode {
    type Evidence = PeerEvidence;
    type Error = PeerEvidenceError;

    fn capture<T, F>(resource: T, extract: F) -> Result<(T, Self::Evidence), Self::Error>
    where
        F: FnOnce(&T) -> Option<Box<dyn std::any::Any>>,
    {
        let evidence = PeerEvidence::from_peer_identity(extract(&resource))?;
        Ok((resource, evidence))
    }
}

enum SessionAcceptError<E> {
    Transport(anyhow::Error),
    Evidence(E),
}

struct EstablishedConnection {
    connection: quinn::Connection,
    connection_id: String,
    alpn: Vec<u8>,
    server_name: String,
    remote_address: net::SocketAddr,
    local_ip: Option<IpAddr>,
}

impl EstablishedConnection {
    async fn accept(
        incoming: quinn::Incoming,
        qlog_dir: Option<Arc<PathBuf>>,
        base_server_config: Arc<quinn::ServerConfig>,
    ) -> anyhow::Result<Self> {
        // Capture the original destination connection ID BEFORE accepting.
        let connection_id = incoming.orig_dst_cid().to_string();

        let mut connecting = if let Some(qlog_dir) = qlog_dir {
            let qlog_path = qlog_dir.join(format!("{}_server.qlog", connection_id));
            let mut transport = build_transport_config();
            let file = File::create(&qlog_path).context("failed to create qlog file")?;
            let writer = BufWriter::new(file);
            let mut qlog = quinn::QlogConfig::default();
            qlog.writer(Box::new(writer))
                .title(Some("moq-relay".into()));
            transport.qlog_stream(qlog.into_stream());

            let mut server_config = (*base_server_config).clone();
            server_config.transport_config(Arc::new(transport));

            tracing::debug!(
                "qlog enabled: cid={} path={}",
                connection_id,
                qlog_path.display()
            );

            incoming.accept_with(Arc::new(server_config))?
        } else {
            incoming.accept()?
        };

        let handshake = connecting
            .handshake_data()
            .await?
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap();
        let alpn = handshake.protocol.context("missing ALPN")?;
        let server_name = handshake.server_name.unwrap_or_default();

        tracing::debug!(
            "received QUIC handshake: cid={} ip={} alpn={} server={}",
            connection_id,
            connecting.remote_address(),
            String::from_utf8_lossy(&alpn),
            server_name,
        );

        let connection = connecting
            .await
            .context("failed to establish QUIC connection")?;
        let remote_address = connection.remote_address();
        let local_ip = connection.local_ip();

        tracing::debug!(
            "established QUIC connection: cid={} stable_id={} ip={} local_ip={:?} alpn={} server={}",
            connection_id,
            connection.stable_id(),
            remote_address,
            local_ip,
            String::from_utf8_lossy(&alpn),
            server_name,
        );

        Ok(Self {
            connection,
            connection_id,
            alpn,
            server_name,
            remote_address,
            local_ip,
        })
    }

    async fn into_session(self) -> anyhow::Result<(web_transport::Session, ConnInfo)> {
        let alpn = self.alpn.as_slice();
        let (session, transport) = if alpn == web_transport_quinn::ALPN.as_bytes() {
            let request = web_transport_quinn::Request::accept(self.connection)
                .await
                .context("failed to receive WebTransport request")?;
            let moqt_protocol = std::str::from_utf8(moq_transport::setup::ALPN)
                .context("invalid MoQT ALPN")?
                .to_string();
            let response = if request.protocols.contains(&moqt_protocol) {
                web_transport_quinn::proto::ConnectResponse::OK.with_protocol(moqt_protocol)
            } else {
                web_transport_quinn::proto::ConnectResponse::OK
            };
            let session = request
                .respond(response)
                .await
                .context("failed to respond to WebTransport request")?;
            (session, Transport::WebTransport)
        } else if alpn == moq_transport::setup::ALPN {
            let request = url::Url::parse("moqt://localhost").unwrap();
            let session = web_transport_quinn::Session::raw(
                self.connection,
                request,
                web_transport_quinn::proto::ConnectResponse::default(),
            );
            (session, Transport::RawQuic)
        } else {
            anyhow::bail!("unsupported ALPN: {}", String::from_utf8_lossy(alpn))
        };

        let info = ConnInfo {
            id: self.connection_id,
            transport,
            remote_address: self.remote_address,
            local_ip: self.local_ip,
            server_name: (!self.server_name.is_empty()).then_some(self.server_name),
        };

        Ok((session.into(), info))
    }
}

async fn accept_session<M>(
    incoming: quinn::Incoming,
    qlog_dir: Option<Arc<PathBuf>>,
    base_server_config: Arc<quinn::ServerConfig>,
) -> Result<(web_transport::Session, ConnInfo, M::Evidence), SessionAcceptError<M::Error>>
where
    M: EvidenceCaptureMode,
{
    let established = EstablishedConnection::accept(incoming, qlog_dir, base_server_config)
        .await
        .map_err(SessionAcceptError::Transport)?;

    // The mode is a type selected for the acceptor's entire lifetime. Legacy
    // mode never invokes this closure. Evidence mode invokes it before the
    // connection can be converted into a usable application session.
    let (established, evidence) = M::capture(established, |established| {
        established.connection.peer_identity()
    })
    .map_err(SessionAcceptError::Evidence)?;
    let (session, info) = established
        .into_session()
        .await
        .map_err(SessionAcceptError::Transport)?;

    Ok((session, info, evidence))
}

type LegacyAcceptResult =
    Result<(web_transport::Session, ConnInfo, ()), SessionAcceptError<std::convert::Infallible>>;
type LegacyAcceptFuture = BoxFuture<'static, LegacyAcceptResult>;
type PeerEvidenceAcceptResult = Result<AcceptedSession, SessionAcceptError<PeerEvidenceError>>;
type PeerEvidenceAcceptFuture = BoxFuture<'static, PeerEvidenceAcceptResult>;

pub struct Server {
    quic: quinn::Endpoint,
    accept: FuturesUnordered<LegacyAcceptFuture>,
    accept_started: bool,
    qlog_dir: Option<Arc<PathBuf>>,
    base_server_config: Arc<quinn::ServerConfig>,
}

impl Server {
    pub async fn accept(&mut self) -> Option<(web_transport::Session, ConnInfo)> {
        self.accept_started = true;

        loop {
            tokio::select! {
                res = self.quic.accept() => {
                    let conn = res?;
                    let qlog_dir = self.qlog_dir.clone();
                    let base_server_config = self.base_server_config.clone();
                    self.accept.push(accept_session::<LegacyEvidenceMode>(conn, qlog_dir, base_server_config).boxed());
                },
                res = self.accept.next(), if !self.accept.is_empty() => {
                    match res? {
                        Ok((session, info, ())) => return Some((session, info)),
                        Err(SessionAcceptError::Transport(err)) => {
                            tracing::warn!("failed to accept QUIC connection: {}", err.root_cause());
                            continue;
                        },
                        Err(SessionAcceptError::Evidence(never)) => match never {},
                    }
                }
            }
        }
    }

    /// Consume a server that has not started acceptance and select a stable,
    /// evidence-aware mode for the new acceptor's entire lifetime.
    pub fn with_peer_evidence(self) -> Result<PeerEvidenceServer, PeerEvidenceModeError> {
        if self.accept_started || !self.accept.is_empty() {
            return Err(PeerEvidenceModeError::AcceptanceAlreadyStarted);
        }

        Ok(PeerEvidenceServer {
            quic: self.quic,
            accept: FuturesUnordered::new(),
            qlog_dir: self.qlog_dir,
            base_server_config: self.base_server_config,
        })
    }

    pub fn local_addr(&self) -> anyhow::Result<net::SocketAddr> {
        self.quic
            .local_addr()
            .context("failed to get local address")
    }
}

/// A server whose acceptance mode is permanently configured to return verified
/// peer evidence.
pub struct PeerEvidenceServer {
    quic: quinn::Endpoint,
    accept: FuturesUnordered<PeerEvidenceAcceptFuture>,
    qlog_dir: Option<Arc<PathBuf>>,
    base_server_config: Arc<quinn::ServerConfig>,
}

impl PeerEvidenceServer {
    /// Accept a session with connection-bound peer evidence.
    ///
    /// Evidence-conversion errors are returned without an application session;
    /// dropping the failed establishment closes that exact connection. An
    /// absent certificate remains an explicit successful evidence state for
    /// optional consumers and a future required authorizer to reject.
    pub async fn accept(&mut self) -> Option<Result<AcceptedSession, PeerEvidenceError>> {
        loop {
            tokio::select! {
                res = self.quic.accept() => {
                    let incoming = res?;
                    let qlog_dir = self.qlog_dir.clone();
                    let base_server_config = self.base_server_config.clone();
                    self.accept.push(async move {
                        let (session, info, peer_evidence) = accept_session::<CapturePeerEvidenceMode>(
                            incoming,
                            qlog_dir,
                            base_server_config,
                        ).await?;
                        Ok(AcceptedSession { session, info, peer_evidence })
                    }.boxed());
                },
                res = self.accept.next(), if !self.accept.is_empty() => {
                    match res? {
                        Ok(accepted) => return Some(Ok(accepted)),
                        Err(SessionAcceptError::Evidence(error)) => return Some(Err(error)),
                        Err(SessionAcceptError::Transport(err)) => {
                            tracing::warn!("failed to accept QUIC connection: {}", err.root_cause());
                            continue;
                        },
                    }
                }
            }
        }
    }

    pub fn local_addr(&self) -> anyhow::Result<net::SocketAddr> {
        self.quic
            .local_addr()
            .context("failed to get local address")
    }
}

#[derive(Clone)]
pub struct Client {
    quic: quinn::Endpoint,
    config: rustls::ClientConfig,
    transport: Arc<quinn::TransportConfig>,
    is_dual_stack: bool,
}

impl Client {
    /// Returns the local address of the QUIC socket.
    pub fn local_addr(&self) -> anyhow::Result<net::SocketAddr> {
        self.quic
            .local_addr()
            .context("failed to get local address")
    }

    /// Returns the address family of the local QUIC socket.
    ///
    /// Uses the dual-stack state determined at bind time rather than
    /// compile-time platform assumptions.
    pub fn address_family(&self) -> anyhow::Result<AddressFamily> {
        let local_addr = self
            .quic
            .local_addr()
            .context("failed to get local socket address")?;

        if local_addr.is_ipv4() {
            Ok(AddressFamily::Ipv4)
        } else if self.is_dual_stack {
            Ok(AddressFamily::Ipv6DualStack)
        } else {
            Ok(AddressFamily::Ipv6)
        }
    }

    pub async fn connect(
        &self,
        url: &Url,
        socket_addr: Option<net::SocketAddr>,
    ) -> anyhow::Result<(web_transport::Session, String, Transport)> {
        let mut config = self.config.clone();

        // TODO support connecting to both ALPNs at the same time
        config.alpn_protocols = vec![match url.scheme() {
            "https" => web_transport_quinn::ALPN.as_bytes().to_vec(),
            "moqt" => moq_transport::setup::ALPN.to_vec(),
            _ => anyhow::bail!("url scheme must be 'https' or 'moqt'"),
        }];

        config.key_log = Arc::new(rustls::KeyLogFile::new());

        let config: quinn::crypto::rustls::QuicClientConfig = config.try_into()?;
        let mut config = quinn::ClientConfig::new(Arc::new(config));
        config.transport_config(self.transport.clone());

        // Capture the initial destination CID that will be sent to the server
        // This is the CID used for qlog/mlog correlation on the server side
        let cid_capture: Arc<Mutex<Option<quinn::ConnectionId>>> = Arc::new(Mutex::new(None));
        let cid_capture_clone = cid_capture.clone();
        config.initial_dst_cid_provider(Arc::new(move || {
            // Generate a random CID (Quinn's default behavior)
            use rand::Rng;
            let mut rng = rand::thread_rng();
            let random_bytes: [u8; 16] = rng.gen();
            let cid = quinn::ConnectionId::new(&random_bytes);
            *cid_capture_clone.lock().unwrap() = Some(cid);
            cid
        }));

        let host = match url.host().context("missing host")? {
            url::Host::Domain(d) => d.to_string(),
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(), // No brackets
        };
        let port = url.port().unwrap_or(443);

        // Look up the DNS entry and filter by socket address family.
        let addr = match socket_addr {
            Some(addr) => addr,
            None => {
                // Default DNS resolution logic
                self.resolve_dns(&host, port, self.address_family()?)
                    .await?
            }
        };

        let connection = self.quic.connect_with(config, addr, &host)?.await?;

        // Extract the CID that was used
        let connection_id_hex = cid_capture
            .lock()
            .unwrap()
            .as_ref()
            .context("CID not captured")?
            .to_string();

        let (session, transport) = match url.scheme() {
            "https" => {
                let moqt_protocol = std::str::from_utf8(moq_transport::setup::ALPN)
                    .context("invalid MoQT ALPN")?
                    .to_string();
                let request = web_transport_quinn::proto::ConnectRequest::new(url.clone())
                    .with_protocol(moqt_protocol);
                (
                    web_transport_quinn::Session::connect(connection, request).await?,
                    Transport::WebTransport,
                )
            }
            "moqt" => (
                web_transport_quinn::Session::raw(
                    connection,
                    url.clone(),
                    web_transport_quinn::proto::ConnectResponse::default(),
                ),
                Transport::RawQuic,
            ),
            _ => unreachable!(),
        };

        Ok((session.into(), connection_id_hex, transport))
    }

    /// Default DNS resolution logic that filters results by address family.
    async fn resolve_dns(
        &self,
        host: &str,
        port: u16,
        address_family: AddressFamily,
    ) -> anyhow::Result<net::SocketAddr> {
        let local_addr = self.local_addr()?;

        // Collect all DNS results
        let addrs: Vec<net::SocketAddr> = match Self::parse_socket_addr(host, port) {
            Ok(addr) => {
                vec![addr]
            }
            Err(_) => tokio::net::lookup_host((host, port))
                .await
                .context("failed DNS lookup")?
                .collect(),
        };

        if addrs.is_empty() {
            anyhow::bail!("DNS lookup for host '{}' returned no addresses", host);
        }

        // Log all DNS results for debugging
        tracing::debug!(
            "DNS lookup for {}, family {:?}: found {} results",
            host,
            address_family,
            addrs.len()
        );
        for (i, addr) in addrs.iter().enumerate() {
            tracing::debug!(
                "  DNS[{}]: {} ({})",
                i,
                addr,
                if addr.is_ipv4() { "IPv4" } else { "IPv6" }
            );
        }

        // Filter DNS results to match our local socket's address family
        let compatible_addr = match address_family {
            AddressFamily::Ipv4 => {
                // IPv4 socket: filter to IPv4 addresses
                addrs
                    .iter()
                    .find(|a| a.is_ipv4())
                    .cloned()
                    .context(format!(
                        "No IPv4 address found for host '{}' (local socket is IPv4: {})",
                        host, local_addr
                    ))?
            }
            AddressFamily::Ipv6DualStack => {
                // Dual-stack socket: any address family works, use first result
                tracing::debug!("Using first DNS result (IPv6 dual-stack): {}", addrs[0]);
                addrs[0]
            }
            AddressFamily::Ipv6 => {
                // IPv6-only socket: filter to IPv6 addresses
                addrs
                    .iter()
                    .find(|a| a.is_ipv6())
                    .cloned()
                    .context(format!(
                        "No IPv6 address found for host '{}' (local socket is IPv6: {})",
                        host, local_addr
                    ))?
            }
        };

        tracing::debug!(
            "Connecting from {} to {} (selected from {} DNS results)",
            local_addr,
            compatible_addr,
            addrs.len()
        );

        Ok(compatible_addr)
    }

    fn parse_socket_addr(host: &str, port: u16) -> Result<net::SocketAddr, net::AddrParseError> {
        let host = format!("{}:{}", host, port);
        host.parse::<net::SocketAddr>()
    }
}

#[cfg(test)]
mod peer_evidence_tests {
    use super::{
        AcceptedSession, CapturePeerEvidenceMode, EvidenceCaptureMode, LegacyEvidenceMode,
        PeerEvidence, PeerEvidenceError, PeerEvidenceModeError, VerifiedPeerEvidence,
    };
    use rustls::pki_types::CertificateDer;
    use std::{cell::Cell, rc::Rc};

    #[test]
    fn unexpected_dynamic_identity_type_is_typed_and_redacted() {
        let result = CapturePeerEvidenceMode::capture((), |_| Some(Box::new(17_u8)));

        assert_eq!(
            result.unwrap_err(),
            PeerEvidenceError::UnexpectedIdentityType
        );
        assert_eq!(
            format!("{:?}", PeerEvidenceError::UnexpectedIdentityType),
            "PeerEvidenceError::UnexpectedIdentityType"
        );
        assert_eq!(
            PeerEvidenceError::UnexpectedIdentityType.to_string(),
            "unsupported verified peer identity type"
        );
    }

    #[test]
    fn empty_rustls_chain_is_typed_and_redacted() {
        let identity = Vec::<CertificateDer<'static>>::new();
        let result = CapturePeerEvidenceMode::capture((), |_| Some(Box::new(identity)));

        assert_eq!(
            result.unwrap_err(),
            PeerEvidenceError::EmptyCertificateChain
        );
        assert_eq!(
            format!("{:?}", PeerEvidenceError::EmptyCertificateChain),
            "PeerEvidenceError::EmptyCertificateChain"
        );
    }

    #[test]
    fn extraction_error_drops_the_resource_without_returning_it() {
        struct DropProbe(Rc<Cell<bool>>);

        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let dropped = Rc::new(Cell::new(false));
        let result =
            CapturePeerEvidenceMode::capture(DropProbe(dropped.clone()), |_| Some(Box::new(17_u8)));

        assert!(matches!(
            &result,
            Err(PeerEvidenceError::UnexpectedIdentityType)
        ));
        assert!(
            dropped.get(),
            "extraction error returned or retained the connection resource"
        );
    }

    #[test]
    fn legacy_mode_never_invokes_the_extractor() {
        let invoked = Cell::new(false);
        let result = LegacyEvidenceMode::capture((), |_| {
            invoked.set(true);
            Some(Box::new(17_u8))
        });

        assert!(result.is_ok(), "legacy capture policy must be infallible");
        assert!(
            !invoked.get(),
            "legacy mode invoked peer identity extraction"
        );
    }

    #[test]
    fn evidence_is_send_sync_and_an_accepted_session_is_send() {
        fn assert_send<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<VerifiedPeerEvidence>();
        assert_send_sync::<PeerEvidence>();
        assert_send_sync::<PeerEvidenceError>();
        assert_send_sync::<PeerEvidenceModeError>();
        assert_send::<AcceptedSession>();
    }

    #[test]
    fn mode_selection_error_is_fixed_and_redacted() {
        let error = PeerEvidenceModeError::AcceptanceAlreadyStarted;

        assert_eq!(
            format!("{error:?}"),
            "PeerEvidenceModeError::AcceptanceAlreadyStarted"
        );
        assert_eq!(error.to_string(), "legacy acceptance has already started");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Installing a pass-through socket wrapper must still produce a working
    /// endpoint. Exercises the `socket_wrapper` branch of `Endpoint::new`,
    /// including `wrap_udp_socket` and `new_with_abstract_socket`, and verifies
    /// the wrapper closure is actually invoked.
    #[tokio::test]
    async fn socket_wrapper_passthrough_builds_endpoint() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP socket");

        // Client-only TLS config: no cert/key, so `tls.server` is `None` and
        // `Endpoint::new` builds a client without needing certificates.
        let tls = tls::Args {
            disable_verify: true,
            ..Default::default()
        }
        .load()
        .expect("load client TLS config");

        let called = Arc::new(AtomicBool::new(false));
        let called_in_wrapper = called.clone();
        let config = Config::with_socket(socket, None, tls).with_socket_wrapper(move |inner| {
            called_in_wrapper.store(true, Ordering::SeqCst);
            inner // pass through unchanged
        });

        let endpoint = Endpoint::new(config).expect("endpoint builds with wrapper");

        assert!(
            called.load(Ordering::SeqCst),
            "the socket wrapper closure should have been invoked"
        );
        assert!(
            endpoint.server.is_none(),
            "client-only TLS config should yield no server"
        );
    }
}
