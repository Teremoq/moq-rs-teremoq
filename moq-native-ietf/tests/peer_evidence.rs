// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{net, sync::Arc, time::Duration};

use moq_native_ietf::{
    quic::{
        AcceptedSession, Client, Config, Endpoint, PeerEvidence, PeerEvidenceModeError,
        PeerEvidenceServer, Server,
    },
    tls,
};
use moq_transport::{session::Transport, setup::Version};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use tokio::task::JoinHandle;
use url::Url;

const CA_CERT: &[u8] = include_bytes!("data/ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("data/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("data/server.key.der");
const CLIENT_A_CERT: &[u8] = include_bytes!("data/client-a.cert.der");
const CLIENT_A_KEY: &[u8] = include_bytes!("data/client-a.key.der");
const CLIENT_B_CERT: &[u8] = include_bytes!("data/client-b.cert.der");
const CLIENT_B_KEY: &[u8] = include_bytes!("data/client-b.key.der");
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Route {
    RawQuic,
    WebTransport,
}

impl Route {
    fn url(self) -> Url {
        match self {
            Self::RawQuic => Url::parse("moqt://localhost/").expect("valid raw QUIC test URL"),
            Self::WebTransport => {
                Url::parse("https://localhost/").expect("valid WebTransport test URL")
            }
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
        .expect("test CA must be a valid trust anchor");
    roots
}

fn unused_client_config(provider: Arc<rustls::crypto::CryptoProvider>) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be supported")
        .with_root_certificates(roots())
        .with_no_client_auth()
}

fn server(require_client_certificate: bool) -> Server {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be supported");

    let builder = if require_client_certificate {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots()), provider.clone())
                .build()
                .expect("test client verifier must build");
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let server_config = builder
        .with_single_cert(vec![certificate(SERVER_CERT)], private_key(SERVER_KEY))
        .expect("test server identity must be valid");
    let tls = tls::Config {
        client: unused_client_config(provider),
        server: Some(server_config),
        fingerprints: Vec::new(),
    };
    let config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls,
    )
    .expect("test server socket must bind");
    let endpoint = Endpoint::new(config).expect("test server endpoint must build");

    endpoint
        .server
        .expect("server TLS configuration is present")
}

fn client(identity: Option<(&'static [u8], &'static [u8])>) -> Client {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be supported")
        .with_root_certificates(roots());
    let client_config = match identity {
        Some((cert, key)) => builder
            .with_client_auth_cert(vec![certificate(cert)], private_key(key))
            .expect("test client identity must be valid"),
        None => builder.with_no_client_auth(),
    };
    let tls = tls::Config {
        client: client_config,
        server: None,
        fingerprints: Vec::new(),
    };
    let config = Config::new(
        "127.0.0.1:0".parse().expect("valid bind address"),
        None,
        tls,
    )
    .expect("test client socket must bind");
    let endpoint = Endpoint::new(config).expect("test client endpoint must build");

    endpoint.client
}

fn spawn_connect(
    client: Client,
    route: Route,
    server_address: net::SocketAddr,
) -> JoinHandle<anyhow::Result<(web_transport::Session, String, Transport)>> {
    tokio::spawn(async move { client.connect(&route.url(), Some(server_address)).await })
}

async fn accepted_with_evidence(
    server: &mut PeerEvidenceServer,
    client_task: JoinHandle<anyhow::Result<(web_transport::Session, String, Transport)>>,
) -> (AcceptedSession, web_transport::Session) {
    let accepted = tokio::time::timeout(TEST_TIMEOUT, server.accept())
        .await
        .expect("server acceptance timed out")
        .expect("server endpoint closed unexpectedly")
        .expect("peer evidence conversion must succeed");
    let (client_session, _, _) = tokio::time::timeout(TEST_TIMEOUT, client_task)
        .await
        .expect("client connection timed out")
        .expect("client task must not panic")
        .expect("client connection must succeed");

    (accepted, client_session)
}

fn evidence_chain(accepted: &AcceptedSession) -> &[CertificateDer<'static>] {
    match accepted.peer_evidence() {
        PeerEvidence::Rustls(evidence) => evidence.certificates(),
        PeerEvidence::Absent => panic!("client certificate must be present"),
        _ => panic!("unexpected future peer-evidence variant"),
    }
}

fn evidence_matches(accepted: &AcceptedSession, expected: &[u8]) -> bool {
    matches!(evidence_chain(accepted), [leaf] if leaf.as_ref() == expected)
}

#[tokio::test]
async fn evidence_mode_must_be_selected_before_legacy_acceptance_starts() {
    let mut legacy = server(false);

    assert!(
        tokio::time::timeout(Duration::from_millis(10), legacy.accept())
            .await
            .is_err(),
        "legacy accept unexpectedly completed without a client"
    );
    assert!(matches!(
        legacy.with_peer_evidence(),
        Err(PeerEvidenceModeError::AcceptanceAlreadyStarted)
    ));
}

#[tokio::test]
async fn absent_client_certificate_is_explicit() {
    let mut server = server(false)
        .with_peer_evidence()
        .expect("clean server must enter evidence-aware mode");
    let client = client(None);
    let task = spawn_connect(
        client,
        Route::RawQuic,
        server.local_addr().expect("server address"),
    );
    let (accepted, _client_session) = accepted_with_evidence(&mut server, task).await;

    assert!(matches!(accepted.peer_evidence(), PeerEvidence::Absent));
}

#[tokio::test]
async fn verified_evidence_is_present_on_raw_quic_and_webtransport() {
    for route in [Route::RawQuic, Route::WebTransport] {
        let mut server = server(true)
            .with_peer_evidence()
            .expect("clean server must enter evidence-aware mode");
        let client = client(Some((CLIENT_A_CERT, CLIENT_A_KEY)));
        let task = spawn_connect(client, route, server.local_addr().expect("server address"));
        let (accepted, _client_session) = accepted_with_evidence(&mut server, task).await;

        assert_eq!(accepted.info().transport, route.transport());
        assert!(
            evidence_matches(&accepted, CLIENT_A_CERT),
            "verified evidence did not match the expected test peer"
        );
        assert_eq!(format!("{accepted:?}"), "AcceptedSession(<redacted>)");
        let evidence = accepted.peer_evidence();
        assert_eq!(format!("{evidence:?}"), "PeerEvidence::Rustls(<redacted>)");
        match evidence {
            PeerEvidence::Rustls(evidence) => {
                assert_eq!(format!("{evidence:?}"), "VerifiedPeerEvidence(<redacted>)");
            }
            PeerEvidence::Absent => panic!("client certificate must be present"),
            _ => panic!("unexpected future peer-evidence variant"),
        }
    }
}

#[tokio::test]
async fn two_concurrent_connections_keep_their_own_evidence() {
    let mut server = server(true)
        .with_peer_evidence()
        .expect("clean server must enter evidence-aware mode");
    let client_a = client(Some((CLIENT_A_CERT, CLIENT_A_KEY)));
    let client_b = client(Some((CLIENT_B_CERT, CLIENT_B_KEY)));
    let address_a = client_a.local_addr().expect("client A address");
    let address_b = client_b.local_addr().expect("client B address");
    let server_address = server.local_addr().expect("server address");
    let task_a = spawn_connect(client_a, Route::RawQuic, server_address);
    let task_b = spawn_connect(client_b, Route::RawQuic, server_address);

    let accepted_first = tokio::time::timeout(TEST_TIMEOUT, server.accept())
        .await
        .expect("first server acceptance timed out")
        .expect("server endpoint closed unexpectedly")
        .expect("first peer evidence conversion must succeed");
    let accepted_second = tokio::time::timeout(TEST_TIMEOUT, server.accept())
        .await
        .expect("second server acceptance timed out")
        .expect("server endpoint closed unexpectedly")
        .expect("second peer evidence conversion must succeed");
    let _client_a_session = tokio::time::timeout(TEST_TIMEOUT, task_a)
        .await
        .expect("client A connection timed out")
        .expect("client A task must not panic")
        .expect("client A connection must succeed")
        .0;
    let _client_b_session = tokio::time::timeout(TEST_TIMEOUT, task_b)
        .await
        .expect("client B connection timed out")
        .expect("client B task must not panic")
        .expect("client B connection must succeed")
        .0;

    for accepted in [&accepted_first, &accepted_second] {
        let expected = if accepted.info().remote_address == address_a {
            CLIENT_A_CERT
        } else if accepted.info().remote_address == address_b {
            CLIENT_B_CERT
        } else {
            panic!("accepted connection has an unknown test peer address");
        };
        assert!(
            evidence_matches(accepted, expected),
            "verified evidence did not remain bound to the expected test peer"
        );
    }
    assert_ne!(
        accepted_first.info().remote_address,
        accepted_second.info().remote_address
    );
}

#[tokio::test]
async fn legacy_accept_keeps_its_existing_shape_and_transport() {
    let mut server = server(true);
    let client = client(Some((CLIENT_A_CERT, CLIENT_A_KEY)));
    let task = spawn_connect(
        client,
        Route::RawQuic,
        server.local_addr().expect("server address"),
    );

    let (_session, info) = tokio::time::timeout(TEST_TIMEOUT, server.accept())
        .await
        .expect("legacy server acceptance timed out")
        .expect("server endpoint closed unexpectedly");
    let _client_session = tokio::time::timeout(TEST_TIMEOUT, task)
        .await
        .expect("legacy client connection timed out")
        .expect("legacy client task must not panic")
        .expect("legacy client connection must succeed")
        .0;

    assert_eq!(info.transport, Transport::RawQuic);
}

#[test]
fn draft_16_and_raw_quic_alpn_are_unchanged() {
    assert_eq!(moq_transport::setup::ALPN, b"moqt-16");
    assert_eq!(Version::DRAFT_16.0, 0xff000010);
}
