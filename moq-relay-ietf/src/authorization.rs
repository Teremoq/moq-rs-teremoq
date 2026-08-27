// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{any::Any, fmt, sync::Arc};

use async_trait::async_trait;
use moq_native_ietf::quic::VerifiedPeerEvidence;
use moq_transport::coding::{TrackNamespace, TrackNamespacePrefix};

use crate::{RelayInfo, ScopeInfo, SessionContext};

#[cfg(test)]
#[derive(Default)]
pub(crate) struct RequiredEffectProbe {
    pub(crate) producer_creations: std::sync::atomic::AtomicUsize,
    pub(crate) consumer_creations: std::sync::atomic::AtomicUsize,
    pub(crate) publish_reader_extractions: std::sync::atomic::AtomicUsize,
    pub(crate) local_track_registrations: std::sync::atomic::AtomicUsize,
    pub(crate) positive_responses: std::sync::atomic::AtomicUsize,
    pub(crate) track_lookups: std::sync::atomic::AtomicUsize,
    pub(crate) namespace_leases: std::sync::atomic::AtomicUsize,
    pub(crate) namespace_snapshots: std::sync::atomic::AtomicUsize,
    pub(crate) namespace_events: std::sync::atomic::AtomicUsize,
    pub(crate) publish_outputs: std::sync::atomic::AtomicUsize,
    pub(crate) track_status_lookups: std::sync::atomic::AtomicUsize,
    pub(crate) track_status_responses: std::sync::atomic::AtomicUsize,
}

/// Canonical connection path requested by the authenticated peer.
///
/// This is an authorization resource, never authenticated identity. Required
/// mode constructs it only from the path exposed by the accepted MoQT session;
/// socket metadata, SNI, connection tags, and other transport metadata cannot
/// contribute to it or to the authenticated context.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestedConnectionPath(String);

impl RequestedConnectionPath {
    pub(crate) fn from_session(path: Option<&str>) -> Result<Self, AuthorizationError> {
        let path = path.ok_or(AuthorizationError::MissingConnectionPath)?;
        Ok(Self(path.to_string()))
    }

    /// Borrow the canonical path for an exact resource decision.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RequestedConnectionPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestedConnectionPath(<redacted>)")
    }
}

/// Opaque authenticated context for one accepted relay session.
///
/// The embedder derives a minimal principal/role context while borrowing the
/// verified peer evidence and stores only that derived value here. Certificate
/// DER must not be copied into this context or retained in logs or metrics.
#[derive(Clone)]
pub struct AuthenticatedSession {
    context: Arc<dyn Any + Send + Sync + 'static>,
    peer: AuthenticatedPeer,
}

#[derive(Clone)]
enum AuthenticatedPeer {
    Client,
    RelayPeer(Option<RelayInfo>),
}

impl AuthenticatedSession {
    /// Construct an authenticated client session from embedder-owned context.
    pub fn new<T>(context: T) -> Self
    where
        T: Any + Send + Sync + 'static,
    {
        Self {
            context: Arc::new(context),
            peer: AuthenticatedPeer::Client,
        }
    }

    /// Construct an authenticated relay-peer session.
    ///
    /// `peer` is optional routing metadata derived by the embedder from the
    /// authenticated context and policy. It must not be inferred from socket
    /// address, SNI, connection path, `ConnInfo`, or `ConnectionTagger`.
    pub fn new_relay_peer<T>(context: T, peer: Option<RelayInfo>) -> Self
    where
        T: Any + Send + Sync + 'static,
    {
        Self {
            context: Arc::new(context),
            peer: AuthenticatedPeer::RelayPeer(peer),
        }
    }

    /// Borrow the embedder context after checking its concrete type.
    ///
    /// A mismatch returns `None`; required callers must convert that result to
    /// a denial such as [`AuthorizationError::ContextTypeMismatch`].
    pub fn downcast_ref<T>(&self) -> Option<&T>
    where
        T: Any + Send + Sync + 'static,
    {
        self.context.as_ref().downcast_ref::<T>()
    }

    fn is_relay_peer(&self) -> bool {
        matches!(self.peer, AuthenticatedPeer::RelayPeer(_))
    }

    fn session_context(&self, scope: Option<String>) -> SessionContext {
        match &self.peer {
            AuthenticatedPeer::Client => SessionContext::public(scope),
            AuthenticatedPeer::RelayPeer(peer) => SessionContext::internal(scope, peer.clone()),
        }
    }
}

impl fmt::Debug for AuthenticatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticatedSession(<redacted>)")
    }
}

/// A namespace-affecting action requested by an authenticated session.
///
/// Namespace values retain their MoQT types. They are never reduced to paths
/// or string prefixes for authorization.
#[non_exhaustive]
pub enum Operation {
    Publish {
        namespace: TrackNamespace,
    },
    PublishNamespace {
        namespace: TrackNamespace,
    },
    Subscribe {
        namespace: TrackNamespace,
    },
    SubscribeNamespace {
        namespace_prefix: TrackNamespacePrefix,
    },
    DiscoverNamespace {
        namespace: TrackNamespace,
    },
    TrackStatus {
        namespace: TrackNamespace,
    },
    RelayPeer {
        operation: RelayPeerOperation,
    },
}

/// The exact action an authenticated relay peer is performing.
#[non_exhaustive]
pub enum RelayPeerOperation {
    Publish {
        namespace: TrackNamespace,
    },
    PublishNamespace {
        namespace: TrackNamespace,
    },
    Subscribe {
        namespace: TrackNamespace,
    },
    SubscribeNamespace {
        namespace_prefix: TrackNamespacePrefix,
    },
    DiscoverNamespace {
        namespace: TrackNamespace,
    },
    TrackStatus {
        namespace: TrackNamespace,
    },
}

impl Operation {
    fn relay_peer_operation(&self) -> Option<RelayPeerOperation> {
        match self {
            Self::Publish { namespace } => Some(RelayPeerOperation::Publish {
                namespace: namespace.clone(),
            }),
            Self::PublishNamespace { namespace } => Some(RelayPeerOperation::PublishNamespace {
                namespace: namespace.clone(),
            }),
            Self::Subscribe { namespace } => Some(RelayPeerOperation::Subscribe {
                namespace: namespace.clone(),
            }),
            Self::SubscribeNamespace { namespace_prefix } => {
                Some(RelayPeerOperation::SubscribeNamespace {
                    namespace_prefix: namespace_prefix.clone(),
                })
            }
            Self::DiscoverNamespace { namespace } => Some(RelayPeerOperation::DiscoverNamespace {
                namespace: namespace.clone(),
            }),
            Self::TrackStatus { namespace } => Some(RelayPeerOperation::TrackStatus {
                namespace: namespace.clone(),
            }),
            Self::RelayPeer { .. } => None,
        }
    }
}

impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Publish { .. } => "Publish",
            Self::PublishNamespace { .. } => "PublishNamespace",
            Self::Subscribe { .. } => "Subscribe",
            Self::SubscribeNamespace { .. } => "SubscribeNamespace",
            Self::DiscoverNamespace { .. } => "DiscoverNamespace",
            Self::TrackStatus { .. } => "TrackStatus",
            Self::RelayPeer { .. } => "RelayPeer",
        };
        write!(f, "Operation::{name}(<redacted>)")
    }
}

impl fmt::Debug for RelayPeerOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Publish { .. } => "Publish",
            Self::PublishNamespace { .. } => "PublishNamespace",
            Self::Subscribe { .. } => "Subscribe",
            Self::SubscribeNamespace { .. } => "SubscribeNamespace",
            Self::DiscoverNamespace { .. } => "DiscoverNamespace",
            Self::TrackStatus { .. } => "TrackStatus",
        };
        write!(f, "RelayPeerOperation::{name}(<redacted>)")
    }
}

/// Fixed, non-sensitive failure returned by required authentication policy.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationError {
    AuthenticationRejected,
    AuthorizationDenied,
    ContextTypeMismatch,
    MissingConnectionPath,
}

impl fmt::Debug for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticationRejected => "AuthorizationError::AuthenticationRejected",
            Self::AuthorizationDenied => "AuthorizationError::AuthorizationDenied",
            Self::ContextTypeMismatch => "AuthorizationError::ContextTypeMismatch",
            Self::MissingConnectionPath => "AuthorizationError::MissingConnectionPath",
        })
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticationRejected => "authenticated session was rejected",
            Self::AuthorizationDenied => "operation was not authorized",
            Self::ContextTypeMismatch => "authenticated context type mismatch",
            Self::MissingConnectionPath => "required connection path is missing",
        })
    }
}

impl std::error::Error for AuthorizationError {}

/// Embedder-owned authentication and authorization policy for required mode.
///
/// Implementations must derive a minimal context while borrowing `peer` and
/// must not retain or log certificate evidence. SPIFFE parsing, principals,
/// roles, ACLs, and namespace policy remain outside `moq-rs`.
#[async_trait]
pub trait SessionAuthorizer: Send + Sync + 'static {
    /// Authenticate verified evidence before MoQT session setup begins.
    async fn authenticate(
        &self,
        peer: &VerifiedPeerEvidence,
    ) -> Result<AuthenticatedSession, AuthorizationError>;

    /// Authorize the exact requested connection path and resolve its scope.
    ///
    /// Authentication has completed before the minimal MoQT setup needed to
    /// obtain `path`. This hook then runs immediately, before `ScopeInfo`,
    /// `SessionContext`, Producer, Consumer, lookup, registration, forwarding,
    /// watchers, or namespace state. The authenticated context is identity;
    /// `path` is only the requested resource. Required mode never falls back to
    /// the legacy coordinator hook or connection tagger.
    async fn resolve_scope(
        &self,
        session: &AuthenticatedSession,
        path: &RequestedConnectionPath,
    ) -> Result<Option<ScopeInfo>, AuthorizationError>;

    /// Authorize one exact operation before lookup, registration, forwarding,
    /// or mutation. A context type mismatch must be returned as a denial.
    async fn authorize(
        &self,
        session: &AuthenticatedSession,
        operation: &Operation,
    ) -> Result<(), AuthorizationError>;
}

#[derive(Clone)]
pub(crate) struct RequiredAuthorization {
    authorizer: Arc<dyn SessionAuthorizer>,
    session: AuthenticatedSession,
}

impl RequiredAuthorization {
    pub(crate) fn new(
        authorizer: Arc<dyn SessionAuthorizer>,
        session: AuthenticatedSession,
    ) -> Self {
        Self {
            authorizer,
            session,
        }
    }

    pub(crate) async fn resolve_scope(
        &self,
        path: &RequestedConnectionPath,
    ) -> Result<Option<ScopeInfo>, AuthorizationError> {
        self.authorizer.resolve_scope(&self.session, path).await
    }

    pub(crate) async fn authorize(&self, operation: Operation) -> Result<(), AuthorizationError> {
        let relay_peer_operation = self
            .session
            .is_relay_peer()
            .then(|| operation.relay_peer_operation())
            .flatten();

        self.authorizer.authorize(&self.session, &operation).await?;

        if let Some(operation) = relay_peer_operation {
            self.authorizer
                .authorize(&self.session, &Operation::RelayPeer { operation })
                .await?;
        }

        Ok(())
    }

    pub(crate) fn session_context(&self, scope: Option<String>) -> SessionContext {
        self.session.session_context(scope)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct NoDebugContext(u64);

    struct ObjectSafeAuthorizer {
        operations: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl SessionAuthorizer for ObjectSafeAuthorizer {
        async fn authenticate(
            &self,
            _peer: &VerifiedPeerEvidence,
        ) -> Result<AuthenticatedSession, AuthorizationError> {
            Err(AuthorizationError::AuthenticationRejected)
        }

        async fn resolve_scope(
            &self,
            _session: &AuthenticatedSession,
            _path: &RequestedConnectionPath,
        ) -> Result<Option<ScopeInfo>, AuthorizationError> {
            Ok(None)
        }

        async fn authorize(
            &self,
            _session: &AuthenticatedSession,
            operation: &Operation,
        ) -> Result<(), AuthorizationError> {
            let name = match operation {
                Operation::Publish { .. } => "publish",
                Operation::RelayPeer { .. } => "relay-peer",
                _ => "other",
            };
            self.operations
                .lock()
                .expect("test mutex poisoned")
                .push(name);
            Ok(())
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}

    fn assert_object_safe(_authorizer: Arc<dyn SessionAuthorizer>) {}

    #[test]
    fn authenticated_context_is_checked_and_fully_redacted() {
        let session = AuthenticatedSession::new(NoDebugContext(7));

        assert_eq!(
            session
                .downcast_ref::<NoDebugContext>()
                .expect("matching test context")
                .0,
            7
        );
        assert!(session.downcast_ref::<String>().is_none());
        assert_eq!(format!("{session:?}"), "AuthenticatedSession(<redacted>)");
        assert_send_sync::<AuthenticatedSession>();
    }

    #[test]
    fn errors_and_operations_are_redacted() {
        let namespace = TrackNamespace::from_utf8_path("alpha/beta");
        let operation = Operation::Publish { namespace };
        let path = RequestedConnectionPath::from_session(Some("/public-fixture"))
            .expect("synthetic path is present");

        assert_eq!(format!("{operation:?}"), "Operation::Publish(<redacted>)");
        assert_eq!(format!("{path:?}"), "RequestedConnectionPath(<redacted>)");
        assert_eq!(path.as_str(), "/public-fixture");
        assert_eq!(
            RequestedConnectionPath::from_session(None),
            Err(AuthorizationError::MissingConnectionPath)
        );
        assert_eq!(
            format!("{:?}", AuthorizationError::ContextTypeMismatch),
            "AuthorizationError::ContextTypeMismatch"
        );
        assert_eq!(
            AuthorizationError::ContextTypeMismatch.to_string(),
            "authenticated context type mismatch"
        );
    }

    #[tokio::test]
    async fn relay_peer_requires_base_and_relay_authorization() {
        let authorizer = Arc::new(ObjectSafeAuthorizer {
            operations: Mutex::new(Vec::new()),
        });
        assert_object_safe(authorizer.clone());
        let session = AuthenticatedSession::new_relay_peer(NoDebugContext(9), None);
        let required = RequiredAuthorization::new(authorizer.clone(), session);
        let namespace = TrackNamespace::from_utf8_path("alpha/beta");

        required
            .authorize(Operation::Publish { namespace })
            .await
            .expect("both test authorizations pass");

        assert_eq!(
            *authorizer.operations.lock().expect("test mutex poisoned"),
            ["publish", "relay-peer"]
        );
    }
}
