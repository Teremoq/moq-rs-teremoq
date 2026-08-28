// SPDX-FileCopyrightText: 2024-2026 Cloudflare Inc., Luke Curley, Mike English and contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use anyhow::Context;
use futures::{stream::FuturesUnordered, FutureExt, StreamExt};
use moq_transport::{
    message::RequestErrorCode,
    serve::{ServeError, Tracks},
    session::{PublishReceived, PublishedNamespace, SessionError, Subscriber},
};
use tokio::sync::Semaphore;

#[cfg(test)]
use crate::RequiredEffectProbe;

use crate::{
    metrics::GaugeGuard, AuthorizationError, Coordinator, Locals, Operation, Producer,
    RemoteManager, RequiredAuthorization, SessionContext, TrackRequest,
};

const MAX_INBOUND_PUBLISH_TRACKS_PER_SESSION: usize = 1024;

/// Consumer of tracks from a remote Publisher
#[derive(Clone)]
pub struct Consumer {
    subscriber: Subscriber,
    locals: Locals,
    coordinator: Arc<dyn Coordinator>,
    /// Relay-to-relay session pool, used to forward PUBLISH_NAMESPACE to peer
    /// relays that the coordinator oracle reports as interested subscribers.
    remotes: RemoteManager,
    forward: Option<Producer>, // Forward all announcements to this subscriber
    /// Relay-level context for this MoQT session.
    context: SessionContext,
    /// Present only for the explicit required-auth relay path.
    authorization: Option<RequiredAuthorization>,
    publish_track_permits: Arc<Semaphore>,
    #[cfg(test)]
    effect_probe: Option<Arc<RequiredEffectProbe>>,
}

impl Consumer {
    pub fn new(
        subscriber: Subscriber,
        locals: Locals,
        coordinator: Arc<dyn Coordinator>,
        remotes: RemoteManager,
        forward: Option<Producer>,
        context: SessionContext,
    ) -> Self {
        Self::new_with_authorization(
            subscriber,
            locals,
            coordinator,
            remotes,
            forward,
            context,
            None,
        )
    }

    pub(crate) fn new_required(
        subscriber: Subscriber,
        locals: Locals,
        coordinator: Arc<dyn Coordinator>,
        remotes: RemoteManager,
        forward: Option<Producer>,
        context: SessionContext,
        authorization: RequiredAuthorization,
    ) -> Self {
        Self::new_with_authorization(
            subscriber,
            locals,
            coordinator,
            remotes,
            forward,
            context,
            Some(authorization),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_authorization(
        subscriber: Subscriber,
        locals: Locals,
        coordinator: Arc<dyn Coordinator>,
        remotes: RemoteManager,
        forward: Option<Producer>,
        context: SessionContext,
        authorization: Option<RequiredAuthorization>,
    ) -> Self {
        Self {
            subscriber,
            locals,
            coordinator,
            remotes,
            forward,
            context,
            authorization,
            publish_track_permits: Arc::new(Semaphore::new(MAX_INBOUND_PUBLISH_TRACKS_PER_SESSION)),
            #[cfg(test)]
            effect_probe: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_required_effect_probe(mut self, probe: Arc<RequiredEffectProbe>) -> Self {
        self.effect_probe = Some(probe);
        self
    }

    async fn authorize(&self, operation: Operation) -> Result<(), AuthorizationError> {
        match &self.authorization {
            Some(authorization) => authorization.authorize(operation).await,
            None => Ok(()),
        }
    }

    /// Run the consumer to handle inbound PUBLISH_NAMESPACE and PUBLISH requests.
    pub async fn run(self) -> Result<(), SessionError> {
        let mut tasks: FuturesUnordered<futures::future::BoxFuture<'static, ()>> =
            FuturesUnordered::new();
        let mut namespace_subscriber = self.subscriber.clone();
        let mut publish_subscriber = self.subscriber.clone();

        loop {
            tokio::select! {
                Some(published_ns) = namespace_subscriber.published_namespace() => {
                    let this = self.clone();

                    tasks.push(async move {
                        if let Err(err) = this.serve(published_ns).await {
                            if err.downcast_ref::<AuthorizationError>().is_some() {
                                tracing::warn!("PUBLISH_NAMESPACE rejected by required authorizer");
                            } else {
                                tracing::warn!(
                                    operation = "publish_namespace",
                                    stage = "serve",
                                    "relay operation failed"
                                );
                            }
                        }
                    }.boxed());
                },
                Some(publish) = publish_subscriber.publish_received() => {
                    let this = self.clone();
                    tasks.push(async move {
                        if let Err(err) = this.serve_track(publish).await {
                            if err.downcast_ref::<AuthorizationError>().is_some() {
                                tracing::warn!("PUBLISH rejected by required authorizer");
                            } else {
                                tracing::warn!(
                                    operation = "publish",
                                    stage = "serve",
                                    "relay operation failed"
                                );
                            }
                        }
                    }.boxed());
                },
                _ = tasks.next(), if !tasks.is_empty() => {},
                else => return Ok(()),
            };
        }
    }

    /// Serve an inbound PUBLISH_NAMESPACE.
    async fn serve(mut self, mut published_ns: PublishedNamespace) -> Result<(), anyhow::Error> {
        self.authorize(Operation::PublishNamespace {
            namespace: published_ns.namespace.clone(),
        })
        .await?;

        metrics::counter!("moq_relay_publishers_total").increment(1);

        // Track active publishers - decrements when this function returns.
        let _publisher_guard = GaugeGuard::new("moq_relay_active_publishers");

        let mut tasks: FuturesUnordered<
            futures::future::BoxFuture<'static, Result<(), anyhow::Error>>,
        > = FuturesUnordered::new();
        tracing::info!(
            operation = "publish_namespace",
            stage = "serve",
            "serving relay operation"
        );

        // Register namespace routing metadata locally. This does not register
        // any media tracks; it only creates a request queue used when a
        // downstream SUBSCRIBE asks for a missing track under this namespace.
        tracing::debug!(
            operation = "publish_namespace",
            stage = "local_register",
            "processing relay operation"
        );
        let (_register, mut requests) = match self
            .locals
            .register_namespace(self.context.scope(), published_ns.namespace.clone())
            .await
        {
            Ok(reg) => reg,
            Err(err) => {
                metrics::counter!("moq_relay_announce_errors_total", "phase" => "local_register")
                    .increment(1);
                return Err(err);
            }
        };
        tracing::debug!(
            operation = "publish_namespace",
            stage = "local_registered",
            "processed relay operation"
        );

        // Register namespace with the coordinator so other relay nodes can route to us.
        tracing::debug!(
            operation = "publish_namespace",
            stage = "coordinator_register",
            "processing relay operation"
        );
        let coordinator_context = self.context.coordinator_context();
        let _namespace_registration = match self
            .coordinator
            .register_namespace(
                self.context.scope(),
                &published_ns.namespace,
                &coordinator_context,
            )
            .await
        {
            Ok(reg) => reg,
            Err(err) => {
                metrics::counter!("moq_relay_announce_errors_total", "phase" => "coordinator_register")
                    .increment(1);
                return Err(err.into());
            }
        };
        tracing::debug!(
            operation = "publish_namespace",
            stage = "coordinator_registered",
            "processed relay operation"
        );

        // Accept the PUBLISH_NAMESPACE with REQUEST_OK.
        #[cfg(test)]
        if let Some(probe) = &self.effect_probe {
            probe
                .positive_responses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Err(err) = published_ns.ok() {
            metrics::counter!("moq_relay_announce_errors_total", "phase" => "send_ok").increment(1);
            return Err(err.into());
        }
        tracing::debug!(
            operation = "publish_namespace",
            stage = "response_ok",
            "processed relay operation"
        );
        metrics::counter!("moq_relay_announce_ok_total").increment(1);

        // Forward the namespace upstream, if configured.
        if let Some(mut forward) = self.forward {
            // The forwarding API still uses the moq-transport Tracks helper.
            // This helper is not the relay-local registry; it is only an
            // adapter for the outgoing publish_namespace API.
            let (_, _forward_request, forward_reader) =
                Tracks::new(published_ns.namespace.clone()).produce();
            tasks.push(
                async move {
                    tracing::info!(
                        operation = "publish_namespace",
                        source = "configured_upstream",
                        stage = "forward",
                        "forwarding relay operation"
                    );
                    // Best-effort upstream propagation: a forwarding failure must not
                    // tear down the local PUBLISH_NAMESPACE registration for other peers.
                    if forward
                        .publish_namespace(forward_reader)
                        .await
                        .context("failed forwarding PUBLISH_NAMESPACE")
                        .is_err()
                    {
                        metrics::counter!("moq_relay_announce_errors_total", "phase" => "forward")
                            .increment(1);
                        tracing::warn!(
                            operation = "publish_namespace",
                            source = "configured_upstream",
                            stage = "forward",
                            "relay operation failed"
                        );
                    }
                    Ok(())
                }
                .boxed(),
            );
        }

        // Fan out the PUBLISH_NAMESPACE to peer relays that the coordinator
        // oracle reports as having matching SUBSCRIBE_NAMESPACE interest. The
        // coordinator already excludes this relay (the caller) and the inbound
        // source peer, so every returned relay is a distinct downstream peer and
        // we can push to all of them without creating a forwarding loop.
        let subscriber_relays = match self
            .coordinator
            .lookup_namespace_subscribers(
                self.context.scope(),
                &published_ns.namespace,
                &coordinator_context,
            )
            .await
        {
            Ok(relays) => relays,
            Err(err) => {
                metrics::counter!("moq_relay_announce_errors_total", "phase" => "coordinator_lookup")
                    .increment(1);
                return Err(err.into());
            }
        };

        for relay in subscriber_relays {
            let remotes = self.remotes.clone();
            // The forwarding API uses the moq-transport Tracks helper as an
            // adapter for the outgoing publish_namespace call; it is not the
            // relay-local registry.
            let (_, _request, reader) = Tracks::new(published_ns.namespace.clone()).produce();
            tasks.push(
                async move {
                    tracing::info!(
                        operation = "publish_namespace",
                        source = "peer_relay",
                        stage = "forward",
                        "forwarding PUBLISH_NAMESPACE to peer relay"
                    );
                    // Best-effort fan-out: one downstream relay failing must not tear
                    // down the PUBLISH_NAMESPACE registration for the publisher or the
                    // other peer relays.
                    if remotes
                        .publish_namespace(&relay, reader)
                        .await
                        .context("failed forwarding PUBLISH_NAMESPACE to peer relay")
                        .is_err()
                    {
                        metrics::counter!("moq_relay_announce_errors_total", "phase" => "peer_fanout")
                            .increment(1);
                        tracing::warn!(
                            operation = "publish_namespace",
                            source = "peer_relay",
                            stage = "forward",
                            "relay operation failed"
                        );
                    }
                    Ok(())
                }
                .boxed(),
            );
        }

        loop {
            tokio::select! {
                res = published_ns.closed() => {
                    res?;
                    tracing::info!(operation = "publish_namespace", stage = "closed", "relay operation closed");
                    return Ok(());
                },
                Some(TrackRequest { writer, lease, upstream }) = requests.recv() => {
                    let mut subscriber = self.subscriber.clone();

                    tasks.push(async move {
                        tracing::info!(
                            operation = "subscribe",
                            source = "published_namespace",
                            stage = "forward",
                            "forwarding relay operation"
                        );

                        // Hold the subscription explicitly rather than using
                        // `subscribe()`, so it can be dropped — sending
                        // UNSUBSCRIBE — once downstream interest goes away.
                        //
                        // `subscribe_open` resolves once the upstream publisher
                        // answers, so its outcome is exactly what downstream
                        // subscribers are waiting on to satisfy draft-16 §8.4.
                        let subscribe = match subscriber.subscribe_open(writer).await {
                            Ok(subscribe) => {
                                upstream.established();
                                subscribe
                            }
                            Err(err) => {
                                tracing::warn!(
                                    operation = "subscribe",
                                    source = "published_namespace",
                                    stage = "establish",
                                    "relay operation failed"
                                );
                                // Release waiting downstream subscribers with the
                                // upstream reason so they get a REQUEST_ERROR that
                                // matches it, rather than a premature accept.
                                upstream.failed(err);
                                return Ok(());
                            }
                        };

                        tokio::select! {
                            res = subscribe.closed() => {
                                if let Err(_err) = res {
                                    tracing::warn!(
                                        operation = "subscribe",
                                        source = "published_namespace",
                                        stage = "closed",
                                        "relay operation failed"
                                    )
                                }
                            }
                            // The cached track went unwatched long enough to be
                            // evicted, so stop pulling it. Dropping `subscribe`
                            // below sends UNSUBSCRIBE upstream.
                            _ = lease.released() => {
                                tracing::info!(
                                    operation = "subscribe",
                                    source = "published_namespace",
                                    stage = "idle_release",
                                    "releasing upstream subscription for idle cached track"
                                );
                            }
                        }

                        drop(subscribe);

                        Ok(())
                    }.boxed());
                },
                res = tasks.next(), if !tasks.is_empty() => res.unwrap()?,
                else => return Ok(()),
            }
        }
    }

    /// Serve an inbound PUBLISH for one exact track.
    async fn serve_track(mut self, mut publish: PublishReceived) -> Result<(), anyhow::Error> {
        self.authorize(Operation::Publish {
            namespace: publish.namespace().clone(),
        })
        .await?;

        metrics::counter!("moq_relay_published_tracks_total").increment(1);
        tracing::info!(
            operation = "publish",
            stage = "serve",
            "serving relay operation"
        );

        let _publish_permit = match self.publish_track_permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                metrics::counter!("moq_relay_publish_errors_total", "phase" => "session_limit")
                    .increment(1);
                publish.close(ServeError::Closed(RequestErrorCode::InternalError as u64));
                return Err(ServeError::Cancel.into());
            }
        };

        let namespace = publish.namespace().clone();
        let track_name = publish.name().clone();

        // Take the reader first, then follow the same order as PUBLISH_NAMESPACE:
        // local registration → coordinator registration → PUBLISH_OK.
        #[cfg(test)]
        if let Some(probe) = &self.effect_probe {
            probe
                .publish_reader_extractions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let reader = match publish.take_reader() {
            Ok(reader) => reader,
            Err(err) => {
                metrics::counter!("moq_relay_publish_errors_total", "phase" => "take_reader")
                    .increment(1);
                return Err(err.into());
            }
        };

        #[cfg(test)]
        if let Some(probe) = &self.effect_probe {
            probe
                .local_track_registrations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let _registration = match self
            .locals
            .register_track(self.context.scope(), reader)
            .await
        {
            Ok(registration) => registration,
            Err(err) => {
                metrics::counter!("moq_relay_publish_errors_total", "phase" => "local_register")
                    .increment(1);
                if err
                    .downcast_ref::<ServeError>()
                    .is_some_and(|err| matches!(err, ServeError::Duplicate))
                {
                    publish.close(ServeError::Duplicate);
                    return Err(ServeError::Duplicate.into());
                }
                return Err(err);
            }
        };

        let track_string = track_name.to_string();
        let _track_registration = match self
            .coordinator
            .register_track(self.context.scope(), &namespace, &track_string)
            .await
        {
            Ok(registration) => registration,
            Err(err) => {
                metrics::counter!("moq_relay_publish_errors_total", "phase" => "coordinator_register")
                    .increment(1);
                publish.close(ServeError::Closed(RequestErrorCode::InternalError as u64));
                return Err(err.into());
            }
        };

        #[cfg(test)]
        if let Some(probe) = &self.effect_probe {
            probe
                .positive_responses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Err(err) = publish.accept(true) {
            metrics::counter!("moq_relay_publish_errors_total", "phase" => "send_ok").increment(1);
            return Err(err.into());
        }

        tracing::debug!(
            operation = "publish",
            stage = "registered",
            "processed relay operation"
        );

        publish.closed().await?;
        tracing::info!(
            operation = "publish",
            stage = "closed",
            "relay operation closed"
        );

        Ok(())
    }
}
