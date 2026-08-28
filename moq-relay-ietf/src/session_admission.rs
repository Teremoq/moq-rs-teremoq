// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

/// Configuration for bounded inbound relay sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelaySessionLimits {
    max_inbound_sessions: usize,
    max_outbound_sessions: usize,
    shutdown_timeout: Duration,
}

impl RelaySessionLimits {
    /// Validate relay-global session capacity and the coordinated shutdown budget.
    pub fn new(
        max_inbound_sessions: usize,
        max_outbound_sessions: usize,
        shutdown_timeout: Duration,
    ) -> Result<Self, RelaySessionLimitsError> {
        if max_inbound_sessions == 0 {
            return Err(RelaySessionLimitsError::ZeroInboundSessions);
        }
        if max_outbound_sessions == 0 {
            return Err(RelaySessionLimitsError::ZeroOutboundSessions);
        }
        if max_inbound_sessions > Semaphore::MAX_PERMITS {
            return Err(RelaySessionLimitsError::TooManyInboundSessions {
                requested: max_inbound_sessions,
                maximum: Semaphore::MAX_PERMITS,
            });
        }
        if max_outbound_sessions > Semaphore::MAX_PERMITS {
            return Err(RelaySessionLimitsError::TooManyOutboundSessions {
                requested: max_outbound_sessions,
                maximum: Semaphore::MAX_PERMITS,
            });
        }
        if shutdown_timeout.is_zero() {
            return Err(RelaySessionLimitsError::ZeroShutdownTimeout);
        }
        if tokio::time::Instant::now()
            .checked_add(shutdown_timeout)
            .is_none()
        {
            return Err(RelaySessionLimitsError::ShutdownTimeoutTooLarge);
        }

        Ok(Self {
            max_inbound_sessions,
            max_outbound_sessions,
            shutdown_timeout,
        })
    }

    /// Maximum concurrent inbound sessions across all relay endpoints.
    pub fn max_inbound_sessions(self) -> usize {
        self.max_inbound_sessions
    }

    /// Maximum concurrent outbound announce and pooled remote sessions.
    pub fn max_outbound_sessions(self) -> usize {
        self.max_outbound_sessions
    }

    /// Single monotonic budget used to drain every root owned by bounded mode.
    pub fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }
}

/// Immediate outbound root rejection in explicitly bounded relay mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("outbound relay session capacity reached")]
pub struct RelayOutboundCapacityError;

/// Invalid bounded relay configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RelaySessionLimitsError {
    #[error("max_inbound_sessions must be non-zero")]
    ZeroInboundSessions,
    #[error("max_outbound_sessions must be non-zero")]
    ZeroOutboundSessions,
    #[error("max_inbound_sessions exceeds the Tokio semaphore maximum ({requested} > {maximum})")]
    TooManyInboundSessions { requested: usize, maximum: usize },
    #[error("max_outbound_sessions exceeds the Tokio semaphore maximum ({requested} > {maximum})")]
    TooManyOutboundSessions { requested: usize, maximum: usize },
    #[error("shutdown_timeout must be non-zero")]
    ZeroShutdownTimeout,
    #[error("shutdown_timeout does not fit the monotonic clock")]
    ShutdownTimeoutTooLarge,
}

/// Read-only relay-global session admission handle.
#[derive(Clone)]
pub struct RelayInboundSessionMonitor {
    state: Arc<SessionAdmissionState>,
}

impl RelayInboundSessionMonitor {
    /// Return a low-cardinality snapshot without peer or protocol identifiers.
    pub fn snapshot(&self) -> RelayInboundSessionSnapshot {
        self.state.snapshot().into_inbound()
    }
}

impl fmt::Debug for RelayInboundSessionMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayInboundSessionMonitor")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

/// Schema-versioned counters for inbound sessions owned by bounded relay mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayInboundSessionSnapshot {
    pub schema_version: u16,
    pub limit: usize,
    pub active_inbound_sessions: usize,
    pub inflight_inbound_futures: usize,
    pub available_inbound_sessions: usize,
    pub high_watermark_inbound_sessions: usize,
    pub admitted_total: u64,
    pub rejected_capacity_total: u64,
    pub clean_close_total: u64,
    pub setup_error_total: u64,
    pub run_error_total: u64,
    pub cancelled_total: u64,
    pub panicked_total: u64,
    pub forced_shutdown_total: u64,
    pub terminal_total: u64,
    pub shutdown_state: RelayShutdownState,
}

/// Read-only counters for bounded outbound announce and remote sessions.
#[derive(Clone)]
pub struct RelayOutboundSessionMonitor {
    state: Arc<SessionAdmissionState>,
}

impl RelayOutboundSessionMonitor {
    pub fn snapshot(&self) -> RelayOutboundSessionSnapshot {
        self.state.snapshot().into_outbound()
    }
}

impl fmt::Debug for RelayOutboundSessionMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayOutboundSessionMonitor")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayOutboundSessionSnapshot {
    pub schema_version: u16,
    pub limit: usize,
    pub active_outbound_sessions: usize,
    pub inflight_outbound_futures: usize,
    pub available_outbound_sessions: usize,
    pub high_watermark_outbound_sessions: usize,
    pub admitted_total: u64,
    pub rejected_capacity_total: u64,
    pub clean_close_total: u64,
    pub setup_error_total: u64,
    pub run_error_total: u64,
    pub cancelled_total: u64,
    pub panicked_total: u64,
    pub forced_shutdown_total: u64,
    pub terminal_total: u64,
    pub shutdown_state: RelayShutdownState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayShutdownState {
    Running,
    Stopping,
    Stopped,
}

/// Stable result returned after bounded shutdown has released every C2 permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayShutdownReport {
    pub schema_version: u16,
    pub deadline_elapsed: bool,
    pub sessions_forced: u64,
    pub inbound: RelayInboundSessionSnapshot,
    pub outbound: RelayOutboundSessionSnapshot,
}

#[derive(Clone)]
pub(crate) struct SessionAdmission {
    state: Arc<SessionAdmissionState>,
}

impl SessionAdmission {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            state: Arc::new(SessionAdmissionState::new(limit)),
        }
    }

    pub(crate) fn inbound_monitor(&self) -> RelayInboundSessionMonitor {
        RelayInboundSessionMonitor {
            state: self.state.clone(),
        }
    }

    pub(crate) fn outbound_monitor(&self) -> RelayOutboundSessionMonitor {
        RelayOutboundSessionMonitor {
            state: self.state.clone(),
        }
    }

    pub(crate) fn try_admit(&self) -> SessionAdmissionDecision {
        let permit = match self.state.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                self.state
                    .rejected_capacity_total
                    .fetch_add(1, Ordering::Relaxed);
                return SessionAdmissionDecision::Capacity;
            }
            Err(TryAcquireError::Closed) => return SessionAdmissionDecision::Closed,
        };

        let active = self.state.active_sessions.fetch_add(1, Ordering::AcqRel) + 1;
        self.state.admitted_total.fetch_add(1, Ordering::Relaxed);
        self.state.update_high_watermark(active);

        SessionAdmissionDecision::Admitted(SessionPermitGuard {
            state: self.state.clone(),
            permit: Some(permit),
            root_started: false,
        })
    }

    pub(crate) fn is_running(&self) -> bool {
        self.state.shutdown_state.load(Ordering::Acquire) == 0
    }

    pub(crate) fn begin_forced_shutdown(&self) {
        // Semaphore::close is the admission linearization point. An acquisition
        // that wins before this call remains an owned root; one that loses
        // observes TryAcquireError::Closed without touching capacity counters.
        self.state.permits.close();
        self.state.forced_shutdown.store(true, Ordering::Release);
        self.state.shutdown_state.store(1, Ordering::Release);
    }

    pub(crate) fn begin_shutdown(&self) {
        // Closing is immediate, idempotent, and wakes no capacity waiter because
        // bounded mode exclusively uses try_acquire_owned.
        self.state.permits.close();
        self.state.shutdown_state.store(1, Ordering::Release);
    }

    pub(crate) fn finish_shutdown(&self) {
        self.state.shutdown_state.store(2, Ordering::Release);
    }
}

pub(crate) enum SessionAdmissionDecision {
    Admitted(SessionPermitGuard),
    Capacity,
    Closed,
}

struct SessionAdmissionState {
    permits: Arc<Semaphore>,
    limit: usize,
    active_sessions: AtomicUsize,
    inflight_futures: AtomicUsize,
    high_watermark: AtomicUsize,
    admitted_total: AtomicU64,
    rejected_capacity_total: AtomicU64,
    clean_close_total: AtomicU64,
    setup_error_total: AtomicU64,
    run_error_total: AtomicU64,
    cancelled_total: AtomicU64,
    panicked_total: AtomicU64,
    forced_shutdown_total: AtomicU64,
    terminal_total: AtomicU64,
    forced_shutdown: AtomicBool,
    shutdown_state: AtomicUsize,
}

impl SessionAdmissionState {
    fn new(limit: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit)),
            limit,
            active_sessions: AtomicUsize::new(0),
            inflight_futures: AtomicUsize::new(0),
            high_watermark: AtomicUsize::new(0),
            admitted_total: AtomicU64::new(0),
            rejected_capacity_total: AtomicU64::new(0),
            clean_close_total: AtomicU64::new(0),
            setup_error_total: AtomicU64::new(0),
            run_error_total: AtomicU64::new(0),
            cancelled_total: AtomicU64::new(0),
            panicked_total: AtomicU64::new(0),
            forced_shutdown_total: AtomicU64::new(0),
            terminal_total: AtomicU64::new(0),
            forced_shutdown: AtomicBool::new(false),
            shutdown_state: AtomicUsize::new(0),
        }
    }

    fn update_high_watermark(&self, active: usize) {
        let mut observed = self.high_watermark.load(Ordering::Relaxed);
        while active > observed {
            match self.high_watermark.compare_exchange_weak(
                observed,
                active,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(current) => observed = current,
            }
        }
    }

    fn snapshot(&self) -> StateSnapshot {
        // A terminal counter is published with Release only after its permit and
        // active gauge have been released. Loading it first with Acquire makes a
        // newly observed terminal order before the gauges read below.
        let terminal_total = self.terminal_total.load(Ordering::Acquire);
        StateSnapshot {
            schema_version: 1,
            limit: self.limit,
            active_sessions: self.active_sessions.load(Ordering::Acquire),
            inflight_futures: self.inflight_futures.load(Ordering::Acquire),
            available_sessions: self.permits.available_permits(),
            high_watermark: self.high_watermark.load(Ordering::Relaxed),
            admitted_total: self.admitted_total.load(Ordering::Relaxed),
            rejected_capacity_total: self.rejected_capacity_total.load(Ordering::Relaxed),
            clean_close_total: self.clean_close_total.load(Ordering::Relaxed),
            setup_error_total: self.setup_error_total.load(Ordering::Relaxed),
            run_error_total: self.run_error_total.load(Ordering::Relaxed),
            cancelled_total: self.cancelled_total.load(Ordering::Relaxed),
            panicked_total: self.panicked_total.load(Ordering::Relaxed),
            forced_shutdown_total: self.forced_shutdown_total.load(Ordering::Relaxed),
            terminal_total,
            shutdown_state: match self.shutdown_state.load(Ordering::Acquire) {
                0 => RelayShutdownState::Running,
                1 => RelayShutdownState::Stopping,
                _ => RelayShutdownState::Stopped,
            },
        }
    }
}

struct StateSnapshot {
    schema_version: u16,
    limit: usize,
    active_sessions: usize,
    inflight_futures: usize,
    available_sessions: usize,
    high_watermark: usize,
    admitted_total: u64,
    rejected_capacity_total: u64,
    clean_close_total: u64,
    setup_error_total: u64,
    run_error_total: u64,
    cancelled_total: u64,
    panicked_total: u64,
    forced_shutdown_total: u64,
    terminal_total: u64,
    shutdown_state: RelayShutdownState,
}

impl StateSnapshot {
    fn into_inbound(self) -> RelayInboundSessionSnapshot {
        RelayInboundSessionSnapshot {
            schema_version: self.schema_version,
            limit: self.limit,
            active_inbound_sessions: self.active_sessions,
            inflight_inbound_futures: self.inflight_futures,
            available_inbound_sessions: self.available_sessions,
            high_watermark_inbound_sessions: self.high_watermark,
            admitted_total: self.admitted_total,
            rejected_capacity_total: self.rejected_capacity_total,
            clean_close_total: self.clean_close_total,
            setup_error_total: self.setup_error_total,
            run_error_total: self.run_error_total,
            cancelled_total: self.cancelled_total,
            panicked_total: self.panicked_total,
            forced_shutdown_total: self.forced_shutdown_total,
            terminal_total: self.terminal_total,
            shutdown_state: self.shutdown_state,
        }
    }

    fn into_outbound(self) -> RelayOutboundSessionSnapshot {
        RelayOutboundSessionSnapshot {
            schema_version: self.schema_version,
            limit: self.limit,
            active_outbound_sessions: self.active_sessions,
            inflight_outbound_futures: self.inflight_futures,
            available_outbound_sessions: self.available_sessions,
            high_watermark_outbound_sessions: self.high_watermark,
            admitted_total: self.admitted_total,
            rejected_capacity_total: self.rejected_capacity_total,
            clean_close_total: self.clean_close_total,
            setup_error_total: self.setup_error_total,
            run_error_total: self.run_error_total,
            cancelled_total: self.cancelled_total,
            panicked_total: self.panicked_total,
            forced_shutdown_total: self.forced_shutdown_total,
            terminal_total: self.terminal_total,
            shutdown_state: self.shutdown_state,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SessionTerminal {
    Completed,
    SetupError,
    RunError,
    Cancelled,
    Panicked,
    ForcedShutdown,
}

pub(crate) struct SessionPermitGuard {
    state: Arc<SessionAdmissionState>,
    permit: Option<OwnedSemaphorePermit>,
    root_started: bool,
}

impl SessionPermitGuard {
    pub(crate) fn mark_root_started(&mut self) {
        if !self.root_started {
            self.root_started = true;
            self.state.inflight_futures.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn finish(mut self, terminal: SessionTerminal) {
        self.release_and_record(terminal);
    }

    fn release_and_record(&mut self, terminal: SessionTerminal) {
        let Some(permit) = self.permit.take() else {
            return;
        };

        // The gauges and capacity become available before any terminal event
        // is published. This ordering is intentionally observable
        // cross-thread: observing a terminal also observes both decrements and
        // the released permit.
        self.state.active_sessions.fetch_sub(1, Ordering::AcqRel);
        if self.root_started {
            self.state.inflight_futures.fetch_sub(1, Ordering::AcqRel);
            self.root_started = false;
        }
        drop(permit);
        match terminal {
            SessionTerminal::Completed => &self.state.clean_close_total,
            SessionTerminal::SetupError => &self.state.setup_error_total,
            SessionTerminal::RunError => &self.state.run_error_total,
            SessionTerminal::Cancelled => &self.state.cancelled_total,
            SessionTerminal::Panicked => &self.state.panicked_total,
            SessionTerminal::ForcedShutdown => &self.state.forced_shutdown_total,
        }
        .fetch_add(1, Ordering::Relaxed);
        self.state.terminal_total.fetch_add(1, Ordering::Release);
    }
}

impl Drop for SessionPermitGuard {
    fn drop(&mut self) {
        let terminal = if self.state.forced_shutdown.load(Ordering::Acquire) {
            SessionTerminal::ForcedShutdown
        } else {
            SessionTerminal::Cancelled
        };
        self.release_and_record(terminal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C2_TEST_WATCHDOG: Duration = Duration::from_secs(10);

    fn admitted(decision: SessionAdmissionDecision, message: &str) -> SessionPermitGuard {
        match decision {
            SessionAdmissionDecision::Admitted(permit) => permit,
            SessionAdmissionDecision::Capacity | SessionAdmissionDecision::Closed => {
                panic!("{message}")
            }
        }
    }

    fn test_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now()
            .checked_add(C2_TEST_WATCHDOG)
            .expect("test watchdog fits the monotonic clock")
    }

    #[test]
    fn c2_limits_validate_zero_and_tokio_max_without_panicking() {
        assert_eq!(
            RelaySessionLimits::new(0, 1, Duration::from_secs(1)),
            Err(RelaySessionLimitsError::ZeroInboundSessions)
        );
        assert_eq!(
            RelaySessionLimits::new(1, 0, Duration::from_secs(1)),
            Err(RelaySessionLimitsError::ZeroOutboundSessions)
        );
        assert_eq!(
            RelaySessionLimits::new(1, 1, Duration::ZERO),
            Err(RelaySessionLimitsError::ZeroShutdownTimeout)
        );
        assert!(RelaySessionLimits::new(
            Semaphore::MAX_PERMITS,
            Semaphore::MAX_PERMITS,
            Duration::from_secs(1),
        )
        .is_ok());

        let excessive = std::panic::catch_unwind(|| {
            RelaySessionLimits::new(Semaphore::MAX_PERMITS + 1, 1, Duration::from_secs(1))
        })
        .expect("validation must run before Tokio's semaphore constructor");
        assert_eq!(
            excessive,
            Err(RelaySessionLimitsError::TooManyInboundSessions {
                requested: Semaphore::MAX_PERMITS + 1,
                maximum: Semaphore::MAX_PERMITS,
            })
        );

        let excessive_outbound = std::panic::catch_unwind(|| {
            RelaySessionLimits::new(1, Semaphore::MAX_PERMITS + 1, Duration::from_secs(1))
        })
        .expect("outbound validation must precede semaphore construction");
        assert_eq!(
            excessive_outbound,
            Err(RelaySessionLimitsError::TooManyOutboundSessions {
                requested: Semaphore::MAX_PERMITS + 1,
                maximum: Semaphore::MAX_PERMITS,
            })
        );
    }

    #[test]
    fn c2_global_n_plus_one_is_immediate_and_capacity_recovers() {
        let admission = SessionAdmission::new(2);
        let mut first = admitted(admission.try_admit(), "first permit");
        first.mark_root_started();
        let mut second = admitted(admission.try_admit(), "second permit");
        second.mark_root_started();
        assert!(matches!(
            admission.try_admit(),
            SessionAdmissionDecision::Capacity
        ));

        let snapshot = admission.inbound_monitor().snapshot();
        assert_eq!(snapshot.active_inbound_sessions, 2);
        assert_eq!(snapshot.inflight_inbound_futures, 2);
        assert_eq!(snapshot.available_inbound_sessions, 0);
        assert_eq!(snapshot.admitted_total, 2);
        assert_eq!(snapshot.rejected_capacity_total, 1);
        assert_eq!(snapshot.terminal_total, 0);

        first.finish(SessionTerminal::Completed);
        let mut recovered = admitted(admission.try_admit(), "capacity recovered");
        recovered.mark_root_started();
        second.finish(SessionTerminal::SetupError);
        recovered.finish(SessionTerminal::RunError);

        let snapshot = admission.inbound_monitor().snapshot();
        assert_eq!(snapshot.active_inbound_sessions, 0);
        assert_eq!(snapshot.inflight_inbound_futures, 0);
        assert_eq!(snapshot.available_inbound_sessions, 2);
        assert_eq!(snapshot.clean_close_total, 1);
        assert_eq!(snapshot.setup_error_total, 1);
        assert_eq!(snapshot.run_error_total, 1);
        assert_eq!(snapshot.terminal_total, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_terminal_is_observed_only_after_capacity_is_released() {
        let watchdog = test_deadline();
        let admission = SessionAdmission::new(1);
        let mut guard = admitted(admission.try_admit(), "permit available");
        guard.mark_root_started();
        let observer = admission.inbound_monitor();

        tokio::time::timeout_at(watchdog, async move {
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let observer_task = tokio::spawn(async move {
                ready_tx
                    .send(())
                    .expect("observer readiness receiver exists");
                loop {
                    let snapshot = observer.snapshot();
                    if snapshot.terminal_total == 1 {
                        assert_eq!(snapshot.active_inbound_sessions, 0);
                        assert_eq!(snapshot.inflight_inbound_futures, 0);
                        assert_eq!(snapshot.available_inbound_sessions, 1);
                        return;
                    }
                    tokio::task::yield_now().await;
                }
            });
            ready_rx.await.expect("observer must start before terminal");
            guard.finish(SessionTerminal::Completed);
            observer_task
                .await
                .expect("snapshot observer must not panic");
        })
        .await
        .expect("release-order watchdog elapsed");
    }

    #[test]
    fn c2_cancellation_drop_and_forced_drop_are_exactly_once() {
        let admission = SessionAdmission::new(2);
        drop(admitted(admission.try_admit(), "cancellation permit"));
        let forced = admitted(admission.try_admit(), "forced permit");
        admission.begin_forced_shutdown();
        assert!(matches!(
            admission.try_admit(),
            SessionAdmissionDecision::Closed
        ));
        drop(forced);

        let snapshot = admission.inbound_monitor().snapshot();
        assert_eq!(snapshot.cancelled_total, 1);
        assert_eq!(snapshot.forced_shutdown_total, 1);
        assert_eq!(snapshot.terminal_total, 2);
        assert_eq!(snapshot.active_inbound_sessions, 0);
        assert_eq!(snapshot.available_inbound_sessions, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_stop_and_admit_are_linearized_in_both_controlled_orders() {
        let watchdog = test_deadline();
        tokio::time::timeout_at(watchdog, async {
            let stop_first = SessionAdmission::new(1);
            let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel();
            let stopper = {
                let admission = stop_first.clone();
                tokio::spawn(async move {
                    admission.begin_shutdown();
                    stopped_tx.send(()).expect("admitter remains present");
                })
            };
            let admitter = {
                let admission = stop_first.clone();
                tokio::spawn(async move {
                    stopped_rx.await.expect("stopper must signal");
                    admission.try_admit()
                })
            };
            stopper.await.expect("stopper must not panic");
            assert!(matches!(
                admitter.await.expect("admitter must not panic"),
                SessionAdmissionDecision::Closed
            ));
            let snapshot = stop_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.admitted_total, 0);
            assert_eq!(snapshot.rejected_capacity_total, 0);
            assert_eq!(snapshot.terminal_total, 0);
            assert_eq!(snapshot.active_inbound_sessions, 0);
            assert_eq!(snapshot.available_inbound_sessions, 1);

            let admit_first = SessionAdmission::new(1);
            let (admitted_tx, admitted_rx) = tokio::sync::oneshot::channel();
            let admitter = {
                let admission = admit_first.clone();
                tokio::spawn(async move {
                    let permit = admitted(admission.try_admit(), "admit-first permit");
                    admitted_tx.send(()).expect("stopper remains present");
                    permit
                })
            };
            let stopper = {
                let admission = admit_first.clone();
                tokio::spawn(async move {
                    admitted_rx.await.expect("admitter must signal");
                    admission.begin_shutdown();
                })
            };
            let permit = admitter.await.expect("admitter must not panic");
            stopper.await.expect("stopper must not panic");
            assert!(matches!(
                admit_first.try_admit(),
                SessionAdmissionDecision::Closed
            ));
            permit.finish(SessionTerminal::Completed);
            let snapshot = admit_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.admitted_total, 1);
            assert_eq!(snapshot.rejected_capacity_total, 0);
            assert_eq!(snapshot.clean_close_total, 1);
            assert_eq!(snapshot.terminal_total, 1);
            assert_eq!(snapshot.active_inbound_sessions, 0);
            assert_eq!(snapshot.available_inbound_sessions, 1);
        })
        .await
        .expect("stop/admit watchdog elapsed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_release_and_admit_are_discriminating_in_both_controlled_orders() {
        let watchdog = test_deadline();
        tokio::time::timeout_at(watchdog, async {
            let release_first = SessionAdmission::new(1);
            let held = admitted(release_first.try_admit(), "release-first held permit");
            let (released_tx, released_rx) = tokio::sync::oneshot::channel();
            let releaser = tokio::spawn(async move {
                held.finish(SessionTerminal::Completed);
                released_tx.send(()).expect("admitter remains present");
            });
            let admitter = {
                let admission = release_first.clone();
                tokio::spawn(async move {
                    released_rx.await.expect("release must signal");
                    admitted(admission.try_admit(), "release-before-admit permit")
                })
            };
            releaser.await.expect("releaser must not panic");
            admitter
                .await
                .expect("admitter must not panic")
                .finish(SessionTerminal::Cancelled);
            let snapshot = release_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.admitted_total, 2);
            assert_eq!(snapshot.clean_close_total, 1);
            assert_eq!(snapshot.cancelled_total, 1);
            assert_eq!(snapshot.terminal_total, 2);
            assert_eq!(snapshot.active_inbound_sessions, 0);
            assert_eq!(snapshot.available_inbound_sessions, 1);

            let admit_first = SessionAdmission::new(1);
            let held = admitted(admit_first.try_admit(), "admit-first held permit");
            let (attempted_tx, attempted_rx) = tokio::sync::oneshot::channel();
            let admitter = {
                let admission = admit_first.clone();
                tokio::spawn(async move {
                    let decision = admission.try_admit();
                    attempted_tx.send(()).expect("releaser remains present");
                    decision
                })
            };
            let releaser = tokio::spawn(async move {
                attempted_rx.await.expect("admission attempt must signal");
                held.finish(SessionTerminal::Completed);
            });
            assert!(matches!(
                admitter.await.expect("admitter must not panic"),
                SessionAdmissionDecision::Capacity
            ));
            releaser.await.expect("releaser must not panic");
            admitted(admit_first.try_admit(), "capacity must recover")
                .finish(SessionTerminal::Cancelled);
            let snapshot = admit_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.admitted_total, 2);
            assert_eq!(snapshot.rejected_capacity_total, 1);
            assert_eq!(snapshot.terminal_total, 2);
            assert_eq!(snapshot.active_inbound_sessions, 0);
            assert_eq!(snapshot.available_inbound_sessions, 1);
        })
        .await
        .expect("release/admit watchdog elapsed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_terminal_and_shutdown_are_exactly_once_in_both_controlled_orders() {
        let watchdog = test_deadline();
        tokio::time::timeout_at(watchdog, async {
            let terminal_first = SessionAdmission::new(1);
            let terminal_guard = admitted(terminal_first.try_admit(), "terminal-first permit");
            let (terminal_tx, terminal_rx) = tokio::sync::oneshot::channel();
            let terminal_task = tokio::spawn(async move {
                terminal_guard.finish(SessionTerminal::Completed);
                terminal_tx.send(()).expect("shutdown task remains present");
            });
            let shutdown_task = {
                let admission = terminal_first.clone();
                tokio::spawn(async move {
                    terminal_rx.await.expect("terminal task must signal");
                    admission.begin_forced_shutdown();
                })
            };
            terminal_task.await.expect("terminal task must not panic");
            shutdown_task.await.expect("shutdown task must not panic");
            let snapshot = terminal_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.clean_close_total, 1);
            assert_eq!(snapshot.forced_shutdown_total, 0);
            assert_eq!(snapshot.terminal_total, 1);

            let shutdown_first = SessionAdmission::new(1);
            let shutdown_guard = admitted(shutdown_first.try_admit(), "shutdown-first permit");
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            let shutdown_task = {
                let admission = shutdown_first.clone();
                tokio::spawn(async move {
                    admission.begin_forced_shutdown();
                    shutdown_tx.send(()).expect("terminal task remains present");
                })
            };
            let terminal_task = tokio::spawn(async move {
                shutdown_rx.await.expect("shutdown task must signal");
                drop(shutdown_guard);
            });
            shutdown_task.await.expect("shutdown task must not panic");
            terminal_task.await.expect("terminal task must not panic");
            let snapshot = shutdown_first.inbound_monitor().snapshot();
            assert_eq!(snapshot.clean_close_total, 0);
            assert_eq!(snapshot.forced_shutdown_total, 1);
            assert_eq!(snapshot.terminal_total, 1);
            assert_eq!(snapshot.active_inbound_sessions, 0);
            assert_eq!(snapshot.available_inbound_sessions, 1);
        })
        .await
        .expect("terminal/shutdown watchdog elapsed");
    }

    #[test]
    fn c2_mixed_terminal_vector_satisfies_the_quiescent_equation() {
        let admission = SessionAdmission::new(6);
        let mut guards = (0..6)
            .map(|_| {
                let mut guard = admitted(admission.try_admit(), "mixed terminal permit");
                guard.mark_root_started();
                guard
            })
            .collect::<Vec<_>>();

        guards
            .pop()
            .expect("completed guard")
            .finish(SessionTerminal::Completed);
        guards
            .pop()
            .expect("setup-error guard")
            .finish(SessionTerminal::SetupError);
        guards
            .pop()
            .expect("run-error guard")
            .finish(SessionTerminal::RunError);
        guards
            .pop()
            .expect("cancelled guard")
            .finish(SessionTerminal::Cancelled);
        guards
            .pop()
            .expect("panicked guard")
            .finish(SessionTerminal::Panicked);
        admission.begin_forced_shutdown();
        drop(guards.pop().expect("forced guard"));

        let snapshot = admission.inbound_monitor().snapshot();
        assert_eq!(snapshot.admitted_total, 6);
        assert_eq!(snapshot.clean_close_total, 1);
        assert_eq!(snapshot.setup_error_total, 1);
        assert_eq!(snapshot.run_error_total, 1);
        assert_eq!(snapshot.cancelled_total, 1);
        assert_eq!(snapshot.panicked_total, 1);
        assert_eq!(snapshot.forced_shutdown_total, 1);
        assert_eq!(snapshot.terminal_total, 6);
        assert_eq!(snapshot.active_inbound_sessions, 0);
        assert_eq!(snapshot.inflight_inbound_futures, 0);
        assert_eq!(snapshot.available_inbound_sessions, 6);
    }

    #[test]
    fn c2_monitor_debug_contains_only_fixed_low_cardinality_fields() {
        let rendered = format!("{:?}", SessionAdmission::new(1).inbound_monitor());
        for forbidden in [
            "ip=",
            "cid=",
            "sni=",
            "path=",
            "namespace=",
            "certificate",
            "identity",
        ] {
            assert!(!rendered.to_ascii_lowercase().contains(forbidden));
        }
    }
}
