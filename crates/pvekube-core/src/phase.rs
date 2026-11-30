//! The shared phase runner: every provisioning step implements [`Phase`]
//! (`check`/`apply`/`verify`) and one generic runner provides ordering,
//! retries, timeouts, logging, and events (PRD section 9.2).
//!
//! The runner is IO-agnostic: phases capture their own Proxmox/SSH handles
//! at construction, so tests drive them against mocks.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::events::{EventBus, PhaseEvent, PhaseId, PhaseOutcome};

#[derive(Debug, Clone, thiserror::Error)]
pub enum PhaseError {
    /// Unrecoverable; the run stops immediately.
    #[error("{0}")]
    Fatal(String),
    /// Transient; the runner retries with backoff.
    #[error("{0}")]
    Retryable(String),
    /// The run was cancelled (Ctrl-C, SIGTERM).
    #[error("cancelled")]
    Cancelled,
}

impl PhaseError {
    pub fn fatal(message: impl Into<String>) -> Self {
        Self::Fatal(message.into())
    }

    pub fn retryable(message: impl Into<String>) -> Self {
        Self::Retryable(message.into())
    }
}

/// One provisioning step in the pipeline.
#[async_trait]
pub trait Phase: Send + Sync {
    /// Static identifier used in events, logs, and state records.
    fn id(&self) -> PhaseId;

    /// Upper bound for one `apply` attempt.
    fn timeout(&self) -> Duration {
        Duration::from_secs(15 * 60)
    }

    /// Cheap check whether this phase's work is already done; a `true`
    /// result skips `apply`/`verify` (idempotent re-runs).
    async fn check(&self) -> Result<bool, PhaseError>;

    /// Do the work. Progress and log lines go out on the event bus.
    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError>;

    /// Confirm the work landed (called after every successful `apply`).
    async fn verify(&self) -> Result<(), PhaseError>;
}

/// Retry policy for the runner.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    /// First backoff; doubles per attempt up to [`Self::max_backoff`].
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("phase {phase} failed after {attempts} attempt(s): {message}")]
    PhaseFailed {
        phase: PhaseId,
        attempts: u32,
        message: String,
    },
    #[error("run cancelled during phase {phase}")]
    Cancelled { phase: PhaseId },
}

/// Ordered pipeline of phases with retries, timeouts, and events.
pub struct PhaseRunner {
    phases: Vec<Arc<dyn Phase>>,
    retry: RetryPolicy,
}

impl PhaseRunner {
    pub fn new(phases: Vec<Arc<dyn Phase>>, retry: RetryPolicy) -> Self {
        Self { phases, retry }
    }

    /// Run every phase in order, publishing events. Returns after the first
    /// permanently failed phase (or when cancelled); already-converged
    /// phases are skipped, which is what makes `up` resumable.
    pub async fn run(&self, events: &EventBus, cancel: &CancellationToken) -> Result<(), RunError> {
        for phase in &self.phases {
            let outcome = self.run_one(phase, events, cancel).await;
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    let phase = phase.id();
                    events.publish(PhaseEvent::PhaseFinished {
                        phase,
                        outcome: PhaseOutcome::Failed(error.to_string()),
                    });
                    events.publish(PhaseEvent::RunFinished { success: false });
                    return Err(match error {
                        PhaseError::Cancelled => RunError::Cancelled { phase },
                        PhaseError::Fatal(message) | PhaseError::Retryable(message) => {
                            RunError::PhaseFailed {
                                phase,
                                attempts: self.retry.max_attempts,
                                message,
                            }
                        }
                    });
                }
            };
            events.publish(PhaseEvent::PhaseFinished {
                phase: phase.id(),
                outcome,
            });
        }
        events.publish(PhaseEvent::RunFinished { success: true });
        Ok(())
    }

    async fn run_one(
        &self,
        phase: &Arc<dyn Phase>,
        events: &EventBus,
        cancel: &CancellationToken,
    ) -> Result<PhaseOutcome, PhaseError> {
        if cancel.is_cancelled() {
            return Err(PhaseError::Cancelled);
        }

        match phase.check().await {
            Ok(true) => {
                return Ok(PhaseOutcome::Skipped("already converged".to_owned()));
            }
            Ok(false) => {}
            Err(PhaseError::Retryable(message)) => {
                // A failing check is not fatal: proceed to apply.
                events.publish(PhaseEvent::Log {
                    phase: phase.id(),
                    line: format!("check failed, applying anyway: {message}"),
                });
            }
            Err(other) => return Err(other),
        }

        let mut backoff = self.retry.initial_backoff;
        let mut last_error = String::new();
        for attempt in 1..=self.retry.max_attempts {
            events.publish(PhaseEvent::PhaseStarted {
                phase: phase.id(),
                attempt,
            });
            if cancel.is_cancelled() {
                return Err(PhaseError::Cancelled);
            }

            let apply = phase.apply(events);
            let result = match tokio::time::timeout(phase.timeout(), apply).await {
                Ok(result) => result,
                Err(_elapsed) => Err(PhaseError::Retryable(format!(
                    "timed out after {:?}",
                    phase.timeout()
                ))),
            };

            match result {
                Ok(()) => match phase.verify().await {
                    Ok(()) => return Ok(PhaseOutcome::Succeeded),
                    Err(PhaseError::Fatal(message)) => return Err(PhaseError::Fatal(message)),
                    Err(other) => {
                        last_error = other.to_string();
                        events.publish(PhaseEvent::Log {
                            phase: phase.id(),
                            line: format!("verify failed: {other}"),
                        });
                    }
                },
                Err(PhaseError::Fatal(message)) => return Err(PhaseError::Fatal(message)),
                Err(PhaseError::Cancelled) => return Err(PhaseError::Cancelled),
                Err(PhaseError::Retryable(message)) => {
                    last_error = message.clone();
                    events.publish(PhaseEvent::Log {
                        phase: phase.id(),
                        line: format!("attempt {attempt} failed: {message}"),
                    });
                }
            }

            if attempt < self.retry.max_attempts {
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    () = cancel.cancelled() => return Err(PhaseError::Cancelled),
                }
                backoff = (backoff * 2).min(self.retry.max_backoff);
            }
        }

        Err(PhaseError::Retryable(format!(
            "did not converge within {} attempts: {last_error}",
            self.retry.max_attempts
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct ScriptedPhase {
        id: PhaseId,
        check_result: Result<bool, PhaseError>,
        apply_failures: AtomicU32,
        verify_ok: bool,
        applied: AtomicU32,
    }

    impl ScriptedPhase {
        fn base(id: PhaseId, converged: bool, failures: u32) -> Self {
            Self {
                id,
                check_result: Ok(converged),
                apply_failures: AtomicU32::new(failures),
                verify_ok: true,
                applied: AtomicU32::new(0),
            }
        }

        fn ok(id: PhaseId) -> Arc<Self> {
            Arc::new(Self::base(id, false, 0))
        }

        fn flaky(id: PhaseId, failures: u32) -> Arc<Self> {
            Arc::new(Self::base(id, false, failures))
        }

        fn converged(id: PhaseId) -> Arc<Self> {
            Arc::new(Self::base(id, true, 0))
        }
    }

    #[async_trait]
    impl Phase for ScriptedPhase {
        fn id(&self) -> PhaseId {
            self.id
        }

        fn timeout(&self) -> Duration {
            Duration::from_secs(2)
        }

        async fn check(&self) -> Result<bool, PhaseError> {
            self.check_result.clone()
        }

        async fn apply(&self, _events: &EventBus) -> Result<(), PhaseError> {
            self.applied.fetch_add(1, Ordering::SeqCst);
            let remaining = self.apply_failures.fetch_sub(1, Ordering::SeqCst);
            if remaining > 1 {
                return Err(PhaseError::Retryable("injected failure".to_owned()));
            }
            Ok(())
        }

        async fn verify(&self) -> Result<(), PhaseError> {
            if self.verify_ok {
                Ok(())
            } else {
                Err(PhaseError::Retryable("verify broken".to_owned()))
            }
        }
    }

    fn fast_policy() -> RetryPolicy {
        RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        }
    }

    #[tokio::test]
    async fn runs_phases_in_order_and_publishes_events() {
        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let runner = PhaseRunner::new(
            vec![ScriptedPhase::ok("first"), ScriptedPhase::ok("second")],
            fast_policy(),
        );
        let cancel = CancellationToken::new();
        runner.run(&bus, &cancel).await.expect("run");

        let mut phases = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let PhaseEvent::PhaseFinished { phase, outcome } = event {
                phases.push((phase, outcome));
            }
        }
        assert_eq!(phases[0].0, "first");
        assert_eq!(phases[1].0, "second");
        assert!(phases[0].1.is_success());
    }

    #[tokio::test]
    async fn converged_phase_is_skipped() {
        let bus = EventBus::new(64);
        let phase = ScriptedPhase::converged("already-done");
        let runner = PhaseRunner::new(vec![Arc::clone(&phase) as Arc<dyn Phase>], fast_policy());
        runner
            .run(&bus, &CancellationToken::new())
            .await
            .expect("run");
        assert_eq!(phase.applied.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn retryable_failures_are_retried() {
        let bus = EventBus::new(64);
        let phase = ScriptedPhase::flaky("flaky", 2);
        let runner = PhaseRunner::new(vec![Arc::clone(&phase) as Arc<dyn Phase>], fast_policy());
        runner
            .run(&bus, &CancellationToken::new())
            .await
            .expect("run");
        assert!(phase.applied.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn permanent_failure_stops_the_run() {
        #[derive(Debug, Default)]
        struct AlwaysFails;
        #[async_trait]
        impl Phase for AlwaysFails {
            fn id(&self) -> PhaseId {
                "always-fails"
            }
            async fn check(&self) -> Result<bool, PhaseError> {
                Ok(false)
            }
            async fn apply(&self, _events: &EventBus) -> Result<(), PhaseError> {
                Err(PhaseError::Fatal("boom".to_owned()))
            }
            async fn verify(&self) -> Result<(), PhaseError> {
                Ok(())
            }
        }

        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let runner = PhaseRunner::new(vec![Arc::new(AlwaysFails)], fast_policy());
        let error = runner
            .run(&bus, &CancellationToken::new())
            .await
            .expect_err("fatal");
        assert!(error.to_string().contains("boom"), "{error}");
        // RunFinished{success:false} is published.
        loop {
            match rx.try_recv() {
                Ok(PhaseEvent::RunFinished { success }) => {
                    assert!(!success);
                    break;
                }
                Ok(_) => continue,
                Err(_) => panic!("missing RunFinished event"),
            }
        }
    }

    #[tokio::test]
    async fn cancellation_stops_before_next_attempt() {
        let bus = EventBus::new(64);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let runner = PhaseRunner::new(vec![ScriptedPhase::ok("never")], fast_policy());
        let error = runner.run(&bus, &cancel).await.expect_err("cancelled");
        assert!(matches!(error, RunError::Cancelled { .. }));
    }
}
