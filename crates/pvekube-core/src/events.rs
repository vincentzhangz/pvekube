//! Typed phase events shared by the runner and its renderers.
//!
//! The phase runner publishes [`PhaseEvent`]s on a broadcast channel; the
//! headless renderer and (later) the TUI are interchangeable subscribers
//! (PRD section 9.2). Core stays free of any UI dependency.

use tokio::sync::broadcast;

/// Static identifier of a pipeline phase (e.g. `"ensure-template"`).
pub type PhaseId = &'static str;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseOutcome {
    Succeeded,
    Failed(String),
    Skipped(String),
}

impl PhaseOutcome {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Succeeded | Self::Skipped(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseEvent {
    PhaseStarted {
        phase: PhaseId,
        attempt: u32,
    },
    PhaseFinished {
        phase: PhaseId,
        outcome: PhaseOutcome,
    },
    /// A log line produced by a phase (already redacted upstream).
    Log {
        phase: PhaseId,
        line: String,
    },
    RunFinished {
        success: bool,
    },
}

#[derive(Debug, Clone)]
pub struct EventBus {
    tx: broadcast::Sender<PhaseEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

/// Subscriber backlog; slow renderers drop oldest events rather than
/// blocking the runner.
pub const DEFAULT_CAPACITY: usize = 1024;

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self { tx }
    }

    /// Publish an event; a missing subscriber is not an error.
    pub fn publish(&self, event: PhaseEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PhaseEvent> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribers_receive_published_events() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        bus.publish(PhaseEvent::PhaseStarted {
            phase: "ensure-template",
            attempt: 1,
        });
        let received = rx.blocking_recv().expect("event");
        assert_eq!(
            received,
            PhaseEvent::PhaseStarted {
                phase: "ensure-template",
                attempt: 1
            }
        );
    }

    #[test]
    fn publishing_without_subscribers_is_not_an_error() {
        let bus = EventBus::default();
        bus.publish(PhaseEvent::RunFinished { success: true });
    }
}
