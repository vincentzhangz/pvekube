//! Terminal UI for pvekube: a run view that renders the phase pipeline
//! and live log lines, a status dashboard, and a plain fallback. The TUI
//! is a pure subscriber to the core event stream (PRD section 7.7).

pub mod wizard;

use std::time::Duration;

use pvekube_core::events::{EventBus, PhaseEvent, PhaseId, PhaseOutcome};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph};
use ratatui::{DefaultTerminal, TerminalOptions, Viewport};

/// Phase names in pipeline order, used to render the left pane even before
/// events arrive.
pub const PIPELINE: &[PhaseId] = &[
    "ensure-template",
    "create-vms",
    "wait-ssh",
    "os-prep",
    "install-k3s",
    "join-agents",
    "kubeconfig",
];

/// Everything the run view knows about the run so far.
#[derive(Default)]
pub struct RunState {
    /// phase -> (status glyph, last message)
    pub phases: Vec<(PhaseId, PhaseVisual)>,
    pub logs: Vec<String>,
    pub finished: Option<bool>,
    pub started_at: Option<std::time::Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseVisual {
    Pending,
    Running { attempt: u32 },
    Done,
    Skipped,
    Failed(String),
}

impl PhaseVisual {
    fn glyph(&self) -> &'static str {
        match self {
            Self::Pending => "·",
            Self::Running { .. } => "▶",
            Self::Done => "✓",
            Self::Skipped => "↷",
            Self::Failed(_) => "✗",
        }
    }
}

impl RunState {
    pub fn new() -> Self {
        Self {
            phases: PIPELINE
                .iter()
                .map(|id| (*id, PhaseVisual::Pending))
                .collect(),
            logs: Vec::new(),
            finished: None,
            started_at: Some(std::time::Instant::now()),
        }
    }

    /// Apply one event; returns true when the run is over.
    pub fn apply(&mut self, event: &PhaseEvent) -> bool {
        match event {
            PhaseEvent::PhaseStarted { phase, attempt } => {
                self.ensure(phase);
                if let Some(entry) = self.phases.iter_mut().find(|(id, _)| id == phase) {
                    entry.1 = PhaseVisual::Running { attempt: *attempt };
                }
            }
            PhaseEvent::PhaseFinished { phase, outcome } => {
                self.ensure(phase);
                if let Some(entry) = self.phases.iter_mut().find(|(id, _)| id == phase) {
                    entry.1 = match outcome {
                        PhaseOutcome::Succeeded => PhaseVisual::Done,
                        PhaseOutcome::Skipped(_) => PhaseVisual::Skipped,
                        PhaseOutcome::Failed(message) => PhaseVisual::Failed(message.clone()),
                    };
                }
            }
            PhaseEvent::Log { phase, line } => {
                self.logs.push(format!("[{phase}] {line}"));
                if self.logs.len() > 500 {
                    self.logs.remove(0);
                }
            }
            PhaseEvent::RunFinished { success } => {
                self.finished = Some(*success);
                return true;
            }
        }
        false
    }

    fn ensure(&mut self, phase: &'static str) {
        if !self.phases.iter().any(|(id, _)| *id == phase) {
            self.phases.push((phase, PhaseVisual::Pending));
        }
    }

    fn done_count(&self) -> usize {
        self.phases
            .iter()
            .filter(|(_, visual)| matches!(visual, PhaseVisual::Done | PhaseVisual::Skipped))
            .count()
    }
}

/// Render one frame.
pub fn draw(terminal: &mut DefaultTerminal, state: &RunState) {
    let [pipeline, logs, footer] = Layout::vertical([
        Constraint::Length(state.phases.len() as u16 + 2),
        Constraint::Min(6),
        Constraint::Length(2),
    ])
    .areas(terminal.get_frame().area());

    // Pipeline pane
    let mut lines = Vec::new();
    for (phase, visual) in &state.phases {
        let style = match visual {
            PhaseVisual::Pending => Style::default().dim(),
            PhaseVisual::Running { .. } => Style::default().cyan().add_modifier(Modifier::BOLD),
            PhaseVisual::Done => Style::default().green(),
            PhaseVisual::Skipped => Style::default().dark_gray(),
            PhaseVisual::Failed(_) => Style::default().red().add_modifier(Modifier::BOLD),
        };
        let mut spans = vec![
            Span::styled(format!(" {} ", visual.glyph()), style),
            Span::styled(*phase, style),
        ];
        if let PhaseVisual::Failed(message) = visual {
            spans.push(Span::styled(
                format!(" — {}", message.lines().next().unwrap_or("failed")),
                Style::default().red(),
            ));
        }
        lines.push(Line::from(spans));
    }
    terminal
        .draw(|frame| {
            frame.render_widget(
                Paragraph::new(lines).block(Block::new().borders(Borders::ALL).title("pipeline")),
                pipeline,
            );
        })
        .expect("draw pipeline");

    // Logs pane (tail)
    let height = logs.height.saturating_sub(2) as usize;
    let tail: Vec<Line> = state
        .logs
        .iter()
        .rev()
        .take(height)
        .rev()
        .map(|line| Line::from(line.clone()))
        .collect();
    terminal
        .draw(|frame| {
            frame.render_widget(
                Paragraph::new(tail).block(Block::new().borders(Borders::ALL).title("logs")),
                logs,
            );
        })
        .expect("draw logs");

    // Footer: progress gauge + hints
    let done = state.done_count() as f64;
    let total = state.phases.len().max(1) as f64;
    let ratio = if state.finished == Some(true) {
        1.0
    } else {
        done / total
    };
    let elapsed = state
        .started_at
        .map(|at| {
            let secs = at.elapsed().as_secs();
            format!("{}:{:02}", secs / 60, secs % 60)
        })
        .unwrap_or_default();
    let label = match state.finished {
        Some(true) => format!("done in {elapsed}"),
        Some(false) => format!("failed after {elapsed} — re-run `pvekube up` to resume"),
        None => format!("{elapsed} · q: quit"),
    };
    terminal
        .draw(|frame| {
            let [gauge_area, _] =
                Layout::horizontal([Constraint::Percentage(70), Constraint::Fill(1)]).areas(footer);
            frame.render_widget(
                Gauge::default()
                    .ratio(ratio.clamp(0.0, 1.0))
                    .label(label)
                    .gauge_style(Style::default().green()),
                gauge_area,
            );
        })
        .expect("draw footer");
}

/// Poll one UI event without blocking long; q/Ctrl-C quits.
pub fn poll_quit() -> bool {
    if event::poll(Duration::from_millis(50)).expect("poll")
        && let Ok(Event::Key(key)) = event::read()
        && key.kind == KeyEventKind::Press
        && (key.code == KeyCode::Char('q') || key.code == KeyCode::Char('Q'))
    {
        return true;
    }
    false
}

/// Subscribe to the bus and drive the run view until the run finishes
/// (interactive terminal) — or stream plain lines when not a TTY.
pub async fn run_view(bus: &EventBus, interactive: bool) -> bool {
    let mut rx = bus.subscribe();
    let mut state = RunState::new();
    if !interactive {
        loop {
            match rx.recv().await {
                Ok(PhaseEvent::PhaseStarted { phase, attempt }) => {
                    if attempt == 1 {
                        eprintln!("==> {phase}");
                    }
                }
                Ok(PhaseEvent::PhaseFinished { phase, outcome }) => match outcome {
                    PhaseOutcome::Succeeded => eprintln!("==> {phase}: done"),
                    PhaseOutcome::Skipped(reason) => eprintln!("==> {phase}: skipped ({reason})"),
                    PhaseOutcome::Failed(message) => eprintln!("==> {phase}: FAILED: {message}"),
                },
                Ok(PhaseEvent::Log { phase, line }) => eprintln!("    [{phase}] {line}"),
                Ok(PhaseEvent::RunFinished { success }) => return success,
                Err(_) => return false,
            }
        }
    }

    let mut terminal = ratatui::init_with_options(TerminalOptions {
        viewport: Viewport::Fullscreen,
    });
    let result = loop {
        match rx.recv().await {
            Ok(event) => {
                if state.apply(&event) {
                    draw(&mut terminal, &state);
                    break state.finished.unwrap_or(false);
                }
                draw(&mut terminal, &state);
                if poll_quit() {
                    break false;
                }
            }
            Err(_) => break false,
        }
    };
    ratatui::restore();
    result
}

/// Status dashboard: fixed views for what `status --json` knows.
pub fn dashboard(terminal: &mut DefaultTerminal, summary: &pvekube_core::ClusterState) {
    let mut lines = Vec::new();
    lines.push(Line::from(format!("cluster: {}", summary_api(summary))));
    for (name, record) in &summary.nodes {
        lines.push(Line::from(format!(
            "  {name:<24} vmid {} @ {}",
            record.vmid, record.proxmox_node
        )));
    }
    for phase in summary.phases.keys() {
        lines.push(Line::from(format!("  converged: {phase}")));
    }
    terminal
        .draw(|frame| {
            frame.render_widget(
                Paragraph::new(lines).block(
                    Block::new()
                        .borders(Borders::ALL)
                        .title("pvekube status (q: quit)"),
                ),
                frame.area(),
            );
        })
        .expect("draw dashboard");
}

fn summary_api(state: &pvekube_core::ClusterState) -> String {
    state
        .api_endpoint
        .clone()
        .unwrap_or_else(|| "not provisioned".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_state_tracks_phase_lifecycle() {
        let mut state = RunState::new();
        assert!(matches!(state.phases[0].1, PhaseVisual::Pending));
        state.apply(&PhaseEvent::PhaseStarted {
            phase: "ensure-template",
            attempt: 1,
        });
        assert!(matches!(
            state.phases[0].1,
            PhaseVisual::Running { attempt: 1 }
        ));
        state.apply(&PhaseEvent::PhaseFinished {
            phase: "ensure-template",
            outcome: PhaseOutcome::Skipped("converged".to_owned()),
        });
        assert!(matches!(state.phases[0].1, PhaseVisual::Skipped));
        assert_eq!(state.done_count(), 1);
    }

    #[test]
    fn run_finished_event_ends_the_loop() {
        let mut state = RunState::new();
        assert!(state.apply(&PhaseEvent::RunFinished { success: true }));
        assert_eq!(state.finished, Some(true));
    }

    #[test]
    fn logs_are_capped() {
        let mut state = RunState::new();
        for index in 0..600 {
            state.apply(&PhaseEvent::Log {
                phase: "os-prep",
                line: format!("line {index}"),
            });
        }
        assert!(state.logs.len() <= 500);
    }

    #[test]
    fn unknown_phases_are_added() {
        let mut state = RunState::new();
        state.apply(&PhaseEvent::PhaseStarted {
            phase: "custom-phase",
            attempt: 1,
        });
        assert!(state.phases.iter().any(|(id, _)| *id == "custom-phase"));
    }
}
