//! Terminal UI for pvekube: a run view that renders the phase pipeline
//! and live log lines, a status dashboard, and a plain fallback. The TUI
//! is a pure subscriber to the core event stream (PRD section 7.7).

pub mod wizard;

use std::time::Duration;

use pvekube_core::events::{EventBus, PhaseEvent, PhaseId, PhaseOutcome};
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Alignment, Constraint, Layout, Margin};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState};
use ratatui::DefaultTerminal;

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
    /// Elapsed time captured when the run ends, so the summary stays put.
    pub finished_after: Option<Duration>,
    pub started_at: Option<std::time::Instant>,
    /// First visible log row when the view is not following the end.
    pub log_offset: usize,
    /// Stay on the newest line until the user scrolls upward.
    pub log_follow: bool,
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
            finished_after: None,
            started_at: Some(std::time::Instant::now()),
            log_offset: 0,
            log_follow: true,
        }
    }

    /// Move the log view by `delta` rows. Scrolling up stops following;
    /// landing on the last page follows the newest line again.
    pub fn scroll_logs(&mut self, delta: isize, visible: usize) {
        let visible = visible.max(1);
        let max_offset = self.logs.len().saturating_sub(visible);
        let current = if self.log_follow {
            max_offset
        } else {
            self.log_offset.min(max_offset)
        };
        let next = if delta < 0 {
            current.saturating_sub(delta.unsigned_abs())
        } else {
            current.saturating_add(delta as usize).min(max_offset)
        };
        self.log_offset = next;
        self.log_follow = next >= max_offset;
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
                let rendered = format!("[{phase}] {line}");
                // Download size is reported often. Keep one updating row so
                // the earlier lines stay on screen.
                let progress = line.starts_with("downloaded ");
                if progress
                    && let Some(last) = self.logs.last_mut()
                    && last.starts_with(&format!("[{phase}] downloaded "))
                {
                    *last = rendered;
                } else {
                    self.logs.push(rendered);
                    if self.logs.len() > 500 {
                        let drop_count = self.logs.len() - 500;
                        self.logs.drain(0..drop_count);
                        self.log_offset = self.log_offset.saturating_sub(drop_count);
                    }
                }
            }
            PhaseEvent::RunFinished { success } => {
                self.finished = Some(*success);
                self.finished_after = self.started_at.map(|at| at.elapsed());
                self.logs.push(if *success {
                    "Completed.".to_owned()
                } else {
                    "Failed.".to_owned()
                });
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

/// Phases to draw. After a successful run, phases this command never started
/// stay out of the list so they do not look like work still waiting.
fn visible_phases(state: &RunState) -> Vec<&(PhaseId, PhaseVisual)> {
    state
        .phases
        .iter()
        .filter(|(_, visual)| {
            state.finished != Some(true) || !matches!(visual, PhaseVisual::Pending)
        })
        .collect()
}

/// Render one frame. Every widget goes into the same draw: a second
/// `terminal.draw` clears the buffer, which left only the gauge on screen.
pub fn draw(terminal: &mut DefaultTerminal, state: &RunState) {
    let shown = visible_phases(state);
    let mut lines = Vec::new();
    for (phase, visual) in &shown {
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
        } else if state.finished == Some(true) && matches!(visual, PhaseVisual::Done) {
            spans.push(Span::styled(" done", Style::default().green()));
        }
        lines.push(Line::from(spans));
    }

    let done = state.done_count() as f64;
    let total = state.phases.len().max(1) as f64;
    let ratio = if state.finished == Some(true) {
        1.0
    } else {
        done / total
    };
    let elapsed_at = state
        .finished_after
        .or_else(|| state.started_at.map(|at| at.elapsed()));
    let elapsed = elapsed_at
        .map(|elapsed| {
            let secs = elapsed.as_secs();
            format!("{}:{:02}", secs / 60, secs % 60)
        })
        .unwrap_or_default();
    let (headline, detail, label) = match state.finished {
        Some(true) => (
            "Completed",
            format!("finished in {elapsed}"),
            format!("Completed · q to close"),
        ),
        Some(false) => (
            "Failed",
            format!("stopped after {elapsed}"),
            format!("Failed · q to close"),
        ),
        None => (
            "",
            String::new(),
            format!("{elapsed} · ↑↓ scroll · q: quit"),
        ),
    };
    let pipeline_title = "pipeline";
    let gauge_style = match state.finished {
        Some(false) => Style::default().red(),
        _ => Style::default().green(),
    };
    let logs: Vec<Line> = state.logs.iter().map(|line| Line::from(line.clone())).collect();
    let log_count = logs.len();
    let follow = state.log_follow;
    let requested = state.log_offset;

    let banner_rows = if state.finished.is_some() { 3 } else { 0 };
    terminal
        .draw(|frame| {
            let mut constraints = vec![Constraint::Length(shown.len() as u16 + 2)];
            if banner_rows > 0 {
                constraints.push(Constraint::Length(banner_rows));
            }
            constraints.push(Constraint::Min(6));
            constraints.push(Constraint::Length(1));
            let areas = Layout::vertical(constraints).split(frame.area());
            let pipeline = areas[0];
            let (log_area, footer) = if banner_rows > 0 {
                let banner = Paragraph::new(vec![
                    Line::from(Span::styled(
                        headline,
                        Style::default()
                            .add_modifier(Modifier::BOLD)
                            .fg(if state.finished == Some(false) {
                                ratatui::style::Color::Red
                            } else {
                                ratatui::style::Color::Green
                            }),
                    )),
                    Line::from(format!("{detail} · press q to close")),
                ])
                .alignment(Alignment::Center)
                .block(Block::new().borders(Borders::ALL));
                frame.render_widget(banner, areas[1]);
                (areas[2], areas[3])
            } else {
                (areas[1], areas[2])
            };
            frame.render_widget(
                Paragraph::new(lines).block(Block::new().borders(Borders::ALL).title(pipeline_title)),
                pipeline,
            );
            // The paragraph draws inside the border. Scroll that inner area
            // so the newest line stays visible instead of being clipped.
            let visible = log_area
                .inner(Margin {
                    vertical: 1,
                    horizontal: 1,
                })
                .height as usize;
            let visible = visible.max(1);
            let max_offset = log_count.saturating_sub(visible);
            let offset = if follow {
                max_offset
            } else {
                requested.min(max_offset)
            };
            let title = if follow {
                "logs"
            } else {
                "logs · end to follow"
            };
            frame.render_widget(
                Paragraph::new(logs.clone())
                    .block(Block::new().borders(Borders::ALL).title(title))
                    .scroll((offset as u16, 0)),
                log_area,
            );
            let mut scrollbar = ScrollbarState::new(log_count)
                .position(offset)
                .viewport_content_length(visible);
            frame.render_stateful_widget(
                Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_symbol(Some("↑"))
                    .end_symbol(Some("↓")),
                log_area,
                &mut scrollbar,
            );
            let [gauge_area, _] =
                Layout::horizontal([Constraint::Percentage(70), Constraint::Fill(1)]).areas(footer);
            frame.render_widget(
                Gauge::default()
                    .ratio(ratio.clamp(0.0, 1.0))
                    .label(label)
                    .gauge_style(gauge_style),
                gauge_area,
            );
        })
        .expect("draw run view");
}

enum Input {
    Quit,
    Changed,
    Idle,
}

/// Drain queued input. Wheel and arrow keys move the log view.
fn drain_input(state: &mut RunState, visible: usize) -> Input {
    let mut changed = false;
    while event::poll(Duration::ZERO).unwrap_or(false) {
        let Ok(event) = event::read() else {
            break;
        };
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => return Input::Quit,
                KeyCode::Enter if state.finished.is_some() => return Input::Quit,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Input::Quit;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    state.scroll_logs(-1, visible);
                    changed = true;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    state.scroll_logs(1, visible);
                    changed = true;
                }
                KeyCode::PageUp => {
                    state.scroll_logs(-(visible.max(1) as isize), visible);
                    changed = true;
                }
                KeyCode::PageDown => {
                    state.scroll_logs(visible.max(1) as isize, visible);
                    changed = true;
                }
                KeyCode::Home => {
                    state.log_follow = false;
                    state.log_offset = 0;
                    changed = true;
                }
                KeyCode::End => {
                    state.log_follow = true;
                    changed = true;
                }
                _ => {}
            },
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::ScrollUp => {
                    state.scroll_logs(-3, visible);
                    changed = true;
                }
                MouseEventKind::ScrollDown => {
                    state.scroll_logs(3, visible);
                    changed = true;
                }
                _ => {}
            },
            _ => {}
        }
    }
    if changed { Input::Changed } else { Input::Idle }
}

fn log_viewport_rows(terminal: &DefaultTerminal, state: &RunState) -> usize {
    let height = terminal.size().map(|size| size.height).unwrap_or(24);
    let pipeline = visible_phases(state).len() as u16 + 2;
    let banner = if state.finished.is_some() { 3 } else { 0 };
    let log_area = height.saturating_sub(pipeline + banner + 1);
    log_area.saturating_sub(2).max(1) as usize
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

    // `init` switches to the alternate screen. `init_with_options` does not,
    // which left the phase list painted over the shell scrollback.
    let mut terminal = ratatui::init();
    let _mouse = MouseCapture::enable();
    let result = loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Ok(event) => {
                        let done = state.apply(&event);
                        draw(&mut terminal, &state);
                        if done {
                            break hold_until_close(&mut terminal, &mut state).await;
                        }
                    }
                    Err(_) => break false,
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(30)) => {
                let visible = log_viewport_rows(&terminal, &state);
                match drain_input(&mut state, visible) {
                    Input::Quit => break false,
                    Input::Changed => draw(&mut terminal, &state),
                    Input::Idle => {}
                }
            }
        }
    };
    drop(_mouse);
    ratatui::restore();
    result
}

/// Leave the finished run on screen until the user closes it.
async fn hold_until_close(terminal: &mut DefaultTerminal, state: &mut RunState) -> bool {
    loop {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let visible = log_viewport_rows(terminal, state);
        match drain_input(state, visible) {
            Input::Quit => return state.finished.unwrap_or(false),
            Input::Changed => draw(terminal, state),
            Input::Idle => {}
        }
    }
}

/// Turns mouse-wheel scrolling on for the log pane and off again on drop.
struct MouseCapture;

impl MouseCapture {
    fn enable() -> Self {
        let _ = execute!(std::io::stdout(), EnableMouseCapture);
        Self
    }
}

impl Drop for MouseCapture {
    fn drop(&mut self) {
        let _ = execute!(std::io::stdout(), DisableMouseCapture);
    }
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
        assert!(state.finished_after.is_some());
        assert_eq!(state.logs.last().map(String::as_str), Some("Completed."));
    }

    #[test]
    fn a_finished_run_hides_phases_that_never_started() {
        let mut state = RunState::new();
        state.apply(&PhaseEvent::PhaseFinished {
            phase: "ensure-template",
            outcome: PhaseOutcome::Succeeded,
        });
        state.apply(&PhaseEvent::RunFinished { success: true });
        let shown = visible_phases(&state);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].0, "ensure-template");
        assert!(matches!(shown[0].1, PhaseVisual::Done));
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
    fn download_progress_replaces_the_previous_line() {
        let mut state = RunState::new();
        state.apply(&PhaseEvent::Log {
            phase: "ensure-template",
            line: "downloading image".to_owned(),
        });
        state.apply(&PhaseEvent::Log {
            phase: "ensure-template",
            line: "downloaded 1 MiB".to_owned(),
        });
        state.apply(&PhaseEvent::Log {
            phase: "ensure-template",
            line: "downloaded 20 MiB".to_owned(),
        });
        assert_eq!(
            state.logs,
            vec![
                "[ensure-template] downloading image".to_owned(),
                "[ensure-template] downloaded 20 MiB".to_owned(),
            ]
        );
    }

    #[test]
    fn scrolling_up_stops_following_until_the_bottom() {
        let mut state = RunState::new();
        for index in 0..20 {
            state.apply(&PhaseEvent::Log {
                phase: "os-prep",
                line: format!("line {index}"),
            });
        }
        assert!(state.log_follow);
        state.scroll_logs(-1, 5);
        assert!(!state.log_follow);
        state.scroll_logs(100, 5);
        assert!(state.log_follow);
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
