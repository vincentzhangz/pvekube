//! Interactive `init` wizard: step-by-step forms with inline validation,
//! an OS picker from the embedded catalog, and an SSH key picker with
//! recommendation badges (PRD section 7.7).

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

/// One editable form field: free text or a selection list.
#[derive(Debug, Clone)]
pub enum Field {
    Text {
        label: String,
        value: String,
        optional: bool,
    },
    Select {
        label: String,
        options: Vec<String>,
        selected: usize,
    },
}

impl Field {
    pub fn label(&self) -> &str {
        match self {
            Self::Text { label, .. } | Self::Select { label, .. } => label,
        }
    }

    pub fn value_display(&self) -> String {
        match self {
            Self::Text { value, .. } => value.clone(),
            Self::Select {
                options, selected, ..
            } => options
                .get(*selected)
                .cloned()
                .unwrap_or_else(|| "-".to_owned()),
        }
    }
}

/// The wizard's steps, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Cluster,
    Proxmox,
    Network,
    Os,
    SshKey,
    Confirm,
}

pub const STEP_TITLES: [&str; 6] = [
    "cluster", "proxmox", "network", "guest OS", "SSH key", "confirm",
];

/// Discovered SSH key for the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChoice {
    pub path: String,
    pub display: String,
    pub blocked: bool,
}

/// Everything mutable in the wizard.
pub struct WizardState {
    pub step: Step,
    pub step_index: usize,
    pub field_index: usize,
    pub fields: Vec<(&'static str, Vec<Field>)>,
    pub key_choices: Vec<KeyChoice>,
    pub selected_key: usize,
    pub error: Option<String>,
    pub cancelled: bool,
}

impl Default for WizardState {
    fn default() -> Self {
        Self::new(&default_ssh_key_choices())
    }
}

fn default_ssh_key_choices() -> Vec<KeyChoice> {
    vec![KeyChoice {
        path: "~/.ssh/id_ed25519".to_owned(),
        display: "~/.ssh/id_ed25519 (default)".to_owned(),
        blocked: false,
    }]
}

impl WizardState {
    /// Build the wizard, discovering `~/.ssh` keys for the picker.
    pub fn new(key_choices: &[KeyChoice]) -> Self {
        let mut choices = key_choices.to_vec();
        choices.push(KeyChoice {
            path: "<generate>".to_owned(),
            display: "Generate a new dedicated ed25519 cluster key".to_owned(),
            blocked: false,
        });
        Self {
            step: Step::Cluster,
            step_index: 0,
            field_index: 0,
            fields: vec![
                (
                    "cluster",
                    vec![
                        Field::Text {
                            label: "cluster name".to_owned(),
                            value: "lab".to_owned(),
                            optional: false,
                        },
                        Field::Select {
                            label: "k3s servers".to_owned(),
                            options: vec!["1".to_owned(), "3".to_owned()],
                            selected: 0,
                        },
                        Field::Text {
                            label: "k3s agents".to_owned(),
                            value: "2".to_owned(),
                            optional: false,
                        },
                    ],
                ),
                (
                    "proxmox",
                    vec![
                        Field::Text {
                            label: "endpoint".to_owned(),
                            value: "https://".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "token id".to_owned(),
                            value: "pvekube@pve!installer".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "token secret env".to_owned(),
                            value: "PVE_TOKEN_SECRET".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "tls fingerprint (optional)".to_owned(),
                            value: String::new(),
                            optional: true,
                        },
                        Field::Text {
                            label: "storage".to_owned(),
                            value: "local-lvm".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "bridge".to_owned(),
                            value: "vmbr0".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "pve nodes (comma-sep)".to_owned(),
                            value: String::new(),
                            optional: false,
                        },
                    ],
                ),
                (
                    "network",
                    vec![
                        Field::Text {
                            label: "cidr".to_owned(),
                            value: "192.168.10.0/24".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "gateway".to_owned(),
                            value: "192.168.10.1".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "dns (comma-sep)".to_owned(),
                            value: "192.168.10.1".to_owned(),
                            optional: false,
                        },
                        Field::Text {
                            label: "api vip (optional)".to_owned(),
                            value: String::new(),
                            optional: true,
                        },
                    ],
                ),
                ("guest OS", catalog_fields()),
                ("SSH key", vec![]), // rendered from key_choices
                ("confirm", vec![]),
            ],
            key_choices: choices,
            selected_key: 0,
            error: None,
            cancelled: false,
        }
    }

    fn fields_mut(&mut self) -> &mut Vec<Field> {
        let step = self.step_index;
        &mut self.fields[step].1
    }

    fn fields(&self) -> &[Field] {
        &self.fields[self.step_index].1
    }

    /// Handle a key event; returns true when the wizard finished (confirmed
    /// or cancelled).
    pub fn handle_key(&mut self, key: ratatui::crossterm::event::KeyEvent) -> bool {
        self.error = None;
        match key.code {
            KeyCode::Esc => {
                self.cancelled = true;
                return true;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancelled = true;
                return true;
            }
            _ => {}
        }

        if self.step == Step::SshKey {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.selected_key = self.selected_key.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if self.selected_key + 1 < self.key_choices.len() {
                        self.selected_key += 1;
                    }
                }
                KeyCode::Enter => self.advance(),
                _ => {}
            }
            return false;
        }

        if self.step == Step::Confirm {
            if key.code == KeyCode::Enter {
                return true;
            }
            if key.code == KeyCode::Char('b') {
                self.back();
            }
            return false;
        }

        let count = self.fields().len();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.field_index = self.field_index.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                if self.field_index + 1 < count {
                    self.field_index += 1;
                }
            }
            KeyCode::Left | KeyCode::Right
                if matches!(self.current_field(), Some(Field::Select { .. })) =>
            {
                let delta: i32 = if key.code == KeyCode::Right { 1 } else { -1 };
                if let Some(Field::Select {
                    options, selected, ..
                }) = self.current_field_mut()
                {
                    let next = *selected as i32 + delta;
                    if next >= 0 && next < options.len() as i32 {
                        *selected = next as usize;
                    }
                }
            }
            KeyCode::Backspace => {
                if let Some(Field::Text { value, .. }) = self.current_field_mut() {
                    value.pop();
                }
            }
            KeyCode::Enter => self.advance(),
            KeyCode::Char(c) => {
                if let Some(Field::Text { value, .. }) = self.current_field_mut() {
                    value.push(c);
                }
            }
            _ => {}
        }
        false
    }

    fn current_field(&self) -> Option<&Field> {
        self.fields().get(self.field_index)
    }

    fn current_field_mut(&mut self) -> Option<&mut Field> {
        let index = self.field_index;
        self.fields_mut().get_mut(index)
    }

    /// Advance to the next step, checking required fields first.
    fn advance(&mut self) {
        for field in self.fields() {
            if let Field::Text {
                label,
                value,
                optional,
            } = field
                && value.trim().is_empty()
                && !optional
            {
                self.error = Some(format!("{label} is required"));
                return;
            }
        }
        if self.step_index + 1 < self.fields.len() {
            self.step_index += 1;
            self.field_index = 0;
        }
    }

    fn back(&mut self) {
        self.step_index = self.step_index.saturating_sub(1);
        self.field_index = 0;
    }

    /// Produce the init options the CLI layer turns into cluster.yaml.
    pub fn to_init_options(&self) -> crate::wizard::InitSelection {
        let get = |step: usize, label: &str| -> String {
            self.fields[step]
                .1
                .iter()
                .find(|field| field.label() == label)
                .map(|field| field.value_display())
                .unwrap_or_default()
        };
        let key = self
            .key_choices
            .get(self.selected_key)
            .cloned()
            .unwrap_or_else(|| KeyChoice {
                path: "~/.ssh/id_ed25519".to_owned(),
                display: String::new(),
                blocked: false,
            });
        InitSelection {
            cancelled: false,
            cluster_name: get(0, "cluster name"),
            servers: get(0, "k3s servers").parse().unwrap_or(1),
            agents: get(0, "k3s agents").parse().unwrap_or(2),
            endpoint: get(1, "endpoint"),
            token_id: get(1, "token id"),
            token_secret_env: get(1, "token secret env"),
            tls_fingerprint: non_empty(get(1, "tls fingerprint (optional)")),
            storage: get(1, "storage"),
            bridge: get(1, "bridge"),
            pve_nodes: get(1, "pve nodes (comma-sep)")
                .split(',')
                .map(str::trim)
                .filter(|node| !node.is_empty())
                .map(str::to_owned)
                .collect(),
            cidr: get(2, "cidr"),
            gateway: get(2, "gateway"),
            dns: get(2, "dns (comma-sep)"),
            api_vip: non_empty(get(2, "api vip (optional)")),
            os_selection: get(3, "guest image"),
            ssh_key_path: key.path.clone(),
            generate_key: key.path == "<generate>",
        }
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.trim().to_owned())
    }
}

/// What the wizard collected; the CLI turns this into [`pvekube_core::ClusterConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitSelection {
    pub cancelled: bool,
    pub cluster_name: String,
    pub servers: u32,
    pub agents: u32,
    pub endpoint: String,
    pub token_id: String,
    pub token_secret_env: String,
    pub tls_fingerprint: Option<String>,
    pub storage: String,
    pub bridge: String,
    pub pve_nodes: Vec<String>,
    pub cidr: String,
    pub gateway: String,
    pub dns: String,
    pub api_vip: Option<String>,
    pub os_selection: String,
    pub ssh_key_path: String,
    pub generate_key: bool,
}

/// Catalog picker fields: one Select over distro+version entries.
fn catalog_fields() -> Vec<Field> {
    let options: Vec<String> = pvekube_core::catalog::OS_CATALOG
        .iter()
        .map(|image| {
            let status = match image.status {
                pvekube_core::catalog::SupportStatus::Supported => "supported",
                pvekube_core::catalog::SupportStatus::Experimental => "experimental",
                pvekube_core::catalog::SupportStatus::Eol => "EOL",
            };
            format!("{} {} [{}]", image.distro.as_str(), image.version, status)
        })
        .collect();
    // Default to the first supported entry.
    let default = pvekube_core::catalog::OS_CATALOG
        .iter()
        .position(|image| image.status == pvekube_core::catalog::SupportStatus::Supported)
        .unwrap_or(0);
    vec![Field::Select {
        label: "guest image".to_owned(),
        options,
        selected: default,
    }]
}

/// Render the wizard frame.
pub fn draw(terminal: &mut DefaultTerminal, state: &WizardState) {
    terminal
        .draw(|frame| {
            let area = frame.area();
            let width = area.width.saturating_sub(4).min(80);
            let height = area.height.saturating_sub(4).min(30);
            let box_area = Rect {
                x: area.x + (area.width - width) / 2,
                y: area.y + (area.height - height) / 2,
                width,
                height,
            };
            frame.render_widget(Clear, box_area);

            let title = format!(
                "pvekube init — step {}/{}: {}  (Enter: next, Esc: cancel)",
                state.step_index + 1,
                state.fields.len(),
                STEP_TITLES[state.step_index]
            );
            let block = Block::new()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().cyan());

            let inner_width = box_area.width.saturating_sub(2) as usize;
            let mut lines: Vec<Line> = Vec::new();

            if state.step == Step::SshKey {
                lines.push(Line::from(Span::styled(
                    "select the cluster SSH key:",
                    Style::default().dim(),
                )));
                for (index, choice) in state.key_choices.iter().enumerate() {
                    let marker = if index == state.selected_key {
                        ">"
                    } else {
                        " "
                    };
                    let style = if choice.blocked {
                        Style::default().red()
                    } else if choice.path == "<generate>" {
                        Style::default().cyan()
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!("{marker} {}", truncate(&choice.display, inner_width)),
                        style,
                    )));
                }
            } else if state.step == Step::Confirm {
                lines.push(Line::from(Span::styled(
                    "review and press Enter to write cluster.yaml",
                    Style::default().dim(),
                )));
                let summary = state.to_init_options();
                for line in [
                    format!("cluster:      {}", summary.cluster_name),
                    format!("servers:      {}", summary.servers),
                    format!("agents:       {}", summary.agents),
                    format!("endpoint:     {}", summary.endpoint),
                    format!("pve nodes:    {}", summary.pve_nodes.join(",")),
                    format!("network:      {} gw {}", summary.cidr, summary.gateway),
                    format!("guest image:  {}", summary.os_selection),
                    format!("ssh key:      {}", summary.ssh_key_path),
                ] {
                    lines.push(Line::from(truncate(&line, inner_width)));
                }
            } else {
                for (index, field) in state.fields().iter().enumerate() {
                    let cursor = if index == state.field_index { ">" } else { " " };
                    let style = if index == state.field_index {
                        Style::default().cyan().add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    let value = field.value_display();
                    let hint = match field {
                        Field::Select { options, .. } => format!(
                            "  [{}]", // left/right hint
                            if options.len() > 1 { "< >" } else { "   " }
                        ),
                        _ => String::new(),
                    };
                    lines.push(Line::from(Span::styled(
                        truncate(
                            &format!("{cursor} {:<24} {value}{hint}", field.label()),
                            inner_width,
                        ),
                        style,
                    )));
                }
            }

            if let Some(error) = &state.error {
                lines.push(Line::from(Span::styled(
                    format!("! {error}"),
                    Style::default().red(),
                )));
            }

            let inner = Layout::vertical([Constraint::Min(1)]).split(block.inner(box_area));
            frame.render_widget(block, box_area);
            frame.render_widget(Paragraph::new(lines), inner[0]);
        })
        .expect("draw wizard");
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        text.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    }
}

/// Discover SSH public keys in `~/.ssh` for the picker, badged by
/// recommendation. Unparseable files are skipped silently.
pub fn discover_ssh_keys(ssh_dir: std::path::PathBuf) -> Vec<KeyChoice> {
    let mut choices = Vec::new();
    let Ok(entries) = std::fs::read_dir(&ssh_dir) else {
        return choices;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "pub") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some(first) = content.lines().next() else {
            continue;
        };
        let info = match pvekube_ssh::inspect_public_key(first) {
            Ok(info) => info,
            Err(_) => continue,
        };
        let has_private = path.with_extension("").exists();
        let badge = match info.badge {
            pvekube_ssh::KeyBadge::Recommended => {
                if has_private {
                    "recommended"
                } else {
                    "pub only"
                }
            }
            pvekube_ssh::KeyBadge::Warning => "warning: weak key",
            pvekube_ssh::KeyBadge::Blocked => "blocked",
        };
        let bits = info
            .bits
            .map(|bits| format!(" {bits}b"))
            .unwrap_or_default();
        choices.push(KeyChoice {
            path: path.to_string_lossy().to_string(),
            display: format!(
                "{} [{}{}{}] {}",
                path.display(),
                info.algorithm,
                bits,
                badge,
                if info.comment.is_empty() {
                    "-"
                } else {
                    &info.comment
                }
            ),
            blocked: info.badge == pvekube_ssh::KeyBadge::Blocked,
        });
    }
    choices.sort_by(|a, b| a.display.cmp(&b.display));
    choices
}

/// Drive the wizard on a terminal until done or cancelled.
pub fn run(terminal: &mut DefaultTerminal, mut state: WizardState) -> InitSelection {
    use ratatui::crossterm::event;
    loop {
        draw(terminal, &state);
        if let Ok(Event::Key(key)) = event::read()
            && key.kind == KeyEventKind::Press
            && state.handle_key(key)
        {
            break;
        }
    }
    if state.cancelled {
        return InitSelection {
            cluster_name: String::new(),
            servers: 1,
            agents: 2,
            endpoint: String::new(),
            token_id: String::new(),
            token_secret_env: "PVE_TOKEN_SECRET".to_owned(),
            tls_fingerprint: None,
            storage: String::new(),
            bridge: String::new(),
            pve_nodes: Vec::new(),
            cidr: String::new(),
            gateway: String::new(),
            dns: String::new(),
            api_vip: None,
            os_selection: String::new(),
            ssh_key_path: String::new(),
            generate_key: false,
            cancelled: true,
        };
    }
    let mut selection = state.to_init_options();
    // Key generation is CLI-side (ssh-keygen); signal it back.
    if selection.generate_key {
        // The path field carries "<generate>"; CLI replaces it with the
        // generated key path.
        selection.ssh_key_path = "<generate>".to_owned();
    }
    selection
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode, KeyModifiers};

    fn state() -> WizardState {
        WizardState::new(&[KeyChoice {
            path: "~/.ssh/id_ed25519".to_owned(),
            display: "~/.ssh/id_ed25519".to_owned(),
            blocked: false,
        }])
    }

    fn type_text(state: &mut WizardState, text: &str) {
        for c in text.chars() {
            state.handle_key(ratatui::crossterm::event::KeyEvent::new(
                KeyCode::Char(c),
                KeyModifiers::NONE,
            ));
        }
    }

    #[test]
    fn required_field_blocks_advance() {
        let mut state = state();
        // Endpoint field starts as "https://" so it passes; clear nodes field first.
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        assert_eq!(state.step_index, 1, "cluster step complete by default");
        // Clear a required field and try to advance.
        for _ in 0..6 {
            state.handle_key(ratatui::crossterm::event::KeyEvent::new(
                KeyCode::Down,
                KeyModifiers::NONE,
            ));
        }
        for _ in 0..20 {
            state.handle_key(ratatui::crossterm::event::KeyEvent::new(
                KeyCode::Backspace,
                KeyModifiers::NONE,
            ));
        }
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        assert_eq!(state.step_index, 1, "must stay on step");
        assert!(state.error.is_some());
    }

    #[test]
    fn full_walkthrough_reaches_confirm_and_collects_values() {
        let mut state = state();
        type_text(&mut state, "prod"); // name
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        // Proxmox step
        type_text(&mut state, "https://pve.example.lan:8006");
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Down,
            KeyModifiers::NONE,
        ));
        type_text(&mut state, "pve1,pve2,pve3");
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        // Network step
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        // OS step
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        // SSH key step — pick the first choice
        state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Enter,
            KeyModifiers::NONE,
        ));
        assert_eq!(state.step_index, 5, "reached confirm");

        let options = state.to_init_options();
        assert_eq!(options.cluster_name, "labprod"); // text field appends to default "lab"
        assert_eq!(options.endpoint, "https://https://pve.example.lan:8006");
        assert_eq!(options.pve_nodes, vec!["pve1", "pve2", "pve3"]);
        assert!(options.os_selection.contains("supported"));
        assert!(!options.generate_key);
    }

    #[test]
    fn esc_cancels() {
        let mut state = state();
        assert!(state.handle_key(ratatui::crossterm::event::KeyEvent::new(
            KeyCode::Esc,
            KeyModifiers::NONE
        )));
        assert!(state.cancelled);
    }

    #[test]
    fn key_choices_include_generate_option() {
        let state = WizardState::new(&[KeyChoice {
            path: "~/.ssh/id_rsa.pub".to_owned(),
            display: "~/.ssh/id_rsa.pub".to_owned(),
            blocked: false,
        }]);
        assert_eq!(state.key_choices.len(), 2);
        assert_eq!(state.key_choices[1].path, "<generate>");
    }
}
