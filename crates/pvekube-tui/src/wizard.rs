//! Interactive `init` wizard: step-by-step forms with inline validation,
//! an OS picker from the embedded catalog, and an SSH key picker with
//! recommendation badges (PRD section 7.7).

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use zeroize::Zeroizing;

/// One editable form field: free text, a masked secret, or a selection list.
#[derive(Debug, Clone)]
pub enum Field {
    Text {
        label: String,
        value: String,
        optional: bool,
    },
    Secret {
        label: String,
        value: Zeroizing<String>,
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
            Self::Text { label, .. } | Self::Secret { label, .. } | Self::Select { label, .. } => {
                label
            }
        }
    }

    /// The value as shown on screen. Secrets render one `*` per char and
    /// never expose the value.
    pub fn value_display(&self) -> String {
        match self {
            Self::Text { value, .. } => value.clone(),
            Self::Secret { value, .. } => "*".repeat(value.chars().count()),
            Self::Select {
                options, selected, ..
            } => options
                .get(*selected)
                .cloned()
                .unwrap_or_else(|| "-".to_owned()),
        }
    }

    fn push_char(&mut self, c: char) {
        match self {
            Self::Text { value, .. } => value.push(c),
            Self::Secret { value, .. } => value.push(c),
            Self::Select { .. } => {}
        }
    }

    fn pop_char(&mut self) {
        match self {
            Self::Text { value, .. } => {
                value.pop();
            }
            Self::Secret { value, .. } => {
                value.pop();
            }
            Self::Select { .. } => {}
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

impl Step {
    fn index(self) -> usize {
        match self {
            Self::Cluster => 0,
            Self::Proxmox => 1,
            Self::Network => 2,
            Self::Os => 3,
            Self::SshKey => 4,
            Self::Confirm => 5,
        }
    }

    fn from_index(index: usize) -> Self {
        match index {
            0 => Self::Cluster,
            1 => Self::Proxmox,
            2 => Self::Network,
            3 => Self::Os,
            4 => Self::SshKey,
            _ => Self::Confirm,
        }
    }
}

pub const STEP_TITLES: [&str; 6] = [
    "cluster", "proxmox", "network", "guest OS", "SSH key", "confirm",
];

/// How the wizard authenticates to Proxmox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxmoxAuthMode {
    Password,
    Token,
}

/// Everything the caller needs to perform an interactive Proxmox sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxmoxRequest {
    pub cluster: String,
    pub endpoint: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub mode: ProxmoxAuthMode,
}

/// Why the wizard stopped driving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardProgress {
    /// The step `until` was completed.
    Reached(Step),
    /// The Proxmox step was completed in password mode; the caller should
    /// sign in and then continue with the returned state.
    NeedsProxmox(ProxmoxRequest),
    /// Esc / Ctrl-C.
    Cancelled,
}

/// A driver result: the mutated wizard state plus why driving stopped.
pub struct WizardOutcome {
    pub state: WizardState,
    pub progress: WizardProgress,
}

/// Rendering and key input, so tests can script a run without a terminal.
pub trait WizardIo {
    fn draw(&mut self, state: &WizardState) -> std::io::Result<()>;
    fn next_key(&mut self) -> std::io::Result<KeyEvent>;
}

impl WizardIo for DefaultTerminal {
    fn draw(&mut self, state: &WizardState) -> std::io::Result<()> {
        draw(self, state);
        Ok(())
    }

    fn next_key(&mut self) -> std::io::Result<KeyEvent> {
        loop {
            if let Event::Key(key) = ratatui::crossterm::event::read()?
                && key.kind == KeyEventKind::Press
            {
                return Ok(key);
            }
        }
    }
}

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
    /// Lines replacing the step body (TOFU screen / TOTP prompt).
    pub prompt: Option<String>,
    pub cancelled: bool,
    /// Last auto-filled server and agent addresses. Editing either field
    /// stops the wizard from replacing it when the CIDR or counts change.
    suggested_server_ips: String,
    suggested_agent_ips: String,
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
        let (server_ips, agent_ips) =
            suggest_node_addresses("192.168.10.0/24", 1, 2).unwrap_or_default();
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
                ("proxmox", proxmox_fields()),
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
                        Field::Text {
                            label: "server ips".to_owned(),
                            value: server_ips.clone(),
                            optional: false,
                        },
                        Field::Text {
                            label: "agent ips".to_owned(),
                            value: agent_ips.clone(),
                            optional: false,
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
            prompt: None,
            cancelled: false,
            suggested_server_ips: server_ips,
            suggested_agent_ips: agent_ips,
        }
    }

    fn fields_mut(&mut self) -> &mut Vec<Field> {
        let step = self.step_index;
        &mut self.fields[step].1
    }

    fn fields(&self) -> &[Field] {
        &self.fields[self.step_index].1
    }

    /// Move the wizard to a step, resetting the field cursor.
    fn goto_step(&mut self, step: Step) {
        self.step = step;
        self.step_index = step.index();
        self.field_index = 0;
        self.cancelled = false;
    }

    /// Fill fields from CLI flags. Explicit server and agent addresses stay
    /// put when the CIDR or counts later change; omitted addresses follow the suggestion.
    pub fn apply_defaults(&mut self, defaults: &WizardDefaults) {
        self.set_text(0, "cluster name", defaults.cluster_name.as_deref());
        if let Some(servers) = defaults.servers {
            self.set_select(0, "k3s servers", &servers.to_string());
        }
        if let Some(agents) = defaults.agents {
            self.set_text(0, "k3s agents", Some(&agents.to_string()));
        }
        if defaults.password_auth {
            self.set_select(1, "auth mode", "password");
        }
        self.set_text(1, "endpoint", defaults.endpoint.as_deref());
        self.set_text(1, "username", defaults.username.as_deref());
        self.set_text(1, "token id", defaults.token_id.as_deref());
        self.set_text(1, "token secret env", defaults.token_secret_env.as_deref());
        self.set_text(
            1,
            "tls fingerprint (optional)",
            defaults.tls_fingerprint.as_deref(),
        );
        self.set_text(1, "storage", defaults.storage.as_deref());
        self.set_text(1, "bridge", defaults.bridge.as_deref());
        self.set_text(1, "pve nodes", defaults.pve_nodes.as_deref());
        self.set_text(2, "cidr", defaults.cidr.as_deref());
        self.set_text(2, "gateway", defaults.gateway.as_deref());
        self.set_text(2, "dns (comma-sep)", defaults.dns.as_deref());
        self.set_text(2, "api vip (optional)", defaults.api_vip.as_deref());
        self.refresh_node_addresses();
        if defaults.server_ips.is_some() {
            self.set_text(2, "server ips", defaults.server_ips.as_deref());
        }
        if defaults.agent_ips.is_some() {
            self.set_text(2, "agent ips", defaults.agent_ips.as_deref());
        }
        if let Some(prefix) = &defaults.guest_image_prefix {
            self.set_select_prefix(3, "guest image", prefix);
        }
        if let Some(path) = &defaults.ssh_key {
            self.select_ssh_key(path);
        }
    }

    fn set_text(&mut self, step: usize, label: &str, value: Option<&str>) {
        let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
            return;
        };
        let Some(fields) = self.fields.get_mut(step) else {
            return;
        };
        for field in &mut fields.1 {
            if field.label() != label {
                continue;
            }
            if let Field::Text { value: current, .. } = field {
                *current = value.to_owned();
            }
            return;
        }
    }

    fn set_select(&mut self, step: usize, label: &str, value: &str) {
        self.set_select_prefix(step, label, value);
    }

    fn set_select_prefix(&mut self, step: usize, label: &str, prefix: &str) {
        let Some(fields) = self.fields.get_mut(step) else {
            return;
        };
        for field in &mut fields.1 {
            if field.label() != label {
                continue;
            }
            if let Field::Select {
                options, selected, ..
            } = field
                && let Some(index) = options.iter().position(|option| option.starts_with(prefix))
            {
                *selected = index;
            }
            return;
        }
    }

    fn select_ssh_key(&mut self, path: &str) {
        if let Some(index) = self
            .key_choices
            .iter()
            .position(|choice| choice.path == path)
        {
            self.selected_key = index;
            return;
        }
        if path == "~/.ssh/id_ed25519" {
            return;
        }
        let insert_at = self.key_choices.len().saturating_sub(1);
        self.key_choices.insert(
            insert_at,
            KeyChoice {
                path: path.to_owned(),
                display: path.to_owned(),
                blocked: false,
            },
        );
        self.selected_key = insert_at;
    }

    /// Write the TOFU-confirmed fingerprint into the `tls fingerprint`
    /// field (no-op when that field is not a text/secret field).
    pub fn set_fingerprint(&mut self, fingerprint: &str) {
        for (_, fields) in self.fields.iter_mut() {
            for field in fields.iter_mut() {
                if field.label() != "tls fingerprint (optional)" {
                    continue;
                }
                match field {
                    Field::Text { value, .. } => *value = fingerprint.to_owned(),
                    Field::Secret { value, .. } => **value = fingerprint.to_owned(),
                    Field::Select { .. } => {}
                }
                return;
            }
        }
    }

    /// Selected Proxmox auth mode (defaults to token).
    fn proxmox_auth_mode(&self) -> ProxmoxAuthMode {
        match self
            .fields
            .get(1)
            .and_then(|(_, fields)| fields.iter().find(|f| f.label() == "auth mode"))
        {
            Some(Field::Select { selected: 0, .. }) => ProxmoxAuthMode::Password,
            _ => ProxmoxAuthMode::Token,
        }
    }

    /// The typed password, when non-empty.
    fn password_value(&self) -> Option<Zeroizing<String>> {
        self.fields.get(1).and_then(|(_, fields)| {
            fields.iter().find_map(|field| match field {
                Field::Secret { value, .. } if !value.is_empty() => Some(value.clone()),
                _ => None,
            })
        })
    }

    fn field_value(&self, step: usize, label: &str) -> String {
        self.fields
            .get(step)
            .and_then(|(_, fields)| fields.iter().find(|f| f.label() == label))
            .map(|field| field.value_display())
            .unwrap_or_default()
    }

    fn proxmox_request(&self) -> ProxmoxRequest {
        ProxmoxRequest {
            cluster: self.field_value(0, "cluster name"),
            endpoint: self.field_value(1, "endpoint"),
            username: self.field_value(1, "username"),
            password: self.password_value().unwrap_or_default(),
            mode: self.proxmox_auth_mode(),
        }
    }

    /// Whether a field is shown/required for the current auth mode.
    fn field_visible(&self, index: usize) -> bool {
        if self.step != Step::Proxmox {
            return true;
        }
        match self.fields().get(index) {
            Some(Field::Secret { .. }) => self.proxmox_auth_mode() == ProxmoxAuthMode::Password,
            _ => true,
        }
    }

    fn next_visible_field(&self, from: usize) -> usize {
        let count = self.fields().len();
        let mut index = from + 1;
        while index < count {
            if self.field_visible(index) {
                return index;
            }
            index += 1;
        }
        from
    }

    fn prev_visible_field(&self, from: usize) -> usize {
        let mut index = from;
        while index > 0 {
            index -= 1;
            if self.field_visible(index) {
                return index;
            }
        }
        from
    }

    /// Handle a key event; returns true when the wizard finished (confirmed
    /// or cancelled).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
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

        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.field_index = self.prev_visible_field(self.field_index);
            }
            KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                self.field_index = self.next_visible_field(self.field_index);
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
                if let Some(field) = self.current_field_mut() {
                    field.pop_char();
                }
            }
            KeyCode::Enter => self.advance(),
            KeyCode::Char(c) => {
                if let Some(field) = self.current_field_mut() {
                    field.push_char(c);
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
        if self.step == Step::Network {
            self.refresh_node_addresses();
        }
        let mode = self.proxmox_auth_mode();
        let mut missing: Option<String> = None;
        for (index, field) in self.fields().iter().enumerate() {
            if !self.field_visible(index) {
                continue;
            }
            let ok = match field {
                Field::Text {
                    label,
                    value,
                    optional,
                } => {
                    // In password mode the token fields are not required.
                    let auth_optional = self.step == Step::Proxmox
                        && mode == ProxmoxAuthMode::Password
                        && matches!(label.as_str(), "token id" | "token secret env");
                    auth_optional || *optional || !value.trim().is_empty()
                }
                Field::Secret { value, .. } => !value.is_empty(),
                Field::Select { .. } => true,
            };
            if !ok {
                missing = Some(field.label().to_owned());
                break;
            }
        }
        if let Some(label) = missing {
            self.error = Some(format!("{label} is required"));
            return;
        }
        if self.step_index + 1 < self.fields.len() {
            self.step_index += 1;
            self.field_index = 0;
            self.step = Step::from_index(self.step_index);
        }
    }

    /// Replace untouched address fields from the current CIDR and node counts.
    fn refresh_node_addresses(&mut self) {
        let cidr = self.field_value(Step::Network.index(), "cidr");
        let servers = self
            .field_value(Step::Cluster.index(), "k3s servers")
            .parse()
            .unwrap_or(1);
        let agents = self
            .field_value(Step::Cluster.index(), "k3s agents")
            .parse()
            .unwrap_or(2);
        let Some((server_ips, agent_ips)) = suggest_node_addresses(&cidr, servers, agents) else {
            return;
        };
        let previous_servers = self.suggested_server_ips.clone();
        let previous_agents = self.suggested_agent_ips.clone();
        self.replace_suggested_text(
            Step::Network.index(),
            "server ips",
            &previous_servers,
            &server_ips,
        );
        self.replace_suggested_text(
            Step::Network.index(),
            "agent ips",
            &previous_agents,
            &agent_ips,
        );
        self.suggested_server_ips = server_ips;
        self.suggested_agent_ips = agent_ips;
    }

    fn replace_suggested_text(&mut self, step: usize, label: &str, previous: &str, next: &str) {
        let Some(Field::Text { value, .. }) = self.fields[step]
            .1
            .iter_mut()
            .find(|field| field.label() == label)
        else {
            return;
        };
        if value.trim().is_empty() || value.trim() == previous.trim() {
            *value = next.to_owned();
        }
    }

    fn back(&mut self) {
        self.step_index = self.step_index.saturating_sub(1);
        self.field_index = 0;
        self.step = Step::from_index(self.step_index);
    }

    /// Produce the init options the CLI layer turns into cluster.yaml.
    pub fn to_init_options(&self) -> InitSelection {
        let get = |step: usize, label: &str| -> String { self.field_value(step, label) };
        let key = self
            .key_choices
            .get(self.selected_key)
            .cloned()
            .unwrap_or_else(|| KeyChoice {
                path: "~/.ssh/id_ed25519".to_owned(),
                display: String::new(),
                blocked: false,
            });
        let fingerprint = non_empty(get(1, "tls fingerprint (optional)"));
        let password = if self.proxmox_auth_mode() == ProxmoxAuthMode::Password {
            self.password_value()
        } else {
            None
        };
        InitSelection {
            cancelled: false,
            cluster_name: get(0, "cluster name"),
            servers: get(0, "k3s servers").parse().unwrap_or(1),
            agents: get(0, "k3s agents").parse().unwrap_or(2),
            endpoint: get(1, "endpoint"),
            proxmox_user: get(1, "username"),
            password,
            token_id: get(1, "token id"),
            token_secret_env: get(1, "token secret env"),
            tls_fingerprint: fingerprint.clone(),
            fingerprint,
            storage: get(1, "storage"),
            bridge: get(1, "bridge"),
            pve_nodes: get(1, "pve nodes")
                .split(',')
                .map(str::trim)
                .filter(|node| !node.is_empty())
                .map(str::to_owned)
                .collect(),
            cidr: get(2, "cidr"),
            gateway: get(2, "gateway"),
            dns: get(2, "dns (comma-sep)"),
            api_vip: non_empty(get(2, "api vip (optional)")),
            server_ips: get(2, "server ips"),
            agent_ips: get(2, "agent ips"),
            os_selection: get(3, "guest image"),
            ssh_key_path: key.path.clone(),
            generate_key: key.path == "<generate>",
        }
    }
}

/// The Proxmox step fields. The password secret stays in the list but is
/// only shown and required in password auth mode.
fn proxmox_fields() -> Vec<Field> {
    vec![
        Field::Select {
            label: "auth mode".to_owned(),
            options: vec!["password".to_owned(), "token".to_owned()],
            selected: 1,
        },
        Field::Text {
            label: "endpoint".to_owned(),
            value: "https://".to_owned(),
            optional: false,
        },
        Field::Text {
            label: "username".to_owned(),
            value: "root@pam".to_owned(),
            optional: false,
        },
        Field::Secret {
            label: "password".to_owned(),
            value: Zeroizing::new(String::new()),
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
            label: "pve nodes".to_owned(),
            value: String::new(),
            optional: false,
        },
    ]
}

/// Default server addresses start at `.10`; agent addresses start at `.21`.
fn suggest_node_addresses(cidr: &str, servers: u32, agents: u32) -> Option<(String, String)> {
    let address = cidr.split('/').next()?.trim();
    let mut octets = address.split('.');
    let first = octets.next()?;
    let second = octets.next()?;
    let third = octets.next()?;
    if octets.next().is_none() {
        return None;
    }
    let base = format!("{first}.{second}.{third}");
    let server_ips = (0..servers.max(1))
        .map(|index| format!("{base}.{}", 10 + index))
        .collect::<Vec<_>>()
        .join(",");
    let agents = agents.max(1);
    let agent_ips = format!("{base}.21-{base}.{}", 20 + agents);
    Some((server_ips, agent_ips))
}

fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.trim().to_owned())
    }
}

/// Flag values that prefill the wizard. Empty options leave the built-in default.
#[derive(Debug, Default, Clone)]
pub struct WizardDefaults {
    pub cluster_name: Option<String>,
    pub servers: Option<u32>,
    pub agents: Option<u32>,
    pub password_auth: bool,
    pub endpoint: Option<String>,
    pub username: Option<String>,
    pub token_id: Option<String>,
    pub token_secret_env: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub storage: Option<String>,
    pub bridge: Option<String>,
    pub pve_nodes: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub dns: Option<String>,
    pub api_vip: Option<String>,
    pub server_ips: Option<String>,
    pub agent_ips: Option<String>,
    /// Catalog label prefix, e.g. `debian 12`.
    pub guest_image_prefix: Option<String>,
    pub ssh_key: Option<String>,
}

/// What the wizard collected; the CLI turns this into [`pvekube_core::ClusterConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitSelection {
    pub cancelled: bool,
    pub cluster_name: String,
    pub servers: u32,
    pub agents: u32,
    pub endpoint: String,
    pub proxmox_user: String,
    pub password: Option<Zeroizing<String>>,
    pub token_id: String,
    pub token_secret_env: String,
    pub tls_fingerprint: Option<String>,
    pub fingerprint: Option<String>,
    pub storage: String,
    pub bridge: String,
    pub pve_nodes: Vec<String>,
    pub cidr: String,
    pub gateway: String,
    pub dns: String,
    pub api_vip: Option<String>,
    pub server_ips: String,
    pub agent_ips: String,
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
            let mut lines = step_lines(state, inner_width);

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

/// The step body lines (prompt, if any, then the step content).
fn step_lines(state: &WizardState, inner_width: usize) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let prompt_active = if let Some(prompt) = &state.prompt {
        for text in prompt.lines() {
            lines.push(Line::from(Span::styled(
                text.to_owned(),
                Style::default().cyan(),
            )));
        }
        lines.push(Line::from(""));
        true
    } else {
        false
    };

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
            format!("servers:      {}", summary.server_ips),
            format!("agents:       {}", summary.agent_ips),
            format!("guest image:  {}", summary.os_selection),
            format!("ssh key:      {}", summary.ssh_key_path),
        ] {
            lines.push(Line::from(truncate(&line, inner_width)));
        }
    } else {
        for (index, field) in state.fields().iter().enumerate() {
            if !prompt_active && !state.field_visible(index) {
                continue;
            }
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
    lines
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

/// Run the wizard loop until the current step is completed or cancelled.
fn drive(io: &mut impl WizardIo, state: &mut WizardState, until: Step) -> WizardProgress {
    let until_index = until.index();
    loop {
        if io.draw(state).is_err() {
            return WizardProgress::Cancelled;
        }
        let key = match io.next_key() {
            Ok(key) => key,
            Err(_) => return WizardProgress::Cancelled,
        };
        let previous = state.step;
        let finished = state.handle_key(key);
        if state.cancelled {
            return WizardProgress::Cancelled;
        }
        if finished {
            return WizardProgress::Reached(state.step);
        }
        if previous == Step::Proxmox
            && state.step != Step::Proxmox
            && state.proxmox_auth_mode() == ProxmoxAuthMode::Password
        {
            return WizardProgress::NeedsProxmox(state.proxmox_request());
        }
        if state.step_index > until_index {
            return WizardProgress::Reached(until);
        }
    }
}

/// Drive the wizard until `until` is completed (or the caller must sign in
/// to Proxmox / the user cancels). The returned state has already advanced
/// past the completed step, so the caller can continue with another call.
pub fn run_until_with(
    io: &mut impl WizardIo,
    mut state: WizardState,
    until: Step,
) -> WizardOutcome {
    let progress = drive(io, &mut state, until);
    WizardOutcome { state, progress }
}

/// [`run_until_with`] against a real terminal.
pub fn run_until(terminal: &mut DefaultTerminal, state: WizardState, until: Step) -> WizardOutcome {
    run_until_with(terminal, state, until)
}

/// Re-enter the Proxmox step showing `message`, then drive to completion.
pub fn resume_with_error_with(
    io: &mut impl WizardIo,
    mut state: WizardState,
    message: &str,
) -> WizardOutcome {
    state.goto_step(Step::Proxmox);
    state.error = Some(message.to_owned());
    let progress = drive(io, &mut state, Step::Confirm);
    WizardOutcome { state, progress }
}

/// [`resume_with_error_with`] against a real terminal.
pub fn resume_with_error(
    terminal: &mut DefaultTerminal,
    state: WizardState,
    message: &str,
) -> WizardOutcome {
    resume_with_error_with(terminal, state, message)
}

/// TOFU confirmation for a Proxmox TLS certificate fingerprint.
pub fn confirm_fingerprint_with(io: &mut impl WizardIo, endpoint: &str, fingerprint: &str) -> bool {
    let mut state = WizardState::new(&[]);
    state.goto_step(Step::Proxmox);
    state.fields[1].1 = Vec::new();
    state.prompt = Some(format!(
        "Proxmox TLS certificate\n  endpoint:  {endpoint}\n  sha256:    {fingerprint}\n\nIs this your Proxmox host?  [y]es / [n]o"
    ));
    loop {
        if io.draw(&state).is_err() {
            return false;
        }
        let key = match io.next_key() {
            Ok(key) => key,
            Err(_) => return false,
        };
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => return true,
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => return false,
            _ => {}
        }
    }
}

/// [`confirm_fingerprint_with`] against a real terminal.
pub fn confirm_fingerprint(
    terminal: &mut DefaultTerminal,
    endpoint: &str,
    fingerprint: &str,
) -> bool {
    confirm_fingerprint_with(terminal, endpoint, fingerprint)
}

/// Masked single-line secret prompt; Esc cancels. The typed value is never
/// rendered.
pub fn prompt_secret_with(io: &mut impl WizardIo, label: &str) -> Option<Zeroizing<String>> {
    let mut state = WizardState::new(&[]);
    state.goto_step(Step::Proxmox);
    state.fields[1].1 = vec![Field::Secret {
        label: label.to_owned(),
        value: Zeroizing::new(String::new()),
    }];
    state.prompt = Some(format!("{label} (Enter: submit, Esc: cancel)"));
    loop {
        if io.draw(&state).is_err() {
            return None;
        }
        let key = match io.next_key() {
            Ok(key) => key,
            Err(_) => return None,
        };
        match key.code {
            KeyCode::Esc => return None,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return None,
            KeyCode::Enter => {
                return match &state.fields[1].1[0] {
                    Field::Secret { value, .. } => Some(value.clone()),
                    _ => Some(Zeroizing::new(String::new())),
                };
            }
            KeyCode::Backspace => state.fields[1].1[0].pop_char(),
            KeyCode::Char(c) => state.fields[1].1[0].push_char(c),
            _ => {}
        }
    }
}

/// [`prompt_secret_with`] against a real terminal.
pub fn prompt_secret(terminal: &mut DefaultTerminal, label: &str) -> Option<Zeroizing<String>> {
    prompt_secret_with(terminal, label)
}

/// Masked Proxmox TOTP prompt; Esc cancels.
pub fn prompt_totp_with(io: &mut impl WizardIo) -> Option<Zeroizing<String>> {
    prompt_secret_with(io, "TOTP code")
}

/// [`prompt_totp_with`] against a real terminal.
pub fn prompt_totp(terminal: &mut DefaultTerminal) -> Option<Zeroizing<String>> {
    prompt_secret_with(terminal, "TOTP code")
}

const PASSWORD_NEEDS_CLI: &str = "password sign-in needs the pvekube CLI bootstrap; choose token mode or run `pvekube init --wizard`";

/// Drive the wizard on a terminal until done or cancelled. Standalone, this
/// cannot perform an interactive Proxmox password sign-in: if the Proxmox
/// step was completed in password mode it re-enters the step with an error
/// asking for token mode (or the full `pvekube init --wizard` flow); Esc
/// then cancels.
pub fn run(terminal: &mut DefaultTerminal, mut state: WizardState) -> InitSelection {
    loop {
        let WizardOutcome {
            state: next,
            progress,
        } = run_until(terminal, state, Step::Confirm);
        state = next;
        match progress {
            WizardProgress::Cancelled => return cancelled_selection(),
            WizardProgress::Reached(_) => break,
            WizardProgress::NeedsProxmox(_) => {
                state.goto_step(Step::Proxmox);
                state.error = Some(PASSWORD_NEEDS_CLI.to_owned());
            }
        }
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

fn cancelled_selection() -> InitSelection {
    InitSelection {
        cancelled: true,
        cluster_name: String::new(),
        servers: 1,
        agents: 2,
        endpoint: String::new(),
        proxmox_user: "root@pam".to_owned(),
        password: None,
        token_id: String::new(),
        token_secret_env: "PVE_TOKEN_SECRET".to_owned(),
        tls_fingerprint: None,
        fingerprint: None,
        storage: String::new(),
        bridge: String::new(),
        pve_nodes: Vec::new(),
        cidr: String::new(),
        gateway: String::new(),
        dns: String::new(),
        api_vip: None,
        server_ips: String::new(),
        agent_ips: String::new(),
        os_selection: String::new(),
        ssh_key_path: String::new(),
        generate_key: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode, KeyModifiers};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn state() -> WizardState {
        WizardState::new(&[KeyChoice {
            path: "~/.ssh/id_ed25519".to_owned(),
            display: "~/.ssh/id_ed25519".to_owned(),
            blocked: false,
        }])
    }

    fn type_text(state: &mut WizardState, text: &str) {
        for c in text.chars() {
            state.handle_key(key(KeyCode::Char(c)));
        }
    }

    /// Scripted I/O: replays a key queue and records each drawn frame.
    struct ScriptedIo {
        keys: std::collections::VecDeque<KeyEvent>,
        frames: Vec<String>,
    }

    impl ScriptedIo {
        fn new(keys: Vec<KeyEvent>) -> Self {
            Self {
                keys: keys.into(),
                frames: Vec::new(),
            }
        }
    }

    impl WizardIo for ScriptedIo {
        fn draw(&mut self, state: &WizardState) -> std::io::Result<()> {
            self.frames.push(render_frame(state));
            Ok(())
        }

        fn next_key(&mut self) -> std::io::Result<KeyEvent> {
            self.keys.pop_front().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "script exhausted")
            })
        }
    }

    fn render_frame(state: &WizardState) -> String {
        let mut out = String::new();
        for line in step_lines(state, 200) {
            for span in &line.spans {
                out.push_str(&span.content);
            }
            out.push('\n');
        }
        if let Some(error) = &state.error {
            out.push_str("! ");
            out.push_str(error);
            out.push('\n');
        }
        out
    }

    /// Keys for a password-mode Proxmox walkthrough, ending on the Enter that
    /// completes the Proxmox step.
    fn password_proxmox_keys() -> Vec<KeyEvent> {
        let mut keys = vec![key(KeyCode::Enter)]; // cluster -> proxmox
        keys.push(key(KeyCode::Left)); // auth mode -> password
        keys.push(key(KeyCode::Down)); // endpoint
        for c in "https://pve.lan:8006".chars() {
            keys.push(key(KeyCode::Char(c)));
        }
        keys.push(key(KeyCode::Down)); // username (default)
        keys.push(key(KeyCode::Down)); // password
        for c in "hunter2".chars() {
            keys.push(key(KeyCode::Char(c)));
        }
        for _ in 0..6 {
            keys.push(key(KeyCode::Down)); // token id .. pve nodes
        }
        for c in "pve1".chars() {
            keys.push(key(KeyCode::Char(c)));
        }
        keys.push(key(KeyCode::Enter)); // complete proxmox
        keys
    }

    #[test]
    fn required_field_blocks_advance() {
        let mut state = state();
        state.handle_key(key(KeyCode::Enter));
        assert_eq!(state.step_index, 1, "cluster step complete by default");
        // Move to a required field and clear it.
        for _ in 0..6 {
            state.handle_key(key(KeyCode::Down));
        }
        for _ in 0..20 {
            state.handle_key(key(KeyCode::Backspace));
        }
        state.handle_key(key(KeyCode::Enter));
        assert_eq!(state.step_index, 1, "must stay on step");
        assert!(state.error.is_some());
    }

    #[test]
    fn token_mode_walkthrough_reaches_confirm_and_collects_values() {
        let mut state = state();
        type_text(&mut state, "prod"); // name
        state.handle_key(key(KeyCode::Enter)); // -> proxmox

        state.handle_key(key(KeyCode::Down)); // endpoint
        type_text(&mut state, "https://pve.example.lan:8006");
        for _ in 0..7 {
            state.handle_key(key(KeyCode::Down)); // .. pve nodes
        }
        type_text(&mut state, "pve1,pve2,pve3");
        state.handle_key(key(KeyCode::Enter)); // -> network
        state.handle_key(key(KeyCode::Enter)); // -> guest OS
        state.handle_key(key(KeyCode::Enter)); // -> SSH key
        state.handle_key(key(KeyCode::Enter)); // -> confirm
        assert_eq!(state.step, Step::Confirm);
        assert_eq!(state.step_index, 5, "reached confirm");

        let options = state.to_init_options();
        assert_eq!(options.cluster_name, "labprod"); // text field appends to default "lab"
        assert_eq!(options.endpoint, "https://https://pve.example.lan:8006");
        assert_eq!(options.proxmox_user, "root@pam");
        assert_eq!(options.pve_nodes, vec!["pve1", "pve2", "pve3"]);
        assert_eq!(options.server_ips, "192.168.10.10");
        assert_eq!(options.agent_ips, "192.168.10.21-192.168.10.22");
        assert!(
            options.password.is_none(),
            "token mode collects no password"
        );
        assert!(options.os_selection.contains("supported"));
        assert!(!options.generate_key);
    }

    #[test]
    fn password_walkthrough_returns_needs_proxmox() {
        let mut io = ScriptedIo::new(password_proxmox_keys());
        let outcome = run_until_with(&mut io, state(), Step::Confirm);
        match outcome.progress {
            WizardProgress::NeedsProxmox(request) => {
                assert_eq!(request.endpoint, "https://https://pve.lan:8006");
                assert_eq!(request.username, "root@pam");
                assert_eq!(request.cluster, "lab");
                assert_eq!(&*request.password, "hunter2");
                assert_eq!(request.mode, ProxmoxAuthMode::Password);
            }
            other => panic!("expected NeedsProxmox, got {other:?}"),
        }
        assert_eq!(outcome.state.step, Step::Network, "advanced past proxmox");
        assert_eq!(outcome.state.step_index, 2);
    }

    #[test]
    fn token_walkthrough_reaches_confirm() {
        let mut keys = vec![key(KeyCode::Enter)]; // cluster -> proxmox
        keys.push(key(KeyCode::Down)); // endpoint
        for c in "https://pve.lan:8006".chars() {
            keys.push(key(KeyCode::Char(c)));
        }
        for _ in 0..7 {
            keys.push(key(KeyCode::Down)); // .. pve nodes
        }
        for c in "pve1".chars() {
            keys.push(key(KeyCode::Char(c)));
        }
        keys.push(key(KeyCode::Enter)); // -> network
        keys.push(key(KeyCode::Enter)); // -> guest OS
        keys.push(key(KeyCode::Enter)); // -> SSH key
        keys.push(key(KeyCode::Enter)); // -> confirm
        keys.push(key(KeyCode::Enter)); // confirm
        let mut io = ScriptedIo::new(keys);
        let outcome = run_until_with(&mut io, state(), Step::Confirm);
        assert_eq!(outcome.progress, WizardProgress::Reached(Step::Confirm));
        assert_eq!(outcome.state.step, Step::Confirm);
    }

    #[test]
    fn secret_field_never_renders_its_value() {
        let field = Field::Secret {
            label: "password".to_owned(),
            value: Zeroizing::new("hunter2".to_owned()),
        };
        assert_eq!(field.label(), "password");
        assert_eq!(field.value_display(), "*******");

        let mut state = state();
        state.handle_key(key(KeyCode::Enter)); // -> proxmox
        state.handle_key(key(KeyCode::Left)); // password mode
        for _ in 0..3 {
            state.handle_key(key(KeyCode::Down)); // -> password field
        }
        assert_eq!(state.field_index, 3);
        type_text(&mut state, "topsecret");
        let frame = render_frame(&state);
        assert!(
            !frame.contains("topsecret"),
            "frame leaked password: {frame}"
        );
        assert!(frame.contains("********"), "expected masked value: {frame}");
    }

    #[test]
    fn confirm_fingerprint_accepts_and_rejects() {
        let mut io = ScriptedIo::new(vec![key(KeyCode::Char('y'))]);
        assert!(confirm_fingerprint_with(
            &mut io,
            "https://pve:8006",
            "AA:BB"
        ));
        assert!(io.frames[0].contains("AA:BB"));
        assert!(io.frames[0].contains("https://pve:8006"));

        let mut io = ScriptedIo::new(vec![key(KeyCode::Char('n'))]);
        assert!(!confirm_fingerprint_with(
            &mut io,
            "https://pve:8006",
            "AA:BB"
        ));

        let mut io = ScriptedIo::new(vec![key(KeyCode::Esc)]);
        assert!(!confirm_fingerprint_with(
            &mut io,
            "https://pve:8006",
            "AA:BB"
        ));
    }

    #[test]
    fn prompt_secret_never_renders_the_value() {
        let mut keys: Vec<KeyEvent> = "s3cr3t".chars().map(|c| key(KeyCode::Char(c))).collect();
        keys.push(key(KeyCode::Enter));
        let mut io = ScriptedIo::new(keys);
        let value = prompt_secret_with(&mut io, "admin password");
        assert_eq!(value.as_ref().map(|v| v.as_str()), Some("s3cr3t"));
        assert!(io.frames[0].contains("admin password"));
        for frame in &io.frames {
            assert!(!frame.contains("s3cr3t"), "frame leaked secret: {frame}");
        }
    }

    #[test]
    fn resume_with_error_reenters_proxmox_then_needs_proxmox_again() {
        let mut io = ScriptedIo::new(password_proxmox_keys());
        let outcome = run_until_with(&mut io, state(), Step::Confirm);
        assert!(matches!(outcome.progress, WizardProgress::NeedsProxmox(_)));

        // The Proxmox fields are still valid, so a single Enter re-completes
        // the step from the parked state.
        let mut io2 = ScriptedIo::new(vec![key(KeyCode::Enter)]);
        let outcome2 = resume_with_error_with(&mut io2, outcome.state, "login failed: bad ticket");
        assert!(
            io2.frames[0].contains("login failed: bad ticket"),
            "frame: {}",
            io2.frames[0]
        );
        assert!(matches!(outcome2.progress, WizardProgress::NeedsProxmox(_)));
        assert_eq!(outcome2.state.step, Step::Network);

        // The returned state is still usable: finish the walkthrough.
        let mut io3 = ScriptedIo::new(vec![
            key(KeyCode::Enter),
            key(KeyCode::Enter),
            key(KeyCode::Enter),
            key(KeyCode::Enter),
        ]);
        let outcome3 = run_until_with(&mut io3, outcome2.state, Step::Confirm);
        assert_eq!(outcome3.progress, WizardProgress::Reached(Step::Confirm));
    }

    #[test]
    fn set_fingerprint_writes_the_field() {
        let mut state = state();
        state.set_fingerprint("AA:BB:CC");
        assert_eq!(
            state.to_init_options().fingerprint.as_deref(),
            Some("AA:BB:CC")
        );
    }

    #[test]
    fn esc_cancels() {
        let mut state = state();
        assert!(state.handle_key(key(KeyCode::Esc)));
        assert!(state.cancelled);
    }

    #[test]
    fn flags_prefill_the_wizard_and_explicit_addresses_stick() {
        let mut state = WizardState::new(&[]);
        state.apply_defaults(&WizardDefaults {
            cluster_name: Some("laeb".to_owned()),
            endpoint: Some("https://10.0.0.10:8006".to_owned()),
            pve_nodes: Some("node01,node02".to_owned()),
            cidr: Some("10.0.0.0/24".to_owned()),
            gateway: Some("10.0.0.1".to_owned()),
            server_ips: Some("10.0.0.11".to_owned()),
            agent_ips: Some("10.0.0.21-10.0.0.22".to_owned()),
            ssh_key: Some("~/.ssh/personal".to_owned()),
            ..WizardDefaults::default()
        });
        for _ in 0..5 {
            assert!(!state.handle_key(key(KeyCode::Enter)));
        }
        let options = state.to_init_options();
        assert_eq!(state.step, Step::Confirm);
        assert_eq!(options.cluster_name, "laeb");
        assert_eq!(options.endpoint, "https://10.0.0.10:8006");
        assert_eq!(options.server_ips, "10.0.0.11");
        assert_eq!(options.agent_ips, "10.0.0.21-10.0.0.22");
        assert_eq!(options.ssh_key_path, "~/.ssh/personal");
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
