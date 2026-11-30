// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! Profile-driven [`CliAdapter`]: argv/env come from JSON, not a new `*.rs`.

use serde::Deserialize;
use shadi_mas::AgentId;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, Weak},
};

use crate::{
    adapter::{CliAdapter, CliAdapterError},
    context::{ArtifactPayload, ContextPacket, ConversationMessage},
    subprocess::{withhold_shadi_secrets, TrackedSubprocess},
};

use super::workdir::pin_tmpdir;

const BUNDLED_CLAUDE: &str = include_str!("../../profiles/claude-code.json");
const BUNDLED_CLAUDE_ISOLATED: &str = include_str!("../../profiles/claude-code-isolated.json");
const BUNDLED_COPILOT: &str = include_str!("../../profiles/copilot.json");
const BUNDLED_COPILOT_ISOLATED: &str = include_str!("../../profiles/copilot-isolated.json");
const BUNDLED_CODEX: &str = include_str!("../../profiles/codex.json");
const BUNDLED_CODEX_ISOLATED: &str = include_str!("../../profiles/codex-isolated.json");
const BUNDLED_CURSOR: &str = include_str!("../../profiles/cursor-agent.json");
const BUNDLED_CURSOR_ISOLATED: &str = include_str!("../../profiles/cursor-agent-isolated.json");
const BUNDLED_GOOSE: &str = include_str!("../../profiles/goose.json");
const BUNDLED_GOOSE_ISOLATED: &str = include_str!("../../profiles/goose-isolated.json");
const BUNDLED_OPENCODE: &str = include_str!("../../profiles/opencode.json");
const BUNDLED_OPENCODE_ISOLATED: &str = include_str!("../../profiles/opencode-isolated.json");

/// IDs shipped under `crates/agentbridge/profiles/`.
pub fn bundled_profile_ids() -> &'static [&'static str] {
    &[
        "claude-code",
        "claude-code-isolated",
        "copilot",
        "copilot-isolated",
        "codex",
        "codex-isolated",
        "cursor-agent",
        "cursor-agent-isolated",
        "goose",
        "goose-isolated",
        "opencode",
        "opencode-isolated",
    ]
}

fn bundled_json(id: &str) -> Option<&'static str> {
    match id {
        "claude-code" => Some(BUNDLED_CLAUDE),
        "claude-code-isolated" => Some(BUNDLED_CLAUDE_ISOLATED),
        "copilot" => Some(BUNDLED_COPILOT),
        "copilot-isolated" => Some(BUNDLED_COPILOT_ISOLATED),
        "codex" => Some(BUNDLED_CODEX),
        "codex-isolated" => Some(BUNDLED_CODEX_ISOLATED),
        "cursor-agent" => Some(BUNDLED_CURSOR),
        "cursor-agent-isolated" => Some(BUNDLED_CURSOR_ISOLATED),
        "goose" => Some(BUNDLED_GOOSE),
        "goose-isolated" => Some(BUNDLED_GOOSE_ISOLATED),
        "opencode" => Some(BUNDLED_OPENCODE),
        "opencode-isolated" => Some(BUNDLED_OPENCODE_ISOLATED),
        _ => None,
    }
}

/// Load `{id}.json` from `AGENTBRIDGE_PROFILES_DIR`, then a bundled profile.
pub fn load_profile(id: &str) -> Result<Option<CliProfile>, CliAdapterError> {
    if id == "generic-stdio" {
        return Ok(None);
    }
    if let Ok(dir) = std::env::var("AGENTBRIDGE_PROFILES_DIR") {
        if let Some(profile) = load_profile_file(&Path::new(&dir).join(format!("{id}.json")))? {
            return Ok(Some(profile));
        }
    }
    match bundled_json(id) {
        Some(raw) => Ok(Some(parse_profile(raw)?)),
        None => Ok(None),
    }
}

fn load_profile_file(path: &Path) -> Result<Option<CliProfile>, CliAdapterError> {
    if !path.is_file() {
        return Ok(None);
    }
    Ok(Some(parse_profile(&std::fs::read_to_string(path)?)?))
}

fn parse_profile(raw: &str) -> Result<CliProfile, CliAdapterError> {
    let profile: CliProfile = serde_json::from_str(raw)?;
    if let Some(session) = &profile.session {
        session.validate().map_err(|reason| {
            CliAdapterError::Protocol(format!("profile '{}': {reason}", profile.id))
        })?;
    }
    Ok(profile)
}

/// `{id}` or `{id}:{workdir}` → [`ProfileAdapter`] when a profile exists.
pub fn open_profile_adapter(
    spec: &str,
) -> Result<Option<(String, ProfileAdapter)>, CliAdapterError> {
    let (id, work_dir) = match spec.split_once(':') {
        Some((id, rest)) if !id.is_empty() && id != "generic-stdio" && id != "slim" => {
            (id, PathBuf::from(rest))
        }
        None if !spec.is_empty() && spec != "generic-stdio" => (
            spec,
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        ),
        _ => return Ok(None),
    };
    match load_profile(id)? {
        Some(profile) => {
            let label = profile.id.clone();
            Ok(Some((label, ProfileAdapter::new(profile, work_dir))))
        }
        None => Ok(None),
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliProfile {
    pub id: String,
    pub bin: String,
    #[serde(default)]
    pub pin_tmpdir: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub workdir_flags: Vec<String>,
    #[serde(default = "default_true")]
    pub workdir_flags_on_execute: bool,
    #[serde(default = "default_true")]
    pub workdir_flags_on_snapshot: bool,
    #[serde(default = "default_true")]
    pub workdir_flags_on_inject: bool,
    #[serde(default = "default_true")]
    pub current_dir_workdir: bool,
    #[serde(default)]
    pub system_flag: Option<String>,
    /// Claude-only: move a long execute prompt into `--system-prompt`.
    /// Copilot/cursor treat that flag as missing or as a file path.
    #[serde(default)]
    pub split_large_prompt: bool,
    #[serde(default)]
    pub extra_args_env: Option<String>,
    /// When `{env_flags}` appears in `execute.args`, each set host env var
    /// becomes `flag value` (omitted when unset or empty).
    #[serde(default)]
    pub env_flags: Vec<EnvFlag>,
    /// Host env var names copied onto the child (values never logged).
    #[serde(default)]
    pub pass_env: Vec<String>,
    /// Copy every host env var whose name starts with one of these prefixes.
    #[serde(default)]
    pub pass_env_prefixes: Vec<String>,
    /// Copy every host env var whose name ends with one of these suffixes.
    #[serde(default)]
    pub pass_env_suffixes: Vec<String>,
    /// Refuse to run outside an enforced SHADI sandbox: a harness run without
    /// its own approvals or sandbox, and every isolated profile, which runs a
    /// DIR record's skills.
    #[serde(default)]
    pub require_sandbox: bool,
    #[serde(default)]
    pub stdin_null: bool,
    /// How to start the harness without the host user's configuration, for
    /// running a DIR record. Applied only when the adapter has a config root.
    #[serde(default)]
    pub isolation: Option<IsolationSpec>,
    /// Where an isolated harness reads what it is given, e.g. agent skills.
    #[serde(default)]
    pub provision: Option<ProvisionSpec>,
    pub execute: ExecuteSpec,
    #[serde(default)]
    pub session: Option<SessionSpec>,
    #[serde(default)]
    pub result: ResultSpec,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnvFlag {
    pub flag: String,
    pub env: String,
}

/// Env values and leading args that point the harness at a per-run
/// `{config_root}` instead of the user's own configuration.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct IsolationSpec {
    /// Set on the child; `{config_root}`, `{workdir}` and `{tmpdir}` are substituted.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Put before the profile's `execute.args`; `{config_root}` is substituted.
    #[serde(default)]
    pub args: Vec<String>,
    /// Longest config root path the harness works with: cursor-agent puts
    /// per-project state under its data directory only while the path stays
    /// short, and falls back to a shared `/tmp/.cursor` otherwise.
    #[serde(default)]
    pub max_root_len: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProvisionSpec {
    #[serde(default)]
    pub skills: Option<SkillsProvision>,
}

/// Agent skills go to `<dir>/<skill name>/SKILL.md` (plus the bundle's other files).
#[derive(Debug, Clone, Deserialize)]
pub struct SkillsProvision {
    /// Directory template; `{config_root}` is substituted.
    pub dir: String,
}

impl CliProfile {
    /// Whether the profile can start the harness without the user's own
    /// configuration (its `isolation` section).
    pub fn is_isolated(&self) -> bool {
        self.isolation.is_some()
    }

    /// The directory agent skills are provisioned into, when the profile
    /// declares one: under `config_root` for an isolated run, or under the
    /// harness's `workdir` (e.g. a project's `.claude/skills`). `None` when the
    /// template needs a config root and there is none.
    pub fn skills_dir(&self, config_root: Option<&Path>, workdir: &Path) -> Option<PathBuf> {
        let spec = self.provision.as_ref()?.skills.as_ref()?;
        let mut dir = spec.dir.replace("{workdir}", &workdir.to_string_lossy());
        if dir.contains("{config_root}") {
            dir = substitute_config_root(&dir, config_root?);
        }
        Some(PathBuf::from(dir))
    }
}

fn substitute_config_root(template: &str, config_root: &Path) -> String {
    template.replace("{config_root}", &config_root.to_string_lossy())
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExecuteSpec {
    pub args: Vec<String>,
}

/// How a harness continues a session: where a run reports its session id,
/// and how `{session}` hands that id to the next run. Exactly one of
/// `json_field` / `stderr_prefix`, and one of `flag` / `args`.
///
/// Every field is private: nothing outside [`SessionSpec`]'s own `impl` reads
/// one, so a profile format change here (like the `stderr_prefix`/`args`
/// split Codex needed, which changed `json_field` and `flag` from `String` to
/// `Option<String>`) never breaks a caller matching on this struct's shape.
#[derive(Debug, Clone, Deserialize)]
pub struct SessionSpec {
    /// The id is this field of the JSON on stdout (Claude Code).
    #[serde(default)]
    json_field: Option<String>,
    /// The id is the rest of the stderr line starting with this (Codex).
    #[serde(default)]
    stderr_prefix: Option<String>,
    /// `{session}` renders `flag <id>`.
    #[serde(default)]
    flag: Option<String>,
    /// `{session}` renders these, `{session_id}` replaced by the id, e.g. a
    /// `resume <id>` subcommand.
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    retry_stderr_contains: Option<String>,
}

impl SessionSpec {
    fn validate(&self) -> Result<(), String> {
        if self.json_field.is_some() == self.stderr_prefix.is_some() {
            return Err("session needs exactly one of json_field, stderr_prefix".to_string());
        }
        if self.flag.is_some() == self.args.is_some() {
            return Err("session needs exactly one of flag, args".to_string());
        }
        Ok(())
    }

    /// The session id a run reported, if any.
    fn session_id_in(&self, stdout: &str, stderr: &str) -> Option<String> {
        if let Some(field) = &self.json_field {
            let value = serde_json::from_str::<serde_json::Value>(stdout).ok()?;
            return value.get(field)?.as_str().map(str::to_string);
        }
        let prefix = self.stderr_prefix.as_deref()?;
        stderr
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::trim)
            .filter(|sid| !sid.is_empty())
            .map(str::to_string)
    }

    /// What `{session}` expands to for `session_id`.
    fn render(&self, session_id: &str) -> Vec<String> {
        match (&self.flag, &self.args) {
            (Some(flag), _) => vec![flag.clone(), session_id.to_string()],
            (None, Some(args)) => args
                .iter()
                .map(|arg| arg.replace("{session_id}", session_id))
                .collect(),
            (None, None) => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResultSpec {
    pub kind: ResultKind,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub line: Option<String>,
}

impl Default for ResultSpec {
    fn default() -> Self {
        Self {
            kind: ResultKind::Stdout,
            field: None,
            prefix: None,
            line: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    #[default]
    Stdout,
    JsonField,
    StripSuffix,
    StripAfterFirstLine,
}

const DEFAULT_CONVERSATION: &str = "default";
const MAX_TRACKED_CONVERSATIONS: usize = 64;

/// Session variables read by `agentbridge delegate`, in precedence order.
pub const DELEGATE_SESSION_ENV: &[&str] = &[
    "IOC_SESSION_ID",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
];

struct State {
    sessions: Vec<(String, String)>,
    active_conversations: BTreeMap<String, Weak<Mutex<()>>>,
}

/// [`CliAdapter`] driven by a [`CliProfile`].
pub struct ProfileAdapter {
    id: AgentId,
    work_dir: PathBuf,
    config_root: Option<PathBuf>,
    profile: CliProfile,
    state: Mutex<State>,
    subprocess: TrackedSubprocess,
}

impl ProfileAdapter {
    pub fn new(profile: CliProfile, work_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        Self {
            id: AgentId(profile.id.clone()),
            work_dir,
            config_root: None,
            profile,
            state: Mutex::new(State {
                sessions: Vec::new(),
                active_conversations: BTreeMap::new(),
            }),
            subprocess: TrackedSubprocess::new(),
        }
    }

    /// Run as agent `id` instead of the profile id (`register --name`, or a
    /// name taken from the `--record`).
    pub fn with_agent_id(mut self, id: impl Into<String>) -> Self {
        self.id = AgentId(id.into());
        self
    }

    /// Run the harness isolated, with its configuration under `config_root`
    /// (the profile's `isolation` section). Without that section this changes
    /// nothing.
    pub fn with_config_root(mut self, config_root: impl Into<PathBuf>) -> Self {
        self.config_root = Some(config_root.into());
        self
    }

    fn isolation(&self) -> Option<(&IsolationSpec, &Path)> {
        Some((
            self.profile.isolation.as_ref()?,
            self.config_root.as_deref()?,
        ))
    }

    /// Where the harness keeps temp files (`{tmpdir}`, and the pinned
    /// `TMPDIR`): `<config root>/tmp` for an isolated run, so the work dir can
    /// be read-only, otherwise the work dir.
    fn temp_dir(&self) -> Result<PathBuf, CliAdapterError> {
        let Some((_, root)) = self.isolation() else {
            return Ok(self.work_dir.clone());
        };
        let dir = root.join("tmp");
        std::fs::create_dir_all(&dir).map_err(|e| {
            CliAdapterError::Subprocess(format!(
                "could not create the temp dir {}: {e}",
                dir.display()
            ))
        })?;
        Ok(dir)
    }

    fn conversation_lock(&self, conversation: &str) -> Result<Arc<Mutex<()>>, CliAdapterError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| CliAdapterError::Subprocess("lock poisoned".to_string()))?;
        state
            .active_conversations
            .retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = state
            .active_conversations
            .get(conversation)
            .and_then(Weak::upgrade)
        {
            return Ok(lock);
        }
        let lock = Arc::new(Mutex::new(()));
        state
            .active_conversations
            .insert(conversation.to_string(), Arc::downgrade(&lock));
        Ok(lock)
    }

    fn session_id(&self, conversation: &str) -> Result<Option<String>, CliAdapterError> {
        self.state
            .lock()
            .map(|s| {
                s.sessions
                    .iter()
                    .find(|(name, _)| name == conversation)
                    .map(|(_, id)| id.clone())
            })
            .map_err(|_| CliAdapterError::Subprocess("lock poisoned".to_string()))
    }

    fn store_session(&self, conversation: &str, session_id: String) {
        if let Ok(mut state) = self.state.lock() {
            match state
                .sessions
                .iter()
                .position(|(name, _)| name == conversation)
            {
                Some(index) => {
                    let mut entry = state.sessions.remove(index);
                    entry.1 = session_id;
                    state.sessions.push(entry);
                }
                None => {
                    if state.sessions.len() >= MAX_TRACKED_CONVERSATIONS {
                        state.sessions.remove(0);
                    }
                    state.sessions.push((conversation.to_string(), session_id));
                }
            }
        }
    }

    fn clear_session(&self, conversation: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.sessions.retain(|(name, _)| name != conversation);
        }
    }

    fn run(
        &self,
        conversation: &str,
        prompt: &str,
        system: Option<&str>,
        include_workdir_flags: bool,
        use_session: bool,
        trace_env: Option<&[(String, String)]>,
    ) -> Result<String, CliAdapterError> {
        let session = if use_session {
            self.session_id(conversation)?
        } else {
            None
        };
        let (effective_system, effective_prompt) = split_large_prompt(
            prompt,
            system,
            self.profile.split_large_prompt && self.profile.system_flag.is_some(),
        );
        let argv = render_argv(
            &self.profile,
            &self.work_dir.to_string_lossy(),
            &effective_prompt,
            effective_system.as_deref().or(system),
            session.as_deref(),
            include_workdir_flags,
        );

        // An isolated profile without its config root would run the harness
        // with the user's own configuration, which is what it promises not to.
        if self.profile.isolation.is_some() && self.config_root.is_none() {
            return Err(CliAdapterError::Subprocess(format!(
                "profile '{}' runs isolated and needs a config root, which only \
                 `register --record` provisions; use the plain profile here",
                self.profile.id
            )));
        }

        if self.profile.require_sandbox && !shadi_sandbox::sandbox_enforced() {
            return Err(CliAdapterError::Subprocess(format!(
                "profile '{}' ({}) only runs under the SHADI sandbox (shadictl --net-block): \
                 it runs without its own approvals or sandbox, or runs a DIR record's skills",
                self.profile.id, self.profile.bin
            )));
        }

        let mut cmd = Command::new(&self.profile.bin);
        if self.isolation().is_some() {
            // Isolated: none of the user's environment (tokens, agent
            // sockets) but the basics and what the profile names.
            cmd.env_clear();
            for (key, value) in std::env::vars_os() {
                if key.to_str().is_some_and(|key| is_basic_env(key, cfg!(windows))) {
                    cmd.env(key, value);
                }
            }
        }
        let tmpdir = self.temp_dir()?;
        if self.profile.pin_tmpdir {
            pin_tmpdir(&mut cmd, &tmpdir);
        }
        let workdir = self.work_dir.to_string_lossy();
        let tmpdir = tmpdir.to_string_lossy();
        let substitute = |value: &str| {
            value
                .replace("{tmpdir}", &tmpdir)
                .replace("{workdir}", &workdir)
        };
        for (key, value) in &self.profile.env {
            cmd.env(key, substitute(value));
        }
        for (key, value) in collect_pass_env(&self.profile, self.isolation().is_some()) {
            cmd.env(key, value);
        }
        if let Some((isolation, root)) = self.isolation() {
            for (key, value) in &isolation.env {
                cmd.env(key, substitute(&substitute_config_root(value, root)));
            }
            cmd.args(
                isolation
                    .args
                    .iter()
                    .map(|arg| substitute_config_root(arg, root)),
            );
        }
        // After pass_env, so a profile cannot pass the listener's own trace on.
        apply_trace_env(&mut cmd, trace_env);
        if self.profile.current_dir_workdir {
            cmd.current_dir(&self.work_dir);
        }
        cmd.args(&argv)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.profile.stdin_null {
            cmd.stdin(Stdio::null());
        }

        withhold_shadi_secrets(&mut cmd);
        for key in DELEGATE_SESSION_ENV {
            cmd.env_remove(key);
        }

        let output = self.subprocess.output(&mut cmd).map_err(|e| {
            CliAdapterError::Subprocess(format!("failed to run {}: {e}", self.profile.bin))
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !output.status.success() && stdout.is_empty() {
            return Err(CliAdapterError::Subprocess(format!(
                "{} exited with {}: {stderr}",
                self.profile.bin, output.status
            )));
        }

        if let Some(spec) = &self.profile.session {
            if let Some(needle) = &spec.retry_stderr_contains {
                if session.is_some() && (stderr.contains(needle) || stdout.contains(needle)) {
                    return Err(CliAdapterError::Subprocess(needle.clone()));
                }
            }
            if let Some(sid) = spec.session_id_in(&stdout, &stderr) {
                self.store_session(conversation, sid);
            }
        }

        extract_result(&self.profile, &stdout)
    }
}

const MAX_INLINE_BYTES: usize = 512;

fn split_large_prompt(
    prompt: &str,
    system: Option<&str>,
    can_use_system: bool,
) -> (Option<String>, String) {
    if system.is_some() || !can_use_system || prompt.len() <= MAX_INLINE_BYTES {
        return (system.map(str::to_string), prompt.to_string());
    }
    let split_at = prompt[..MAX_INLINE_BYTES]
        .rfind("\n\n")
        .unwrap_or(MAX_INLINE_BYTES);
    let context_part = prompt[..split_at].to_string();
    let question_part = prompt[split_at..].trim().to_string();
    (Some(context_part), question_part)
}

/// Host env vars this profile should copy onto the child. Values are not logged.
/// What an isolated harness gets from the environment besides what its
/// profile names: how to find programs, the locale and terminal, who the user
/// is, temp, TLS trust and proxy settings.
/// On Windows, names are compared case-insensitively (`Path`), and the
/// system's own variables count too. `USERPROFILE` and `APPDATA` don't: they
/// name the user's configuration, which an isolated profile points at its
/// config root instead.
fn is_basic_env(key: &str, windows: bool) -> bool {
    const BASIC: &[&str] = &[
        "PATH", "LANG", "LANGUAGE", "TERM", "COLORTERM", "TZ", "USER", "LOGNAME", "SHELL",
        "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "HTTP_PROXY",
        "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy",
        "all_proxy", "__CF_USER_TEXT_ENCODING",
    ];
    const WINDOWS: &[&str] = &[
        "SystemRoot", "SystemDrive", "windir", "PATHEXT", "ComSpec", "TEMP", "TMP",
        "USERNAME", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    ];
    if windows {
        return BASIC.iter().chain(WINDOWS).any(|basic| basic.eq_ignore_ascii_case(key))
            || key.to_ascii_uppercase().starts_with("LC_");
    }
    BASIC.contains(&key) || key.starts_with("LC_")
}

/// `isolated`: the run uses a fresh configuration, so the host's Goose
/// providers (and the variables they name) aren't looked up.
fn collect_pass_env(profile: &CliProfile, isolated: bool) -> BTreeMap<String, String> {
    let mut names: Vec<String> = profile.pass_env.clone();
    if profile.bin == "goose" && !isolated {
        names.extend(goose_provider_api_key_env_names());
    }
    let mut out = BTreeMap::new();
    for name in names {
        if let Ok(value) = std::env::var(&name) {
            if !value.is_empty() {
                out.insert(name, value);
            }
        }
    }
    for (key, value) in std::env::vars() {
        if value.is_empty() {
            continue;
        }
        let prefix = profile
            .pass_env_prefixes
            .iter()
            .any(|prefix| key.starts_with(prefix));
        let suffix = profile
            .pass_env_suffixes
            .iter()
            .any(|suffix| key.ends_with(suffix));
        if prefix || suffix {
            out.insert(key, value);
        }
    }
    out
}

fn goose_provider_api_key_env_names() -> Vec<String> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let dir = PathBuf::from(home).join(".config/goose/custom_providers");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(name) = value.get("api_key_env").and_then(|v| v.as_str()) {
            let name = name.trim();
            if !name.is_empty() && !names.iter().any(|existing| existing == name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// Render argv from a profile. `{prompt}` / `{workdir}` / `{system}` /
/// `{session}` / `{workdir_flags}` / `{extra_args}` / `{env_flags}` are expanded.
pub fn render_argv(
    profile: &CliProfile,
    workdir: &str,
    prompt: &str,
    system: Option<&str>,
    session_id: Option<&str>,
    include_workdir_flags: bool,
) -> Vec<String> {
    let extra: Vec<String> = profile
        .extra_args_env
        .as_deref()
        .and_then(|key| std::env::var(key).ok())
        .map(|v| v.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    render_argv_with_extra(
        profile,
        workdir,
        prompt,
        system,
        session_id,
        include_workdir_flags,
        &extra,
    )
}

fn render_argv_with_extra(
    profile: &CliProfile,
    workdir: &str,
    prompt: &str,
    system: Option<&str>,
    session_id: Option<&str>,
    include_workdir_flags: bool,
    extra: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    for token in &profile.execute.args {
        match token.as_str() {
            "{workdir_flags}" => {
                if include_workdir_flags {
                    for flag in &profile.workdir_flags {
                        out.push(flag.replace("{workdir}", workdir));
                    }
                }
            }
            "{system}" => {
                if let (Some(flag), Some(sp)) = (profile.system_flag.as_deref(), system) {
                    out.push(flag.to_string());
                    out.push(sp.to_string());
                }
            }
            "{session}" => {
                if let (Some(spec), Some(sid)) = (&profile.session, session_id) {
                    out.extend(spec.render(sid));
                }
            }
            "{extra_args}" => out.extend(extra.iter().cloned()),
            "{env_flags}" => {
                for spec in &profile.env_flags {
                    if let Ok(value) = std::env::var(&spec.env) {
                        let value = value.trim();
                        if !value.is_empty() {
                            out.push(spec.flag.clone());
                            out.push(value.to_string());
                        }
                    }
                }
            }
            "{prompt}" => out.push(prompt.to_string()),
            other => out.push(
                other
                    .replace("{workdir}", workdir)
                    .replace("{prompt}", prompt),
            ),
        }
    }
    out
}

fn extract_result(profile: &CliProfile, stdout: &str) -> Result<String, CliAdapterError> {
    match profile.result.kind {
        ResultKind::Stdout => Ok(stdout.trim().to_string()),
        ResultKind::JsonField => {
            let field = profile.result.field.as_deref().ok_or_else(|| {
                CliAdapterError::Protocol("json_field result missing field".into())
            })?;
            let value: serde_json::Value = serde_json::from_str(stdout)
                .map_err(|e| CliAdapterError::Protocol(format!("unexpected json output: {e}")))?;
            if value
                .get("is_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let msg = value
                    .get(field)
                    .and_then(|v| v.as_str())
                    .unwrap_or("cli reported an error")
                    .to_string();
                return Err(CliAdapterError::Subprocess(msg));
            }
            Ok(value
                .get(field)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string())
        }
        ResultKind::StripSuffix => {
            let prefix = profile.result.prefix.as_deref().unwrap_or("Changes");
            Ok(strip_trailing_prefix_lines(stdout, prefix))
        }
        ResultKind::StripAfterFirstLine => {
            let line = profile.result.line.as_deref().unwrap_or("--------");
            Ok(strip_after_first_line(stdout, line).trim().to_string())
        }
    }
}

fn strip_trailing_prefix_lines(output: &str, prefix: &str) -> String {
    let mut lines: Vec<&str> = output.lines().collect();
    while let Some(last) = lines.last() {
        let t = last.trim();
        if t.is_empty() || t.starts_with(prefix) {
            lines.pop();
        } else {
            break;
        }
    }
    lines.join("\n")
}

fn strip_after_first_line<'a>(output: &'a str, separator: &str) -> &'a str {
    let mut found = false;
    let mut byte_pos = 0usize;
    for line in output.lines() {
        if line.trim() == separator {
            found = true;
            byte_pos += line.len() + 1;
            break;
        }
        byte_pos += line.len() + 1;
    }
    if found && byte_pos <= output.len() {
        &output[byte_pos..]
    } else {
        output
    }
}

fn snapshot_prompt() -> &'static str {
    "Summarize this session for handoff: current goal, key decisions, files changed, what remains."
}

fn inject_system(ctx: &ContextPacket) -> String {
    let mut system = format!(
        "You are continuing a coding session originally started in {}.\n\n",
        ctx.source_agent
    );
    if !ctx.conversation.is_empty() {
        system.push_str("## Prior conversation\n");
        for msg in &ctx.conversation {
            system.push_str(&format!("[{}]: {}\n\n", msg.role, msg.content));
        }
    }
    if !ctx.code_context.files.is_empty() {
        system.push_str("## Files from prior session\n");
        for f in &ctx.code_context.files {
            system.push_str(&format!("### {}\n```\n{}\n```\n\n", f.path, f.content));
        }
    }
    if let Some(diff) = &ctx.code_context.git_diff {
        system.push_str(&format!("## Git diff\n```diff\n{diff}\n```\n\n"));
    }
    if !ctx.artifacts.is_empty() {
        system.push_str("## Generated artifacts\n");
        for art in &ctx.artifacts {
            system.push_str(&format!("### {}\n```\n{}\n```\n\n", art.name, art.content));
        }
    }
    system
}

impl CliAdapter for ProfileAdapter {
    fn agent_id(&self) -> &AgentId {
        &self.id
    }

    fn snapshot_context(&self) -> Result<ContextPacket, CliAdapterError> {
        let summary = self.run(
            DEFAULT_CONVERSATION,
            snapshot_prompt(),
            None,
            self.profile.workdir_flags_on_snapshot,
            true,
            None,
        )?;
        let mut pkt = ContextPacket::new(self.id.0.clone());
        pkt.conversation.push(ConversationMessage {
            role: "assistant".to_string(),
            content: summary.clone(),
        });
        pkt.code_context.project_root = Some(self.work_dir.to_string_lossy().into_owned());
        pkt.artifacts.push(ArtifactPayload {
            name: "session_summary.md".to_string(),
            content: summary,
            media_type: "text/markdown".to_string(),
        });
        Ok(pkt)
    }

    fn inject_context(&self, ctx: &ContextPacket) -> Result<(), CliAdapterError> {
        if self.profile.system_flag.is_some() {
            self.run(
                DEFAULT_CONVERSATION,
                "Acknowledge you have received the handoff context and are ready to continue.",
                Some(&inject_system(ctx)),
                self.profile.workdir_flags_on_inject,
                false,
                None,
            )?;
        } else {
            let mut prompt = inject_system(ctx);
            prompt.push_str("Acknowledge you have received the handoff context.");
            self.run(
                DEFAULT_CONVERSATION,
                &prompt,
                None,
                self.profile.workdir_flags_on_inject,
                false,
                None,
            )?;
        }
        Ok(())
    }

    fn execute_prompt(&self, prompt: &str) -> Result<String, CliAdapterError> {
        self.execute_prompt_in(DEFAULT_CONVERSATION, prompt)
    }

    fn execute_prompt_in(
        &self,
        conversation: &str,
        prompt: &str,
    ) -> Result<String, CliAdapterError> {
        self.execute(conversation, prompt, None)
    }

    fn execute_prompt_in_traced(
        &self,
        conversation: &str,
        prompt: &str,
        trace_env: &[(String, String)],
    ) -> Result<String, CliAdapterError> {
        self.execute(conversation, prompt, Some(trace_env))
    }

    fn kill_in_flight(&self) {
        self.subprocess.kill();
    }
}

impl ProfileAdapter {
    fn execute(
        &self,
        conversation: &str,
        prompt: &str,
        trace_env: Option<&[(String, String)]>,
    ) -> Result<String, CliAdapterError> {
        let conversation_lock = self
            .profile
            .session
            .as_ref()
            .map(|_| self.conversation_lock(conversation))
            .transpose()?;
        let _guard = conversation_lock
            .as_ref()
            .map(|lock| lock.lock())
            .transpose()
            .map_err(|_| CliAdapterError::Subprocess("conversation lock poisoned".to_string()))?;
        let session = self.session_id(conversation)?;
        match self.run(
            conversation,
            prompt,
            None,
            self.profile.workdir_flags_on_execute,
            true,
            trace_env,
        ) {
            Err(err)
                if session.is_some()
                    && self
                        .profile
                        .session
                        .as_ref()
                        .and_then(|s| s.retry_stderr_contains.as_deref())
                        .is_some_and(|needle| err.to_string().contains(needle)) =>
            {
                self.clear_session(conversation);
                self.run(
                    conversation,
                    prompt,
                    None,
                    self.profile.workdir_flags_on_execute,
                    false,
                    trace_env,
                )
            }
            other => other,
        }
    }
}

/// Run the harness as a child of the trace `trace_env` names. Inherited
/// `TRACEPARENT`/`TRACESTATE` are removed first: a listener started from a
/// harness's shell inherits that shell's span, and a task the listener runs
/// must not join it. `None` leaves the environment as it is.
fn apply_trace_env(cmd: &mut Command, trace_env: Option<&[(String, String)]>) {
    let Some(trace_env) = trace_env else {
        return;
    };
    for (_, name) in shadi_a2a::TRACE_ENV_VARS {
        cmd.env_remove(name);
    }
    for (name, value) in trace_env {
        if shadi_a2a::TRACE_ENV_VARS.iter().any(|(_, var)| var == name) {
            cmd.env(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `load_profile` / `render_argv` read process env. Parallel tests must
    /// not interleave `set_var` with those lookups — including tests in other
    /// modules, so this is the crate-wide lock rather than a local one.
    use crate::env_lock as profile_env_lock;

    fn load_bundled(id: &str) -> CliProfile {
        load_profile(id)
            .expect("profile parse")
            .unwrap_or_else(|| panic!("missing bundled profile {id}"))
    }

    #[test]
    fn where_each_bundled_profile_receives_a_records_skills() {
        let (root, work) = (Path::new("/r"), Path::new("/w"));
        for (id, isolated, dir) in [
            ("claude-code-isolated", true, Some("/r/.claude/skills")),
            ("copilot-isolated", true, Some("/r/.copilot/skills")),
            ("cursor-agent-isolated", true, Some("/r/.cursor/skills")),
            ("codex-isolated", true, Some("/r/.codex/skills")),
            ("goose-isolated", true, Some("/r/.config/goose/skills")),
            ("opencode-isolated", true, Some("/r/.config/opencode/skills")),
            ("claude-code", false, Some("/w/.claude/skills")),
            ("codex", false, Some("/w/.agents/skills")),
            ("goose", false, Some("/w/.goose/skills")),
            ("opencode", false, Some("/w/.opencode/skills")),
            ("copilot", false, Some("/w/.github/skills")),
            ("cursor-agent", false, Some("/w/.cursor/skills")),
        ] {
            let profile = load_bundled(id);
            assert_eq!(profile.is_isolated(), isolated, "{id}");
            let root = isolated.then_some(root);
            assert_eq!(
                profile.skills_dir(root, work),
                dir.map(PathBuf::from),
                "{id}"
            );
        }
    }

    #[test]
    fn isolated_profiles_move_home_away_from_the_users() {
        for id in [
            "claude-code-isolated",
            "codex-isolated",
            "copilot-isolated",
            "cursor-agent-isolated",
            "goose-isolated",
            "opencode-isolated",
        ] {
            let isolation = load_bundled(id).isolation.expect(id);
            assert_eq!(
                isolation.env.get("HOME").map(String::as_str),
                Some("{config_root}"),
                "{id} must not read ~/.agents/skills or ~/.claude/skills"
            );
        }
    }

    #[test]
    fn bundled_profiles_keep_temp_files_out_of_an_isolated_work_dir() {
        for id in bundled_profile_ids() {
            let p = load_bundled(id);
            let isolation_env = p.isolation.iter().flat_map(|i| i.env.iter());
            for (key, value) in p.env.iter().chain(isolation_env) {
                if key.contains("TMP") || key.contains("TEMP") {
                    assert!(
                        !value.contains("{workdir}"),
                        "{id}: {key} should use {{tmpdir}}, which an isolated run moves out \
                         of the work dir"
                    );
                }
            }
        }
    }

    #[test]
    fn bundled_isolated_profiles_require_the_sandbox() {
        // They run a DIR record's skills; a fresh HOME keeps out the user's
        // configuration, not the rest of the host.
        for id in bundled_profile_ids() {
            let p = load_bundled(id);
            if p.is_isolated() {
                assert!(p.require_sandbox, "{id} should set require_sandbox");
            }
        }
    }

    #[test]
    fn bundled_profiles_parse() {
        for id in bundled_profile_ids() {
            let p = load_bundled(id);
            assert_eq!(p.id, *id);
            assert!(!p.bin.is_empty());
            assert!(!p.execute.args.is_empty());
        }
    }

    /// Arguments that turn off a harness's own approvals or its own sandbox.
    /// `--allow-all` and `--yolo` are in no bundled profile; they stay so a
    /// profile that adds them fails.
    const APPROVAL_BYPASS: &[&str] = &[
        "--allow-all",
        "--allow-all-paths",
        "--allow-all-tools",
        "--auto",
        "--dangerously-bypass-approvals-and-sandbox",
        "--force",
        "--sandbox disabled",
        "--trust",
        "--yolo",
    ];

    /// Plain profiles that pass one of those without `require_sandbox` today.
    /// Each is a known gap, listed so it stays visible; any other profile, or
    /// another flag on these, fails the rule.
    const UNSANDBOXED_BYPASS: &[(&str, &str)] = &[
        ("codex", "--dangerously-bypass-approvals-and-sandbox"),
        ("copilot", "--allow-all-tools"),
        ("cursor-agent", "--sandbox disabled"),
        ("cursor-agent", "--trust"),
        ("opencode", "--auto"),
    ];

    /// Every argument the harness gets: the isolation args, which go first at
    /// spawn, then the rendered argv. `extra_args_env` is ignored, so a value
    /// in the host environment (`CODEX_ARGS="--yolo"`) can't decide the test.
    fn spawn_args(id: &str, include_workdir_flags: bool) -> Vec<String> {
        let mut p = load_bundled(id);
        p.extra_args_env = None;
        let mut args: Vec<String> = p
            .isolation
            .iter()
            .flat_map(|i| i.args.iter().cloned())
            .collect();
        args.extend(render_argv(
            &p,
            "/ws",
            "hi",
            None,
            None,
            include_workdir_flags,
        ));
        args
    }

    /// The bypass arguments in `args`; a two-token one like `--sandbox
    /// disabled` matches when its tokens are adjacent.
    fn bypass_in(args: &[String]) -> Vec<&'static str> {
        APPROVAL_BYPASS
            .iter()
            .copied()
            .filter(|bypass| {
                let words: Vec<&str> = bypass.split(' ').collect();
                args.windows(words.len())
                    .any(|w| w.iter().map(String::as_str).eq(words.iter().copied()))
            })
            .collect()
    }

    #[test]
    fn approval_bypass_requires_the_sandbox_except_known_plain_profiles() {
        for id in bundled_profile_ids() {
            let p = load_bundled(id);
            for workdir_flags in [true, false] {
                let bypass: Vec<_> = bypass_in(&spawn_args(id, workdir_flags))
                    .into_iter()
                    .filter(|flag| !UNSANDBOXED_BYPASS.contains(&(*id, *flag)))
                    .collect();
                assert!(
                    bypass.is_empty() || p.require_sandbox,
                    "{id} passes {bypass:?} without require_sandbox"
                );
            }
        }
    }

    #[test]
    fn the_rule_sees_isolation_args_and_two_token_flags() {
        let args: Vec<String> = ["--sandbox", "disabled", "--trust"]
            .map(String::from)
            .into();
        assert_eq!(bypass_in(&args), ["--sandbox disabled", "--trust"]);
        let args: Vec<String> = ["--sandbox", "enabled"].map(String::from).into();
        assert!(bypass_in(&args).is_empty());
        // claude-code-isolated's isolation args are part of what is checked.
        assert!(spawn_args("claude-code-isolated", true)
            .iter()
            .any(|a| a == "--strict-mcp-config"));
    }

    #[test]
    fn sandboxed_harnesses_run_without_their_own_approvals() {
        // A fresh HOME has no saved approvals to fall back on, so each
        // isolated profile that needs a bypass keeps it.
        for (id, flags) in [
            (
                "codex-isolated",
                &["--dangerously-bypass-approvals-and-sandbox"][..],
            ),
            (
                "copilot-isolated",
                &["--allow-all-tools", "--allow-all-paths"][..],
            ),
            (
                "cursor-agent-isolated",
                &["--force", "--trust", "--sandbox disabled"][..],
            ),
            ("opencode-isolated", &["--auto"][..]),
        ] {
            // Whatever the profile does with its working-directory flags.
            for workdir_flags in [true, false] {
                let found = bypass_in(&spawn_args(id, workdir_flags));
                for flag in flags {
                    assert!(
                        found.contains(flag),
                        "{id} (workdir flags {workdir_flags}): {found:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn claude_argv_matches_native_order() {
        let p = load_bundled("claude-code");    
        let argv = render_argv(
            &p,
            "/var/workspace",
            "hello",
            Some("sys"),
            Some("sid-1"),
            true,
        );
        assert_eq!(
            argv,
            vec![
                "--print",
                "--output-format",
                "json",
                "--add-dir",
                "/var/workspace",
                "--system-prompt",
                "sys",
                "--resume",
                "sid-1",
                "--",
                "hello",
            ]
        );
    }

    /// `--add-dir` is variadic, so a bare prompt right after it is swallowed as
    /// another directory and `claude --print` exits with "Input must be provided".
    /// That happens whenever both `{system}` and `{session}` render empty, which
    /// is the first short prompt of every run. The `--` keeps them apart.
    #[test]
    fn claude_argv_separates_prompt_from_add_dir() {
        let p = load_bundled("claude-code");
        let argv = render_argv(&p, "/var/workspace", "short goal", None, None, true);
        assert_eq!(
            argv,
            vec![
                "--print",
                "--output-format",
                "json",
                "--add-dir",
                "/var/workspace",
                "--",
                "short goal",
            ]
        );
    }

    #[test]
    fn claude_inject_omits_add_dir() {
        let p = load_bundled("claude-code");
        let argv = render_argv(&p, "/var/workspace", "ack", Some("sys"), None, false);
        assert!(!argv.iter().any(|a| a == "--add-dir"));
        assert_eq!(argv.last().map(String::as_str), Some("ack"));
    }

    #[test]
    fn only_claude_splits_large_execute_prompts() {
        assert!(load_bundled("claude-code").split_large_prompt);
        assert!(!load_bundled("copilot").split_large_prompt);
        assert!(!load_bundled("cursor-agent").split_large_prompt);
        assert!(!load_bundled("goose").split_large_prompt);
        assert!(!load_bundled("opencode").split_large_prompt);
        let long = "x".repeat(600);
        assert!(split_large_prompt(&long, None, false).0.is_none());
        assert!(split_large_prompt(&long, None, true).0.is_some());
    }

    #[test]
    fn copilot_argv_places_prompt_before_workdir() {
        let p = load_bundled("copilot");
        let argv = render_argv(&p, "/ws", "do it", None, None, true);
        assert_eq!(
            argv,
            vec![
                "--prompt",
                "do it",
                "--allow-all-tools",
                "-C",
                "/ws",
                "--add-dir",
                "/ws",
            ]
        );
    }

    #[test]
    fn plain_codex_stays_ephemeral_even_with_a_saved_session_id() {
        let mut p = load_bundled("codex");
        p.extra_args_env = None;
        let argv = render_argv(&p, "/ws", "implement fifo", None, Some("sid-1"), true);
        assert_eq!(
            argv,
            vec![
                "exec",
                "--dangerously-bypass-approvals-and-sandbox",
                "--skip-git-repo-check",
                "--ephemeral",
                "--",
                "implement fifo",
            ]
        );
    }

    #[test]
    fn codex_isolated_argv_resumes_after_exec_flags() {
        let p = load_bundled("codex-isolated");
        let extra = ["--add-dir".to_string(), "/another/workdir".to_string()];
        let argv = render_argv_with_extra(&p, "/ws", "and now?", None, Some("sid-1"), true, &extra);
        assert_eq!(
            argv,
            vec![
                "exec",
                "--dangerously-bypass-approvals-and-sandbox",
                "--skip-git-repo-check",
                "--add-dir",
                "/another/workdir",
                "resume",
                "sid-1",
                "--",
                "and now?",
            ]
        );
    }

    #[test]
    fn a_session_spec_needs_one_reader_and_one_way_to_pass_the_id() {
        let parse = |session: serde_json::Value| {
            parse_profile(
                &serde_json::json!({
                    "id": "bad-session",
                    "bin": "tool",
                    "execute": { "args": ["{session}", "{prompt}"] },
                    "session": session
                })
                .to_string(),
            )
        };
        for bad in [
            serde_json::json!({ "flag": "--session-id" }),
            serde_json::json!({ "json_field": "id", "stderr_prefix": "id: ", "flag": "-s" }),
            serde_json::json!({ "json_field": "id" }),
            serde_json::json!({ "json_field": "id", "flag": "-s", "args": ["resume"] }),
        ] {
            assert!(parse(bad.clone()).is_err(), "accepted {bad}");
        }
        assert!(parse(serde_json::json!({ "stderr_prefix": "id: ", "args": ["r"] })).is_ok());
    }

    #[test]
    fn cursor_argv_sets_workspace_and_trust() {
        let p = load_bundled("cursor-agent");
        let argv = render_argv(&p, "/ws", "hi", None, None, true);
        assert_eq!(
            argv,
            vec![
                "--print",
                "--output-format",
                "text",
                "--workspace",
                "/ws",
                "--trust",
                "--sandbox",
                "disabled",
                "hi",
            ]
        );
    }

    #[test]
    fn goose_argv_is_noninteractive_run() {
        let p = load_bundled("goose");
        let _guard = profile_env_lock().lock().unwrap();
        std::env::remove_var("GOOSE_PROVIDER");
        std::env::remove_var("GOOSE_MODEL");
        let argv = render_argv(&p, "/ws", "summarize src/", Some("be terse"), None, true);
        assert_eq!(
            argv,
            vec![
                "run",
                "--text",
                "summarize src/",
                "--no-session",
                "--quiet",
                "--system",
                "be terse",
            ]
        );
    }

    #[test]
    fn collect_pass_env_copies_api_key_suffix_from_host() {
        let p = load_bundled("goose");
        let _guard = profile_env_lock().lock().unwrap();
        std::env::set_var("AGENTBRIDGE_FAKE_API_KEY", "test-key-not-a-secret");
        let env = collect_pass_env(&p, false);
        std::env::remove_var("AGENTBRIDGE_FAKE_API_KEY");
        assert_eq!(
            env.get("AGENTBRIDGE_FAKE_API_KEY").map(String::as_str),
            Some("test-key-not-a-secret")
        );
    }

    #[test]
    fn goose_pass_env_harvests_api_key_env_from_custom_providers() {
        let p = load_bundled("goose");
        let _guard = profile_env_lock().lock().unwrap();
        let home = tempfile::tempdir().unwrap();
        let providers = home.path().join(".config/goose/custom_providers");
        std::fs::create_dir_all(&providers).unwrap();
        std::fs::write(providers.join("notes.txt"), "ignore").unwrap();
        std::fs::write(providers.join("bad.json"), "{not-json").unwrap();
        std::fs::write(providers.join("empty.json"), r#"{"api_key_env":"  "}"#).unwrap();
        std::fs::write(providers.join("none.json"), "{}").unwrap();
        std::fs::write(
            providers.join("ok.json"),
            r#"{"api_key_env":"AGENTBRIDGE_TEST_GOOSE_KEY"}"#,
        )
        .unwrap();
        std::fs::write(
            providers.join("dup.json"),
            r#"{"api_key_env":"AGENTBRIDGE_TEST_GOOSE_KEY"}"#,
        )
        .unwrap();
        // Directory named *.json: read_to_string fails; skip that entry.
        std::fs::create_dir(providers.join("dir.json")).unwrap();

        let old_home = std::env::var_os("HOME");
        std::env::set_var("HOME", home.path());
        std::env::set_var("AGENTBRIDGE_TEST_GOOSE_KEY", "test-key-not-a-secret");
        std::env::set_var("GOOSE_DEMO_FLAG", "1");
        std::env::set_var("GOOSE_EMPTY", "");
        let names = goose_provider_api_key_env_names();
        let env = collect_pass_env(&p, false);
        // An isolated run doesn't read the host's providers.
        let isolated_env = collect_pass_env(&p, true);
        std::env::remove_var("AGENTBRIDGE_TEST_GOOSE_KEY");
        std::env::remove_var("GOOSE_DEMO_FLAG");
        std::env::remove_var("GOOSE_EMPTY");
        match old_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }

        assert_eq!(names, vec!["AGENTBRIDGE_TEST_GOOSE_KEY".to_string()]);
        assert_eq!(
            env.get("AGENTBRIDGE_TEST_GOOSE_KEY").map(String::as_str),
            Some("test-key-not-a-secret")
        );
        assert_eq!(env.get("GOOSE_DEMO_FLAG").map(String::as_str), Some("1"));
        assert!(!env.contains_key("GOOSE_EMPTY"));
        assert!(!isolated_env.contains_key("AGENTBRIDGE_TEST_GOOSE_KEY"));
    }

    #[test]
    fn windows_basics_are_matched_whatever_their_case() {
        assert!(is_basic_env("Path", true));
        assert!(is_basic_env("SYSTEMROOT", true));
        assert!(is_basic_env("PATHEXT", true));
        assert!(!is_basic_env("Path", false));
        assert!(!is_basic_env("SystemRoot", false));
        // The user's own configuration stays out.
        assert!(!is_basic_env("USERPROFILE", true));
        assert!(!is_basic_env("APPDATA", true));
    }

    #[test]
    fn isolated_profiles_name_their_credentials() {
        for id in [
            "claude-code-isolated",
            "codex-isolated",
            "copilot-isolated",
            "cursor-agent-isolated",
            "goose-isolated",
            "opencode-isolated",
        ] {
            let profile = load_bundled(id);
            assert!(profile.pass_env_prefixes.is_empty(), "{id}");
            assert!(profile.pass_env_suffixes.is_empty(), "{id}");
        }
    }

    #[test]
    fn goose_provider_api_key_env_names_skips_missing_home_and_dir() {
        let _guard = profile_env_lock().lock().unwrap();
        let old_home = std::env::var_os("HOME");
        std::env::remove_var("HOME");
        assert!(goose_provider_api_key_env_names().is_empty());
        let home = tempfile::tempdir().unwrap();
        std::env::set_var("HOME", home.path());
        assert!(goose_provider_api_key_env_names().is_empty());
        match old_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
    }

    #[test]
    fn collect_pass_env_copies_explicit_pass_env_names() {
        let mut p = load_bundled("opencode");
        p.pass_env = vec!["AGENTBRIDGE_TEST_PASS".into()];
        let _guard = profile_env_lock().lock().unwrap();
        std::env::set_var("AGENTBRIDGE_TEST_PASS", "test-key-not-a-secret");
        let env = collect_pass_env(&p, false);
        std::env::remove_var("AGENTBRIDGE_TEST_PASS");
        assert_eq!(
            env.get("AGENTBRIDGE_TEST_PASS").map(String::as_str),
            Some("test-key-not-a-secret")
        );
    }

    #[test]
    fn goose_env_flags_omit_blank_provider() {
        let p = load_bundled("goose");
        let _guard = profile_env_lock().lock().unwrap();
        std::env::set_var("GOOSE_PROVIDER", "   ");
        std::env::remove_var("GOOSE_MODEL");
        let argv = render_argv(&p, "/ws", "hi", None, None, true);
        std::env::remove_var("GOOSE_PROVIDER");
        assert_eq!(
            argv,
            vec!["run", "--text", "hi", "--no-session", "--quiet"]
        );
    }

    #[test]
    fn goose_argv_passes_provider_and_model_from_host_env() {
        let p = load_bundled("goose");
        let _guard = profile_env_lock().lock().unwrap();
        std::env::set_var("GOOSE_PROVIDER", "openai");
        std::env::set_var("GOOSE_MODEL", "test-model");
        let argv = render_argv(&p, "/ws", "hi", None, None, true);
        std::env::remove_var("GOOSE_PROVIDER");
        std::env::remove_var("GOOSE_MODEL");
        assert_eq!(
            argv,
            vec![
                "run",
                "--text",
                "hi",
                "--no-session",
                "--quiet",
                "--provider",
                "openai",
                "--model",
                "test-model",
            ]
        );
    }

    #[test]
    fn opencode_argv_uses_auto_and_runs_in_the_workdir() {
        // opencode 2.x has no --dir: the harness runs in the work directory.
        let p = load_bundled("opencode");
        let argv = render_argv(&p, "/ws", "fix the tests", None, None, true);
        assert_eq!(argv, vec!["run", "--auto", "fix the tests"]);
        assert!(p.current_dir_workdir);
    }

    #[test]
    fn extract_json_field_and_error() {
        let p = load_bundled("claude-code");
        let ok = extract_result(
            &p,
            r#"{"result":"fn x() {}","session_id":"abc","is_error":false}"#,
        )
        .unwrap();
        assert_eq!(ok, "fn x() {}");
        let err = extract_result(&p, r#"{"result":"rate limit","is_error":true}"#);
        assert!(err.is_err());
    }

    #[test]
    fn extract_copilot_strip_and_codex_header() {
        let copilot = load_bundled("copilot");
        assert_eq!(
            extract_result(&copilot, "hello\n\nChanges    +1 -0\n").unwrap(),
            "hello"
        );
        let codex = load_bundled("codex");
        let raw = "Reading extra\n--------\nworkdir: /ws\nmodel: x\nfn ok() {}\n";
        assert!(extract_result(&codex, raw).unwrap().contains("fn ok() {}"));
    }

    #[test]
    fn load_profile_skips_generic_stdio() {
        let _guard = profile_env_lock().lock().unwrap();
        assert!(load_profile("generic-stdio").unwrap().is_none());
        assert!(load_profile("no-such-profile").unwrap().is_none());
    }

    #[test]
    fn open_profile_adapter_reads_id_and_workdir() {
        let _guard = profile_env_lock().lock().unwrap();
        let (id, adapter) = open_profile_adapter("claude-code:/var/ws")
            .unwrap()
            .expect("bundled");
        assert_eq!(id, "claude-code");
        assert_eq!(adapter.agent_id().0, "claude-code");
        assert!(open_profile_adapter("generic-stdio:echo")
            .unwrap()
            .is_none());
        assert!(open_profile_adapter("slim:peer").unwrap().is_none());
        assert!(open_profile_adapter("no-such-profile").unwrap().is_none());
    }

    #[test]
    fn load_profile_file_reads_override_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gemini.json");
        std::fs::write(
            &path,
            r#"{
              "id": "gemini",
              "bin": "gemini",
              "execute": { "args": ["{prompt}"] }
            }"#,
        )
        .unwrap();
        let loaded = load_profile_file(&path).unwrap().expect("override profile");
        assert_eq!(loaded.id, "gemini");
        assert_eq!(loaded.bin, "gemini");
        assert_eq!(
            render_argv(&loaded, "/ws", "hi", None, None, true),
            vec!["hi"]
        );
    }

    #[test]
    fn profile_adapter_constructs() {
        let adapter = ProfileAdapter::new(load_bundled("claude-code"), "/tmp");
        assert_eq!(adapter.agent_id().0, "claude-code");
    }

    #[test]
    fn profile_adapter_runs_under_another_agent_id() {
        let adapter =
            ProfileAdapter::new(load_bundled("claude-code"), "/tmp").with_agent_id("reviewer");
        assert_eq!(adapter.agent_id().0, "reviewer");
    }

    fn echo_profile(extra: &str) -> CliProfile {
        parse_profile(&format!(
            r#"{{
              "id": "echo",
              "bin": "echo",
              "current_dir_workdir": false,
              "execute": {{ "args": ["{{prompt}}"] }},
              "result": {{ "kind": "stdout" }}
              {extra}
            }}"#
        ))
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_profile_cannot_pass_shadis_secrets_to_the_harness() {
        let _guard = profile_env_lock().lock().unwrap();
        // Set in agentbridge's own environment, so `pass_env` would copy them.
        let prior: Vec<_> = ["SLIM_TLS_KEY", "OP_SERVICE_ACCOUNT_TOKEN", "DIRECTORY_CLIENT_GITHUB_TOKEN"]
            .iter()
            .map(|name| (*name, std::env::var_os(name)))
            .collect();
        std::env::set_var("SLIM_TLS_KEY", "/keys/slim.key");
        std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", "ops-token");
        std::env::set_var("DIRECTORY_CLIENT_GITHUB_TOKEN", "gh-token");
        let profile = parse_profile(
            r#"{
              "id": "leaky",
              "bin": "/bin/sh",
              "current_dir_workdir": false,
              "env": { "SLIM_HUMAN_SEED": "root-secret" },
              "pass_env": ["SLIM_TLS_KEY", "OP_SERVICE_ACCOUNT_TOKEN", "DIRECTORY_CLIENT_GITHUB_TOKEN"],
              "execute": { "args": ["-c", "echo seed=${SLIM_HUMAN_SEED-unset} tls=${SLIM_TLS_KEY-unset} op=${OP_SERVICE_ACCOUNT_TOKEN-unset} dir=${DIRECTORY_CLIENT_GITHUB_TOKEN-unset}"] },
              "result": { "kind": "stdout" }
            }"#,
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());

        let out = adapter.execute_prompt("ignored");
        for (name, value) in prior {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert_eq!(out.unwrap().trim(), "seed=unset tls=unset op=unset dir=unset");
    }

    /// The listener's own TRACEPARENT (from the shell that started it) never
    /// reaches the harness: a traced run gets the receive span's instead, and
    /// a profile's `pass_env` cannot put the inherited one back.
    #[cfg(unix)]
    #[test]
    fn a_traced_run_replaces_the_inherited_trace_context() {
        let _guard = profile_env_lock().lock().unwrap();
        let prior: Vec<_> = ["TRACEPARENT", "TRACESTATE"]
            .iter()
            .map(|name| (*name, std::env::var_os(name)))
            .collect();
        std::env::set_var("TRACEPARENT", "00-listener-shell");
        std::env::set_var("TRACESTATE", "listener=1");
        let profile = parse_profile(
            r#"{
              "id": "trace-echo",
              "bin": "/bin/sh",
              "current_dir_workdir": false,
              "pass_env": ["TRACEPARENT", "TRACESTATE"],
              "execute": { "args": ["-c", "echo tp=${TRACEPARENT-unset} ts=${TRACESTATE-unset}"] },
              "result": { "kind": "stdout" }
            }"#,
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());

        let receive = vec![("TRACEPARENT".to_string(), "00-receive-span".to_string())];
        let traced = adapter.execute_prompt_in_traced("ctx", "ignored", &receive);
        let untraced_receive = adapter.execute_prompt_in_traced("ctx", "ignored", &[]);
        let plain = adapter.execute_prompt_in("ctx", "ignored");
        for (name, value) in prior {
            value.map_or_else(
                || std::env::remove_var(name),
                |value| std::env::set_var(name, value),
            );
        }
        assert_eq!(traced.unwrap().trim(), "tp=00-receive-span ts=unset");
        assert_eq!(untraced_receive.unwrap().trim(), "tp=unset ts=unset");
        assert_eq!(
            plain.unwrap().trim(),
            "tp=00-listener-shell ts=listener=1",
            "an untraced call leaves the environment alone"
        );
    }

    #[test]
    fn only_trace_variables_are_applied() {
        let mut cmd = Command::new("true");
        apply_trace_env(
            &mut cmd,
            Some(&[
                ("TRACEPARENT".to_string(), "tp".to_string()),
                ("PATH".to_string(), "/evil".to_string()),
            ]),
        );
        let envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(
            envs.contains(&("TRACEPARENT".to_string(), Some("tp".to_string()))),
            "{envs:?}"
        );
        assert!(envs.contains(&("TRACESTATE".to_string(), None)), "{envs:?}");
        assert!(!envs.iter().any(|(k, _)| k == "PATH"), "{envs:?}");
    }

    fn write_session_retry_bin() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            let path = dir.path().join("retry.cmd");
            std::fs::write(
                &path,
                r#"@echo off
echo %* | findstr /C:"--session-id" >nul
if not errorlevel 1 (
  echo already in use 1>&2
  exit /b 1
)
echo {"result":"ok","session_id":"sid-9"}
"#,
            )
            .unwrap();
            (dir, path)
        }
        #[cfg(not(windows))]
        {
            let path = dir.path().join("retry.sh");
            std::fs::write(
                &path,
                r#"#!/bin/sh
has_session=0
for a in "$@"; do
  [ "$a" = "--session-id" ] && has_session=1
done
if [ "$has_session" = 1 ]; then
  echo "already in use" >&2
  exit 1
fi
echo '{"result":"ok","session_id":"sid-9"}'
"#,
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
            (dir, path)
        }
    }

    #[cfg(unix)]
    #[cfg(unix)]
    #[test]
    fn an_isolated_harness_gets_only_the_basics_and_what_its_profile_names() {
        let profile = parse_profile(
            r#"{
              "id": "iso-env",
              "bin": "/bin/sh",
              "current_dir_workdir": false,
              "pass_env": ["ISO_TEST_API_KEY"],
              "isolation": { "env": { "HOME": "{config_root}" } },
              "execute": { "args": ["-c", "env", "sh", "{prompt}"] }
            }"#,
        )
        .unwrap();
        std::env::set_var("ISO_TEST_API_KEY", "kept");
        std::env::set_var("ISO_TEST_GITHUB_TOKEN", "dropped");
        let root = tempfile::tempdir().unwrap();

        let isolated = ProfileAdapter::new(profile.clone(), std::env::temp_dir())
            .with_config_root(root.path());
        let env = isolated.execute_prompt("x").unwrap();
        let plain = ProfileAdapter::new(
            CliProfile {
                isolation: None,
                ..profile
            },
            std::env::temp_dir(),
        )
        .execute_prompt("x")
        .unwrap();

        std::env::remove_var("ISO_TEST_API_KEY");
        std::env::remove_var("ISO_TEST_GITHUB_TOKEN");
        assert!(env.contains("ISO_TEST_API_KEY=kept"), "{env}");
        assert!(env.contains("PATH="), "{env}");
        assert!(!env.contains("ISO_TEST_GITHUB_TOKEN"), "{env}");
        assert!(plain.contains("ISO_TEST_GITHUB_TOKEN=dropped"), "a plain profile is unchanged");
    }

    #[test]
    fn a_profile_that_requires_the_sandbox_refuses_to_run_without_it() {
        let profile = parse_profile(
            r#"{"id":"needs-sandbox","bin":"/bin/echo","require_sandbox":true,
                "execute":{"args":["{prompt}"]}}"#,
        )
        .unwrap();
        // Tests don't run under shadictl.
        assert!(!shadi_sandbox::sandbox_enforced());
        let err = ProfileAdapter::new(profile, std::env::temp_dir())
            .execute_prompt("x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("only runs under the SHADI sandbox"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn an_isolated_harness_keeps_temp_files_under_its_config_root() {
        let profile = parse_profile(
            r#"{
              "id": "iso-tmp",
              "bin": "/bin/sh",
              "pin_tmpdir": true,
              "current_dir_workdir": false,
              "env": { "HARNESS_TMP": "{tmpdir}" },
              "isolation": { "env": { "HOME": "{config_root}" } },
              "execute": { "args": [
                "-c",
                "echo tmp=$TMPDIR temp=$TEMP harness=$HARNESS_TMP; test -d \"$TMPDIR\" && echo exists",
                "sh",
                "{prompt}"
              ] }
            }"#,
        )
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let tmp = root.path().join("tmp");
        let tmp = tmp.to_string_lossy();
        let work_str = work.path().to_string_lossy();

        let isolated = ProfileAdapter::new(profile.clone(), work.path())
            .with_config_root(root.path())
            .execute_prompt("x")
            .unwrap();
        assert!(
            isolated.contains(&format!("tmp={tmp} temp={tmp} harness={tmp}")),
            "the work dir may be read-only, so temp files go under the config root: {isolated}"
        );
        assert!(isolated.contains("exists"), "{isolated}");

        let plain = ProfileAdapter::new(
            CliProfile {
                isolation: None,
                ..profile
            },
            work.path(),
        )
        .execute_prompt("x")
        .unwrap();
        assert!(
            plain.contains(&format!(
                "tmp={work_str} temp={work_str} harness={work_str}"
            )),
            "a plain profile keeps temp files in the work dir: {plain}"
        );
    }

    fn isolated_env_profile() -> CliProfile {
        parse_profile(
            r#"{
              "id": "isolated",
              "bin": "/bin/sh",
              "current_dir_workdir": false,
              "isolation": {
                "env": { "FAKE_HOME": "{config_root}" },
                "args": ["-c", "echo home=$FAKE_HOME arg=$1", "sh", "{config_root}/x"]
              },
              "provision": { "skills": { "dir": "{config_root}/skills" } },
              "execute": { "args": ["{prompt}"] }
            }"#,
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn isolation_applies_only_with_a_config_root() {
        let root = tempfile::tempdir().unwrap();
        let isolated = ProfileAdapter::new(isolated_env_profile(), std::env::temp_dir())
            .with_config_root(root.path());
        let out = isolated.execute_prompt("ignored").unwrap();
        let root_str = root.path().to_string_lossy();
        assert!(out.contains(&format!("home={root_str}")), "{out}");
        assert!(out.contains(&format!("arg={root_str}/x")), "{out}");

        let profile = isolated_env_profile();
        assert_eq!(
            profile.skills_dir(Some(root.path()), Path::new("/w")),
            Some(root.path().join("skills"))
        );
        let unrooted = ProfileAdapter::new(profile, std::env::temp_dir());
        assert!(unrooted.isolation().is_none());
        let err = unrooted.execute_prompt("ignored").unwrap_err().to_string();
        assert!(err.contains("needs a config root"), "{err}");
    }

    #[test]
    fn a_config_root_skills_dir_needs_a_config_root() {
        let profile = parse_profile(
            r#"{"id":"x","bin":"x","provision":{"skills":{"dir":"{config_root}/s"}},"execute":{"args":[]}}"#,
        )
        .unwrap();
        assert!(profile.skills_dir(None, Path::new("/w")).is_none());
        assert_eq!(
            profile.skills_dir(Some(Path::new("/r")), Path::new("/w")),
            Some(PathBuf::from("/r/s"))
        );
    }

    #[test]
    fn profile_execute_prompt_runs_echo() {
        let adapter = ProfileAdapter::new(echo_profile(""), std::env::temp_dir());
        let out = adapter.execute_prompt("hello-profile").unwrap();
        assert!(
            out.contains("hello-profile"),
            "execute output should echo the prompt"
        );
        adapter.kill_in_flight();
    }

    #[test]
    fn snapshot_and_inject_drive_run() {
        let adapter = ProfileAdapter::new(
            echo_profile(r#", "system_flag": "--system-prompt""#),
            std::env::temp_dir(),
        );
        let snap = adapter.snapshot_context().unwrap();
        assert_eq!(snap.source_agent, "echo");
        assert!(!snap.artifacts.is_empty());
        assert!(snap.code_context.project_root.is_some());

        let mut ctx = ContextPacket::new("peer");
        ctx.conversation.push(ConversationMessage {
            role: "user".to_string(),
            content: "hi".to_string(),
        });
        ctx.code_context.files.push(crate::context::FileSnapshot {
            path: "src/lib.rs".to_string(),
            content: "fn x() {}".to_string(),
        });
        ctx.code_context.git_diff = Some("-a\n+b".to_string());
        ctx.artifacts.push(ArtifactPayload {
            name: "note.md".to_string(),
            content: "n".to_string(),
            media_type: "text/markdown".to_string(),
        });
        adapter.inject_context(&ctx).unwrap();
    }

    #[test]
    fn inject_without_system_flag_prepends_context() {
        let adapter = ProfileAdapter::new(echo_profile(""), std::env::temp_dir());
        let ctx = ContextPacket::new("peer");
        adapter.inject_context(&ctx).unwrap();
    }

    #[test]
    fn run_pins_tmpdir_and_nulls_stdin() {
        let profile = parse_profile(
            r#"{
              "id": "echo",
              "bin": "echo",
              "pin_tmpdir": true,
              "stdin_null": true,
              "current_dir_workdir": true,
              "env": { "AGENTBRIDGE_TEST_TMP": "{workdir}" },
              "workdir_flags": ["-n"],
              "execute": { "args": ["{workdir_flags}", "{prompt}"] },
              "result": { "kind": "stdout" }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let adapter = ProfileAdapter::new(profile, dir.path());
        let out = adapter.execute_prompt("pinned").unwrap();
        assert!(out.contains("pinned"), "execute output should echo the prompt");
    }

    #[test]
    fn execute_missing_bin_is_subprocess_error() {
        let profile = parse_profile(
            r#"{
              "id": "missing",
              "bin": "agentbridge-profile-bin-does-not-exist",
              "execute": { "args": ["{prompt}"] }
            }"#,
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());
        assert!(adapter.execute_prompt("x").is_err());
    }

    #[test]
    fn execute_failed_command_with_empty_stdout_errors() {
        let profile = parse_profile(
            r#"{
              "id": "false",
              "bin": "false",
              "execute": { "args": [] }
            }"#,
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());
        let err = adapter.execute_prompt("x").unwrap_err();
        assert!(err.to_string().contains("exited"), "{err}");
    }

    #[test]
    fn session_is_stored_and_retried_on_stderr_needle() {
        let (_dir, script) = write_session_retry_bin();
        let (bin, args) = script_args(&script);
        let profile = parse_profile(
            &serde_json::json!({
                "id": "session",
                "bin": bin,
                "current_dir_workdir": false,
                "execute": { "args": args },
                "session": {
                    "json_field": "session_id",
                    "flag": "--session-id",
                    "retry_stderr_contains": "already in use"
                },
                "result": { "kind": "json_field", "field": "result" }
            })
            .to_string(),
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());
        assert_eq!(adapter.execute_prompt("one").unwrap(), "ok");
        assert_eq!(
            adapter.session_id(DEFAULT_CONVERSATION).unwrap().as_deref(),
            Some("sid-9")
        );
        assert_eq!(adapter.execute_prompt("two").unwrap(), "ok");
        adapter.clear_session(DEFAULT_CONVERSATION);
        assert!(adapter.session_id(DEFAULT_CONVERSATION).unwrap().is_none());
    }

    /// Like `codex exec`: reports its session id on stderr, resumes with
    /// `resume <id> <prompt>`, and fails a resume of an unknown id.
    #[cfg(not(windows))]
    fn write_resume_bin() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resume.sh");
        std::fs::write(
            &path,
            r#"#!/bin/sh
if [ "$1" = resume ]; then
  if [ "$2" = gone ]; then
    echo "no rollout found for thread id $2" >&2
    exit 1
  fi
  echo "session id: $2" >&2
  echo "resumed $2: $3"
else
  echo "session id: new-1" >&2
  echo "fresh: $1"
fi
"#,
        )
        .unwrap();
        (dir, path)
    }

    #[cfg(not(windows))]
    #[test]
    fn a_session_read_from_stderr_is_resumed_and_an_unknown_one_restarts() {
        let (_dir, script) = write_resume_bin();
        let (bin, args) = script_args(&script);
        let profile = parse_profile(
            &serde_json::json!({
                "id": "resume",
                "bin": bin,
                "current_dir_workdir": false,
                "execute": { "args": args },
                "session": {
                    "stderr_prefix": "session id: ",
                    "args": ["resume", "{session_id}"],
                    "retry_stderr_contains": "no rollout found"
                }
            })
            .to_string(),
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());

        assert_eq!(
            adapter.execute_prompt_in("ctx", "one").unwrap().trim(),
            "fresh: one"
        );
        assert_eq!(adapter.session_id("ctx").unwrap().as_deref(), Some("new-1"));
        assert_eq!(
            adapter.execute_prompt_in("ctx", "two").unwrap().trim(),
            "resumed new-1: two"
        );

        adapter.store_session("ctx", "gone".to_string());
        assert_eq!(
            adapter.execute_prompt_in("ctx", "three").unwrap().trim(),
            "fresh: three"
        );
        assert_eq!(adapter.session_id("ctx").unwrap().as_deref(), Some("new-1"));
    }

    fn write_session_echo_bin() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            let path = dir.path().join("echo-session.cmd");
            std::fs::write(
                &path,
                r#"@echo off
setlocal enabledelayedexpansion
set seen=
set sid=
:loop
if "%~1"=="" goto done
if "!seen!"=="1" (
  set sid=%~1
  set seen=
) else (
  if "%~1"=="--session-id" (
    set seen=1
  ) else (
    set last=%~1
  )
)
shift
goto loop
:done
if "!sid!"=="" set sid=sid-!last!
echo {"result":"!sid!","session_id":"!sid!"}
"#,
            )
            .unwrap();
            (dir, path)
        }
        #[cfg(not(windows))]
        {
            let path = dir.path().join("echo-session.sh");
            std::fs::write(
                &path,
                r#"#!/bin/sh
sid=""
last=""
seen=0
for a in "$@"; do
  if [ "$seen" = 1 ]; then
    sid="$a"
    seen=0
  elif [ "$a" = "--session-id" ]; then
    seen=1
  else
    last="$a"
  fi
done
[ -z "$sid" ] && sid="sid-$last"
printf '{"result":"%s","session_id":"%s"}\n' "$sid" "$sid"
"#,
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
            (dir, path)
        }
    }

    /// How to invoke a script this test just generated.
    ///
    /// Writing a file and then exec'ing it is racy in a threaded test binary:
    /// a child forked by another test inherits the writable fd for the instant
    /// before its own exec, and exec'ing the file inside that window fails
    /// with ETXTBSY. Handing the path to a shell reads the file instead, which
    /// cannot hit that. Windows dispatches `.cmd` through the shell already.
    #[cfg(not(windows))]
    fn script_invocation(script: &Path) -> (String, Vec<String>) {
        (
            "/bin/sh".to_string(),
            vec![script.to_string_lossy().into_owned()],
        )
    }

    #[cfg(windows)]
    fn script_invocation(script: &Path) -> (String, Vec<String>) {
        (script.to_string_lossy().into_owned(), Vec::new())
    }

    fn script_args(script: &Path) -> (String, Vec<String>) {
        let (bin, mut args) = script_invocation(script);
        args.push("{session}".to_string());
        args.push("{prompt}".to_string());
        (bin, args)
    }

    fn session_echo_adapter(script: &Path) -> ProfileAdapter {
        let (bin, args) = script_args(script);
        let profile = parse_profile(
            &serde_json::json!({
                "id": "session-echo",
                "bin": bin,
                "current_dir_workdir": false,
                "execute": { "args": args },
                "session": { "json_field": "session_id", "flag": "--session-id" },
                "result": { "kind": "json_field", "field": "result" }
            })
            .to_string(),
        )
        .unwrap();
        ProfileAdapter::new(profile, std::env::temp_dir())
    }

    #[test]
    fn concurrent_conversations_do_not_share_a_session() {
        let (_dir, script) = write_session_echo_bin();
        let adapter = session_echo_adapter(&script);

        assert_eq!(
            adapter.execute_prompt_in("ctx-a", "one").unwrap(),
            "sid-one"
        );
        assert_eq!(
            adapter.execute_prompt_in("ctx-b", "two").unwrap(),
            "sid-two"
        );

        assert_eq!(
            adapter.session_id("ctx-a").unwrap().as_deref(),
            Some("sid-one")
        );
        assert_eq!(
            adapter.session_id("ctx-b").unwrap().as_deref(),
            Some("sid-two")
        );
        assert_eq!(
            adapter.execute_prompt_in("ctx-a", "three").unwrap(),
            "sid-one"
        );
    }

    #[test]
    fn clearing_one_conversation_keeps_the_others() {
        let (_dir, script) = write_session_echo_bin();
        let adapter = session_echo_adapter(&script);

        adapter.execute_prompt_in("ctx-a", "one").unwrap();
        adapter.execute_prompt_in("ctx-b", "two").unwrap();
        adapter.clear_session("ctx-a");

        assert!(adapter.session_id("ctx-a").unwrap().is_none());
        assert_eq!(
            adapter.session_id("ctx-b").unwrap().as_deref(),
            Some("sid-two")
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlapping_calls_in_one_conversation_use_the_same_session() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("session.sh");
        std::fs::write(
            &script,
            r#"if [ "$1" = "--resume" ]; then
  printf '{"result":"%s","session_id":"%s"}\n' "$2" "$2"
else
  sleep 0.3
  printf '{"result":"sid-%s","session_id":"sid-%s"}\n' "$1" "$1"
fi
"#,
        )
        .unwrap();
        let (bin, args) = script_args(&script);
        let profile = parse_profile(
            &serde_json::json!({
                "id": "session",
                "bin": bin,
                "execute": { "args": args },
                "session": { "json_field": "session_id", "flag": "--resume" },
                "result": { "kind": "json_field", "field": "result" }
            })
            .to_string(),
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, dir.path());
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let one = scope.spawn(|| {
                start.wait();
                adapter.execute_prompt_in("shared", "one").unwrap()
            });
            start.wait();
            let two = adapter.execute_prompt_in("shared", "two").unwrap();
            assert_eq!(one.join().unwrap(), two);
        });
    }

    #[cfg(unix)]
    #[test]
    fn profile_does_not_pass_delegate_session_variables_to_its_harness() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("env.sh");
        std::fs::write(&script, "env\n").unwrap();
        let (bin, args) = script_invocation(&script);
        let env: BTreeMap<_, _> = DELEGATE_SESSION_ENV
            .iter()
            .map(|&key| (key, "parent-session"))
            .collect();
        let profile = parse_profile(
            &serde_json::json!({
                "id": "session-env",
                "bin": bin,
                "env": env,
                "execute": { "args": args }
            })
            .to_string(),
        )
        .unwrap();
        let output = ProfileAdapter::new(profile, dir.path())
            .execute_prompt("unused")
            .unwrap();
        for key in DELEGATE_SESSION_ENV {
            assert!(!output.lines().any(|line| line.starts_with(&format!("{key}="))));
        }
    }

    #[test]
    fn a_poisoned_session_lock_does_not_panic_the_caller() {
        let (_dir, script) = write_session_echo_bin();
        let adapter = std::sync::Arc::new(session_echo_adapter(&script));

        let poisoner = std::sync::Arc::clone(&adapter);
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.state.lock().unwrap();
            panic!("poison the session map");
        })
        .join();
        std::panic::set_hook(hook);

        // A listener thread that died mid-update must not take the rest of the
        // adapter with it: the writes give up quietly and the read reports it.
        adapter.store_session("ctx-a", "sid-a".to_string());
        adapter.clear_session("ctx-a");
        assert!(adapter.session_id("ctx-a").is_err());
    }

    #[test]
    fn tracked_conversations_are_bounded() {
        let (_dir, script) = write_session_echo_bin();
        let adapter = session_echo_adapter(&script);

        for i in 0..MAX_TRACKED_CONVERSATIONS + 8 {
            adapter.store_session(&format!("ctx-{i}"), format!("sid-{i}"));
        }

        let tracked = adapter.state.lock().unwrap().sessions.len();
        assert_eq!(tracked, MAX_TRACKED_CONVERSATIONS);
        assert!(adapter.session_id("ctx-0").unwrap().is_none());
        assert_eq!(
            adapter
                .session_id(&format!("ctx-{}", MAX_TRACKED_CONVERSATIONS + 7))
                .unwrap()
                .as_deref(),
            Some(&format!("sid-{}", MAX_TRACKED_CONVERSATIONS + 7)[..])
        );
    }

    #[test]
    fn execute_splits_large_prompt_when_profile_allows() {
        let profile = parse_profile(
            r#"{
              "id": "echo",
              "bin": "echo",
              "current_dir_workdir": false,
              "split_large_prompt": true,
              "system_flag": "--system-prompt",
              "execute": { "args": ["{system}", "{prompt}"] },
              "result": { "kind": "stdout" }
            }"#,
        )
        .unwrap();
        let adapter = ProfileAdapter::new(profile, std::env::temp_dir());
        let prompt = format!("context\n\n{}", "q".repeat(600));
        let out = adapter.execute_prompt(&prompt).unwrap();
        assert!(out.contains('q'), "split execute should keep the question");
    }

    #[test]
    fn extract_result_edge_cases() {
        let mut p = load_bundled("claude-code");
        p.result.field = None;
        assert!(extract_result(&p, r#"{"result":"x"}"#).is_err());
        p.result.field = Some("result".to_string());
        assert!(extract_result(&p, "not-json").is_err());
        let err = extract_result(&p, r#"{"is_error":true}"#).unwrap_err();
        assert!(err.to_string().contains("cli reported an error"));
        assert_eq!(extract_result(&p, r#"{}"#).unwrap(), "");

        let mut copilot = load_bundled("copilot");
        copilot.result.prefix = None;
        assert_eq!(
            extract_result(&copilot, "keep\nChanges 1\n").unwrap(),
            "keep"
        );

        let mut codex = load_bundled("codex");
        codex.result.line = None;
        assert_eq!(extract_result(&codex, "only body").unwrap(), "only body");
        assert!(extract_result(&codex, "head\n--------\ntail")
            .unwrap()
            .contains("tail"));
    }

    #[test]
    fn split_large_prompt_uses_blank_line_and_keeps_system() {
        let prompt = format!("{}\n\n{}", "c".repeat(200), "q".repeat(400));
        let (sys, rest) = split_large_prompt(&prompt, None, true);
        assert!(sys.unwrap().contains('c'));
        assert!(rest.contains('q'));
        let (sys, rest) = split_large_prompt("short", Some("keep"), true);
        assert_eq!(sys.as_deref(), Some("keep"));
        assert_eq!(rest, "short");
    }

    #[test]
    fn render_argv_expands_extra_args_and_inline_prompt() {
        let p = parse_profile(
            r#"{
              "id": "x",
              "bin": "x",
              "extra_args_env": "AGENTBRIDGE_TEST_EXTRA_ARGS",
              "execute": { "args": ["pre-{prompt}", "{extra_args}", "{prompt}"] }
            }"#,
        )
        .unwrap();
        let _guard = profile_env_lock().lock().unwrap();
        std::env::set_var("AGENTBRIDGE_TEST_EXTRA_ARGS", "--flag value");
        let argv = render_argv(&p, "/ws", "hi", None, None, true);
        std::env::remove_var("AGENTBRIDGE_TEST_EXTRA_ARGS");
        assert_eq!(argv, vec!["pre-hi", "--flag", "value", "hi"]);
    }

    #[test]
    fn load_profile_reads_override_dir() {
        let _guard = profile_env_lock().lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("override-probe.json"),
            r#"{"id":"override-probe","bin":"probe","execute":{"args":["{prompt}"]}}"#,
        )
        .unwrap();
        let prev = std::env::var("AGENTBRIDGE_PROFILES_DIR").ok();
        std::env::set_var("AGENTBRIDGE_PROFILES_DIR", dir.path());
        let loaded = load_profile("override-probe").unwrap().expect("override");
        match prev {
            Some(v) => std::env::set_var("AGENTBRIDGE_PROFILES_DIR", v),
            None => std::env::remove_var("AGENTBRIDGE_PROFILES_DIR"),
        }
        assert_eq!(loaded.id, "override-probe");
        assert!(load_profile_file(&dir.path().join("missing.json"))
            .unwrap()
            .is_none());
        assert!(parse_profile("{").is_err());
        assert!(open_profile_adapter("").unwrap().is_none());
        assert!(open_profile_adapter("generic-stdio").unwrap().is_none());
    }

    #[test]
    fn result_spec_and_kind_defaults() {
        assert!(matches!(ResultSpec::default().kind, ResultKind::Stdout));
        let stdout = parse_profile(r#"{"id":"t","bin":"t","execute":{"args":[]}}"#).unwrap();
        assert!(matches!(stdout.result.kind, ResultKind::Stdout));
    }
}
