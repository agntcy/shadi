use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use a2a::event::StreamResponse;
use a2a::*;
use a2a_grpc::GrpcHandler;
use a2a_pb::proto::a2a_service_server::A2aServiceServer;
use a2a_server::{
    AgentExecutor, DefaultRequestHandler, RequestHandler, ServiceParams as A2AServiceParams,
};
use agent_secrets::{AgentVerifier, RequestContext, SessionContext};
use agent_transport_slim::client_access::ClientAccess;
use agentbridge::{
    adapters::{
        generic_stdio::GenericStdioAdapter,
        profile::{bundled_profile_ids, load_profile, ProfileAdapter},
    },
    bounded_task_store::{
        refuse_push_config, BoundedTaskStore, DEFAULT_PARKED_TTL, DEFAULT_TASK_CAPACITY,
        PARKED_OWNER_METADATA_KEY,
    },
    dir_registry::DirError,
    local_registry::{LocalAdapterRecord, LocalAdapterRegistry},
    CliAdapter,
};
use async_trait::async_trait;
use futures::stream::BoxStream;
use futures::StreamExt;
use shadi_a2a::{A2ABinding, SlimRpcHandler};

use super::egress;
use super::names;
use sha2::{Digest, Sha256};
use shadi_mas::{
    experiments::LiveA2ATaskAdapterConfig, Epoch, PatternKind, TaskAdapter, TaskEnvelope,
};
use slim_bindings::{Name, Service};
use slim_rpc::Server;
use tokio::runtime::Builder as TokioRuntimeBuilder;
use tokio::sync::Notify;
use tonic::transport::server::TcpIncoming;
use tonic::transport::Server as TonicServer;
use tracing::Instrument;

/// Agent Directory server + auth to publish this adapter's `AgentCard` to.
pub struct DirPublishOptions<'a> {
    pub server: &'a str,
    pub gh_token: Option<&'a str>,
}

/// Where the adapter listens and who it admits.
#[derive(Clone, Copy)]
pub struct ListenerOptions<'a> {
    pub slim_endpoint: Option<&'a str>,
    /// The SLIM node to tell others to reach this agent at, when that is not
    /// where it attaches itself: a container's published port, an ingress
    /// hostname. `None` means they coincide, as they do on one host.
    pub slim_advertise: Option<&'a str>,
    pub a2a_listen: Option<&'a str>,
    pub a2a_binding: A2ABinding,
    pub admission_policy: Option<&'a Path>,
    pub verbose: bool,
}

impl<'a> ListenerOptions<'a> {
    /// The SLIM node a card, locator or descriptor should name. The dialled
    /// endpoint stands in for it, since one host reads both the same way, and
    /// there is nothing to advertise without a listener to reach.
    fn advertised_slim(&self) -> Option<&'a str> {
        self.slim_endpoint
            .map(|endpoint| self.slim_advertise.unwrap_or(endpoint))
    }
}

/// Start a registered adapter server for a named tool.
///
/// When `slim_endpoint` is provided the adapter is also exposed as an A2A
/// service over SLIMRPC, reachable at `agntcy/shadi/<name>-a2a`. When
/// `a2a_listen` is provided it is exposed on an official A2A unicast binding
/// (`grpc`, `jsonrpc`, or `http+json`) at that `host:port`. When `dir_publish`
/// is provided, the adapter's real `AgentCard` is published to the Agent
/// Directory before the adapter starts serving.
pub fn run(
    tool: &str,
    name: &AgentName,
    command: Option<&str>,
    args: &[String],
    listeners: ListenerOptions,
    dir_publish: Option<DirPublishOptions>,
) -> anyhow::Result<()> {
    let ListenerOptions {
        slim_endpoint,
        a2a_listen,
        admission_policy,
        ..
    } = listeners;
    // The gate is built per listener, so with none it would be silently ignored.
    if admission_policy.is_some() && slim_endpoint.is_none() && a2a_listen.is_none() {
        anyhow::bail!("--admission-policy needs --slim-endpoint or --a2a-listen");
    }
    // Coding CLIs are JSON profiles (`ProfileAdapter`). Native modules stay
    // for local handoff/coordinate; register no longer constructs them.
    if tool != "generic-stdio" {
        if let Some(profile) = load_profile(tool).map_err(|e| anyhow::anyhow!("{e}"))? {
            // Every task would fail without its config root; don't announce
            // an agent that can't run any.
            if profile.is_isolated() && super::record::config_root().is_none() {
                anyhow::bail!(
                    "profile '{tool}' runs isolated, and its config root comes from `--record`; \
                     pass `--record <CID or name>`, or use a profile without isolation"
                );
            }
            let work_dir = work_dir(command);
            let adapter =
                ProfileAdapter::new(profile, work_dir.clone()).with_agent_id(name.id.clone());
            let adapter = Arc::new(match super::record::config_root() {
                Some(root) => adapter.with_config_root(root),
                None => adapter,
            });
            println!(
                "Registered {tool} adapter from profile (agent id: {}, {}; dir: {})",
                adapter.agent_id().0,
                name.source.describe(),
                work_dir.display()
            );
            return serve_registered(&name.id, adapter, listeners, dir_publish);
        }
    }

    match tool {
        "generic-stdio" => {
            let command = command.ok_or_else(|| {
                anyhow::anyhow!("--command is required for tool type 'generic-stdio'")
            })?;
            let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let agent_id = name.id.as_str();
            let adapter = Arc::new(GenericStdioAdapter::spawn(agent_id, command, &args_ref)?);
            println!(
                "Registered {tool} adapter (agent id: {}, {})",
                adapter.agent_id().0,
                name.source.describe()
            );
            if slim_endpoint.is_some() || a2a_listen.is_some() {
                start_listeners(agent_id, adapter, listeners, dir_publish)?;
            } else {
                if let Some(opts) = dir_publish.as_ref() {
                    publish_card_to_dir(
                        agent_id,
                        None,
                        None,
                        A2ABinding::Grpc,
                        best_effort_did(agent_id).as_deref(),
                        opts,
                    )?;
                }
                println!("Adapter is running. Press Ctrl-C to stop.");
                std::thread::park();
            }
        }
        other => {
            anyhow::bail!(
                "Unknown tool type '{other}'. Bundled profiles: {}. Also: generic-stdio. \
                 Or drop {{name}}.json in AGENTBRIDGE_PROFILES_DIR.",
                bundled_profile_ids().join(", ")
            );
        }
    }
    Ok(())
}

/// Longest agent name: a local listener lease (`<name>-<pid>.json`) and
/// runtime discovery refuse longer ones.
const MAX_AGENT_NAME: usize = 64;

/// Where the agent's name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSource {
    /// `--name`.
    Flag,
    /// The `--record`'s name, followed by the profile id.
    Record,
    /// The profile id (`--tool`).
    Profile,
}

impl NameSource {
    fn describe(self) -> &'static str {
        match self {
            NameSource::Flag => "from --name",
            NameSource::Record => "from the --record's name and the profile",
            NameSource::Profile => "from the profile",
        }
    }
}

/// The id the agent runs as: its card's and descriptor's `name`, its SLIM
/// name `agntcy/shadi/<id>-a2a`, its DID (derived from the human seed and the
/// id), and its local listener lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentName {
    pub id: String,
    pub source: NameSource,
}

/// What makes `name` unusable as an agent id, if anything. It becomes a SLIM
/// name component and a file name, so it holds only ASCII letters, digits,
/// `-` and `_`. The characters are checked first: they're what a user has to
/// change, and once they're ASCII the byte length is the character count.
fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("it is empty".to_string())
    } else if let Some(c) = name.chars().find(|c| !names::slim_char(*c)) {
        Some(format!(
            "it contains {c:?}; a SLIM name component holds only ASCII letters, digits, '-' and '_'"
        ))
    } else if name.starts_with('-') {
        Some("it may not start with '-'".to_string())
    } else if name.len() > MAX_AGENT_NAME {
        Some(format!("it is longer than {MAX_AGENT_NAME} characters"))
    } else {
        None
    }
}

/// Check a `--name`.
pub fn validate_agent_name(name: &str) -> anyhow::Result<()> {
    match name_problem(name) {
        Some(why) => anyhow::bail!("invalid --name '{name}': {why}"),
        None => Ok(()),
    }
}

/// Hex characters of the digest of the full record name that replace the
/// part of it that doesn't fit, so two long names that share a prefix still
/// get different ids. A name that had characters replaced gains one too.
const DIGEST_LEN: usize = 8;

/// Name the agent: `--name`, else `<record name>-<profile id>` with `--record`
/// (the profile keeps one record on two harnesses apart), else the profile id.
/// Every name is checked, whatever it came from, so one `delegate --to` can't
/// reach is refused here, not after the listener starts.
pub fn agent_name(
    name: Option<&str>,
    record_name: Option<&str>,
    profile_id: &str,
) -> anyhow::Result<AgentName> {
    if let Some(name) = name {
        validate_agent_name(name)?;
        return Ok(AgentName {
            id: name.to_string(),
            source: NameSource::Flag,
        });
    }
    let named = derived_name(record_name, profile_id);
    if let Some(why) = name_problem(&named.id) {
        anyhow::bail!(
            "agent name '{}' ({}) can't be used: {why}; pass --name <NAME>",
            named.id,
            named.source.describe()
        );
    }
    Ok(named)
}

fn derived_name(record_name: Option<&str>, profile_id: &str) -> AgentName {
    let profile = AgentName {
        id: profile_id.to_string(),
        source: NameSource::Profile,
    };
    let Some(record_name) = record_name else {
        return profile;
    };
    // `org/skill` → `org-skill-<digest>`: the characters SLIM can hold stay
    // as they are, each run of others becomes one `-`, and only a leading
    // `-` goes, which a name may not start with. A name that changed gains a
    // digest of the original, so `org/skill` and `org-skill` stay apart.
    let full = names::replace_runs(record_name, names::slim_char);
    let full = full.trim_start_matches('-');
    if full.is_empty() {
        return profile;
    }
    let room = MAX_AGENT_NAME.saturating_sub(profile_id.len() + 1);
    let digest = || {
        let digest = Sha256::digest(record_name.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        hex[..DIGEST_LEN].to_string()
    };
    let changed = full != record_name;
    let prefix = if !changed && full.len() <= room {
        full.to_string()
    } else if room > DIGEST_LEN + 1 {
        // `full` is ASCII, so any byte index is a character boundary.
        let keep = full.len().min(room - DIGEST_LEN - 1);
        format!("{}-{}", &full[..keep], digest())
    } else if room >= DIGEST_LEN {
        digest()
    } else {
        // The profile id leaves no room for the whole digest. The name keeps
        // it anyway, so it is always too long and the length check refuses
        // it, rather than pass a short replaced name another record shares.
        format!("{full}-{}", digest())
    };
    AgentName {
        id: format!("{prefix}-{profile_id}"),
        source: NameSource::Record,
    }
}

/// The id `--tool`'s profile names itself by (its `id`, which a profile in
/// `AGENTBRIDGE_PROFILES_DIR` may set apart from its file name); `--tool`
/// itself for `generic-stdio` or a tool without a profile.
pub fn profile_id(tool: &str) -> anyhow::Result<String> {
    Ok(load_profile(tool)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .map_or_else(|| tool.to_string(), |profile| profile.id))
}

/// The harness's working directory: `--command`, or the current directory.
pub fn work_dir(command: Option<&str>) -> PathBuf {
    command
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()))
}

fn serve_registered(
    tool: &str,
    adapter: Arc<dyn CliAdapter>,
    listeners: ListenerOptions,
    dir_publish: Option<DirPublishOptions>,
) -> anyhow::Result<()> {
    let ListenerOptions {
        slim_endpoint,
        a2a_listen,
        a2a_binding,
        ..
    } = listeners;
    if slim_endpoint.is_none() && a2a_listen.is_none() {
        if let Some(opts) = dir_publish.as_ref() {
            publish_card_to_dir(
                tool,
                None,
                None,
                a2a_binding,
                best_effort_did(tool).as_deref(),
                opts,
            )?;
        }
        println!("Adapter ready. Use 'agentbridge handoff' or 'agentbridge coordinate'.");
        return Ok(());
    }
    start_listeners(tool, adapter, listeners, dir_publish)
}

fn start_listeners(
    tool: &str,
    adapter: Arc<dyn CliAdapter>,
    listeners: ListenerOptions,
    dir_publish: Option<DirPublishOptions>,
) -> anyhow::Result<()> {
    let ListenerOptions {
        slim_endpoint,
        a2a_listen,
        a2a_binding,
        admission_policy,
        verbose,
        ..
    } = listeners;
    // Everything a reader elsewhere is told to dial, as against `slim_endpoint`
    // below, which is only how this process reaches its own node.
    let advertised = listeners.advertised_slim();
    let a2a_interface = a2a_listen.map(card_interface_url);
    warn_on_unreachable_locators(
        &[("SLIM node", advertised), ("A2A interface", a2a_interface.as_deref())]
            .into_iter()
            .filter_map(|(name, addr)| addr.map(|addr| (name, addr)))
            .collect::<Vec<_>>(),
        &[
            ("the A2A listener", a2a_listen),
            ("the Directory it's published to", dir_publish.as_ref().map(|opts| opts.server)),
        ]
        .into_iter()
        .filter_map(|(name, addr)| addr.map(|addr| (name, addr)))
        .collect::<Vec<_>>(),
    );
    // Don't announce an instance that can't start: the A2A address must be
    // free. Unannounced, SLIM still serves when a second listener fails.
    if let Some(listen) = a2a_listen.filter(|_| super::announce::enabled()) {
        ensure_listen_address_free(listen)?;
    }
    let for_sigterm = Arc::clone(&adapter);
    super::announce::before_sigterm_exit(move || for_sigterm.kill_in_flight());

    // Announce before serving and withdraw when the listeners return (Ctrl-C,
    // or a listener failing to start): the guard lives until this function ends.
    let serves_card = a2a_listen.is_some()
        && matches!(a2a_binding, A2ABinding::Jsonrpc | A2ABinding::HttpJson);
    let did = best_effort_did(tool);
    let locators = super::announce::listener_locators(
        tool,
        did.as_deref(),
        advertised,
        a2a_listen,
        a2a_binding,
        card_interface_url,
    );
    let (card_tool, card_did, card_slim, card_listen) = (
        tool.to_string(),
        did.clone(),
        advertised.map(str::to_string),
        a2a_listen.map(str::to_string),
    );
    let announcement = super::announce::start(
        tool,
        did.as_deref(),
        advertised,
        a2a_listen.map(|_| a2a_binding),
        locators,
        serves_card,
        move || {
            build_agent_card(
                &card_tool,
                card_did.as_deref(),
                card_slim.as_deref(),
                card_listen.as_deref(),
                a2a_binding,
            )
        },
    )?;

    if let Some(listen) = a2a_listen {
        println!(
            "Starting A2A {} listener on {listen} ...",
            a2a_binding.as_protocol_binding()
        );
        if slim_endpoint.is_some() {
            let http_adapter = Arc::clone(&adapter);
            let http_tool = tool.to_string();
            let http_listen = listen.to_string();
            let http_slim = advertised.map(str::to_string);
            let announced = announcement.as_ref().map(|a| a.written());
            let http_policy = admission_policy.map(Path::to_path_buf);
            std::thread::spawn(move || {
                let result = run_unicast_listener(
                    &http_tool,
                    http_adapter,
                    &http_listen,
                    http_slim.as_deref(),
                    a2a_binding,
                    None,
                    false,
                    http_policy.as_deref(),
                    verbose,
                );
                let binding = a2a_binding.as_protocol_binding();
                // A Ctrl-C (`Ok`) stops the whole agent: SLIM may still be
                // connecting, without a handler of its own yet, and would
                // otherwise serve (or announce) on. A listener error stops it
                // too when announced, so as not to announce only half the
                // agent; unannounced, SLIM carries on, as before.
                let code = match (result, &announced) {
                    (Ok(()), _) => 130,
                    (Err(err), Some(_)) => {
                        eprintln!("[agentbridge] {binding} listener: {err}; stopping");
                        1
                    }
                    (Err(err), None) => {
                        eprintln!("[agentbridge] {binding} listener: {err}");
                        return;
                    }
                };
                if let Some(written) = &announced {
                    super::announce::withdraw(written);
                }
                super::announce::stop_in_flight();
                super::record::cleanup();
                std::process::exit(code);
            });
        } else {
            run_unicast_listener(
                tool,
                adapter,
                listen,
                None,
                a2a_binding,
                dir_publish.as_ref(),
                true,
                admission_policy,
                verbose,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            return Ok(());
        }
    }
    if let Some(endpoint) = slim_endpoint {
        println!(
            "Starting SLIM A2A listener on {endpoint} as {} ...",
            agentbridge::member_source::peer_slim_name(tool, did.as_deref())
        );
        run_slim_listener(
            tool,
            adapter,
            SlimNode {
                dial: endpoint,
                advertised: advertised.unwrap_or(endpoint),
            },
            a2a_listen,
            a2a_binding,
            dir_publish.as_ref(),
            admission_policy,
            verbose,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(())
}

/// Best-effort DID for `agent_id` when no SLIM listener is running to supply
/// one: `Some(did)` iff DID auth is actually configured in the environment,
/// `None` otherwise (the card is then published without an `authors` entry).
fn best_effort_did(agent_id: &str) -> Option<String> {
    shadi_identity::agent_identity_from_env(agent_id)
        .ok()
        .map(|i| i.did())
}

/// Names the DID a listener for `agent_id` signs as, and refuses to start when
/// another live local listener already holds that DID under a different name.
/// Nothing ties an injected `SHADI_AGENT_KEY` to `agent_id`, so a key
/// provisioned for another agent would otherwise make this one answer as it.
fn check_own_did(
    agent_id: &str,
    did: &str,
    registry: &LocalAdapterRegistry,
    own_pid: u32,
) -> Result<(), String> {
    let source = if std::env::var("SHADI_AGENT_KEY").is_ok_and(|k| !k.trim().is_empty()) {
        "key from SHADI_AGENT_KEY"
    } else {
        "key derived from SLIM_HUMAN_SEED"
    };
    eprintln!("[agentbridge] '{agent_id}' signs as {did} ({source})");
    let live = match registry.list_live() {
        Ok(live) => live,
        Err(err) => {
            eprintln!("[agentbridge] local registry: {err}");
            return Ok(());
        }
    };
    match live
        .iter()
        .find(|r| r.did == did && r.name != agent_id && r.pid != own_pid)
    {
        Some(other) => Err(format!(
            "'{agent_id}' would sign as {did}, which the live '{}' listener (pid {}) already \
             uses; check that SHADI_AGENT_KEY holds the key provisioned for '{agent_id}'",
            other.name, other.pid
        )),
        None => Ok(()),
    }
}

// ─── SLIM A2A listener ────────────────────────────────────────────────────────

struct AgentBridgeExecutor {
    adapter: Arc<dyn CliAdapter>,
    agent_did: Option<String>,
    slim_endpoint: Option<String>,
    verbose: bool,
    egress: Arc<dyn AgentVerifier>,
    gate: Option<Arc<CredentialGate>>,
    /// Bind each admitted message to the verified peer of its SLIM session.
    session_bound: bool,
    replay: Arc<shadi_identity::ReplayCache>,
}

/// What a credential-gated listener needs, built once at startup.
struct CredentialGate {
    policy: shadi_credential::AdmissionPolicy,
    nonces: shadi_credential::NonceStore,
}

impl CredentialGate {
    /// The store stamps `listener_did` as the audience, so a presentation
    /// minted for this listener is useless against another.
    fn load(path: &Path, listener_did: &str) -> Result<Self, String> {
        if listener_did.is_empty() {
            return Err("--admission-policy needs this listener to have an agent DID".to_string());
        }
        let policy = shadi_credential::AdmissionPolicy::from_file(path)
            .map_err(|e| format!("admission policy: {e}"))?;
        let query = policy
            .challenge_query()
            .map_err(|e| format!("admission policy: {e}"))?;
        let nonces = shadi_credential::NonceStore::new(listener_did, query);
        Ok(Self { policy, nonces })
    }
}

fn credential_gate(
    policy: Option<&Path>,
    listener_did: &str,
) -> Result<Option<Arc<CredentialGate>>, String> {
    let Some(path) = policy else {
        // With neither gate, admission is "prove the DID you claim" and
        // nothing else — anyone can mint one for free. Refuse to start
        // rather than let that pass for an unconfigured listener.
        if allowed_human_dids().is_empty() {
            return Err(no_message_gate_refusal());
        }
        return Ok(None);
    };
    CredentialGate::load(path, listener_did)
        .map(Arc::new)
        .map(Some)
}

/// Whose SLIM session a message arrived on, as far as admission cares.
///
/// A DID proof only says who signed the payload, not who sent it, so on a
/// session-bound listener the signer must also be the verified peer of the
/// session the message came in on; otherwise a member could relay another
/// agent's proof.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionPeer {
    /// The listener is not session-bound (HTTP, JSON-RPC, gRPC, or SLIM
    /// without open admission): there is no session peer to compare against.
    NotBound,
    /// Session-bound, but the request carried no verified peer subject.
    PeerUnknown,
    /// Session-bound, with the peer subject the transport verified.
    Peer(String),
}

impl SessionPeer {
    /// The mode for one request. A listener that is not session-bound never
    /// looks at the params, so a caller cannot spoof the key where the
    /// transport does not set it.
    fn from_service_params(session_bound: bool, params: &A2AServiceParams) -> Self {
        if !session_bound {
            return Self::NotBound;
        }
        params
            .get(shadi_a2a::SLIM_PEER_SUBJECT_METADATA_KEY)
            .and_then(|values| values.first())
            .filter(|subject| !subject.is_empty())
            .map_or(Self::PeerUnknown, |subject| Self::Peer(subject.clone()))
    }
}

/// Why a message proven by `did` may not run on the SLIM session of
/// `session_peer`, or `None` when it may.
fn relayed_reason(session_peer: &SessionPeer, did: &str) -> Option<String> {
    match session_peer {
        SessionPeer::NotBound => None,
        SessionPeer::PeerUnknown => Some(format!(
            "message proven by {did} arrived over a SLIM session with no verified peer"
        )),
        SessionPeer::Peer(peer) if peer == did => None,
        SessionPeer::Peer(peer) => Some(format!(
            "message proven by {did} arrived over the SLIM session of {peer}"
        )),
    }
}

fn preview(s: &str, max: usize) -> String {
    let first_line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s);
    if first_line.len() > max {
        let end = first_line.floor_char_boundary(max);
        format!("{}…", &first_line[..end])
    } else {
        first_line.to_string()
    }
}

/// Print a request/response body inside the `┌─ .../└─` box: every line
/// when `verbose`, a single truncated preview line otherwise.
fn print_body(s: &str, max: usize, verbose: bool) {
    if verbose {
        for line in s.lines() {
            println!("│  {line}");
        }
    } else {
        println!("│  {}", preview(s, max));
    }
}

/// Opt-in: the collab demo sets this so a listener that just ran a coding
/// turn can A2A-dispatch to the peer named in `NEXT <id>`. Off by default
/// so one-shot `delegate` demos do not sprout extra client sends.
fn a2a_forward_enabled() -> bool {
    matches!(
        std::env::var("AGENTBRIDGE_A2A_FORWARD").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
}

fn allowed_a2a_peers() -> Vec<String> {
    std::env::var("AGENTBRIDGE_A2A_PEERS")
        .unwrap_or_else(|_| "claude-code,copilot,codex,cursor-agent".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Last `NEXT <id>` in the CLI reply. `DONE` or an error reply means no hop.
fn parse_next_peer(reply: &str) -> Option<String> {
    if reply.contains("agentbridge error:") {
        return None;
    }
    let mut chosen = None;
    for line in reply.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (head, rest) = line
            .split_once(char::is_whitespace)
            .map(|(h, r)| (h, r.trim()))
            .unwrap_or((line, ""));
        if head.eq_ignore_ascii_case("DONE") {
            return None;
        }
        if head.eq_ignore_ascii_case("NEXT") && !rest.is_empty() {
            chosen = Some(rest.split_whitespace().next().unwrap_or(rest).to_string());
        }
    }
    chosen
}

fn is_handoff_or_summary_prompt(prompt: &str) -> bool {
    let start = prompt.trim_start();
    start.starts_with("HANDOFF from ")
        || start.starts_with("You are continuing a coding session")
        || start.starts_with("Summarize this session for handoff")
        || start.contains("Acknowledge you have received the handoff")
}

fn is_peer_handoff_packet(prompt: &str) -> bool {
    prompt.trim_start().starts_with("HANDOFF from ")
}

fn section_after<'a>(text: &'a str, marker: &str, until: Option<&str>) -> &'a str {
    let rest = match text.split_once(marker) {
        Some((_, rest)) => rest,
        None => return "",
    };
    let rest = rest.trim_start_matches('\n');
    match until {
        Some(end) => rest
            .split_once(end)
            .map(|(head, _)| head)
            .unwrap_or(rest)
            .trim(),
        None => rest.trim(),
    }
}

/// Shared turn text for the next peer: last reply, goal, file, tests.
/// Not an "acknowledge" prompt — that was empty context and wasted a CLI turn.
fn render_peer_handoff(from: &str, to: &str, inbound: &str, reply: &str) -> String {
    let goal = section_after(inbound, "GOAL:", Some("HARD RULE:"));
    let goal = goal.lines().next().unwrap_or(goal).trim();
    let file = section_after(inbound, "Current src/lib.rs:", Some("Last cargo test:"));
    let tests = section_after(inbound, "Last cargo test:", None);
    format!(
        "HANDOFF from {from} to {to}\n\
         Do not write Rust. Store this turn; your next coding hop arrives separately.\n\n\
         ## Last reply from {from}\n{}\n\n\
         ## GOAL\n{goal}\n\n\
         ## src/lib.rs when they edited\n{file}\n\n\
         ## Last cargo test\n{tests}\n",
        reply.trim()
    )
}

fn next_peer_to_forward(self_id: &str, prompt: &str, reply: &str) -> Option<String> {
    if !a2a_forward_enabled() || is_handoff_or_summary_prompt(prompt) {
        return None;
    }
    let peer = parse_next_peer(reply)?;
    if peer == self_id {
        return None;
    }
    allowed_a2a_peers()
        .into_iter()
        .find(|allowed| allowed == &peer)
}

/// Where `NEXT <peer>` should go. DID is the name; URL / SLIM endpoint are locators.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandoffTarget {
    peer_agent_id: String,
    peer_did: Option<String>,
    /// Where to send over SLIM: the name the lease gives, else the DID's.
    slim_name: String,
    a2a_url: Option<String>,
    a2a_binding: Option<A2ABinding>,
    slim_endpoint: Option<String>,
}

impl HandoffTarget {
    /// Whether the send goes over SLIM, as opposed to a unicast A2A locator.
    /// Same rule as the transport's: no locator, or a SLIM-binding one.
    fn dials_slim(&self) -> bool {
        self.a2a_url.is_none() || !self.a2a_binding.unwrap_or(A2ABinding::Grpc).is_unicast()
    }
}

/// Refuse a `NEXT` hop over SLIM to a peer whose DID is unknown, under open
/// admission, where the DID is the only thing there is to pin. `peer_did` is
/// `None` for a lease with an empty DID and for the `--slim-endpoint` fallback.
/// A unicast hop dials no SLIM, so it is unaffected.
fn require_handoff_peer_did(target: &HandoffTarget, to: &str) -> Result<(), String> {
    if !target.dials_slim() {
        return Ok(());
    }
    shadi_mas::experiments::require_peer_did_when_open(
        target.peer_did.as_deref(),
        &format!("NEXT handoff to {to}"),
    )
}

/// Resolve a `NEXT` peer from on-host leases. Prefer the unicast locator when
/// the lease has one so an HTTP-only collab can token-pass without a SLIM node.
fn resolve_handoff_target(
    to: &str,
    slim_fallback: Option<&str>,
    registry: &LocalAdapterRegistry,
) -> Result<HandoffTarget, String> {
    match registry.resolve_live(to) {
        Ok(record) => {
            let slim_name = agentbridge::member_source::slim_destination(&record.to_candidate());
            let a2a_url = if record.a2a_url.is_empty() {
                None
            } else {
                Some(record.a2a_url)
            };
            let a2a_binding = a2a_url.as_ref().map(|_| record.a2a_binding);
            let slim_endpoint = if !record.slim_endpoint.is_empty() {
                Some(record.slim_endpoint)
            } else {
                slim_fallback.map(str::to_string)
            };
            if a2a_url.is_none() && slim_endpoint.is_none() {
                return Err(format!(
                    "live adapter '{to}' has no A2A locator or SLIM endpoint"
                ));
            }
            Ok(HandoffTarget {
                slim_name,
                peer_agent_id: record.name,
                peer_did: if record.did.is_empty() {
                    None
                } else {
                    Some(record.did)
                },
                a2a_url,
                a2a_binding,
                slim_endpoint,
            })
        }
        Err(err) if agentbridge::local_registry::is_ambiguous(&err) => Err(err),
        Err(_) => match slim_fallback {
            Some(endpoint) => Ok(HandoffTarget {
                slim_name: agentbridge::member_source::peer_slim_name(
                    to,
                    agentbridge::member_source::parse_peer_did(to).as_deref(),
                ),
                peer_agent_id: to.to_string(),
                peer_did: None,
                a2a_url: None,
                a2a_binding: None,
                slim_endpoint: Some(endpoint.to_string()),
            }),
            None => Err(format!(
                "no live locator for '{to}'; peer must appear in `list --local` \
                 (A2A locator or SLIM endpoint) so NEXT can be dispatched without a SLIM node. \
                 NEXT doesn't use agents announced to dir-runtime (`--dir-announce`), whose \
                 DID nothing checks yet (agntcy/shadi#504)"
            )),
        },
    }
}

/// Send an A2A inject to `to` while proving as `from`.
///
/// gRPC uses the peer's current lease URL and DID. SLIM uses a distinct
/// local name (`…-a2a-client`) so this process does not subscribe as its
/// own listener (`…-a2a`) and deadlock.
fn dispatch_peer_handoff(
    from: &str,
    to: &str,
    slim_fallback: Option<&str>,
    inbound_prompt: &str,
    reply: &str,
) -> Result<(), String> {
    let registry = LocalAdapterRegistry::from_env();
    let target = resolve_handoff_target(to, slim_fallback, &registry)?;
    require_handoff_peer_did(&target, to)?;
    let adapter = super::egress::live_adapter(LiveA2ATaskAdapterConfig {
        endpoint: target.slim_endpoint.clone().unwrap_or_default(),
        agent_id: from.to_string(),
        local_name: None,
        peer_agent_id: target.peer_agent_id.clone(),
        destination: Some(target.slim_name),
        a2a_url: target.a2a_url,
        a2a_binding: target.a2a_binding,
        peer_did: target.peer_did,
    });
    let prompt = render_peer_handoff(from, to, inbound_prompt, reply);
    adapter.dispatch(TaskEnvelope {
        task_id: format!("next-{}", uuid::Uuid::new_v4()),
        pattern: PatternKind::Development,
        epoch: Epoch(0),
        correlation_id: Some(format!("agentbridge-next-{from}-{to}")),
        body: prompt.into_bytes(),
    })
}

#[async_trait]
impl AgentExecutor for AgentBridgeExecutor {
    fn execute(
        &self,
        ctx: a2a_server::ExecutorContext,
    ) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
        // Admission happens here rather than in send_message so the task the
        // client is told about is one the task store knows: the handler has
        // already created it by the time the executor runs, so a parked task
        // can be fetched, cancelled and resumed like any other.
        let task_id = ctx.task_id.clone();
        let context_id = ctx.context_id.clone();
        // The peer can choose the task, context and message ids, so the
        // decisions below are keyed on this one instead.
        let request = RequestContext::new();
        let evaluation_id = request.evaluation_id();
        let span = tracing::info_span!(
            "shadi.a2a.receive",
            otel.kind = "server",
            evaluation_id,
            a2a.task_id = %task_id,
            a2a.context_id = %context_id,
            peer.did = tracing::field::Empty,
            a2a.outcome = tracing::field::Empty,
            gen_ai.input.messages = tracing::field::Empty,
            gen_ai.output.messages = tracing::field::Empty,
        );
        if let Some(message) = ctx.message.as_ref() {
            shadi_a2a::set_remote_parent(&span, message);
        }
        let _guard = span.enter();
        let refuse_with = |state,
                           reason: String,
                           challenge: Option<&str>,
                           retry_after_secs: Option<u64>,
                           owner: Option<&str>| {
            let reason = format!("{reason} ({evaluation_id})");
            terminal_task(
                task_id.clone(),
                context_id.clone(),
                state,
                reason,
                challenge,
                retry_after_secs,
                owner,
            )
        };
        let refuse = |state, reason: String| refuse_with(state, reason, None, None, None);
        let (raw, sender_did) = match ctx.message.as_ref().map(|message| {
            let session_peer =
                SessionPeer::from_service_params(self.session_bound, &ctx.service_params);
            admit_message(
                message,
                self.agent_did.as_deref(),
                &self.replay,
                self.gate.as_deref(),
                &task_id,
                &session_peer,
            )
        }) {
            Some(MessageAdmission::Proven {
                did,
                human_did,
                payload,
            }) => {
                match &human_did {
                    Some(human) => tracing::info!(
                        %did, %human,
                        "admitted A2A message from an agent bound to a human"
                    ),
                    None => tracing::info!(%did, "admitted A2A message with proven agent DID"),
                }
                span.record("peer.did", did.as_str());
                (payload, Some(did))
            }
            Some(MessageAdmission::AuthRequired {
                reason,
                challenge,
                retry_after_secs,
                owner,
            }) => {
                // Non-terminal: the client re-proves and sends again with this
                // task id, and the stored task carries on from here.
                span.record("a2a.outcome", "auth_required");
                tracing::info!(%reason, "parked a task until the sender proves its DID");
                return refuse_with(
                    TaskState::AuthRequired,
                    reason,
                    challenge.as_deref(),
                    retry_after_secs,
                    owner.as_deref(),
                );
            }
            Some(MessageAdmission::Forged { reason }) => {
                span.record("a2a.outcome", "rejected");
                tracing::warn!(%reason, "refused a task that failed admission");
                return refuse(TaskState::Rejected, reason);
            }
            Some(MessageAdmission::Refused { reason }) => {
                // Signature checks out, but the sealed envelope is misaddressed,
                // stale, or already spent.
                span.record("a2a.outcome", "rejected");
                tracing::warn!(%reason, "refused a sealed message that failed its freshness, audience, or replay check");
                return refuse(TaskState::Rejected, reason);
            }
            None => ("(no prompt)".to_string(), None),
        };

        // Extract the body from the task envelope rendered by render_task_message().
        let prompt = raw
            .split_once("\nbody:\n")
            .map(|(_, body)| body)
            .unwrap_or(&raw)
            .to_string();

        // Only an admitted prompt gets this far.
        shadi_a2a::message_content::record_input(&span, &prompt);

        let agent_id = self.adapter.agent_id().0.clone();
        println!("\n┌─ A2A recv [{agent_id}] task {}", ctx.task_id);
        print_body(&prompt, 120, self.verbose);
        println!("└─────────────────────────────────────────────────────────");

        let adapter = Arc::clone(&self.adapter);
        let slim_endpoint = self.slim_endpoint.clone();
        let verbose = self.verbose;
        let task_id = ctx.task_id.clone();
        let context_id = ctx.context_id.clone();
        let history = ctx.message.clone().map(|m| vec![m]);
        let inbound_prompt = prompt.clone();
        let egress = Arc::clone(&self.egress);
        let agent_did = self.agent_did.clone();

        let respond = async move {
            let started = std::time::Instant::now();
            let response_text = if is_peer_handoff_packet(&prompt) {
                // Do not run the coding CLI on a peer handoff. The last run
                // asked the model to "acknowledge" empty context; Claude
                // died on stdin and Copilot said no files were shared.
                format!("stored handoff ({})", preview(&prompt, 80))
            } else {
                let prompt_for_cli = prompt;
                let conversation = conversation_key(sender_did.as_deref(), &context_id);
                // Taken here, inside the receive span: the blocking thread
                // does not carry it, and the harness runs as its child.
                let trace_env = shadi_a2a::trace_context_env();
                match tokio::task::spawn_blocking(move || {
                    adapter.execute_prompt_in_traced(&conversation, &prompt_for_cli, &trace_env)
                })
                .await
                {
                    Ok(Ok(text)) => text,
                    Ok(Err(e)) => format!("agentbridge error: {e}"),
                    Err(join_err) => {
                        format!("agentbridge error: adapter task panicked: {join_err}")
                    }
                }
            };
            let elapsed_ms = started.elapsed().as_millis();

            let mut response = Message {
                message_id: new_message_id(),
                context_id: Some(context_id.clone()),
                task_id: Some(task_id.clone()),
                role: Role::Agent,
                parts: vec![Part::text(response_text.clone())],
                metadata: None,
                extensions: None,
                reference_task_ids: None,
            };
            if let Some(did) = sender_did.as_deref() {
                response = shadi_a2a::insert_dest_did(response, did);
            }
            // Checked before anything prints it or forwards it, so a reply the
            // policy withholds reaches neither the log nor another peer.
            let mut session = SessionContext::new(&agent_id, &context_id);
            if let Some(did) = agent_did.as_deref() {
                session = session.with_did(did);
            }
            if let Err(reason) = egress::check(egress.as_ref(), &session, &response) {
                tracing::Span::current().record("a2a.outcome", "withheld");
                return vec![Ok(StreamResponse::Task(Task {
                    id: task_id,
                    context_id,
                    status: TaskStatus {
                        state: TaskState::Rejected,
                        message: Some(Message::new(Role::Agent, vec![Part::text(reason)])),
                        timestamp: None,
                    },
                    artifacts: None,
                    history,
                    metadata: None,
                }))];
            }

            shadi_a2a::message_content::record_output(&tracing::Span::current(), &response_text);

            println!("\n┌─ A2A send [{agent_id}] ({} ms)", elapsed_ms);
            print_body(&response_text, 120, verbose);
            println!("└─────────────────────────────────────────────────────────\n");

            if let Some(peer) = next_peer_to_forward(&agent_id, &inbound_prompt, &response_text) {
                let from = agent_id.clone();
                let to = peer.clone();
                let inbound = inbound_prompt.clone();
                let reply = response_text.clone();
                let slim_fallback = slim_endpoint.clone();
                // The onward send runs on a blocking thread; carry the span
                // there so it shows up as part of this request.
                let parent = tracing::Span::current();
                let forwarded = tokio::task::spawn_blocking(move || {
                    parent.in_scope(|| {
                        dispatch_peer_handoff(
                            &from,
                            &to,
                            slim_fallback.as_deref(),
                            &inbound,
                            &reply,
                        )
                    })
                })
                .await;
                match forwarded {
                    Ok(Ok(())) => println!(
                        "┌─ A2A client [{agent_id}] → {peer}\n│  NEXT dispatched by this listener\n└─────────────────────────────────────────────────────────\n"
                    ),
                    Ok(Err(err)) => println!(
                        "┌─ A2A client [{agent_id}] → {peer}\n│  dispatch failed: {err}\n└─────────────────────────────────────────────────────────\n"
                    ),
                    Err(join_err) => println!(
                        "┌─ A2A client [{agent_id}] → {peer}\n│  dispatch panicked: {join_err}\n└─────────────────────────────────────────────────────────\n"
                    ),
                }
            }

            tracing::Span::current().record("a2a.outcome", "completed");
            vec![
                Ok(StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
                    task_id: task_id.clone(),
                    context_id: context_id.clone(),
                    status: TaskStatus {
                        state: TaskState::Working,
                        message: None,
                        timestamp: None,
                    },
                    metadata: None,
                })),
                Ok(StreamResponse::Task(Task {
                    id: task_id,
                    context_id,
                    status: TaskStatus {
                        state: TaskState::Completed,
                        message: Some(response),
                        timestamp: None,
                    },
                    artifacts: None,
                    history,
                    metadata: None,
                })),
            ]
        };

        Box::pin(
            futures::stream::once(respond.instrument(span.clone())).flat_map(futures::stream::iter),
        )
    }

    fn cancel(
        &self,
        ctx: a2a_server::ExecutorContext,
    ) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
        Box::pin(futures::stream::once(async move {
            Ok(StreamResponse::Task(Task {
                id: ctx.task_id,
                context_id: ctx.context_id,
                status: TaskStatus {
                    state: TaskState::Canceled,
                    message: None,
                    timestamp: None,
                },
                artifacts: None,
                history: None,
                metadata: None,
            }))
        }))
    }
}

struct AgentBridgeRequestHandler {
    inner: DefaultRequestHandler,
    ready: Arc<Notify>,
    agent_id: String,
    agent_did: Option<String>,
    /// The node this agent's card names, which is not the one the executor
    /// dials: that card answers readers elsewhere.
    advertised_slim: Option<String>,
    a2a_listen: Option<String>,
    a2a_binding: A2ABinding,
    session_bound: bool,
}

/// `get_task` never passes through the executor's admission gate, so on a
/// session-bound listener any peer admitted at the SLIM level could read other
/// callers' tasks. Refuse it there.
fn refuse_task_access(session_bound: bool, method: &str) -> Result<(), A2AError> {
    if session_bound {
        return Err(A2AError::unsupported_operation(format!(
            "{method}: task access is unavailable on a session-bound listener"
        )));
    }
    Ok(())
}

/// `list_tasks`, `cancel_task` and `subscribe_to_task` are refused on every
/// listener: an HTTP, JSON-RPC or gRPC caller is unauthenticated, and under
/// closed SLIM admission any member could reach another member's tasks. Only
/// `get_task` by id stays, for a client fetching its own parked task.
fn task_control_refused(method: &str) -> A2AError {
    A2AError::unsupported_operation(format!("{method}: unavailable on an agentbridge listener"))
}

impl AgentBridgeRequestHandler {
    fn new(
        adapter: Arc<dyn CliAdapter>,
        agent_id: &str,
        agent_did: Option<&str>,
        slim: Option<SlimNode<'_>>,
        a2a_listen: Option<&str>,
        a2a_binding: A2ABinding,
        ready: Arc<Notify>,
        verbose: bool,
        egress: Arc<dyn AgentVerifier>,
        gate: Option<Arc<CredentialGate>>,
        session_bound: bool,
        replay: Arc<shadi_identity::ReplayCache>,
    ) -> Self {
        let agent_did = agent_did.filter(|did| !did.is_empty()).map(str::to_string);
        Self {
            inner: DefaultRequestHandler::new(
                AgentBridgeExecutor {
                    adapter,
                    agent_did: agent_did.clone(),
                    // The executor sends from here, so it takes the node this
                    // process attaches to, not the one its card names.
                    slim_endpoint: slim.map(|slim| slim.dial.to_string()),
                    verbose,
                    egress,
                    gate,
                    session_bound,
                    replay,
                },
                BoundedTaskStore::new(DEFAULT_TASK_CAPACITY, DEFAULT_PARKED_TTL),
            ),
            ready,
            agent_id: agent_id.to_string(),
            agent_did,
            advertised_slim: slim.map(|slim| slim.advertised.to_string()),
            a2a_listen: a2a_listen.map(str::to_string),
            a2a_binding,
            session_bound,
        }
    }
}

#[async_trait]
impl RequestHandler for AgentBridgeRequestHandler {
    async fn send_message(
        &self,
        params: &A2AServiceParams,
        req: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2AError> {
        self.ready.notify_waiters();
        refuse_push_config(&req)?;
        // Admission is the executor's job now: the handler creates the task
        // before calling it, so a message that fails the DID gate still leaves
        // a task the client can fetch and resume.
        self.inner.send_message(params, req).await
    }

    async fn send_streaming_message(
        &self,
        params: &A2AServiceParams,
        req: SendMessageRequest,
    ) -> Result<BoxStream<'static, Result<StreamResponse, A2AError>>, A2AError> {
        self.ready.notify_waiters();
        refuse_push_config(&req)?;
        // See send_message: the executor gates the message, so the task exists
        // in the store either way.
        self.inner.send_streaming_message(params, req).await
    }

    async fn get_task(
        &self,
        params: &A2AServiceParams,
        req: GetTaskRequest,
    ) -> Result<Task, A2AError> {
        refuse_task_access(self.session_bound, "get_task")?;
        self.inner.get_task(params, req).await
    }

    async fn list_tasks(
        &self,
        _params: &A2AServiceParams,
        _req: ListTasksRequest,
    ) -> Result<ListTasksResponse, A2AError> {
        Err(task_control_refused("list_tasks"))
    }

    async fn cancel_task(
        &self,
        _params: &A2AServiceParams,
        _req: CancelTaskRequest,
    ) -> Result<Task, A2AError> {
        Err(task_control_refused("cancel_task"))
    }

    async fn subscribe_to_task(
        &self,
        _params: &A2AServiceParams,
        _req: SubscribeToTaskRequest,
    ) -> Result<BoxStream<'static, Result<StreamResponse, A2AError>>, A2AError> {
        Err(task_control_refused("subscribe_to_task"))
    }

    async fn create_push_config(
        &self,
        params: &A2AServiceParams,
        req: TaskPushNotificationConfig,
    ) -> Result<TaskPushNotificationConfig, A2AError> {
        self.inner.create_push_config(params, req).await
    }

    async fn get_push_config(
        &self,
        params: &A2AServiceParams,
        req: GetTaskPushNotificationConfigRequest,
    ) -> Result<TaskPushNotificationConfig, A2AError> {
        self.inner.get_push_config(params, req).await
    }

    async fn list_push_configs(
        &self,
        params: &A2AServiceParams,
        req: ListTaskPushNotificationConfigsRequest,
    ) -> Result<ListTaskPushNotificationConfigsResponse, A2AError> {
        self.inner.list_push_configs(params, req).await
    }

    async fn delete_push_config(
        &self,
        params: &A2AServiceParams,
        req: DeleteTaskPushNotificationConfigRequest,
    ) -> Result<(), A2AError> {
        self.inner.delete_push_config(params, req).await
    }

    async fn get_extended_agent_card(
        &self,
        _params: &A2AServiceParams,
        _req: GetExtendedAgentCardRequest,
    ) -> Result<AgentCard, A2AError> {
        Ok(build_agent_card(
            &self.agent_id,
            self.agent_did.as_deref(),
            self.advertised_slim.as_deref(),
            self.a2a_listen.as_deref(),
            self.a2a_binding,
        ))
    }
}

/// Build the real, connectable `AgentCard` for an agentbridge adapter.
///
/// Used both to answer local `get_extended_agent_card` A2A calls and as the
/// card published to the Agent Directory — one source of truth for what
/// this adapter's card looks like.
fn build_agent_card(
    agent_id: &str,
    did: Option<&str>,
    slim_endpoint: Option<&str>,
    a2a_listen: Option<&str>,
    a2a_binding: A2ABinding,
) -> AgentCard {
    agent_card_with(
        &super::card::config(),
        agent_id,
        did,
        slim_endpoint,
        a2a_listen,
        a2a_binding,
    )
}

fn agent_card_with(
    card: &super::card::CardConfig,
    agent_id: &str,
    did: Option<&str>,
    slim_endpoint: Option<&str>,
    a2a_listen: Option<&str>,
    a2a_binding: A2ABinding,
) -> AgentCard {
    let mut supported_interfaces = Vec::new();
    if let Some(endpoint) = slim_endpoint {
        supported_interfaces.push(AgentInterface::new(
            format!(
                "slim://{}/{}",
                super::announce::slim_node(endpoint),
                agentbridge::member_source::peer_slim_name(agent_id, did)
            ),
            TRANSPORT_PROTOCOL_SLIMRPC,
        ));
    }
    if let Some(listen) = a2a_listen {
        let url = interface_url(card, listen);
        supported_interfaces.push(AgentInterface::new(
            url,
            a2a_binding.as_protocol_binding(),
        ));
    }

    AgentCard {
        name: agent_id.to_string(),
        description: format!(
            "agentbridge adapter for '{agent_id}'. Supports context handoff, \
             task delegation, and autonomous code coordination."
        ),
        version: card.version().to_string(),
        supported_interfaces,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: Some(card.extensions()),
            extended_agent_card: Some(false),
        },
        default_input_modes: vec!["text/plain".to_string()],
        default_output_modes: vec!["text/plain".to_string()],
        skills: Vec::new(),
        provider: None,
        documentation_url: None,
        icon_url: None,
        security_schemes: None,
        security_requirements: None,
        signatures: None,
    }
}

/// What `run` would refuse anyway, checked before anything is contacted: an
/// unknown tool, `generic-stdio` without a command, a listener outside the
/// SHADI sandbox.
pub fn preflight(
    tool: &str,
    command: Option<&str>,
    slim_endpoint: Option<&str>,
    a2a_listen: Option<&str>,
) -> anyhow::Result<()> {
    if tool == "generic-stdio" {
        if command.is_none() {
            anyhow::bail!("--command is required for tool type 'generic-stdio'");
        }
    } else if load_profile(tool)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .is_none()
    {
        anyhow::bail!(
            "Unknown tool type '{tool}'. Bundled profiles: {}. Also: generic-stdio. \
             Or drop {{name}}.json in AGENTBRIDGE_PROFILES_DIR.",
            bundled_profile_ids().join(", ")
        );
    }
    if let Some(endpoint) = slim_endpoint.or(a2a_listen) {
        require_sandbox_enforced(tool, endpoint).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(())
}

/// Require that this process is running under a SHADI sandbox with network
/// blocked by default before it may expose a remote-reachable listener.
///
/// Seatbelt (macOS), Landlock (Linux), and AppContainer + Job Objects
/// (Windows) sandboxes are all kernel-enforced and inherited by descendant
/// processes, so wrapping `agentbridge register` in `shadictl`'s sandbox is
/// enough to constrain whatever CLI tool an adapter spawns to run a task —
/// no sandboxing code is needed in agentbridge itself. See
/// [`shadi_sandbox::sandbox_enforced`].
fn require_sandbox_enforced(agent_id: &str, endpoint: &str) -> Result<(), String> {
    if shadi_sandbox::sandbox_enforced() {
        return Ok(());
    }
    Err(format!(
        "agentbridge register --slim-endpoint / --a2a-listen requires running under a SHADI sandbox with \
         network blocked by default — a remote-reachable listener must not execute tasks \
         unsandboxed. Launch as:\n\n  \
         shadictl --net-block --net-allow {endpoint} -- agentbridge register --tool {agent_id} \
         --slim-endpoint {endpoint} ...\n  \
         or: shadictl --net-block --net-allow {endpoint} -- agentbridge register --tool {agent_id} \
         --a2a-listen {endpoint} ...\n"
    ))
}

/// The admission mode this listener starts under, from `SHADI_SLIM_ADMISSION`.
///
/// Read before any SLIM connection. A bad value, or `open` together with
/// `SLIM_MEMBER_DIDS`, stops startup (see [`shadi_identity::slim_admission_from_env`]).
/// `open` is accepted: the transport then admits any `did:key`, so the
/// message-level gate is the admission check (see [`open_admission_gate_check`]).
fn listener_admission() -> Result<shadi_identity::SlimAdmission, String> {
    shadi_identity::slim_admission_from_env().map_err(|e| format!("SLIM admission error: {e}"))
}

/// Whether the SLIM listener binds each admitted message to the verified peer of
/// its session. Only open admission does: under closed admission the
/// `SLIM_MEMBER_DIDS` allow-list already decides who may connect. The HTTP,
/// JSON-RPC and gRPC listeners never call this: their peer comes from
/// caller-supplied headers, so they are never session-bound.
fn listener_session_bound(admission: shadi_identity::SlimAdmission) -> bool {
    admission == shadi_identity::SlimAdmission::Open
}

/// The refusal for a listener with neither message gate: no `--admission-policy`
/// and no `SHADI_MEMBER_HUMAN_DIDS`.
fn no_message_gate_refusal() -> String {
    "refusing to start: no --admission-policy and SHADI_MEMBER_HUMAN_DIDS is unset \
     — this listener would admit any caller with no credential and no human binding. \
     Set --admission-policy, or set SHADI_MEMBER_HUMAN_DIDS to the human DIDs this \
     listener admits."
        .to_string()
}

/// Open admission admits any `did:key` at the transport, so the message-level gate
/// is the only admission check. Refuse before SLIM is connected, and before the
/// listener announces itself, when neither gate is configured. Closed admission is
/// not checked here: [`credential_gate`] still runs after the app exists, as before.
fn open_admission_gate_check(
    admission: shadi_identity::SlimAdmission,
    has_policy: bool,
    human_dids: usize,
) -> Result<(), String> {
    if admission == shadi_identity::SlimAdmission::Open && !has_policy && human_dids == 0 {
        return Err(no_message_gate_refusal());
    }
    Ok(())
}

/// How many DIDs `SLIM_MEMBER_DIDS` lists (comma-separated, blanks skipped).
fn member_did_count() -> usize {
    std::env::var("SLIM_MEMBER_DIDS")
        .map(|v| v.split(',').filter(|s| !s.trim().is_empty()).count())
        .unwrap_or(0)
}

/// The startup line stating the effective admission mode. Only the count of
/// allow-listed DIDs, never the DIDs.
fn admission_banner(mode: shadi_identity::SlimAdmission, member_count: usize) -> String {
    match mode {
        shadi_identity::SlimAdmission::Closed => {
            let noun = if member_count == 1 { "DID" } else { "DIDs" };
            format!("SLIM admission: closed (SLIM_MEMBER_DIDS allow-list, {member_count} {noun})")
        }
        shadi_identity::SlimAdmission::Open => {
            "SLIM admission: open (any did:key may connect; the admission gate decides)".to_string()
        }
    }
}

/// Start a SLIM A2A listener that forwards incoming tasks to `adapter`.
///
/// Listens indefinitely under `agntcy/shadi/<agent_id>-a2a` until Ctrl-C.
/// Coding-agent adapters authenticate via DID/keys only: closed admission through
/// [`shadi_identity::require_did_auth_from_env`], open admission through
/// [`shadi_identity::SlimAuth::did_open`]. Startup checks run in this order: the
/// sandbox; then [`listener_admission`] and, under open admission,
/// [`open_admission_gate_check`], both before connecting to SLIM; then the SLIM
/// connection and app ([`open_listener_app`]); then `credential_gate`.
/// Where a SLIM listener attaches, and the node a reader elsewhere is told to
/// reach it at. They are the same string on one host and differ behind a
/// published container port or an ingress, so they are carried together
/// rather than as two addresses that look alike.
#[derive(Clone, Copy)]
struct SlimNode<'a> {
    dial: &'a str,
    advertised: &'a str,
}

fn run_slim_listener(
    agent_id: &str,
    adapter: Arc<dyn CliAdapter>,
    node: SlimNode<'_>,
    a2a_listen: Option<&str>,
    a2a_binding: A2ABinding,
    dir_publish: Option<&DirPublishOptions>,
    admission_policy: Option<&Path>,
    verbose: bool,
) -> Result<(), String> {
    let SlimNode {
        dial: endpoint,
        advertised,
    } = node;
    require_sandbox_enforced(agent_id, endpoint)?;
    // Before any SLIM connection, so a refused mode leaves nothing half-started.
    // (`credential_gate` below stays where it was: it needs the listener's DID.)
    let admission = listener_admission()?;
    // Open admission is only as strict as its message gate, so refuse a listener
    // without one before it connects or announces itself.
    open_admission_gate_check(
        admission,
        admission_policy.is_some(),
        allowed_human_dids().len(),
    )?;

    let access = ClientAccess::from_env(Some(agent_id))?;

    let service = Service::new(format!(
        "agentbridge-listener-{}-{}",
        agent_id,
        std::process::id()
    ));
    let connection_id = service
        .connect(access.client_config(endpoint))
        .map_err(|e| format!("SLIM connect failed: {e:?}"))?;

    let ListenerApp {
        app,
        did,
        name: agent_name,
        name_ref,
        tool_name_ref,
    } = open_listener_app(&service, agent_id, connection_id, admission)?;

    // Security posture: incoming A2A tasks are executed by the local CLI tool,
    // constrained by whatever SHADI sandbox policy wraps this process (required
    // above). Sandboxing bounds what a task CAN do. Which DIDs may open a SLIM
    // session depends on the admission mode. Closed (the default): SLIM_MEMBER_DIDS
    // is the transport allow-list passed to SLIM's create_app (see
    // shadi_identity::did_auth_from_env). Open: any did:key that proves its key may
    // connect, so the transport admits anyone and the message-level check below is
    // the only gate. That check is the OID4VP gate when --admission-policy is given
    // (built by credential_gate), and SHADI_MEMBER_HUMAN_DIDS, which startup requires
    // when there is no gate. Under open admission a message must also come from the
    // verified peer of its SLIM session (session-bound, see listener_session_bound).
    // Only expose this listener to trusted SLIM peers.
    eprintln!(
        "⚠️  Incoming A2A tasks on {agent_name} are executed by the local '{agent_id}' \
         CLI tool. Only expose this listener to trusted SLIM peers."
    );
    // The effective admission mode, counts only (never the DIDs).
    let member_count = member_did_count();
    eprintln!("{}", admission_banner(admission, member_count));
    tracing::info!(
        admission = admission.as_str(),
        member_dids = member_count,
        "SLIM listener admission mode"
    );
    // An announced listener is found through its dir-runtime descriptor
    // instead (one record per listener).
    let _local_lease = if did.is_empty() || super::announce::enabled() {
        None
    } else {
        match agentbridge::local_registry::LocalAdapterRegistry::from_env().publish(
            &agentbridge::local_registry::LocalAdapterRecord {
                name: agent_id.to_string(),
                did: did.clone(),
                slim_endpoint: endpoint.to_string(),
                a2a_url: a2a_listen
                    .map(advertised_a2a_url)
                    .unwrap_or_default(),
                a2a_binding,
                pid: std::process::id(),
                slim_name: agent_name.clone(),
            },
        ) {
            Ok(lease) => Some(lease),
            Err(err) => {
                eprintln!("[agentbridge] local registry: {err}");
                None
            }
        }
    };

    if let Some(opts) = dir_publish {
        let did = (!did.is_empty()).then_some(did.as_str());
        if let Err(e) =
            publish_card_to_dir(agent_id, Some(advertised), a2a_listen, a2a_binding, did, opts)
        {
            eprintln!("[agentbridge] DIR publish failed: {e}");
        }
    }

    let server = Arc::new(Server::new_with_shared_rx_and_connection(
        app.inner(),
        app.name().as_slim_name(),
        None,
        app.notification_receiver(),
        Some(slim_bindings::get_runtime()),
    ));
    let gate = credential_gate(admission_policy, &did)?;
    let ready = Arc::new(Notify::new());
    // Cloned before the move below so shutdown can still reach the adapter
    // to kill whatever child process its current message is running.
    let adapter_for_shutdown = Arc::clone(&adapter);
    let handler = Arc::new(AgentBridgeRequestHandler::new(
        adapter,
        agent_id,
        (!did.is_empty()).then_some(did.as_str()),
        Some(node),
        a2a_listen,
        a2a_binding,
        ready,
        verbose,
        egress::policy(),
        gate,
        listener_session_bound(admission),
        default_replay_cache(),
    ));
    SlimRpcHandler::new(handler).register(server.as_ref());

    let runtime = TokioRuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    let result = runtime.block_on(async move {
        let srv = server.clone();
        let mut server_task = tokio::spawn(async move {
            srv.serve()
                .await
                .map_err(|e| format!("A2A SLIMRPC server error: {e}"))
        });
        let stopped = |result: Result<Result<(), String>, tokio::task::JoinError>| match result {
            Ok(Ok(())) => "it stopped".to_string(),
            Ok(Err(e)) => e,
            Err(e) => format!("it panicked: {e}"),
        };

        // A server that fails at once is not ready (nor announced).
        tokio::select! {
            result = &mut server_task => {
                return Err(format!("SLIM A2A server didn't start: {}", stopped(result)));
            }
            () = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        println!("[agentbridge] ready — listening on {agent_name}");
        super::announce::listener_ready();
        println!("[agentbridge] Press Ctrl-C to stop.");
        super::record::listening();

        // Serve until Ctrl-C, or until the server stops on its own: then stop
        // the task in flight and return, so the announcement is withdrawn
        // rather than left up while this process lives on.
        tokio::select! {
            signal = tokio::signal::ctrl_c() => {
                signal.map_err(|e| format!("ctrl_c error: {e}"))?;
            }
            result = &mut server_task => {
                adapter_for_shutdown.kill_in_flight();
                return Err(format!("SLIM A2A server stopped: {}", stopped(result)));
            }
        }

        println!("\n[agentbridge] shutting down...");
        // Proactively kill whatever child process the adapter's current
        // message is running, if any. Without this, a `claude` call still
        // in flight when Ctrl-C arrives is left orphaned: the listener
        // itself exits promptly (see the spawn_blocking fix above), but
        // nothing ever tells the child to stop, so it just keeps running
        // on its own after the parent that owned it is gone.
        adapter_for_shutdown.kill_in_flight();
        server.shutdown().await;
        let _ = server_task.await;
        Ok::<(), String>(())
    });

    let _ = app.unsubscribe(name_ref, Some(connection_id));
    if let Some(tool_name_ref) = tool_name_ref {
        let _ = app.unsubscribe(tool_name_ref, Some(connection_id));
    }
    let _ = service.disconnect(connection_id);
    let _ = service.shutdown();

    result
}

// ─── SLIM helper fns (mirrors shadi_mas::experiments internals) ───────────────

/// A listener's SLIM app, subscribed under its DID's name (agntcy/shadi#563)
/// and, for one release, its tool's.
struct ListenerApp {
    app: Arc<slim_bindings::App>,
    did: String,
    name: String,
    name_ref: Arc<Name>,
    tool_name_ref: Option<Arc<Name>>,
}

/// The listener's SLIM app under `admission`. Closed admission authenticates with
/// the `SLIM_MEMBER_DIDS` allow-list. Open admission admits any `did:key` that
/// proves its key. Both use the agent's DID from `agent_identity_from_env`, so the
/// listener's DID is the same in either mode.
fn open_listener_app(
    service: &Service,
    agent_id: &str,
    connection_id: u64,
    admission: shadi_identity::SlimAdmission,
) -> Result<ListenerApp, String> {
    let auth = match admission {
        shadi_identity::SlimAdmission::Closed => {
            shadi_identity::require_did_auth_from_env(agent_id)
        }
        shadi_identity::SlimAdmission::Open => shadi_identity::agent_identity_from_env(agent_id)
            .and_then(|agent| shadi_identity::SlimAuth::did_open(&agent)),
    }
    .map_err(|e| format!("SLIM auth error: {e}"))?;
    let did = match &auth {
        shadi_identity::SlimAuth::Did { did, .. } => did.clone(),
        shadi_identity::SlimAuth::SharedSecret(_) => String::new(),
    };
    if !did.is_empty() {
        check_own_did(
            agent_id,
            &did,
            &LocalAdapterRegistry::from_env(),
            std::process::id(),
        )?;
    }
    let name = agentbridge::member_source::peer_slim_name(agent_id, Some(&did));
    let name_ref = Arc::new(parse_name(&name)?);
    let app =
        shadi_identity::create_app(service, name_ref.clone(), &auth).map_err(|e| match e {
            shadi_identity::IdentityError::Slim(e) => format!("SLIM create_app failed: {e:?}"),
            e => format!("SLIM create_app failed: {e}"),
        })?;
    app.subscribe(name_ref.clone(), Some(connection_id))
        .map_err(|e| format!("SLIM subscribe failed: {e:?}"))?;
    let tool_name_ref = subscribe_tool_name(&app, agent_id, &name, connection_id)?;
    Ok(ListenerApp {
        app,
        did,
        name,
        name_ref,
        tool_name_ref,
    })
}

/// Also answer on the tool's name, which callers from before agntcy/shadi#563
/// address. It goes in the next release.
fn subscribe_tool_name(
    app: &slim_bindings::App,
    agent_id: &str,
    agent_name: &str,
    connection_id: u64,
) -> Result<Option<Arc<Name>>, String> {
    let tool_name = agentbridge::member_source::slim_channel_name(agent_id);
    if tool_name == agent_name {
        return Ok(None);
    }
    let tool_name_ref = Arc::new(parse_name(&tool_name)?);
    app.subscribe(tool_name_ref.clone(), Some(connection_id))
        .map_err(|e| format!("SLIM subscribe failed: {e:?}"))?;
    eprintln!(
        "[agentbridge] also answering on {tool_name}, the name callers from before \
         agntcy/shadi#563 use; it is removed in the next release"
    );
    Ok(Some(tool_name_ref))
}

fn parse_name(name: &str) -> Result<Name, String> {
    Name::from_string(name.to_string())
        .map_err(|e| format!("invalid SLIM name '{name}': {e} (expected org/namespace/agent)"))
}

/// A single-task stream in `state`, carrying `reason` as the agent's message.
///
/// Emitted as `StreamResponse::Task`, which the handler persists, so the task
/// the client is told about exists in the store — `AuthRequired` is
/// non-terminal in the protocol and has to be fetchable to be resumed.
///
/// `owner` is the proven DID a resumable park waits on. It is stamped under
/// [`PARKED_OWNER_METADATA_KEY`], so the task store caps that DID's parks
/// without touching anyone else's.
fn terminal_task(
    task_id: String,
    context_id: String,
    state: TaskState,
    reason: String,
    challenge: Option<&str>,
    retry_after_secs: Option<u64>,
    owner: Option<&str>,
) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
    let message = Message::new(Role::Agent, vec![Part::text(reason)]);
    let message = match challenge {
        Some(challenge) => shadi_a2a::insert_challenge(message, challenge),
        None => message,
    };
    let message = match retry_after_secs {
        Some(secs) => shadi_a2a::insert_retry_after(message, secs),
        None => message,
    };
    let task = Task {
        id: task_id,
        context_id,
        status: TaskStatus {
            state,
            message: Some(message),
            timestamp: None,
        },
        artifacts: None,
        history: None,
        metadata: owner.map(|owner| {
            [(PARKED_OWNER_METADATA_KEY.to_string(), owner.into())]
                .into_iter()
                .collect()
        }),
    };
    Box::pin(futures::stream::once(async move {
        Ok(StreamResponse::Task(task))
    }))
}

/// Admission decided from the message, the listener's own DID, and the
/// replay cache, so the executor can reach it.
enum MessageAdmission {
    Proven {
        did: String,
        /// The human this agent is bound to, when the message carried a
        /// binding certificate. `None` means the agent proved only itself.
        human_did: Option<String>,
        payload: String,
    },
    AuthRequired {
        reason: String,
        /// A serialised challenge for the caller to answer, when one is due.
        challenge: Option<String>,
        /// Seconds the caller should wait before sending again, when no
        /// challenge could be issued yet.
        retry_after_secs: Option<u64>,
        /// The proven DID a resumable park waits on: set with a challenge or
        /// a retry-after, `None` for a refusal the caller cannot resume.
        owner: Option<String>,
    },
    Forged {
        reason: String,
    },
    /// Signature checks out, but the sealed envelope is misaddressed, stale,
    /// or a replay.
    Refused {
        reason: String,
    },
}

/// Human DIDs whose agents this listener admits, from
/// `SHADI_MEMBER_HUMAN_DIDS`.
///
/// Unset means bindings stay optional: one that is present is still verified,
/// but an agent may prove only itself, which is the behaviour before bindings
/// existed. Set, and every message must carry a binding from a listed human.
fn allowed_human_dids() -> Vec<String> {
    std::env::var("SHADI_MEMBER_HUMAN_DIDS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The harness session a task continues. The peer picks `context_id`, so the
/// session is scoped to the DID that proved the message: another sender naming
/// the same context gets a session of its own, not this one.
fn conversation_key(sender_did: Option<&str>, context_id: &str) -> String {
    format!("{} {context_id}", sender_did.unwrap_or("-"))
}

/// Application-layer gate: the payload must be signed by the claimed agent DID,
/// and the sealed body inside it must be fresh, addressed to us (when we know
/// our own DID), and not a replay this sender has already spent.
///
/// Order: unwrap the signature, refuse a relayed message, open the seal
/// without spending its replay slot, check the binding, then the credential,
/// and only then spend the slot. Only an admitted message costs a slot; a
/// flood of untrusted or challenged senders cannot exhaust the replay cache.
/// A relayed message never reaches the seal, so it never spends the signer's
/// jti either.
///
/// A mesh member that presents another agent's DID fails here — the public key
/// comes from the claimed `did:key`, not from the caller.
fn admit_message(
    message: &Message,
    self_did: Option<&str>,
    replay: &shadi_identity::ReplayCache,
    gate: Option<&CredentialGate>,
    task_id: &str,
    session_peer: &SessionPeer,
) -> MessageAdmission {
    admit_message_for(
        message,
        self_did,
        replay,
        gate,
        task_id,
        session_peer,
        &allowed_human_dids(),
    )
}

/// [`admit_message`] against an explicit human allow-list, so a test need not
/// touch the process-global environment variable.
fn admit_message_for(
    message: &Message,
    self_did: Option<&str>,
    replay: &shadi_identity::ReplayCache,
    gate: Option<&CredentialGate>,
    task_id: &str,
    session_peer: &SessionPeer,
    allowed_humans: &[String],
) -> MessageAdmission {
    let text = extract_text(message);
    if text == "(no text parts)" || !shadi_identity::looks_like_did_proof(text.as_bytes()) {
        return MessageAdmission::AuthRequired {
            reason: "DID proof required on the message".to_string(),
            challenge: None,
            retry_after_secs: None,
            owner: None,
        };
    }
    let verified = match shadi_identity::unwrap_signed_message(text.as_bytes()) {
        Ok(verified) => verified,
        Err(shadi_identity::IdentityError::Proof(msg)) if msg.contains("forged DID") => {
            return MessageAdmission::Forged { reason: msg };
        }
        Err(_) => {
            return MessageAdmission::AuthRequired {
                reason: "DID proof required on the message".to_string(),
                challenge: None,
                retry_after_secs: None,
                owner: None,
            };
        }
    };
    // Before any binding or credential work, so a relayed message never spends
    // the signer's nonce or jti.
    if let Some(reason) = relayed_reason(session_peer, &verified.did) {
        return MessageAdmission::Forged { reason };
    }
    // Checks freshness, audience, and an already-spent jti, but spends no slot
    // yet: that waits until the message is admitted below.
    let opened = match shadi_identity::Sealed::open_deferred(
        &verified.payload,
        self_did,
        &verified.did,
        replay,
    ) {
        Ok(opened) => opened,
        Err(reason) => return MessageAdmission::Refused { reason },
    };
    let admission = match admit_binding(verified.did, opened.body(), allowed_humans, now_unix()) {
        MessageAdmission::Proven {
            did,
            human_did,
            payload,
        } => admit_credential(did, human_did, payload, gate, task_id),
        other => other,
    };
    // Only an admitted message spends its slot. Anything else (a challenge, a
    // refusal, a forgery) drops `opened` and leaves the cache untouched, so a
    // flood of untrusted or challenged senders cannot exhaust it, and the
    // retry of a challenged message is a fresh envelope anyway. The slot is
    // spent here, synchronously, before `Proven` reaches the adapter: a
    // concurrent duplicate of this envelope loses the race and is refused
    // before the adapter runs.
    match admission {
        MessageAdmission::Proven { .. } => match opened.confirm(replay) {
            Ok(_) => admission,
            Err(reason) => MessageAdmission::Refused { reason },
        },
        other => other,
    }
}

/// Third gate: the credential layer. It is split off even with no gate, so a
/// token never reaches the model as prompt text.
fn admit_credential(
    did: String,
    human_did: Option<String>,
    payload: String,
    gate: Option<&CredentialGate>,
    task_id: &str,
) -> MessageAdmission {
    let forged = |reason: String| MessageAdmission::Forged { reason };
    let (token, rest) = match shadi_identity::split_vp(payload.as_bytes()) {
        Ok(split) => split,
        Err(err) => return forged(format!("credential layer is malformed: {err}")),
    };
    let payload = String::from_utf8_lossy(rest).into_owned();
    let Some(gate) = gate else {
        return MessageAdmission::Proven {
            did,
            human_did,
            payload,
        };
    };
    // A clock past i64 is not a real clock; saturating keeps every nonce expired.
    let now = i64::try_from(now_unix()).unwrap_or(i64::MAX);
    let Some(token) = token else {
        return challenge_for(gate, task_id, &did, now);
    };
    let verified =
        match shadi_credential::verify(token, &did, task_id, &gate.nonces, gate.policy.jwks(), now)
        {
            Ok(verified) => verified,
            // A stale or spent nonce is the holder's to retry, not a forgery.
            Err(shadi_credential::CredentialError::NonceNotConsumable(_)) => {
                return challenge_for(gate, task_id, &did, now);
            }
            Err(err) => return forged(err.to_string()),
        };
    match gate.policy.evaluate(&verified) {
        shadi_credential::Decision::Admit => {
            tracing::info!(
                agent_did = %did,
                issuer = %verified.issuer,
                "admitted A2A message through the credential gate"
            );
            MessageAdmission::Proven {
                did,
                human_did,
                payload,
            }
        }
        shadi_credential::Decision::Deny(why) => forged(why),
        _ => forged("credential not admitted".to_string()),
    }
}

/// Park the caller with a fresh challenge bound to `did`. A full nonce store
/// parks it with no challenge and a retry-after instead: the caller has done
/// nothing wrong, so the task stays resumable.
fn challenge_for(gate: &CredentialGate, task_id: &str, did: &str, now: i64) -> MessageAdmission {
    let forged = |reason: String| MessageAdmission::Forged { reason };
    let challenge = match gate.nonces.issue(task_id, did, now) {
        Ok(challenge) => challenge,
        Err(err @ shadi_credential::CredentialError::ChallengeCapacity { retry_after_secs }) => {
            return MessageAdmission::AuthRequired {
                reason: format!("listener busy: {err}"),
                challenge: None,
                retry_after_secs: Some(retry_after_secs),
                owner: Some(did.to_string()),
            };
        }
        Err(err) => return forged(err.to_string()),
    };
    match serde_json::to_string(&challenge) {
        Ok(json) => MessageAdmission::AuthRequired {
            reason: "credential required: answer the challenge with a presentation".to_string(),
            challenge: Some(json),
            retry_after_secs: None,
            owner: Some(did.to_string()),
        },
        Err(err) => forged(err.to_string()),
    }
}

/// Second gate: whose agent is this?
///
/// The binding rides inside the agent's own signed payload, so a peer cannot
/// attach one the agent did not carry. It is checked against the agent DID the
/// outer proof established — presenting another agent's certificate fails.
fn admit_binding(
    did: String,
    payload: &[u8],
    allowed_humans: &[String],
    now: u64,
) -> MessageAdmission {
    if !shadi_identity::looks_like_binding(payload) {
        if allowed_humans.is_empty() {
            return MessageAdmission::Proven {
                did,
                human_did: None,
                payload: String::from_utf8_lossy(payload).into_owned(),
            };
        }
        return MessageAdmission::AuthRequired {
            reason: "agent binding required: this listener admits agents by human DID".to_string(),
            challenge: None,
            retry_after_secs: None,
            owner: None,
        };
    }

    let (certificate, rest) = match shadi_identity::split_binding(payload) {
        Ok(split) => split,
        Err(err) => {
            return MessageAdmission::AuthRequired {
                reason: format!("agent binding is malformed: {err}"),
                challenge: None,
                retry_after_secs: None,
                owner: None,
            };
        }
    };
    let binding = match shadi_identity::verify_binding(certificate, now) {
        Ok(binding) => binding,
        Err(err) => {
            return MessageAdmission::Forged {
                reason: format!("agent binding rejected: {err}"),
            };
        }
    };
    if binding.agent_did != did {
        return MessageAdmission::Forged {
            reason: format!(
                "agent binding is for {}, but the message was signed by {did}",
                binding.agent_did
            ),
        };
    }
    if !allowed_humans.is_empty() && !allowed_humans.iter().any(|h| *h == binding.human_did) {
        return MessageAdmission::Forged {
            reason: format!(
                "human {} is not admitted by this listener",
                binding.human_did
            ),
        };
    }

    tracing::info!(agent = %did, human = %binding.human_did, "admitted a bound agent");
    MessageAdmission::Proven {
        did,
        human_did: Some(binding.human_did),
        payload: String::from_utf8_lossy(rest).into_owned(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A fresh replay cache for one listener's lifetime.
fn default_replay_cache() -> Arc<shadi_identity::ReplayCache> {
    Arc::new(shadi_identity::ReplayCache::new(1024, 256))
}

fn extract_text(message: &Message) -> String {
    let text = message
        .parts
        .iter()
        .filter_map(Part::as_text)
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        "(no text parts)".to_string()
    } else {
        text
    }
}

fn a2a_tls_dir() -> PathBuf {
    std::env::var_os("SHADI_TMP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("shadi-a2a-tls")
}

fn is_loopback_addr(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Whether `ip` is reachable only from this machine or its local link:
/// loopback, or link-local (`169.254.0.0/16`, `fe80::/10`). Neither survives
/// a hop to wherever a caller reached a published card from.
fn is_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Whether `locator` (scheme-optional, `host:port`, a bare host, or
/// `localhost` in any of those forms) names a local-only address.
/// `SocketAddr`'s own parser already takes `[::1]:port`; a bracketed literal
/// with no port, or `localhost` itself, need the bracket/port stripped first.
fn names_local_host(locator: &str) -> bool {
    let authority = locator
        .split_once("://")
        .map_or(locator, |(_, rest)| rest)
        .trim_end_matches('/');
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return is_local_ip(addr.ip());
    }
    if let Ok(ip) = authority.parse::<std::net::IpAddr>() {
        return is_local_ip(ip);
    }
    let host = match authority.rsplit_once(']') {
        Some((before, _after)) => before.trim_start_matches('['),
        None => authority.rsplit_once(':').map_or(authority, |(host, _port)| host),
    };
    host.parse::<std::net::IpAddr>().is_ok_and(is_local_ip) || host.eq_ignore_ascii_case("localhost")
}

/// Warn when something this agent publishes names a loopback/link-local
/// address while something a caller already had to reach to learn about it —
/// the A2A listener's own bind address, or the Directory server it's
/// published to — is not: whoever got that far isn't on this host, and the
/// local address is no use to them.
///
/// Silent whenever every address involved is local too, which is the
/// ordinary local-only setup (demos included) and needs no special-casing:
/// `--dir-announce` is never treated as a front door, since its descriptor
/// directory is read from the same host it's written on, loopback and all.
fn warn_on_unreachable_locators(locators: &[(&str, &str)], front_doors: &[(&str, &str)]) {
    let mut messages = Vec::new();
    warn_on_unreachable_locators_into(locators, front_doors, &mut messages);
    for message in messages {
        eprintln!("[agentbridge] warning: {message}");
    }
}

/// `warn_on_unreachable_locators`, collecting messages instead of printing
/// them, so the condition is testable without capturing stderr.
fn warn_on_unreachable_locators_into(
    locators: &[(&str, &str)],
    front_doors: &[(&str, &str)],
    messages: &mut Vec<String>,
) {
    let Some(&(door_name, door_addr)) = front_doors.iter().find(|(_, addr)| !names_local_host(addr))
    else {
        return;
    };
    for &(locator_name, locator_addr) in locators {
        if names_local_host(locator_addr) {
            messages.push(format!(
                "the {locator_name} advertises {locator_addr}, which only this machine can \
                 reach, but {door_name} ({door_addr}) is not — a caller that reaches {door_name} \
                 to read this card can't dial {locator_addr} back"
            ));
        }
    }
}

/// The URL the card advertises for the `--a2a-listen` interface, which the
/// dir-runtime locators repeat so the two agree.
fn card_interface_url(listen: &str) -> String {
    interface_url(&super::card::config(), listen)
}

fn interface_url(card: &super::card::CardConfig, listen: &str) -> String {
    card.advertise_url()
        .map_or_else(|| advertised_a2a_url(listen), str::to_string)
}

fn advertised_a2a_url(listen: &str) -> String {
    if listen.contains("://") {
        return listen.to_string();
    }
    match listen.parse::<SocketAddr>() {
        Ok(addr) if is_loopback_addr(&addr) => format!("http://{addr}"),
        Ok(addr) => format!("https://{addr}"),
        Err(_) => format!("http://{listen}"),
    }
}

fn a2a_server_tls_paths(addr: &SocketAddr) -> Result<Option<(PathBuf, PathBuf)>, String> {
    if is_loopback_addr(addr) {
        return Ok(None);
    }
    let cert = std::env::var_os("A2A_TLS_CERT")
        .map(PathBuf::from)
        .unwrap_or_else(|| a2a_tls_dir().join("server.crt"));
    let key = std::env::var_os("A2A_TLS_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|| a2a_tls_dir().join("server.key"));
    if !cert.is_file() || !key.is_file() {
        return Err(format!(
            "non-loopback --a2a-listen {addr} requires TLS 1.3. Set A2A_TLS_CERT and A2A_TLS_KEY \
             (PEM files), or place server.crt/server.key under $SHADI_TMP_DIR/shadi-a2a-tls. \
             Do not reuse SLIM_TLS_*. Loopback http://127.0.0.1 is allowed without certificates."
        ));
    }
    Ok(Some((cert, key)))
}

/// rustls + tonic-tls, not tonic `ServerTlsConfig`. Enabling tonic's native TLS
/// feature (`_tls-any`) makes SLIM `https://` clients fail under workspace tests.
fn grpc_server_tls_config(
    addr: &SocketAddr,
) -> Result<Option<Arc<a2a_grpc::rustls::ServerConfig>>, String> {
    let Some((cert, key)) = a2a_server_tls_paths(addr)? else {
        return Ok(None);
    };
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    let cert_pem = fs::read(&cert).map_err(|e| format!("read A2A_TLS_CERT {}: {e}", cert.display()))?;
    let key_pem = fs::read(&key).map_err(|e| format!("read A2A_TLS_KEY {}: {e}", key.display()))?;
    // rustls-pki-types ≥ 1.9 `PemObject` replaces archived rustls-pemfile
    // (RUSTSEC-2025-0134). Certs stay on disk via A2A_TLS_CERT / A2A_TLS_KEY.
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse A2A_TLS_CERT {}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("A2A_TLS_CERT {} has no certificates", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        if matches!(e, rustls_pki_types::pem::Error::NoItemsFound) {
            format!("A2A_TLS_KEY {} has no private key", key.display())
        } else {
            format!("parse A2A_TLS_KEY {}: {e}", key.display())
        }
    })?;
    let mut config = a2a_grpc::rustls::ServerConfig::builder_with_protocol_versions(&[
        &a2a_grpc::rustls::version::TLS13,
    ])
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("A2A gRPC TLS identity: {e}"))?;
    config.alpn_protocols = vec![tonic_tls::ALPN_H2.to_vec()];
    Ok(Some(Arc::new(config)))
}

fn run_unicast_listener(
    agent_id: &str,
    adapter: Arc<dyn CliAdapter>,
    listen: &str,
    // The SLIM endpoint served next to this listener, for the card.
    slim_endpoint: Option<&str>,
    a2a_binding: A2ABinding,
    dir_publish: Option<&DirPublishOptions>,
    register_locally: bool,
    admission_policy: Option<&Path>,
    verbose: bool,
) -> Result<(), String> {
    require_sandbox_enforced(agent_id, listen)?;
    let addr: SocketAddr = listen.parse().map_err(|e| {
        format!("invalid --a2a-listen '{listen}' (expected host:port): {e}")
    })?;

    let did = shadi_identity::agent_identity_from_env(agent_id)
        .map_err(|e| format!("A2A {} auth error: {e}", a2a_binding.as_protocol_binding()))?
        .did();
    check_own_did(
        agent_id,
        &did,
        &LocalAdapterRegistry::from_env(),
        std::process::id(),
    )?;

    let a2a_url = advertised_a2a_url(listen);

    eprintln!(
        "⚠️  Incoming A2A tasks on {a2a_url} ({}) are executed by the local '{agent_id}' CLI tool. \
         Only expose this listener to trusted peers. Agent identity is the DID proof on the message, not TLS.",
        a2a_binding.as_protocol_binding()
    );

    let _local_lease = if register_locally && !super::announce::enabled() {
        match LocalAdapterRegistry::from_env().publish(&LocalAdapterRecord {
            name: agent_id.to_string(),
            did: did.clone(),
            slim_endpoint: String::new(),
            a2a_url: a2a_url.clone(),
            a2a_binding,
            pid: std::process::id(),
            slim_name: String::new(),
        }) {
            Ok(lease) => Some(lease),
            Err(err) => {
                eprintln!("[agentbridge] local registry: {err}");
                None
            }
        }
    } else {
        None
    };

    if let Some(opts) = dir_publish {
        if let Err(e) =
            publish_card_to_dir(agent_id, None, Some(listen), a2a_binding, Some(did.as_str()), opts)
        {
            eprintln!("[agentbridge] DIR publish failed: {e}");
        }
    }

    let gate = credential_gate(admission_policy, &did)?;
    let ready = Arc::new(Notify::new());
    let adapter_for_shutdown = Arc::clone(&adapter);
    // Never session-bound: HTTP, JSON-RPC and gRPC callers name their peer in
    // headers, which they can spoof. Only the SLIM listener sets this from its
    // admission mode (see `listener_session_bound`).
    let handler = Arc::new(AgentBridgeRequestHandler::new(
        adapter,
        agent_id,
        Some(did.as_str()),
        None,
        Some(listen),
        a2a_binding,
        ready,
        verbose,
        egress::policy(),
        gate,
        false,
        default_replay_cache(),
    ));

    let runtime = TokioRuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    runtime.block_on(async move {
        // Bind and set up TLS first, so "ready" (and the announcement) only
        // come for a listener that is up.
        let listener = bind_listener(addr)?;
        let serve: futures::future::BoxFuture<'static, Result<(), String>> = match a2a_binding {
            A2ABinding::Slim => {
                return Err("SLIM uses --slim-endpoint, not --a2a-listen".to_string());
            }
            A2ABinding::Grpc => {
                let grpc_service = A2aServiceServer::new(GrpcHandler::new(handler));
                let incoming =
                    TcpIncoming::from(tokio_listener(listener)?).with_nodelay(Some(true));
                match grpc_server_tls_config(&addr)? {
                    Some(tls) => {
                        let incoming = tonic_tls::rustls::TlsIncoming::new(incoming, tls);
                        Box::pin(async move {
                            TonicServer::builder()
                                .add_service(grpc_service)
                                .serve_with_incoming(incoming)
                                .await
                                .map_err(|e| format!("A2A gRPC server error: {e}"))
                        })
                    }
                    None => Box::pin(async move {
                        TonicServer::builder()
                            .add_service(grpc_service)
                            .serve_with_incoming(incoming)
                            .await
                            .map_err(|e| format!("A2A gRPC server error: {e}"))
                    }),
                }
            }
            A2ABinding::Jsonrpc | A2ABinding::HttpJson => {
                let router = match a2a_binding {
                    A2ABinding::Jsonrpc => a2a_server::jsonrpc::jsonrpc_router(handler),
                    A2ABinding::HttpJson => a2a_server::rest::rest_router(handler),
                    A2ABinding::Grpc | A2ABinding::Slim => unreachable!(),
                };
                let router = with_agent_card(
                    router,
                    agent_id,
                    Some(did.as_str()),
                    slim_endpoint,
                    listen,
                    a2a_binding,
                );
                http_server(addr, listener, router).await?
            }
        };

        println!(
            "[agentbridge] ready — A2A {} on {a2a_url}",
            a2a_binding.as_protocol_binding()
        );
        super::announce::listener_ready();
        println!("[agentbridge] Press Ctrl-C to stop.");
        super::record::listening();
        tokio::select! {
            result = serve => result,
            _ = tokio::signal::ctrl_c() => {
                println!("\n[agentbridge] shutting down...");
                adapter_for_shutdown.kill_in_flight();
                Ok(())
            }
        }
    })
}

/// Serve the agent card at the well-known path alongside the RPC routes.
///
/// `get_extended_agent_card` answers the same card, but that is no help to a
/// client which has not yet learned what binding to speak: discovery by URL
/// goes through this path.
fn with_agent_card(
    router: axum::Router,
    agent_id: &str,
    did: Option<&str>,
    slim_endpoint: Option<&str>,
    listen: &str,
    a2a_binding: A2ABinding,
) -> axum::Router {
    let card = build_agent_card(agent_id, did, slim_endpoint, Some(listen), a2a_binding);
    router.merge(a2a_server::agent_card::agent_card_router(
        std::sync::Arc::new(a2a_server::StaticAgentCard::new(card)),
    ))
}

/// Bind the A2A listener's address, explaining an address already in use.
fn bind_listener(addr: SocketAddr) -> Result<std::net::TcpListener, String> {
    let listener = reusable_listener(addr).map_err(|e| bind_error(addr, &e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("A2A listener {addr}: {e}"))?;
    Ok(listener)
}

fn tokio_listener(listener: std::net::TcpListener) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::from_std(listener).map_err(|e| format!("A2A listener: {e}"))
}

fn bind_error(addr: SocketAddr, e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "{addr} is already in use. Is another listener (e.g. another instance of this \
             agent) on it? Pick another --a2a-listen port"
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "binding {addr} is not permitted. Under `shadictl --net-block`, allow it with \
             `--net-allow {addr}`: it must match --a2a-listen"
        ),
        _ => format!("bind A2A listener {addr}: {e}"),
    }
}

/// Fail before announcing or serving anything when `listen` can't be bound.
/// The address is released again right away; the listener binds it for real.
fn ensure_listen_address_free(listen: &str) -> anyhow::Result<()> {
    // An address that doesn't parse is reported by the listener itself.
    let Ok(addr) = listen.parse::<SocketAddr>() else {
        return Ok(());
    };
    reusable_listener(addr)
        .map(drop)
        .map_err(|e| anyhow::anyhow!("{}", bind_error(addr, &e)))
}

/// A listening socket on `addr` with `SO_REUSEADDR` on Unix, as Tokio's bind
/// sets it: a restart can bind while the old connections sit in TIME_WAIT.
pub(super) fn reusable_listener(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

/// The HTTP(S) server for `router` on `listener`, with its TLS set up: what
/// can fail before serving fails here, so the caller reports ready only after.
async fn http_server(
    addr: SocketAddr,
    listener: std::net::TcpListener,
    router: axum::Router,
) -> Result<futures::future::BoxFuture<'static, Result<(), String>>, String> {
    match a2a_server_tls_paths(&addr)? {
        None => {
            let listener = tokio_listener(listener)?;
            Ok(Box::pin(async move {
                axum::serve(listener, router)
                    .await
                    .map_err(|e| format!("A2A HTTP server error: {e}"))
            }))
        }
        Some((cert, key)) => {
            use a2a_server::tls::axum_server;
            let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .map_err(|e| {
                    format!(
                        "A2A HTTP TLS from {} / {}: {e}",
                        cert.display(),
                        key.display()
                    )
                })?;
            let server = axum_server::tls_rustls::from_tcp_rustls(listener, config)
                .map_err(|e| format!("A2A listener {addr}: {e}"))?;
            Ok(Box::pin(async move {
                server
                    .serve(router.into_make_service())
                    .await
                    .map_err(|e| format!("A2A HTTPS server error: {e}"))
            }))
        }
    }
}

// ─── DIR publish ──────────────────────────────────────────────────────────────

/// Publish `agent_id`'s real `AgentCard` — wrapped in DIR's `integration/a2a`
/// OASF module shape, with `did` (if known) as the record's `authors` entry —
/// to the Agent Directory.
fn publish_card_to_dir(
    agent_id: &str,
    slim_endpoint: Option<&str>,
    a2a_listen: Option<&str>,
    a2a_binding: A2ABinding,
    did: Option<&str>,
    opts: &DirPublishOptions,
) -> anyhow::Result<()> {
    let card = build_agent_card(agent_id, did, slim_endpoint, a2a_listen, a2a_binding);
    let card_json = serde_json::to_value(&card)?;
    let record = agentbridge::dir_registry::wrap_agent_card(&card_json, did);

    println!(
        "Publishing AgentCard for '{agent_id}' to {}...",
        opts.server
    );
    match agentbridge::dir_registry::publish_record(&record, opts.server, opts.gh_token) {
        Ok(cid) => println!("Published. CID: {cid}"),
        Err(DirError::DirctlNotFound) => {
            println!("dirctl not found — skipping DIR publish.");
            println!("Install: brew tap agntcy/dir https://github.com/agntcy/dir/ && brew install dirctl");
        }
        Err(e) => anyhow::bail!("DIR publish failed: {e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn agent_is_named_after_its_profile_without_record_or_name() {
        let name = agent_name(None, None, "claude-code").unwrap();
        assert_eq!(name.id, "claude-code");
        assert_eq!(name.source, NameSource::Profile);
    }

    #[test]
    fn record_agent_is_named_after_record_and_profile() {
        let name = agent_name(None, Some("code-review"), "claude-code-isolated").unwrap();
        assert_eq!(name.id, "code-review-claude-code-isolated");
        assert_eq!(name.source, NameSource::Record);
    }

    #[test]
    fn record_name_characters_slim_cannot_hold_are_replaced() {
        let name = agent_name(None, Some("agntcy/k8s.troubleshoot"), "codex-isolated").unwrap();
        let (prefix, rest) = name.id.split_at("agntcy-k8s-troubleshoot-".len());
        assert_eq!(prefix, "agntcy-k8s-troubleshoot-");
        // A name that had characters replaced gains a digest of the original.
        assert_eq!(rest.len(), DIGEST_LEN + "-codex-isolated".len(), "{}", name.id);
        assert!(rest.ends_with("-codex-isolated"), "{}", name.id);
    }

    #[test]
    fn long_record_name_is_shortened_to_keep_the_profile() {
        let record = "a".repeat(100);
        let name = agent_name(None, Some(&record), "claude-code-isolated").unwrap();
        assert_eq!(name.id.len(), 64);
        assert!(name.id.ends_with("-claude-code-isolated"), "{}", name.id);
    }

    #[test]
    fn long_record_names_that_share_a_prefix_stay_apart() {
        let prefix = "directory.agntcy.org/cisco/".to_string() + &"x".repeat(40);
        let one = agent_name(
            None,
            Some(&(prefix.clone() + "-review")),
            "claude-code-isolated",
        );
        let two = agent_name(None, Some(&(prefix + "-triage")), "claude-code-isolated");
        let (one, two) = (one.unwrap().id, two.unwrap().id);
        assert_ne!(one, two);
        assert!(one.len() <= 64 && two.len() <= 64, "{one} {two}");
        // A name that fits is left as it is.
        let name = agent_name(None, Some("code-review"), "claude-code-isolated").unwrap();
        assert_eq!(name.id, "code-review-claude-code-isolated");
    }

    #[test]
    fn a_profile_id_without_room_for_the_whole_digest_is_refused() {
        // 64 - 55 - 1 = 8 characters: the digest alone still fits.
        for id_len in [54, 55] {
            let one = agent_name(None, Some("code-review"), &"p".repeat(id_len)).unwrap().id;
            let two = agent_name(None, Some("code-triage"), &"p".repeat(id_len)).unwrap().id;
            assert!(one.len() <= 64, "{one}");
            assert_ne!(one, two);
        }
        for id_len in 56..=63 {
            let err = agent_name(None, Some("code-review"), &"p".repeat(id_len)).unwrap_err();
            assert!(err.to_string().contains("longer than 64"), "{id_len}: {err}");
        }
        // A replaced name short enough to fit without its digest is refused
        // too, or `org/a` and `org-a` would share one id.
        let profile = "p".repeat(58);
        let err = agent_name(None, Some("org/a"), &profile).unwrap_err();
        assert!(err.to_string().contains("longer than 64"), "{err}");
        let plain = agent_name(None, Some("org-a"), &profile).unwrap().id;
        assert_eq!(plain, format!("org-a-{profile}"));
    }

    #[test]
    fn record_names_that_only_differ_in_replaced_characters_stay_apart() {
        let slash = agent_name(None, Some("org/skill"), "claude-code-isolated").unwrap().id;
        let hyphen = agent_name(None, Some("org-skill"), "claude-code-isolated").unwrap().id;
        assert_eq!(hyphen, "org-skill-claude-code-isolated");
        assert_ne!(slash, hyphen);
        assert!(slash.starts_with("org-skill-"), "{slash}");
        assert!(slash.ends_with("-claude-code-isolated"), "{slash}");
    }

    #[test]
    fn a_derived_name_slim_cannot_hold_is_refused_with_its_source() {
        for record in [None, Some("code-review")] {
            let err = agent_name(None, record, "gpt-4.1").unwrap_err().to_string();
            assert!(err.contains("'.'"), "{err}");
            assert!(err.contains("--name"), "{err}");
            let source = if record.is_some() {
                "--record"
            } else {
                "from the profile"
            };
            assert!(err.contains(source), "{err}");
        }
    }

    #[test]
    fn a_name_with_bad_characters_is_told_about_them_before_its_length() {
        let name = "é".repeat(40); // 40 characters, 80 bytes
        let err = validate_agent_name(&name).unwrap_err().to_string();
        assert!(err.contains("'é'"), "{err}");
        let err = validate_agent_name(&format!("{}/", "r".repeat(70)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("'/'"), "{err}");
    }

    #[test]
    fn record_name_keeps_the_characters_slim_can_hold() {
        let name = agent_name(None, Some("code--review_v2"), "codex-isolated").unwrap();
        assert_eq!(name.id, "code--review_v2-codex-isolated");
        let name = agent_name(None, Some("-/lead"), "codex-isolated").unwrap();
        assert!(name.id.starts_with("lead-"), "{}", name.id);
        assert_eq!(name.id.len(), "lead--codex-isolated".len() + DIGEST_LEN);
        let name = agent_name(None, Some("code-review-"), "codex-isolated").unwrap();
        assert_eq!(name.id, "code-review--codex-isolated");
    }

    #[test]
    fn agent_is_named_after_the_loaded_profiles_id_not_its_file_name() {
        let _guard = crate::commands::test_env_lock();
        let profiles = tempfile::tempdir().unwrap();
        std::fs::write(
            profiles.path().join("alias.json"),
            r#"{"id":"reviewer","bin":"/bin/echo","execute":{"args":["{prompt}"]}}"#,
        )
        .unwrap();
        std::env::set_var("AGENTBRIDGE_PROFILES_DIR", profiles.path());
        let alias = profile_id("alias");
        let bundled = profile_id("claude-code");
        let stdio = profile_id("generic-stdio");
        std::env::remove_var("AGENTBRIDGE_PROFILES_DIR");
        assert_eq!(alias.unwrap(), "reviewer");
        assert_eq!(bundled.unwrap(), "claude-code");
        assert_eq!(stdio.unwrap(), "generic-stdio");
    }

    #[test]
    fn record_name_without_usable_characters_falls_back_to_the_profile() {
        let name = agent_name(None, Some("/./"), "codex-isolated").unwrap();
        assert_eq!(name.id, "codex-isolated");
    }

    #[test]
    fn name_flag_overrides_record_and_profile() {
        let name = agent_name(Some("reviewer"), Some("code-review"), "claude-code").unwrap();
        assert_eq!(name.id, "reviewer");
        assert_eq!(name.source, NameSource::Flag);
    }

    #[test]
    fn name_flag_slim_cannot_hold_is_rejected_with_the_reason() {
        for (bad, why) in [
            ("", "empty"),
            ("team/reviewer", "'/'"),
            ("re viewer", "' '"),
            ("-reviewer", "start with '-'"),
            (&"r".repeat(65), "64"),
        ] {
            let err = agent_name(Some(bad), None, "claude-code")
                .unwrap_err()
                .to_string();
            assert!(err.contains("--name"), "{err}");
            assert!(err.contains(why), "{bad:?}: {err}");
        }
    }

    use super::*;

    #[test]
    fn unknown_tool_lists_profiles_and_generic_stdio() {
        let err = run(
            "gemini",
            &agent_name(None, None, "gemini").unwrap(),
            None,
            &[],
            ListenerOptions {
                slim_endpoint: None,
                slim_advertise: None,
                a2a_listen: None,
                a2a_binding: A2ABinding::Grpc,
                admission_policy: None,
                verbose: false,
            },
            None,
        )
        .expect_err("no gemini profile");
        let msg = err.to_string();
        assert!(msg.contains("claude-code"));
        assert!(msg.contains("generic-stdio"));
        assert!(msg.contains("AGENTBRIDGE_PROFILES_DIR"));
    }

    #[test]
    fn require_sandbox_enforced_rejects_unsandboxed_and_permissive() {
        // These env vars are touched by no other test in this crate, so a single
        // sequential test needs no cross-test lock.
        std::env::remove_var(shadi_sandbox::SANDBOX_ACTIVE_ENV);
        std::env::remove_var(shadi_sandbox::SANDBOX_NET_BLOCKED_ENV);
        let err = require_sandbox_enforced("copilot", "127.0.0.1:47357")
            .expect_err("must reject when not running under any sandbox");
        assert!(err.contains("shadictl --net-block"));
        assert!(err.contains("--tool copilot"));
        assert!(err.contains("127.0.0.1:47357"));

        std::env::set_var(shadi_sandbox::SANDBOX_ACTIVE_ENV, "1");
        std::env::set_var(shadi_sandbox::SANDBOX_NET_BLOCKED_ENV, "0");
        assert!(
            require_sandbox_enforced("copilot", "127.0.0.1:47357").is_err(),
            "an active but network-permissive sandbox must still be rejected"
        );

        std::env::set_var(shadi_sandbox::SANDBOX_NET_BLOCKED_ENV, "1");
        assert!(
            require_sandbox_enforced("copilot", "127.0.0.1:47357").is_err(),
            "exporting both flags without a sandbox must not pass the gate"
        );
        #[allow(deprecated)]
        let legacy = shadi_sandbox::sandbox_enforced_from_env();
        assert!(!legacy, "the deprecated name must not be spoofable either");

        std::env::remove_var(shadi_sandbox::SANDBOX_ACTIVE_ENV);
        std::env::remove_var(shadi_sandbox::SANDBOX_NET_BLOCKED_ENV);
    }

    #[test]
    fn preview_truncates_to_first_nonblank_line() {
        assert_eq!(preview("\n\nhello world", 5), "hello…");
        assert_eq!(preview("short", 20), "short");
    }

    #[test]
    fn preview_truncates_at_a_utf8_boundary() {
        assert_eq!(preview("café menu", 4), "caf…");
        assert_eq!(preview("café menu", 5), "café…");
    }

    #[test]
    fn parse_next_peer_reads_last_next_and_ignores_done() {
        assert_eq!(
            parse_next_peer("REPLACE 5\nv\nNEXT copilot\n").as_deref(),
            Some("copilot")
        );
        assert_eq!(parse_next_peer("REPLACE 5\nv\nDONE\n"), None);
        assert_eq!(
            parse_next_peer("NEXT copilot\nNEXT cursor-agent\n").as_deref(),
            Some("cursor-agent")
        );
        assert_eq!(
            parse_next_peer("agentbridge error: boom\nNEXT copilot"),
            None
        );
    }

    #[test]
    fn next_peer_to_forward_is_opt_in_and_allow_listed() {
        let prev_fwd = std::env::var("AGENTBRIDGE_A2A_FORWARD").ok();
        let prev_peers = std::env::var("AGENTBRIDGE_A2A_PEERS").ok();
        std::env::remove_var("AGENTBRIDGE_A2A_FORWARD");
        assert_eq!(
            next_peer_to_forward("claude-code", "coding hop", "NEXT copilot"),
            None
        );
        std::env::set_var("AGENTBRIDGE_A2A_FORWARD", "1");
        std::env::set_var("AGENTBRIDGE_A2A_PEERS", "claude-code,copilot,codex");
        assert_eq!(
            next_peer_to_forward("claude-code", "coding hop", "NEXT copilot").as_deref(),
            Some("copilot")
        );
        assert_eq!(
            next_peer_to_forward("claude-code", "coding hop", "NEXT claude-code"),
            None
        );
        assert_eq!(
            next_peer_to_forward("claude-code", "coding hop", "NEXT unknown"),
            None
        );
        assert_eq!(
            next_peer_to_forward(
                "claude-code",
                "You are continuing a coding session from copilot.",
                "NEXT codex"
            ),
            None
        );
        assert_eq!(
            next_peer_to_forward(
                "claude-code",
                "HANDOFF from copilot to claude-code\nDo not write Rust.",
                "NEXT codex"
            ),
            None
        );
        match prev_fwd {
            Some(v) => std::env::set_var("AGENTBRIDGE_A2A_FORWARD", v),
            None => std::env::remove_var("AGENTBRIDGE_A2A_FORWARD"),
        }
        match prev_peers {
            Some(v) => std::env::set_var("AGENTBRIDGE_A2A_PEERS", v),
            None => std::env::remove_var("AGENTBRIDGE_A2A_PEERS"),
        }
    }

    #[test]
    fn render_peer_handoff_shares_reply_file_and_tests() {
        let inbound = "\
You are claude-code on hop 1
GOAL: implement Fifo
HARD RULE: two lines
Current src/lib.rs:
 1| pub fn push() {}
Last cargo test:
test push ... FAILED
";
        let text = render_peer_handoff(
            "claude-code",
            "codex",
            inbound,
            "REPLACE 11\nself.items.push(_item);\nNEXT codex",
        );
        assert!(text.starts_with("HANDOFF from claude-code to codex"));
        assert!(text.contains("REPLACE 11"));
        assert!(text.contains("self.items.push(_item)"));
        assert!(text.contains("implement Fifo"));
        assert!(text.contains("pub fn push() {}"));
        assert!(text.contains("test push ... FAILED"));
        assert!(!text.contains("Acknowledge"));
    }

    fn sample_request(text: impl Into<String>) -> SendMessageRequest {
        SendMessageRequest {
            message: Message::new(Role::User, vec![Part::text(text.into())]),
            configuration: None,
            metadata: None,
            tenant: None,
        }
    }

    /// The destination used to travel as unsigned `Message.metadata`
    /// (`wrong_destination_reason`), strippable or rewritable by anyone who
    /// observed the envelope. It's now `aud` inside the sealed, signed body.
    #[test]
    fn a_sealed_message_for_a_different_agent_is_refused() {
        let sender = shadi_identity::AgentIdentity::generate().unwrap();
        let replay = default_replay_cache();
        let envelope =
            shadi_identity::seal_and_sign(&sender, Some("did:key:zOther"), b"task", None).unwrap();
        let text = String::from_utf8(envelope).unwrap();

        match admit_message(
            &sample_request(text.clone()).message,
            Some("did:key:zMine"),
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Refused { reason } => {
                assert!(reason.contains("did:key:zOther"), "{reason}");
            }
            MessageAdmission::Proven { did, .. } => {
                panic!("misaddressed message must not prove as {did}")
            }
            MessageAdmission::AuthRequired { reason, .. } | MessageAdmission::Forged { reason } => {
                panic!("misaddressed message must be refused, not {reason}")
            }
        }

        // The genuine recipient still admits the same envelope.
        match admit_message(
            &sample_request(text).message,
            Some("did:key:zOther"),
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven { did, .. } => assert_eq!(did, sender.did()),
            _ => panic!("the real recipient must still admit it"),
        }
    }

    fn scratch_registry() -> (PathBuf, LocalAdapterRegistry) {
        let dir = std::env::temp_dir().join(format!(
            "ab-handoff-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        (dir.clone(), LocalAdapterRegistry::with_dir(dir))
    }

    fn handoff_record(
        name: &str,
        did: &str,
        slim: &str,
        url: &str,
    ) -> LocalAdapterRecord {
        LocalAdapterRecord {
            name: name.to_string(),
            did: did.to_string(),
            slim_endpoint: slim.to_string(),
            a2a_url: url.to_string(),
            a2a_binding: A2ABinding::Grpc,
            pid: std::process::id(),
            slim_name: String::new(),
        }
    }

    #[test]
    fn resolve_handoff_target_prefers_grpc_url_from_lease() {
        let (dir, registry) = scratch_registry();
        let _lease = registry
            .publish(&handoff_record(
                "copilot",
                "did:key:zCopilot",
                "127.0.0.1:47357",
                "http://127.0.0.1:50151",
            ))
            .unwrap();
        let target =
            resolve_handoff_target("copilot", Some("127.0.0.1:9"), &registry).expect("lease");
        assert_eq!(target.peer_agent_id, "copilot");
        assert_eq!(target.peer_did.as_deref(), Some("did:key:zCopilot"));
        assert_eq!(
            target.a2a_url.as_deref(),
            Some("http://127.0.0.1:50151")
        );
        assert_eq!(
            target.slim_endpoint.as_deref(),
            Some("127.0.0.1:47357")
        );
        let by_did = resolve_handoff_target("did:key:zCopilot", None, &registry).expect("did");
        assert_eq!(by_did.a2a_url, target.a2a_url);
        // A lease from before agntcy/shadi#563 names no SLIM name.
        assert_eq!(target.slim_name, "agntcy/shadi/copilot-a2a");

        // With no lease, a NEXT to a DID goes to that DID's name.
        let did = shadi_identity::AgentIdentity::generate().unwrap().did();
        let unleased =
            resolve_handoff_target(&did, Some("127.0.0.1:9"), &registry).expect("fallback");
        assert_eq!(
            Some(unleased.slim_name),
            agentbridge::member_source::did_slim_name(&did)
        );
        drop(_lease);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_handoff_target_uses_grpc_only_lease_without_slim() {
        let (dir, registry) = scratch_registry();
        let _lease = registry
            .publish(&handoff_record(
                "codex",
                "did:key:zCodex",
                "",
                "http://127.0.0.1:50152",
            ))
            .unwrap();
        let target = resolve_handoff_target("codex", None, &registry).expect("grpc-only");
        assert_eq!(
            target.a2a_url.as_deref(),
            Some("http://127.0.0.1:50152")
        );
        assert_eq!(target.slim_endpoint, None);
        drop(_lease);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_did_held_by_another_live_listener_is_refused() {
        let (dir, registry) = scratch_registry();
        let _lease = registry
            .publish(&handoff_record(
                "codex",
                "did:key:zCodex",
                "",
                "http://127.0.0.1:50153",
            ))
            .unwrap();
        let other_pid = std::process::id().wrapping_add(1);

        let err = check_own_did("claude", "did:key:zCodex", &registry, other_pid)
            .expect_err("codex's DID");
        assert!(err.contains("'codex'"), "{err}");
        assert!(err.contains("SHADI_AGENT_KEY"), "{err}");
        check_own_did("claude", "did:key:zClaude", &registry, other_pid).expect("own DID");
        check_own_did("codex", "did:key:zCodex", &registry, other_pid).expect("same name");
        check_own_did("claude", "did:key:zCodex", &registry, std::process::id())
            .expect("this process's own lease");
        drop(_lease);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_handoff_target_falls_back_to_slim_when_peer_is_unlisted() {
        let (dir, registry) = scratch_registry();
        let target = resolve_handoff_target("claude-code", Some("127.0.0.1:47357"), &registry)
            .expect("slim fallback");
        assert_eq!(target.peer_agent_id, "claude-code");
        assert_eq!(target.a2a_url, None);
        assert_eq!(
            target.slim_endpoint.as_deref(),
            Some("127.0.0.1:47357")
        );
        let err = resolve_handoff_target("claude-code", None, &registry).unwrap_err();
        assert!(err.contains("list --local"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_slim_handoff_needs_the_peer_did_under_open_admission() {
        let (dir, registry) = scratch_registry();
        let _lease = registry
            .publish(&handoff_record(
                "withdid",
                "did:key:zWithDid",
                "127.0.0.1:47357",
                "",
            ))
            .unwrap();
        // `publish` refuses an empty DID, so a lease without one (an older
        // writer's) is built directly.
        let nodid = |a2a_url: Option<&str>, a2a_binding: Option<A2ABinding>| HandoffTarget {
            peer_agent_id: "nodid".to_string(),
            peer_did: None,
            slim_name: "agntcy/shadi/nodid-a2a".to_string(),
            a2a_url: a2a_url.map(str::to_string),
            a2a_binding,
            slim_endpoint: Some("127.0.0.1:47357".to_string()),
        };

        let open = crate::commands::AdmissionEnv::open();
        // An empty lease DID and the `--slim-endpoint` fallback both have none.
        let err = require_handoff_peer_did(&nodid(None, None), "nodid").unwrap_err();
        assert!(
            err.starts_with("NEXT handoff to nodid: open admission"),
            "{err}"
        );
        let slim_locator = nodid(Some("slim://127.0.0.1:47357"), Some(A2ABinding::Slim));
        assert!(require_handoff_peer_did(&slim_locator, "nodid").is_err());
        let unleased = resolve_handoff_target("ghost", Some("127.0.0.1:9"), &registry).unwrap();
        assert_eq!(unleased.peer_did, None);
        let err = require_handoff_peer_did(&unleased, "ghost").unwrap_err();
        assert!(
            err.starts_with("NEXT handoff to ghost: open admission"),
            "{err}"
        );
        // A leased DID is pinned; a unicast hop dials no SLIM.
        let leased = resolve_handoff_target("withdid", None, &registry).unwrap();
        assert_eq!(leased.peer_did.as_deref(), Some("did:key:zWithDid"));
        assert!(require_handoff_peer_did(&leased, "withdid").is_ok());
        let grpc = nodid(Some("http://127.0.0.1:50153"), Some(A2ABinding::Grpc));
        assert!(!grpc.dials_slim());
        assert!(require_handoff_peer_did(&grpc, "nodid").is_ok());

        // The hop fails with that message before anything is built or dialled.
        let prev_tmp = std::env::var_os("SHADI_TMP_DIR");
        let empty = std::env::temp_dir().join(format!("ab-handoff-empty-{}", uuid::Uuid::new_v4()));
        std::env::set_var("SHADI_TMP_DIR", &empty);
        let err = dispatch_peer_handoff("avatar", "ghost", Some("127.0.0.1:9"), "prompt", "reply")
            .unwrap_err();
        match prev_tmp {
            Some(v) => std::env::set_var("SHADI_TMP_DIR", v),
            None => std::env::remove_var("SHADI_TMP_DIR"),
        }
        assert!(
            err.starts_with("NEXT handoff to ghost: open admission"),
            "{err}"
        );
        drop(open);

        // Closed mode: the allow-list decides, so a missing DID is fine.
        let _closed = crate::commands::AdmissionEnv::closed("did:key:zMember");
        assert!(require_handoff_peer_did(&nodid(None, None), "nodid").is_ok());
        assert!(require_handoff_peer_did(&unleased, "ghost").is_ok());

        drop(_lease);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn listener_admission_is_closed_by_default_and_refuses_bad_values() {
        use shadi_identity::SlimAdmission;
        const DID: &str = "did:key:zMember";

        // Closed: the switch unset or blank, whatever SLIM_MEMBER_DIDS says
        // (the allow-list is required later, when the app is built).
        for admission in [None, Some(""), Some("  ")] {
            for members in [None, Some(DID)] {
                let _env = crate::commands::AdmissionEnv::set(admission, members);
                assert_eq!(listener_admission(), Ok(SlimAdmission::Closed));
            }
        }

        // A bad value stops startup, with or without an allow-list.
        for bad in ["open-mode", "closed", "true", "1", "Open1", "yes"] {
            for members in [None, Some(DID)] {
                let _env = crate::commands::AdmissionEnv::set(Some(bad), members);
                let err = listener_admission().unwrap_err();
                assert!(err.starts_with("SLIM admission error: "), "{bad}: {err}");
                assert!(err.contains("SHADI_SLIM_ADMISSION must be"), "{bad}: {err}");
            }
        }

        // Open + an allow-list: the conflict, which stops startup.
        let _env = crate::commands::AdmissionEnv::set(Some("open"), Some(DID));
        let err = listener_admission().unwrap_err();
        assert!(err.starts_with("SLIM admission error: "), "{err}");
        assert!(err.contains("contradict"), "{err}");
        assert!(!err.contains(DID), "{err}");
    }

    #[test]
    fn listener_admission_accepts_open_without_an_allow_list() {
        use shadi_identity::SlimAdmission;
        for admission in ["open", " OPEN ", "Open"] {
            let _env = crate::commands::AdmissionEnv::set(Some(admission), None);
            assert_eq!(
                listener_admission(),
                Ok(SlimAdmission::Open),
                "{admission:?}"
            );
        }
    }

    #[test]
    fn listener_session_bound_is_derived_from_open_admission_only() {
        use shadi_identity::SlimAdmission;
        // The SLIM listener binds its sessions only under open admission. The HTTP,
        // JSON-RPC and gRPC listeners pass `false` at their own construction site.
        assert!(!listener_session_bound(SlimAdmission::Closed));
        assert!(listener_session_bound(SlimAdmission::Open));
    }

    #[test]
    fn open_admission_refuses_to_start_without_a_message_gate() {
        use shadi_identity::SlimAdmission;
        let _guard = HUMAN_DIDS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = std::env::var_os("SHADI_MEMBER_HUMAN_DIDS");
        std::env::remove_var("SHADI_MEMBER_HUMAN_DIDS");

        // The call site's inputs: no --admission-policy, no SHADI_MEMBER_HUMAN_DIDS.
        let no_humans = allowed_human_dids().len();
        let err = open_admission_gate_check(SlimAdmission::Open, false, no_humans)
            .expect_err("open admission with no gate must not start");
        assert_eq!(err, no_message_gate_refusal());
        assert!(err.contains("--admission-policy"), "{err}");
        assert!(err.contains("SHADI_MEMBER_HUMAN_DIDS"), "{err}");

        // Either gate is enough.
        assert!(open_admission_gate_check(SlimAdmission::Open, true, 0).is_ok());
        assert!(open_admission_gate_check(SlimAdmission::Open, false, 1).is_ok());

        // Closed admission keeps its existing order: credential_gate decides later.
        assert!(open_admission_gate_check(SlimAdmission::Closed, false, 0).is_ok());

        match prev {
            Some(v) => std::env::set_var("SHADI_MEMBER_HUMAN_DIDS", v),
            None => std::env::remove_var("SHADI_MEMBER_HUMAN_DIDS"),
        }
    }

    #[test]
    fn member_did_count_counts_non_blank_entries() {
        for (members, count) in [
            (None, 0),
            (Some(""), 0),
            (Some(" , ,"), 0),
            (Some("did:key:zA"), 1),
            (Some(" did:key:zA , did:key:zB,,"), 2),
        ] {
            let _env = crate::commands::AdmissionEnv::set(None, members);
            assert_eq!(member_did_count(), count, "{members:?}");
        }
    }

    #[test]
    fn admission_banner_states_the_mode_and_only_a_count() {
        use shadi_identity::SlimAdmission;
        assert_eq!(
            admission_banner(SlimAdmission::Closed, 3),
            "SLIM admission: closed (SLIM_MEMBER_DIDS allow-list, 3 DIDs)"
        );
        assert_eq!(
            admission_banner(SlimAdmission::Closed, 1),
            "SLIM admission: closed (SLIM_MEMBER_DIDS allow-list, 1 DID)"
        );
        assert_eq!(
            admission_banner(SlimAdmission::Closed, 0),
            "SLIM admission: closed (SLIM_MEMBER_DIDS allow-list, 0 DIDs)"
        );
        // The count is ignored when open: there is no allow-list to count.
        let open = "SLIM admission: open (any did:key may connect; the admission gate decides)";
        assert_eq!(admission_banner(SlimAdmission::Open, 0), open);
        assert_eq!(admission_banner(SlimAdmission::Open, 5), open);
    }

    fn bound_envelope(
        human: &shadi_identity::AgentIdentity,
        agent: &shadi_identity::AgentIdentity,
        name: &str,
        not_after: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut inner = shadi_identity::issue_binding(human, &agent.did(), name, not_after)
            .expect("issue binding");
        inner.push(b'\n');
        inner.extend_from_slice(payload);
        shadi_identity::wrap_signed_message(agent, &inner).expect("wrap")
    }

    const BIND_NOW: u64 = 1_700_000_000;

    #[test]
    fn a_bound_agent_is_admitted_and_reports_its_human() {
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = bound_envelope(&human, &agent, "claude-code", BIND_NOW + 60, b"real prompt");
        let verified = shadi_identity::unwrap_signed_message(&envelope).unwrap();

        match admit_binding(verified.did, &verified.payload, &[human.did()], BIND_NOW) {
            MessageAdmission::Proven {
                did,
                human_did,
                payload,
            } => {
                assert_eq!(did, agent.did());
                assert_eq!(human_did.as_deref(), Some(human.did().as_str()));
                assert_eq!(payload, "real prompt");
            }
            _ => panic!("a bound agent from an admitted human must be accepted"),
        }
    }

    #[test]
    fn a_binding_for_a_different_agent_is_rejected() {
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let other = shadi_identity::AgentIdentity::generate().unwrap();

        // A real certificate for `other`, replayed by `agent` inside its own
        // signed payload.
        let mut inner =
            shadi_identity::issue_binding(&human, &other.did(), "copilot", BIND_NOW + 60).unwrap();
        inner.push(b'\n');
        inner.extend_from_slice(b"prompt");
        let envelope = shadi_identity::wrap_signed_message(&agent, &inner).unwrap();
        let verified = shadi_identity::unwrap_signed_message(&envelope).unwrap();

        match admit_binding(verified.did, &verified.payload, &[human.did()], BIND_NOW) {
            MessageAdmission::Forged { reason } => {
                assert!(
                    reason.contains("was signed by"),
                    "rejection should name the signing agent"
                );
            }
            _ => panic!("replaying another agent's binding must be refused"),
        }
    }

    #[test]
    fn a_binding_from_an_unlisted_human_is_rejected() {
        let stranger = shadi_identity::AgentIdentity::generate().unwrap();
        let admitted = shadi_identity::AgentIdentity::generate().unwrap();
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = bound_envelope(&stranger, &agent, "claude-code", BIND_NOW + 60, b"p");
        let verified = shadi_identity::unwrap_signed_message(&envelope).unwrap();

        match admit_binding(verified.did, &verified.payload, &[admitted.did()], BIND_NOW) {
            MessageAdmission::Forged { reason } => {
                assert!(
                    reason.contains("not admitted"),
                    "rejection should say the human is not admitted"
                );
            }
            _ => panic!("an unlisted human must be refused"),
        }
    }

    #[test]
    fn an_expired_binding_is_rejected() {
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = bound_envelope(&human, &agent, "claude-code", BIND_NOW - 1, b"p");
        let verified = shadi_identity::unwrap_signed_message(&envelope).unwrap();

        match admit_binding(verified.did, &verified.payload, &[human.did()], BIND_NOW) {
            MessageAdmission::Forged { reason } => {
                assert!(
                    reason.contains("expired"),
                    "rejection should say the binding expired"
                );
            }
            _ => panic!("an expired binding must be refused"),
        }
    }

    #[test]
    fn an_unbound_agent_is_admitted_only_while_no_human_is_listed() {
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::wrap_signed_message(&agent, b"bare prompt").unwrap();
        let verified = shadi_identity::unwrap_signed_message(&envelope).unwrap();

        // No allow-list: today's behaviour, so this stays additive.
        match admit_binding(verified.did.clone(), &verified.payload, &[], BIND_NOW) {
            MessageAdmission::Proven {
                human_did, payload, ..
            } => {
                assert!(human_did.is_none());
                assert_eq!(payload, "bare prompt");
            }
            _ => panic!("an unbound agent must still be admitted when no human is listed"),
        }

        // Once humans are listed, proving only yourself is not enough.
        match admit_binding(verified.did, &verified.payload, &[human.did()], BIND_NOW) {
            MessageAdmission::AuthRequired { reason, .. } => {
                assert!(
                    reason.contains("binding required"),
                    "challenge should ask for a binding"
                );
            }
            _ => panic!("an unbound agent must be challenged once humans are listed"),
        }
    }

    #[test]
    fn admit_unsigned_message_parks_auth_required() {
        let replay = default_replay_cache();
        match admit_message(
            &sample_request("plain task").message,
            None,
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::AuthRequired { reason, .. } => {
                assert!(reason.contains("DID proof required"), "{reason}");
            }
            MessageAdmission::Proven { did, .. } => panic!("unsigned text proved as {did}"),
            MessageAdmission::Forged { reason } => panic!("expected parked, got forged: {reason}"),
            MessageAdmission::Refused { reason } => panic!("expected parked, got refused: {reason}"),
        }
    }

    /// Minimal adapter: the parked and rejected paths never reach it.
    struct SilentAdapter(shadi_mas::AgentId);

    impl CliAdapter for SilentAdapter {
        fn agent_id(&self) -> &shadi_mas::AgentId {
            &self.0
        }
        fn snapshot_context(&self) -> Result<agentbridge::ContextPacket, agentbridge::CliAdapterError> {
            Err(agentbridge::CliAdapterError::Subprocess("not used".into()))
        }
        fn inject_context(&self, _: &agentbridge::ContextPacket) -> Result<(), agentbridge::CliAdapterError> {
            Ok(())
        }
        fn execute_prompt(&self, _: &str) -> Result<String, agentbridge::CliAdapterError> {
            panic!("a gated message must not reach the harness")
        }
    }

    fn silent_handler() -> AgentBridgeRequestHandler {
        silent_handler_with(false)
    }

    fn silent_handler_with(session_bound: bool) -> AgentBridgeRequestHandler {
        silent_handler_with_options(None, session_bound)
    }

    fn silent_handler_with_did(agent_did: Option<&str>) -> AgentBridgeRequestHandler {
        silent_handler_with_options(agent_did, false)
    }

    fn silent_handler_with_options(
        agent_did: Option<&str>,
        session_bound: bool,
    ) -> AgentBridgeRequestHandler {
        AgentBridgeRequestHandler::new(
            Arc::new(SilentAdapter(shadi_mas::AgentId("claude-code".to_string()))),
            "claude-code",
            agent_did,
            None,
            Some("127.0.0.1:4311"),
            A2ABinding::Jsonrpc,
            Arc::new(Notify::new()),
            false,
            egress::policy(),
            None,
            session_bound,
            default_replay_cache(),
        )
    }

    /// One `SlimNode` answers both of a listener's questions, and they are
    /// not the same question: the card it hands a caller names the advertised
    /// node, while the executor's onward send dials the one it attached to.
    #[tokio::test]
    async fn the_listeners_own_card_names_the_advertised_node() {
        let handler = AgentBridgeRequestHandler::new(
            Arc::new(SilentAdapter(shadi_mas::AgentId("copilot".to_string()))),
            "copilot",
            Some("did:key:zKey"),
            Some(SlimNode {
                dial: "127.0.0.1:47660",
                advertised: "slim.example.org:443",
            }),
            None,
            A2ABinding::Grpc,
            Arc::new(Notify::new()),
            false,
            egress::policy(),
            None,
            false,
            default_replay_cache(),
        );
        let card = handler
            .get_extended_agent_card(
                &A2AServiceParams::default(),
                GetExtendedAgentCardRequest { tenant: None },
            )
            .await
            .expect("the listener answers with its card");
        assert_eq!(
            card.supported_interfaces[0].url,
            "slim://slim.example.org:443/agntcy/shadi/zKey-a2a"
        );
    }

    #[test]
    fn task_access_is_refused_only_where_the_listener_is_session_bound() {
        let err = refuse_task_access(true, "get_task").expect_err("session-bound refuses");
        assert_eq!(err.code, error_code::UNSUPPORTED_OPERATION);
        let message = err.to_string();
        assert!(message.contains("get_task"), "{message}");
        assert!(message.contains("session-bound"), "{message}");
        assert!(refuse_task_access(false, "get_task").is_ok());
    }

    /// Runs one of the four task RPCs against `handler`, as the `Err` it
    /// produced (the success types are not all `Debug`).
    async fn task_rpc_error(handler: &AgentBridgeRequestHandler, method: &str) -> Option<A2AError> {
        let params = A2AServiceParams::default();
        let id = "no-such-task".to_string();
        match method {
            "get_task" => handler
                .get_task(
                    &params,
                    GetTaskRequest {
                        id,
                        history_length: None,
                        tenant: None,
                    },
                )
                .await
                .err(),
            "list_tasks" => handler
                .list_tasks(
                    &params,
                    ListTasksRequest {
                        context_id: None,
                        status: None,
                        page_size: None,
                        page_token: None,
                        history_length: None,
                        status_timestamp_after: None,
                        include_artifacts: None,
                        tenant: None,
                    },
                )
                .await
                .err(),
            "cancel_task" => handler
                .cancel_task(
                    &params,
                    CancelTaskRequest {
                        id,
                        metadata: None,
                        tenant: None,
                    },
                )
                .await
                .err(),
            "subscribe_to_task" => handler
                .subscribe_to_task(&params, SubscribeToTaskRequest { id, tenant: None })
                .await
                .err(),
            other => panic!("not a task RPC: {other}"),
        }
    }

    #[tokio::test]
    async fn a_session_bound_handler_refuses_get_task() {
        let err = task_rpc_error(&silent_handler_with(true), "get_task").await;
        let err = err.expect("get_task must be refused");
        assert_eq!(err.code, error_code::UNSUPPORTED_OPERATION);
        assert!(err.to_string().contains("get_task"), "{err}");
        assert!(err.to_string().contains("session-bound"), "{err}");
    }

    #[tokio::test]
    async fn every_handler_refuses_list_cancel_and_subscribe() {
        for session_bound in [false, true] {
            let handler = silent_handler_with(session_bound);
            for method in ["list_tasks", "cancel_task", "subscribe_to_task"] {
                let err = task_rpc_error(&handler, method).await;
                let err = err.unwrap_or_else(|| panic!("{method} must be refused"));
                assert_eq!(
                    err.code,
                    error_code::UNSUPPORTED_OPERATION,
                    "{method}: {err}"
                );
                assert!(err.to_string().contains(method), "{err}");
            }
        }
    }

    #[tokio::test]
    async fn a_handler_that_is_not_session_bound_still_delegates_get_task() {
        // A missing task is the inner handler's task-not-found.
        let err = task_rpc_error(&silent_handler_with(false), "get_task").await;
        let err = err.expect("get_task on a missing task must not succeed");
        assert_eq!(err.code, error_code::TASK_NOT_FOUND, "{err}");
    }

    fn push_request() -> SendMessageRequest {
        let mut request = sample_request("plain task");
        request.configuration = Some(
            serde_json::from_value(serde_json::json!({
                "taskPushNotificationConfig": { "url": "https://example.invalid/hook" }
            }))
            .unwrap(),
        );
        request
    }

    /// agntcy/shadi#629: a push config failed only after the task was stored,
    /// and the orphaned `Submitted` task was never evicted.
    #[tokio::test]
    async fn a_push_config_is_refused_before_a_task_is_stored() {
        let handler = silent_handler();
        let params = A2AServiceParams::default();
        let err = handler
            .send_message(&params, push_request())
            .await
            .expect_err("send_message must refuse a push config");
        assert_eq!(err.code, error_code::PUSH_NOTIFICATION_NOT_SUPPORTED);
        let err = handler
            .send_streaming_message(&params, push_request())
            .await
            .err()
            .expect("send_streaming_message must refuse a push config");
        assert_eq!(err.code, error_code::PUSH_NOTIFICATION_NOT_SUPPORTED);

        let stored = handler
            .inner
            .list_tasks(
                &params,
                ListTasksRequest {
                    context_id: None,
                    status: None,
                    page_size: None,
                    page_token: None,
                    history_length: None,
                    status_timestamp_after: None,
                    include_artifacts: None,
                    tenant: None,
                },
            )
            .await
            .expect("list the store");
        assert!(stored.tasks.is_empty(), "{:?}", stored.tasks);
    }

    /// The #629 lockout: more push requests than the store holds, then a plain
    /// message, which must still get a task.
    #[tokio::test]
    async fn push_requests_cannot_fill_the_task_store() {
        let handler = silent_handler();
        let params = A2AServiceParams::default();
        for _ in 0..=DEFAULT_TASK_CAPACITY.get() {
            handler
                .send_message(&params, push_request())
                .await
                .expect_err("a push config is refused");
        }
        handler
            .send_message(&params, sample_request("plain task"))
            .await
            .expect("a plain message still gets a task");
    }

    #[tokio::test]
    async fn another_client_can_neither_list_nor_cancel_a_stored_task() {
        let handler = silent_handler();
        let params = A2AServiceParams::default();
        let task = match handler
            .send_message(&params, sample_request("plain task"))
            .await
            .expect("the gate parks rather than erroring")
        {
            SendMessageResponse::Task(task) => task,
            SendMessageResponse::Message(m) => panic!("expected a task, got {m:?}"),
        };

        let err = task_rpc_error(&handler, "list_tasks").await;
        let err = err.expect("list_tasks must be refused");
        assert_eq!(err.code, error_code::UNSUPPORTED_OPERATION);
        let err = handler
            .cancel_task(
                &params,
                CancelTaskRequest {
                    id: task.id.clone(),
                    metadata: None,
                    tenant: None,
                },
            )
            .await
            .expect_err("cancel_task must be refused");
        assert_eq!(err.code, error_code::UNSUPPORTED_OPERATION);

        let fetched = handler
            .get_task(
                &params,
                GetTaskRequest {
                    id: task.id.clone(),
                    history_length: None,
                    tenant: None,
                },
            )
            .await
            .expect("the task is still stored");
        assert_eq!(fetched.status.state, TaskState::AuthRequired);
    }

    #[tokio::test]
    async fn an_unsigned_message_parks_a_task_the_client_can_fetch() {
        let handler = silent_handler();
        let params = A2AServiceParams::default();

        let response = handler
            .send_message(&params, sample_request("plain task"))
            .await
            .expect("the gate parks rather than erroring");

        let task = match response {
            SendMessageResponse::Task(task) => task,
            SendMessageResponse::Message(m) => panic!("expected a task, got {m:?}"),
        };
        assert_eq!(task.status.state, TaskState::AuthRequired);

        // The point of the issue: a parked task has to exist in the store, or
        // the client is told about a task it cannot fetch or resume.
        let fetched = handler
            .get_task(
                &params,
                GetTaskRequest {
                    id: task.id.clone(),
                    history_length: None,
                    tenant: None,
                },
            )
            .await
            .expect("a parked task must be fetchable");
        assert_eq!(fetched.id, task.id);
        assert_eq!(fetched.status.state, TaskState::AuthRequired);
        assert_eq!(fetched.context_id, task.context_id);
    }

    #[tokio::test]
    async fn a_forged_did_is_rejected_as_a_stored_task() {
        let honest = shadi_identity::AgentIdentity::generate().unwrap();
        let impostor = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&honest, None, b"task", None).unwrap();
        let sig_line = {
            let text = String::from_utf8(envelope).unwrap();
            text.lines().nth(2).unwrap().to_string()
        };
        let forged = format!("SHADI-DID-PROOF/1\n{}\n{}\ntask", impostor.did(), sig_line);

        let handler = silent_handler();
        let params = A2AServiceParams::default();
        let response = handler
            .send_message(&params, sample_request(forged))
            .await
            .expect("rejection is a task state, not a transport error");
        let task = match response {
            SendMessageResponse::Task(task) => task,
            SendMessageResponse::Message(m) => panic!("expected a task, got {m:?}"),
        };
        assert_eq!(task.status.state, TaskState::Rejected);

        let fetched = handler
            .get_task(
                &params,
                GetTaskRequest {
                    id: task.id.clone(),
                    history_length: None,
                    tenant: None,
                },
            )
            .await
            .expect("a rejected task must be fetchable");
        assert_eq!(fetched.status.state, TaskState::Rejected);
    }

    /// Answers every prompt with the same reply.
    struct ReplyAdapter(shadi_mas::AgentId);

    impl CliAdapter for ReplyAdapter {
        fn agent_id(&self) -> &shadi_mas::AgentId {
            &self.0
        }
        fn snapshot_context(
            &self,
        ) -> Result<agentbridge::ContextPacket, agentbridge::CliAdapterError> {
            Err(agentbridge::CliAdapterError::Subprocess("not used".into()))
        }
        fn inject_context(
            &self,
            _: &agentbridge::ContextPacket,
        ) -> Result<(), agentbridge::CliAdapterError> {
            Ok(())
        }
        fn execute_prompt(&self, _: &str) -> Result<String, agentbridge::CliAdapterError> {
            Ok("the reply".to_string())
        }
    }

    /// Records the conversation each prompt runs in.
    struct ConversationAdapter {
        id: shadi_mas::AgentId,
        conversations: std::sync::Mutex<Vec<String>>,
        trace_envs: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    }

    impl ConversationAdapter {
        fn new() -> Self {
            Self {
                id: shadi_mas::AgentId("claude-code".to_string()),
                conversations: std::sync::Mutex::new(Vec::new()),
                trace_envs: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn handler(self: &Arc<Self>) -> AgentBridgeRequestHandler {
            AgentBridgeRequestHandler::new(
                self.clone(),
                "claude-code",
                None,
                None,
                Some("127.0.0.1:4312"),
                A2ABinding::Jsonrpc,
                Arc::new(Notify::new()),
                false,
                egress::policy(),
                None,
                false,
                default_replay_cache(),
            )
        }
    }

    impl CliAdapter for ConversationAdapter {
        fn agent_id(&self) -> &shadi_mas::AgentId {
            &self.id
        }
        fn snapshot_context(
            &self,
        ) -> Result<agentbridge::ContextPacket, agentbridge::CliAdapterError> {
            Err(agentbridge::CliAdapterError::Subprocess("not used".into()))
        }
        fn inject_context(
            &self,
            _: &agentbridge::ContextPacket,
        ) -> Result<(), agentbridge::CliAdapterError> {
            Ok(())
        }
        fn execute_prompt(&self, _: &str) -> Result<String, agentbridge::CliAdapterError> {
            unreachable!("the listener runs prompts in a conversation")
        }
        fn execute_prompt_in(
            &self,
            conversation: &str,
            _: &str,
        ) -> Result<String, agentbridge::CliAdapterError> {
            self.conversations
                .lock()
                .unwrap()
                .push(conversation.to_string());
            Ok("ok".to_string())
        }
        fn execute_prompt_in_traced(
            &self,
            conversation: &str,
            prompt: &str,
            trace_env: &[(String, String)],
        ) -> Result<String, agentbridge::CliAdapterError> {
            self.trace_envs.lock().unwrap().push(trace_env.to_vec());
            self.execute_prompt_in(conversation, prompt)
        }
    }

    #[tokio::test]
    async fn senders_naming_the_same_context_get_separate_sessions() {
        let adapter = Arc::new(ConversationAdapter::new());
        let handler = adapter.handler();
        let (alice, mallory) = (
            shadi_identity::AgentIdentity::generate().unwrap(),
            shadi_identity::AgentIdentity::generate().unwrap(),
        );
        for sender in [&alice, &mallory, &alice] {
            let envelope = shadi_identity::seal_and_sign(sender, None, b"task", None).unwrap();
            let mut request = sample_request(String::from_utf8(envelope).unwrap());
            request.message.context_id = Some("shared-context".to_string());
            handler
                .send_message(&A2AServiceParams::default(), request)
                .await
                .unwrap();
        }

        let seen = adapter.conversations.lock().unwrap().clone();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_ne!(seen[0], seen[1], "another sender continued alice's session");
        assert_eq!(seen[0], seen[2], "alice lost her own session");
    }

    /// Reads the reply text and keeps the last request it was shown.
    struct EgressPolicy {
        allow: bool,
        seen: std::sync::Mutex<Option<agent_secrets::RequestContext>>,
    }

    impl AgentVerifier for EgressPolicy {
        fn verify(&self, _session: &SessionContext) -> agent_secrets::SecretResult<()> {
            Ok(())
        }

        fn verify_request(
            &self,
            _session: &SessionContext,
            request: &agent_secrets::RequestContext,
        ) -> agent_secrets::SecretResult<()> {
            *self.seen.lock().unwrap() = Some(request.clone());
            if self.allow {
                Ok(())
            } else {
                Err(agent_secrets::SecretError::NotAuthorized)
            }
        }

        fn wants_content(&self) -> bool {
            true
        }
    }

    fn egress_policy(allow: bool) -> Arc<EgressPolicy> {
        Arc::new(EgressPolicy {
            allow,
            seen: std::sync::Mutex::new(None),
        })
    }

    /// Run one signed task through a listener whose replies pass `policy`.
    async fn reply_through(policy: Arc<dyn AgentVerifier>) -> (Task, String) {
        let sender = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&sender, None, b"hello", None).unwrap();
        let handler = AgentBridgeRequestHandler::new(
            Arc::new(ReplyAdapter(shadi_mas::AgentId("claude-code".to_string()))),
            "claude-code",
            None,
            None,
            Some("127.0.0.1:4312"),
            A2ABinding::Jsonrpc,
            Arc::new(Notify::new()),
            false,
            policy,
            None,
            false,
            default_replay_cache(),
        );
        let request = sample_request(String::from_utf8(envelope).unwrap());
        let response = handler
            .send_message(&A2AServiceParams::default(), request)
            .await
            .expect("a refusal is a task state, not a transport error");
        match response {
            SendMessageResponse::Task(task) => (task, sender.did().to_string()),
            SendMessageResponse::Message(m) => panic!("expected a task, got {m:?}"),
        }
    }

    #[tokio::test]
    async fn with_no_rules_the_reply_goes_out() {
        let (task, _) = reply_through(egress::policy()).await;
        assert_eq!(task.status.state, TaskState::Completed);
        let text = extract_text(task.status.message.as_ref().expect("a reply"));
        assert_eq!(text, "the reply");
    }

    #[tokio::test]
    async fn a_reply_the_egress_policy_refuses_is_withheld() {
        let policy = egress_policy(false);
        let (task, _) = reply_through(policy.clone()).await;
        assert_eq!(task.status.state, TaskState::Rejected);
        let text = extract_text(task.status.message.as_ref().expect("a reason"));
        assert!(text.contains("withheld by egress policy"), "{text}");
        assert!(!text.contains("the reply"), "leaked: {text}");
        let seen = policy.seen.lock().unwrap().clone().expect("checked");
        assert!(text.contains(seen.evaluation_id()), "{text}");
    }

    #[tokio::test]
    async fn the_egress_policy_sees_the_reply_and_where_it_goes() {
        let policy = egress_policy(true);
        let (task, sender_did) = reply_through(policy.clone()).await;
        assert_eq!(task.status.state, TaskState::Completed);
        let seen = policy.seen.lock().unwrap().clone().expect("checked");
        assert_eq!(seen.destination_did, Some(sender_did));
        assert_eq!(seen.content.as_deref(), Some("the reply"));
    }

    /// Span fields and events, as `span field=value` and `span: message`
    /// lines, from the thread it is installed on.
    #[derive(Clone, Default)]
    struct Trace(Arc<std::sync::Mutex<Vec<String>>>);

    thread_local! {
        static CAPTURING: std::cell::RefCell<Option<Trace>> =
            const { std::cell::RefCell::new(None) };
    }

    struct Fields(Vec<(String, String)>);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            let name = field.name().to_string();
            self.0.push((name, format!("{value:?}")));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_string(), value.to_string()));
        }
    }

    /// The one subscriber every test thread shares, recording into the
    /// `Trace` the thread installed. A per-thread subscriber is not enough:
    /// a callsite another thread reaches first can cache "no subscriber" and
    /// drop the event here.
    struct Capture;

    impl Capture {
        fn push(lines: impl IntoIterator<Item = String>) {
            CAPTURING.with(|current| {
                if let Some(trace) = current.borrow().as_ref() {
                    trace.0.lock().unwrap().extend(lines);
                }
            });
        }
    }

    impl<S> tracing_subscriber::Layer<S> for Capture
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span = attrs.metadata().name();
            let mut fields = Fields(Vec::new());
            attrs.record(&mut fields);
            Capture::push(fields.0.into_iter().map(|(k, v)| format!("{span} {k}={v}")));
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span = ctx.span(id).map_or("-", |span| span.name());
            let mut fields = Fields(Vec::new());
            values.record(&mut fields);
            Capture::push(fields.0.into_iter().map(|(k, v)| format!("{span} {k}={v}")));
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span = ctx.event_span(event).map_or("-", |span| span.name());
            let mut fields = Fields(Vec::new());
            event.record(&mut fields);
            let message = fields.0.into_iter().find(|(k, _)| k == "message");
            let message = message.map(|(_, v)| v).unwrap_or_default();
            Capture::push([format!("{span}: {message}")]);
        }
    }

    /// Install [`Capture`] for the whole test binary, once, and drop any
    /// interest cached before it was there.
    fn install_capture() {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            use tracing_subscriber::layer::SubscriberExt;
            let subscriber = tracing_subscriber::registry().with(Capture);
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
        tracing::callsite::rebuild_interest_cache();
    }

    /// Stops the thread recording when a test ends.
    struct Recording;

    impl Drop for Recording {
        fn drop(&mut self) {
            CAPTURING.with(|current| current.borrow_mut().take());
        }
    }

    impl Trace {
        fn install(&self) -> Recording {
            install_capture();
            CAPTURING.with(|current| *current.borrow_mut() = Some(self.clone()));
            Recording
        }

        fn assert_has(&self, expected: &[&str]) {
            let lines = self.0.lock().unwrap();
            for line in expected {
                assert!(
                    lines.iter().any(|l| l == line),
                    "{line:?} not in {lines:#?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_reply_leaves_its_decisions_on_the_receive_span() {
        let trace = Trace::default();
        let _installed = trace.install();
        let (task, sender_did) = reply_through(egress::policy()).await;
        assert_eq!(task.status.state, TaskState::Completed);
        trace.assert_has(&[
            &format!("shadi.a2a.receive peer.did={sender_did}"),
            "shadi.a2a.receive: admitted A2A message with proven agent DID",
            "shadi.a2a.receive: egress policy allowed a message",
            "shadi.a2a.receive a2a.outcome=completed",
        ]);
    }

    /// Serialises the tests that switch content capture, a process-wide
    /// environment variable.
    static CAPTURE_SWITCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn traced_reply(capture: bool, policy: Arc<dyn AgentVerifier>) -> Trace {
        let _switch = CAPTURE_SWITCH.lock().await;
        let variable = shadi_a2a::message_content::CAPTURE_CONTENT_ENV;
        if capture {
            std::env::set_var(variable, "true");
        } else {
            std::env::remove_var(variable);
        }
        let trace = Trace::default();
        let _installed = trace.install();
        let _ = reply_through(policy).await;
        std::env::remove_var(variable);
        trace
    }

    fn content_lines(trace: &Trace) -> Vec<String> {
        let lines = trace.0.lock().unwrap();
        let content = |line: &&String| line.contains(" gen_ai.");
        lines.iter().filter(content).cloned().collect()
    }

    fn has(lines: &[String], field: &str, text: &str) -> bool {
        lines.iter().any(|l| l.contains(field) && l.contains(text))
    }

    #[tokio::test]
    async fn content_reaches_the_receive_span_only_when_captured() {
        let captured = traced_reply(true, egress::policy()).await;
        let lines = content_lines(&captured);
        assert!(has(&lines, "input.messages=", "hello"), "{lines:#?}");
        assert!(has(&lines, "output.messages=", "the reply"), "{lines:#?}");

        let quiet = traced_reply(false, egress::policy()).await;
        assert!(content_lines(&quiet).is_empty());
    }

    /// A reply the egress policy withholds never reaches a trace.
    #[tokio::test]
    async fn a_withheld_reply_is_not_captured() {
        let trace = traced_reply(true, egress_policy(false)).await;
        let lines = content_lines(&trace);
        assert!(has(&lines, "input.messages=", ""), "{lines:#?}");
        assert!(!has(&lines, "output.messages=", ""), "{lines:#?}");
    }

    #[tokio::test]
    async fn a_withheld_reply_shows_on_the_receive_span() {
        let trace = Trace::default();
        let _installed = trace.install();
        let _ = reply_through(egress_policy(false)).await;
        trace.assert_has(&[
            "shadi.a2a.receive: egress policy refused a message",
            "shadi.a2a.receive a2a.outcome=withheld",
        ]);
    }

    #[tokio::test]
    async fn refused_and_parked_tasks_record_why_on_the_receive_span() {
        let trace = Trace::default();
        let _installed = trace.install();
        let handler = silent_handler_with_did(Some("did:key:zMine"));
        let params = A2AServiceParams::default();

        let unsigned = sample_request("plain task");
        let _ = handler.send_message(&params, unsigned).await;
        trace.assert_has(&[
            "shadi.a2a.receive: parked a task until the sender proves its DID",
            "shadi.a2a.receive a2a.outcome=auth_required",
        ]);

        let honest = shadi_identity::AgentIdentity::generate().unwrap();
        let impostor = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&honest, None, b"task", None).unwrap();
        let envelope = String::from_utf8(envelope).unwrap();
        let signature = envelope.lines().nth(2).unwrap();
        let forged = format!("SHADI-DID-PROOF/1\n{}\n{signature}\ntask", impostor.did());
        let _ = handler.send_message(&params, sample_request(forged)).await;
        trace.assert_has(&["shadi.a2a.receive: refused a task that failed admission"]);

        let sender = shadi_identity::AgentIdentity::generate().unwrap();
        let misaddressed =
            shadi_identity::seal_and_sign(&sender, Some("did:key:zSomeoneElse"), b"task", None)
                .unwrap();
        let _ = handler
            .send_message(
                &params,
                sample_request(String::from_utf8(misaddressed).unwrap()),
            )
            .await;
        trace.assert_has(&[
            "shadi.a2a.receive: refused a sealed message that failed its freshness, audience, or replay check",
            "shadi.a2a.receive a2a.outcome=rejected",
        ]);
    }

    /// A refusal quotes the id the receive span records, generated locally:
    /// the peer chose the message id and can steer the task and context ids.
    #[tokio::test]
    async fn each_refusal_quotes_its_own_local_evaluation_id() {
        let trace = Trace::default();
        let _installed = trace.install();
        let handler = silent_handler_with_did(Some("did:key:zMine"));
        let params = A2AServiceParams::default();

        let honest = shadi_identity::AgentIdentity::generate().unwrap();
        let impostor = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&honest, None, b"task", None).unwrap();
        let envelope = String::from_utf8(envelope).unwrap();
        let signature = envelope.lines().nth(2).unwrap();
        let forged = format!("SHADI-DID-PROOF/1\n{}\n{signature}\ntask", impostor.did());
        let sender = shadi_identity::AgentIdentity::generate().unwrap();
        let misaddressed_envelope =
            shadi_identity::seal_and_sign(&sender, Some("did:key:zSomeoneElse"), b"task", None)
                .unwrap();
        let misaddressed = sample_request(String::from_utf8(misaddressed_envelope).unwrap());

        let mut seen = Vec::new();
        for mut request in [
            sample_request("plain task"),
            sample_request(forged),
            misaddressed,
        ] {
            request.message.message_id = "peer-chosen-id".to_string();
            let response = handler.send_message(&params, request).await.unwrap();
            let SendMessageResponse::Task(task) = response else {
                panic!("expected a task, got {response:?}");
            };
            let reason = extract_text(task.status.message.as_ref().expect("a reason"));
            let id = trace
                .0
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find_map(|l| l.strip_prefix("shadi.a2a.receive evaluation_id="))
                .expect("the receive span records an evaluation id")
                .to_string();
            assert!(reason.ends_with(&format!(" ({id})")), "{reason}");
            for peer_chosen in ["peer-chosen-id", task.id.as_str(), task.context_id.as_str()] {
                assert_ne!(id, peer_chosen);
            }
            seen.push(id);
        }
        let distinct: std::collections::BTreeSet<_> = seen.iter().collect();
        assert_eq!(distinct.len(), 3, "{seen:?}");
    }

    #[tokio::test]
    async fn the_receive_span_joins_the_senders_trace() {
        use opentelemetry::trace::{TraceContextExt, TracerProvider as _};
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        use tracing_subscriber::layer::SubscriberExt;

        // The receive span's callsite is shared with tests that run untraced.
        install_capture();
        let exporter = opentelemetry_sdk::trace::InMemorySpanExporterBuilder::new().build();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
        let _traced = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        // What a sender's channel adds: its span's traceparent.
        let sender = tracing::info_span!("sender").context();
        let sender = sender.span().span_context().clone();
        let traceparent = format!("00-{}-{}-01", sender.trace_id(), sender.span_id());
        let mut request = sample_request("plain task");
        request.message.metadata = Some(std::collections::HashMap::from([(
            "traceparent".to_string(),
            serde_json::Value::String(traceparent),
        )]));
        let _ = silent_handler()
            .send_message(&A2AServiceParams::default(), request)
            .await;

        let spans = exporter.get_finished_spans().expect("finished spans");
        let receive = spans
            .iter()
            .find(|span| span.name == "shadi.a2a.receive")
            .expect("the receive span was exported");
        assert_eq!(receive.span_context.trace_id(), sender.trace_id());
        assert_eq!(receive.parent_span_id, sender.span_id());
    }

    /// The harness runs as a child of the receive span, not of whatever
    /// trace the listener's own environment names.
    #[tokio::test]
    async fn the_harness_runs_in_the_receive_spans_trace() {
        use opentelemetry::trace::{TraceContextExt, TracerProvider as _};
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        use tracing_subscriber::layer::SubscriberExt;

        install_capture();
        let exporter = opentelemetry_sdk::trace::InMemorySpanExporterBuilder::new().build();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
        let _traced = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        let sender = tracing::info_span!("sender").context();
        let sender = sender.span().span_context().clone();
        let adapter = Arc::new(ConversationAdapter::new());
        let alice = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&alice, None, b"task", None).unwrap();
        let mut request = sample_request(String::from_utf8(envelope).unwrap());
        request.message.metadata = Some(std::collections::HashMap::from([(
            "traceparent".to_string(),
            serde_json::Value::String(format!(
                "00-{}-{}-01",
                sender.trace_id(),
                sender.span_id()
            )),
        )]));
        adapter
            .handler()
            .send_message(&A2AServiceParams::default(), request)
            .await
            .unwrap();

        let spans = exporter.get_finished_spans().expect("finished spans");
        let receive = spans
            .iter()
            .find(|span| span.name == "shadi.a2a.receive")
            .expect("the receive span was exported");
        let envs = adapter.trace_envs.lock().unwrap().clone();
        let [env] = envs.as_slice() else {
            panic!("the harness ran once: {envs:?}");
        };
        let traceparent = env
            .iter()
            .find_map(|(name, value)| (name == "TRACEPARENT").then_some(value))
            .expect("the harness gets a TRACEPARENT");
        assert_eq!(
            traceparent,
            &format!(
                "00-{}-{}-01",
                receive.span_context.trace_id(),
                receive.span_context.span_id()
            )
        );
    }

    #[tokio::test]
    async fn the_http_card_lists_the_slim_endpoint_served_next_to_it() {
        use tower::ServiceExt;

        let router = with_agent_card(
            axum::Router::new(),
            "claude-code",
            None,
            Some("127.0.0.1:47357"),
            "127.0.0.1:4310",
            A2ABinding::HttpJson,
        );
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .uri(a2a_server::WELL_KNOWN_AGENT_CARD_PATH)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router responds");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("card body");
        let card = String::from_utf8_lossy(&body);
        assert!(
            card.contains("slim://127.0.0.1:47357/agntcy/shadi/claude-code-a2a"),
            "{card}"
        );
        assert!(card.contains("http://127.0.0.1:4310"), "{card}");
    }

    #[tokio::test]
    async fn well_known_agent_card_matches_the_rpc_card() {
        use tower::ServiceExt;

        let listen = "127.0.0.1:4310";
        let binding = A2ABinding::Jsonrpc;
        let card = build_agent_card("claude-code", None, None, Some(listen), binding);

        // Through with_agent_card, which is what the listener calls, so this
        // fails if the mount is dropped rather than only if the library breaks.
        let router = with_agent_card(
            axum::Router::new(),
            "claude-code",
            None,
            None,
            listen,
            binding,
        );

        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .uri(a2a_server::WELL_KNOWN_AGENT_CARD_PATH)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router responds");
        assert_eq!(
            response.status(),
            axum::http::StatusCode::OK,
            "well-known agent card must be served, not 404"
        );

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("card body");
        let served: serde_json::Value = serde_json::from_slice(&body).expect("card is JSON");
        let expected = serde_json::to_value(&card).expect("card serialises");
        assert_eq!(
            served, expected,
            "the served card must be the one get_extended_agent_card answers"
        );
    }

    #[test]
    fn admit_forged_did_is_rejected() {
        let honest = shadi_identity::AgentIdentity::generate().unwrap();
        let impostor = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&honest, None, b"task", None).unwrap();
        // Claim the impostor's DID while keeping the honest signature.
        let sig_line = {
            let text = String::from_utf8(envelope.clone()).unwrap();
            text.lines().nth(2).unwrap().to_string()
        };
        let forged = format!("SHADI-DID-PROOF/1\n{}\n{}\ntask", impostor.did(), sig_line);
        let replay = default_replay_cache();
        match admit_message(
            &sample_request(forged).message,
            None,
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Forged { reason } => {
                assert!(reason.contains("forged DID"), "{reason}");
            }
            MessageAdmission::AuthRequired { reason, .. } => {
                panic!("forged DID must be rejected, not parked: {reason}");
            }
            MessageAdmission::Proven { did, .. } => {
                panic!("forged DID must not prove as {did}");
            }
            MessageAdmission::Refused { reason } => {
                panic!("forged DID must be Forged, not Refused: {reason}");
            }
        }
    }

    #[test]
    fn admit_honest_proof_unwraps_payload() {
        let id = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&id, None, b"real prompt", None).unwrap();
        let text = String::from_utf8(envelope).unwrap();
        let replay = default_replay_cache();
        match admit_message(
            &sample_request(text).message,
            None,
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven { did, payload, .. } => {
                assert_eq!(did, id.did());
                assert_eq!(payload, "real prompt");
            }
            _ => panic!("honest proof must be admitted"),
        }
    }

    const LISTENER_DID: &str = "did:key:listener";

    /// A gate over a one-issuer policy, beside the JWKS it pins.
    fn gate_fixture() -> (tempfile::TempDir, CredentialGate) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("jwks.json"),
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","alg":"EdDSA","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaHB6PRs"}]}"#,
        )
        .unwrap();
        let policy = dir.path().join("policy.json");
        fs::write(
            &policy,
            r#"{"issuers":[{"iss":"https://issuer.example","jwks":"jwks.json","vct":"urn:test:vct","require_claims":{"groups":"admins"}}]}"#,
        )
        .unwrap();
        let gate = CredentialGate::load(&policy, LISTENER_DID).unwrap();
        (dir, gate)
    }

    fn signed(payload: &[u8]) -> (String, String) {
        let id = shadi_identity::AgentIdentity::generate().unwrap();
        let envelope = shadi_identity::seal_and_sign(&id, None, payload, None).unwrap();
        (id.did().to_string(), String::from_utf8(envelope).unwrap())
    }

    #[test]
    fn without_a_gate_the_vp_layer_is_stripped_not_prompted() {
        let layered = shadi_identity::wrap_vp("tok~en", b"real prompt").unwrap();
        let (did, text) = signed(&layered);
        let replay = default_replay_cache();
        match admit_message(
            &sample_request(text).message,
            None,
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven {
                did: proven,
                payload,
                ..
            } => {
                assert_eq!(proven, did);
                assert_eq!(payload, "real prompt");
                assert!(!payload.contains("SHADI-VP/1"), "{payload}");
            }
            _ => panic!("a policy-off listener must admit and strip"),
        }
    }

    #[test]
    fn without_a_gate_a_plain_payload_is_unchanged() {
        let (_, text) = signed(b"real prompt");
        let replay = default_replay_cache();
        match admit_message(
            &sample_request(text).message,
            None,
            &replay,
            None,
            "t",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven { payload, .. } => assert_eq!(payload, "real prompt"),
            _ => panic!("honest proof must be admitted"),
        }
    }

    #[test]
    fn a_gate_with_no_presentation_issues_a_challenge() {
        let (_dir, gate) = gate_fixture();
        let (_, text) = signed(b"real prompt");
        let replay = default_replay_cache();
        match admit_message(
            &sample_request(text).message,
            None,
            &replay,
            Some(&gate),
            "task-7",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::AuthRequired {
                reason,
                challenge: Some(json),
                retry_after_secs: None,
                ..
            } => {
                assert!(reason.contains("credential required"), "{reason}");
                let challenge: shadi_credential::Challenge = serde_json::from_str(&json).unwrap();
                assert_eq!(challenge.aud, LISTENER_DID);
                assert_eq!(challenge.task_id, "task-7");
            }
            _ => panic!("a gated listener must challenge an unpresented message"),
        }
    }

    /// A gate over a real issuer key, and the second-pass message a sender builds
    /// by answering the gate's own challenge.
    fn answered_challenge() -> (tempfile::TempDir, CredentialGate, String, String) {
        answered_challenge_with(|token| token)
    }

    /// As `answered_challenge`, with `edit` applied to the token before it is sent.
    fn answered_challenge_with(
        edit: impl FnOnce(String) -> String,
    ) -> (tempfile::TempDir, CredentialGate, String, String) {
        use shadi_credential::testkit;

        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        // The kit's own `exp` is in the past; the listener reads the real clock.
        let now = i64::try_from(now_unix()).unwrap();
        let discs = [testkit::disclosure("groups", "platform-admins")];
        let mut claims = testkit::base_claims(&agent, &discs);
        claims["exp"] = (now + 3_600).into();
        let cred = testkit::credential(
            &testkit::issuer_key(),
            &testkit::base_header(),
            &claims,
            &discs,
        );

        let dir = tempfile::tempdir().unwrap();
        let x = testkit::b64(testkit::issuer_key().verifying_key().to_bytes());
        fs::write(
            dir.path().join("jwks.json"),
            serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","alg":"EdDSA","x":x}]})
                .to_string(),
        )
        .unwrap();
        let policy = dir.path().join("policy.json");
        fs::write(
            &policy,
            serde_json::json!({"issuers":[{
                "iss": testkit::ISS,
                "jwks": "jwks.json",
                "vct": claims["vct"],
                "require_claims": {"groups": "platform-admins"},
            }]})
            .to_string(),
        )
        .unwrap();
        let gate = CredentialGate::load(&policy, LISTENER_DID).unwrap();

        let vault =
            shadi_credential::SqlCipherVault::open(&dir.path().join("vault.db"), "k").unwrap();
        shadi_credential::import(&vault, &cred, now).unwrap();

        let task = shadi_identity::seal_and_sign(&agent, None, b"real prompt", None).unwrap();
        let msg = sample_request(String::from_utf8(task).unwrap()).message;
        let MessageAdmission::AuthRequired {
            challenge: Some(json),
            ..
        } = admit_message(
            &msg,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        )
        else {
            panic!("an unpresented message must be challenged");
        };
        let challenge: shadi_credential::Challenge = serde_json::from_str(&json).unwrap();

        let policy = shadi_credential::ReleasePolicy::new(&[&["groups"]]);
        let query = shadi_credential::DcqlQuery::parse(&challenge.dcql_query).unwrap();
        let token = shadi_credential::answer_challenge(
            &vault,
            &agent,
            &policy,
            LISTENER_DID,
            &challenge.aud,
            &challenge.nonce,
            &query,
            now,
        )
        .unwrap();

        let framed = shadi_identity::wrap_vp(&edit(token), b"real prompt").unwrap();
        let envelope = shadi_identity::seal_and_sign(&agent, None, &framed, None).unwrap();
        (
            dir,
            gate,
            agent.did().to_string(),
            String::from_utf8(envelope).unwrap(),
        )
    }

    #[test]
    fn a_presentation_the_sender_builds_is_admitted_by_the_listener() {
        let (_dir, gate, did, text) = answered_challenge();
        match admit_message(
            &sample_request(text).message,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven {
                did: proven,
                payload,
                ..
            } => {
                assert_eq!(proven, did);
                assert_eq!(payload, "real prompt");
                assert!(!payload.contains("SHADI-VP/1"), "{payload}");
            }
            MessageAdmission::Forged { reason } => panic!("forged: {reason}"),
            MessageAdmission::AuthRequired { reason, .. } => panic!("auth required: {reason}"),
            MessageAdmission::Refused { reason } => panic!("refused: {reason}"),
        }
    }

    /// The challenge an `AuthRequired` carries, parsed.
    fn challenge_of(admission: MessageAdmission) -> shadi_credential::Challenge {
        match admission {
            MessageAdmission::AuthRequired {
                challenge: Some(json),
                ..
            } => serde_json::from_str(&json).unwrap(),
            _ => panic!("expected a fresh challenge"),
        }
    }

    #[test]
    fn a_replayed_presentation_is_rechallenged_because_the_nonce_is_single_use() {
        let (_dir, gate, _, text) = answered_challenge();
        let msg = sample_request(text).message;
        // The presentation's single-use nonce is what's under test here, not
        // the envelope's own replay cache — each admission gets a fresh one.
        assert!(matches!(
            admit_message(
                &msg,
                None,
                &default_replay_cache(),
                Some(&gate),
                "task-1",
                &SessionPeer::NotBound,
            ),
            MessageAdmission::Proven { .. }
        ));
        let fresh = challenge_of(admit_message(
            &msg,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        ));
        assert_eq!(fresh.task_id, "task-1");
    }

    #[test]
    fn a_proof_from_another_peers_session_is_a_relay() {
        let peer = |did: &str| SessionPeer::Peer(did.to_string());
        assert!(relayed_reason(&SessionPeer::NotBound, "did:key:zA").is_none());
        assert!(relayed_reason(&peer("did:key:zA"), "did:key:zA").is_none());
        let other = relayed_reason(&peer("did:key:zB"), "did:key:zA").unwrap();
        assert!(
            other.contains("did:key:zA") && other.contains("did:key:zB"),
            "{other}"
        );
        let unknown = relayed_reason(&SessionPeer::PeerUnknown, "did:key:zA").unwrap();
        assert!(unknown.contains("no verified peer"), "{unknown}");
    }

    #[test]
    fn the_session_peer_is_read_only_where_the_listener_is_session_bound() {
        let params = |values: &[&str]| -> A2AServiceParams {
            let values = values.iter().map(|v| v.to_string()).collect();
            [(
                shadi_a2a::SLIM_PEER_SUBJECT_METADATA_KEY.to_string(),
                values,
            )]
            .into()
        };
        // Unbound: a spoofed key is never read.
        assert_eq!(
            SessionPeer::from_service_params(false, &params(&["did:key:zA"])),
            SessionPeer::NotBound
        );
        assert_eq!(
            SessionPeer::from_service_params(false, &A2AServiceParams::new()),
            SessionPeer::NotBound
        );
        // Bound: the first value, or unknown when absent or empty.
        assert_eq!(
            SessionPeer::from_service_params(true, &params(&["did:key:zA"])),
            SessionPeer::Peer("did:key:zA".to_string())
        );
        for missing in [params(&[]), params(&[""]), A2AServiceParams::new()] {
            assert_eq!(
                SessionPeer::from_service_params(true, &missing),
                SessionPeer::PeerUnknown
            );
        }
    }

    #[test]
    fn a_relayed_message_is_rejected_before_its_nonce_is_spent() {
        let (_dir, gate, did, text) = answered_challenge();
        let msg = sample_request(text).message;
        for relayed in [
            SessionPeer::PeerUnknown,
            SessionPeer::Peer("did:key:zMallory".to_string()),
        ] {
            match admit_message(
                &msg,
                None,
                &default_replay_cache(),
                Some(&gate),
                "task-1",
                &relayed,
            ) {
                MessageAdmission::Forged { reason } => {
                    assert!(reason.contains("SLIM session"), "{reason}")
                }
                _ => panic!("a relayed message must be rejected"),
            }
        }
        // The nonce survived both relays, so the real peer can still use it.
        match admit_message(
            &msg,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::Peer(did.clone()),
        ) {
            MessageAdmission::Proven {
                did: proven,
                payload,
                ..
            } => {
                assert_eq!(proven, did);
                assert_eq!(payload, "real prompt");
            }
            MessageAdmission::Forged { reason } => panic!("forged: {reason}"),
            MessageAdmission::AuthRequired { reason, .. } => panic!("auth required: {reason}"),
            MessageAdmission::Refused { reason } => panic!("refused: {reason}"),
        }
        // And only once: the real peer's own replay is rechallenged.
        let replay = admit_message(
            &msg,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::Peer(did),
        );
        assert_eq!(challenge_of(replay).task_id, "task-1");
    }

    #[test]
    fn an_unbound_listener_admits_as_before_whatever_the_transport_says() {
        let (_dir, gate, did, text) = answered_challenge();
        let msg = sample_request(text).message;
        match admit_message(
            &msg,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Proven {
                did: proven,
                payload,
                ..
            } => {
                assert_eq!(proven, did);
                assert_eq!(payload, "real prompt");
            }
            _ => panic!("an unbound listener must run no relay check"),
        }
    }

    #[test]
    fn a_session_bound_listener_still_asks_an_unsigned_message_for_a_proof() {
        // The relay check needs a proven DID, so it never masks the earlier gate.
        let unsigned = sample_request("plain task").message;
        for peer in [
            SessionPeer::PeerUnknown,
            SessionPeer::Peer("did:key:zA".to_string()),
        ] {
            match admit_message(
                &unsigned,
                None,
                &default_replay_cache(),
                None,
                "t",
                &peer,
            ) {
                MessageAdmission::AuthRequired { reason, .. } => {
                    assert!(reason.contains("DID proof required"), "{reason}")
                }
                _ => panic!("an unsigned message must still be parked"),
            }
        }
    }

    #[test]
    fn an_unknown_nonce_is_rechallenged_not_forged() {
        let (_dir, _, _, text) = answered_challenge();
        let (_other_dir, other_gate) = gate_fixture();
        let fresh = challenge_of(admit_message(
            &sample_request(text).message,
            None,
            &default_replay_cache(),
            Some(&other_gate),
            "task-1",
            &SessionPeer::NotBound,
        ));
        assert_eq!(fresh.aud, LISTENER_DID);
        assert!(!fresh.nonce.is_empty());
    }

    /// Fills `gate`'s nonce store at `now`, one challenge each for other peers.
    fn fill_nonces(gate: &CredentialGate, now: i64) -> Vec<shadi_credential::Challenge> {
        (0..shadi_credential::nonce::MAX_NONCES)
            .map(|i| {
                let did = format!("did:key:zPeer{i}");
                gate.nonces.issue("other", &did, now).unwrap()
            })
            .collect()
    }

    #[test]
    fn a_full_nonce_store_parks_a_new_did_until_a_slot_expires() {
        let (_dir, gate) = gate_fixture();
        fill_nonces(&gate, 0);
        match challenge_for(&gate, "task-9", "did:key:zNew", 10) {
            MessageAdmission::AuthRequired {
                reason,
                challenge: None,
                retry_after_secs: Some(50),
                ..
            } => assert!(reason.contains("retry in 50s"), "{reason}"),
            MessageAdmission::Forged { reason } => {
                panic!("a busy listener must not reject: {reason}")
            }
            _ => panic!("expected a retry-after park"),
        }
        let expired = shadi_credential::nonce::NONCE_TTL_SECS + 1;
        let fresh = challenge_of(challenge_for(&gate, "task-9", "did:key:zNew", expired));
        assert_eq!(fresh.task_id, "task-9");
    }

    #[test]
    fn a_full_nonce_store_parks_an_unpresented_message_with_a_retry_after() {
        let (_dir, gate) = gate_fixture();
        fill_nonces(&gate, i64::try_from(now_unix()).unwrap());
        let (_, text) = signed(b"real prompt");
        match admit_message(
            &sample_request(text).message,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::AuthRequired {
                reason,
                challenge: None,
                retry_after_secs: Some(secs),
                ..
            } => {
                assert!((1..=60).contains(&secs), "{secs}");
                assert!(reason.contains("listener busy"), "{reason}");
            }
            MessageAdmission::Forged { reason } => {
                panic!("a busy listener must not reject: {reason}")
            }
            _ => panic!("expected a retry-after park"),
        }
    }

    /// `admit_message` for `text` against `replay`, with `humans` as the allow-list.
    fn admit_text(
        text: &str,
        replay: &shadi_identity::ReplayCache,
        gate: Option<&CredentialGate>,
        peer: &SessionPeer,
        humans: &[String],
    ) -> MessageAdmission {
        admit_message_for(
            &sample_request(text).message,
            None,
            replay,
            gate,
            "task-1",
            peer,
            humans,
        )
    }

    /// A sealed envelope `agent` signed carrying a binding from `human`.
    fn sealed_bound_envelope(
        human: &shadi_identity::AgentIdentity,
        agent: &shadi_identity::AgentIdentity,
        payload: &[u8],
    ) -> String {
        let mut inner =
            shadi_identity::issue_binding(human, &agent.did(), "agent", now_unix() + 300)
                .expect("issue binding");
        inner.push(b'\n');
        inner.extend_from_slice(payload);
        let envelope = shadi_identity::seal_and_sign(agent, None, &inner, None).unwrap();
        String::from_utf8(envelope).unwrap()
    }

    #[test]
    fn a_flood_of_untrusted_senders_does_not_fill_the_replay_cache() {
        let replay = shadi_identity::ReplayCache::new(4, 4);
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let humans = [human.did()];
        // Far more fresh did:key senders than the cache can hold, none bound to
        // a listed human: each is asked for a binding and spends nothing.
        for _ in 0..16 {
            let (_, text) = signed(b"flood");
            match admit_text(&text, &replay, None, &SessionPeer::NotBound, &humans) {
                MessageAdmission::AuthRequired { reason, .. } => {
                    assert!(reason.contains("binding required"), "{reason}")
                }
                _ => panic!("an unbound sender must be asked for a binding"),
            }
        }
        // Nor does a sender bound to a human the listener does not admit.
        let stranger = shadi_identity::AgentIdentity::generate().unwrap();
        let agent = shadi_identity::AgentIdentity::generate().unwrap();
        let text = sealed_bound_envelope(&stranger, &agent, b"flood");
        assert!(matches!(
            admit_text(&text, &replay, None, &SessionPeer::NotBound, &humans),
            MessageAdmission::Forged { .. }
        ));

        let trusted = shadi_identity::AgentIdentity::generate().unwrap();
        let text = sealed_bound_envelope(&human, &trusted, b"real prompt");
        match admit_text(&text, &replay, None, &SessionPeer::NotBound, &humans) {
            MessageAdmission::Proven {
                did,
                human_did,
                payload,
            } => {
                assert_eq!(did, trusted.did());
                assert_eq!(human_did.as_deref(), Some(human.did().as_str()));
                assert_eq!(payload, "real prompt");
            }
            _ => panic!("a trusted sender must still be admitted after the flood"),
        }
    }

    #[test]
    fn a_challenged_message_spends_no_replay_slot() {
        let (_dir, gate, _, answered) = answered_challenge();
        // One sender, one entry: a single spent slot would lock the cache.
        let replay = shadi_identity::ReplayCache::new(1, 1);
        let (_, unpresented) = signed(b"real prompt");
        for _ in 0..3 {
            // The very same envelope is challenged every time, never a replay.
            assert_eq!(
                challenge_of(admit_text(
                    &unpresented,
                    &replay,
                    Some(&gate),
                    &SessionPeer::NotBound,
                    &[],
                ))
                .task_id,
                "task-1"
            );
        }
        // A different sender's answered message still has a slot to take.
        assert!(matches!(
            admit_text(&answered, &replay, Some(&gate), &SessionPeer::NotBound, &[]),
            MessageAdmission::Proven { .. }
        ));
    }

    #[test]
    fn an_admitted_envelope_replayed_is_refused() {
        let replay = default_replay_cache();
        let (_, text) = signed(b"real prompt");
        assert!(matches!(
            admit_text(&text, &replay, None, &SessionPeer::NotBound, &[]),
            MessageAdmission::Proven { .. }
        ));
        match admit_text(&text, &replay, None, &SessionPeer::NotBound, &[]) {
            MessageAdmission::Refused { reason } => assert!(reason.contains("replay"), "{reason}"),
            _ => panic!("the same envelope must not be admitted twice"),
        }
    }

    #[test]
    fn a_relayed_message_spends_no_replay_slot() {
        let replay = shadi_identity::ReplayCache::new(1, 1);
        let (did, text) = signed(b"real prompt");
        for relayed in [
            SessionPeer::PeerUnknown,
            SessionPeer::Peer("did:key:zMallory".to_string()),
        ] {
            assert!(matches!(
                admit_text(&text, &replay, None, &relayed, &[]),
                MessageAdmission::Forged { .. }
            ));
        }
        // The relays left the signer's jti unspent, so the real peer is admitted.
        assert!(matches!(
            admit_text(&text, &replay, None, &SessionPeer::Peer(did), &[]),
            MessageAdmission::Proven { .. }
        ));
    }

    #[test]
    fn a_full_replay_cache_refuses_with_a_distinct_reason() {
        let id = shadi_identity::AgentIdentity::generate().unwrap();
        let seal = || {
            let envelope = shadi_identity::seal_and_sign(&id, None, b"prompt", None).unwrap();
            String::from_utf8(envelope).unwrap()
        };
        let refused = |replay: &shadi_identity::ReplayCache, text: &str| match admit_text(
            text,
            replay,
            None,
            &SessionPeer::NotBound,
            &[],
        ) {
            MessageAdmission::Refused { reason } => reason,
            _ => panic!("a full cache must refuse"),
        };

        // One entry per sender: the sender's second envelope has no room.
        let replay = shadi_identity::ReplayCache::new(4, 1);
        assert!(matches!(
            admit_text(&seal(), &replay, None, &SessionPeer::NotBound, &[]),
            MessageAdmission::Proven { .. }
        ));
        let reason = refused(&replay, &seal());
        assert!(
            reason.contains("replay cache is full for this sender"),
            "{reason}"
        );
        assert!(!reason.contains("already delivered"), "{reason}");

        // One sender at all: a second sender has no room either.
        let replay = shadi_identity::ReplayCache::new(1, 4);
        assert!(matches!(
            admit_text(&seal(), &replay, None, &SessionPeer::NotBound, &[]),
            MessageAdmission::Proven { .. }
        ));
        let (_, other) = signed(b"prompt");
        let reason = refused(&replay, &other);
        assert!(
            reason.contains("replay cache is at its sender limit"),
            "{reason}"
        );
    }

    fn gated_handler(gate: Arc<CredentialGate>) -> AgentBridgeRequestHandler {
        AgentBridgeRequestHandler::new(
            Arc::new(SilentAdapter(shadi_mas::AgentId("claude-code".to_string()))),
            "claude-code",
            Some(LISTENER_DID),
            None,
            Some("127.0.0.1:4311"),
            A2ABinding::Jsonrpc,
            Arc::new(Notify::new()),
            false,
            egress::policy(),
            Some(gate),
            false,
            default_replay_cache(),
        )
    }

    async fn sent_task(handler: &AgentBridgeRequestHandler, req: SendMessageRequest) -> Task {
        match handler
            .send_message(&A2AServiceParams::default(), req)
            .await
            .expect("a refusal is a task state, not a transport error")
        {
            SendMessageResponse::Task(task) => task,
            SendMessageResponse::Message(m) => panic!("expected a task, got {m:?}"),
        }
    }

    #[tokio::test]
    async fn a_busy_listener_parks_a_resumable_task_with_a_retry_after() {
        let (_dir, gate) = gate_fixture();
        let gate = Arc::new(gate);
        let now = i64::try_from(now_unix()).unwrap();
        let held = fill_nonces(&gate, now);
        let handler = gated_handler(Arc::clone(&gate));
        let (_, text) = signed(b"real prompt");

        let task = sent_task(&handler, sample_request(text.clone())).await;
        assert_eq!(task.status.state, TaskState::AuthRequired);
        let status = task.status.message.as_ref().expect("a status message");
        let secs = shadi_a2a::retry_after_from_message(status).expect("a retry-after hint");
        assert!((1..=60).contains(&secs), "{secs}");
        assert_eq!(shadi_a2a::challenge_from_message(status), None);
        let reason = extract_text(status);
        assert!(reason.contains("retry in"), "{reason}");

        let fetched = handler
            .get_task(
                &A2AServiceParams::default(),
                GetTaskRequest {
                    id: task.id.clone(),
                    history_length: None,
                    tenant: None,
                },
            )
            .await
            .expect("a parked task must be fetchable");
        assert_eq!(fetched.status.state, TaskState::AuthRequired);

        // Once a slot frees, the same task re-sent gets a real challenge.
        gate.nonces
            .consume(&held[0].nonce, "other", "did:key:zPeer0", now)
            .unwrap();
        let mut again = sample_request(text);
        again.message.task_id = Some(task.id.clone());
        again.message.context_id = Some(task.context_id.clone());
        let resumed = sent_task(&handler, again).await;
        assert_eq!(resumed.id, task.id);
        assert_eq!(resumed.status.state, TaskState::AuthRequired);
        let status = resumed.status.message.as_ref().expect("a status message");
        assert_eq!(shadi_a2a::retry_after_from_message(status), None);
        let json = shadi_a2a::challenge_from_message(status).expect("a challenge");
        let challenge: shadi_credential::Challenge = serde_json::from_str(json).unwrap();
        assert_eq!(challenge.task_id, task.id);
    }

    #[test]
    fn a_bad_issuer_signature_is_still_forged() {
        let (_dir, gate, _, text) = answered_challenge_with(|token| {
            let at = token.find('~').unwrap() - 10;
            let swap = if token.as_bytes()[at] == b'A' {
                "B"
            } else {
                "A"
            };
            format!("{}{swap}{}", &token[..at], &token[at + 1..])
        });
        match admit_message(
            &sample_request(text).message,
            None,
            &default_replay_cache(),
            Some(&gate),
            "task-1",
            &SessionPeer::NotBound,
        ) {
            MessageAdmission::Forged { reason } => {
                assert!(reason.contains("signature"), "{reason}")
            }
            _ => panic!("a bad signature must be forged"),
        }
    }

    #[test]
    fn a_malformed_vp_layer_is_rejected_with_or_without_a_gate() {
        let (_dir, gate) = gate_fixture();
        let (_, text) = signed(b"SHADI-VP/1\nnot-a-field\n\nprompt");
        for gate in [None, Some(&gate)] {
            match admit_message(
                &sample_request(text.clone()).message,
                None,
                &default_replay_cache(),
                gate,
                "t",
                &SessionPeer::NotBound,
            ) {
                MessageAdmission::Forged { reason } => assert!(!reason.is_empty()),
                _ => panic!("a malformed layer must be rejected"),
            }
        }
    }

    #[test]
    fn a_gate_needs_the_listener_to_have_a_did() {
        let (dir, _) = gate_fixture();
        let err = credential_gate(Some(&dir.path().join("policy.json")), "").err();
        assert!(err.is_some());
    }

    /// `SHADI_MEMBER_HUMAN_DIDS` is process-global and `credential_gate` reads
    /// it inside the call under test, so these tests hold this lock across
    /// both the mutation and the call.
    static HUMAN_DIDS_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn no_gate_and_no_human_allowlist_refuses_to_start() {
        let _guard = HUMAN_DIDS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = std::env::var_os("SHADI_MEMBER_HUMAN_DIDS");
        std::env::remove_var("SHADI_MEMBER_HUMAN_DIDS");
        let err = match credential_gate(None, LISTENER_DID) {
            Err(err) => err,
            Ok(_) => panic!("open admission must be refused"),
        };
        assert!(err.contains("SHADI_MEMBER_HUMAN_DIDS"), "{err}");
        match prev {
            Some(v) => std::env::set_var("SHADI_MEMBER_HUMAN_DIDS", v),
            None => std::env::remove_var("SHADI_MEMBER_HUMAN_DIDS"),
        }
    }

    #[test]
    fn no_gate_with_a_human_allowlist_starts_with_no_credential_gate() {
        let _guard = HUMAN_DIDS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = std::env::var_os("SHADI_MEMBER_HUMAN_DIDS");
        std::env::set_var("SHADI_MEMBER_HUMAN_DIDS", "did:key:human");
        let gate = credential_gate(None, LISTENER_DID).unwrap();
        assert!(gate.is_none());
        match prev {
            Some(v) => std::env::set_var("SHADI_MEMBER_HUMAN_DIDS", v),
            None => std::env::remove_var("SHADI_MEMBER_HUMAN_DIDS"),
        }
    }

    #[tokio::test]
    async fn terminal_task_attaches_the_challenge_only_when_given() {
        async fn status_message(challenge: Option<&str>, retry_after: Option<u64>) -> Message {
            let mut stream = terminal_task(
                "t".into(),
                "c".into(),
                TaskState::AuthRequired,
                "why".into(),
                challenge,
                retry_after,
                None,
            );
            match stream.next().await {
                Some(Ok(StreamResponse::Task(task))) => task.status.message.unwrap(),
                _ => panic!("expected one task"),
            }
        }
        let with = status_message(Some("{\"nonce\":\"n\"}"), None).await;
        assert_eq!(shadi_a2a::challenge_from_message(&with), Some("{\"nonce\":\"n\"}"));
        assert_eq!(shadi_a2a::retry_after_from_message(&with), None);
        assert_eq!(extract_text(&with), "why");
        let without = status_message(None, None).await;
        assert_eq!(shadi_a2a::challenge_from_message(&without), None);
        let busy = status_message(None, Some(50)).await;
        assert_eq!(shadi_a2a::retry_after_from_message(&busy), Some(50));
        assert_eq!(shadi_a2a::challenge_from_message(&busy), None);
    }

    #[test]
    fn extract_text_joins_parts_or_reports_empty() {
        let msg = Message::new(
            Role::User,
            vec![Part::text("a".to_string()), Part::text("b".to_string())],
        );
        assert_eq!(extract_text(&msg), "a b");
        let empty = Message::new(Role::User, vec![]);
        assert_eq!(extract_text(&empty), "(no text parts)");
    }

    #[test]
    fn parse_name_accepts_qualified_and_rejects_bare() {
        assert!(parse_name("agntcy/shadi/copilot-a2a").is_ok());
        assert!(parse_name("bare").is_err());
    }

    #[test]
    fn build_agent_card_sets_slim_interface_when_endpoint_given() {
        let card = build_agent_card(
            "copilot",
            None,
            Some("127.0.0.1:47357"),
            None,
            A2ABinding::Grpc,
        );
        assert_eq!(card.name, "copilot");
        assert_eq!(card.supported_interfaces.len(), 1);
        let iface = &card.supported_interfaces[0];
        assert_eq!(iface.protocol_binding, TRANSPORT_PROTOCOL_SLIMRPC);
        assert_eq!(iface.url, "slim://127.0.0.1:47357/agntcy/shadi/copilot-a2a");
    }

    #[test]
    fn the_card_names_the_slim_node_without_its_scheme() {
        for endpoint in ["node:47357", "http://node:47357", "https://node:47357/"] {
            let card = build_agent_card("copilot", None, Some(endpoint), None, A2ABinding::Grpc);
            assert_eq!(
                card.supported_interfaces[0].url,
                "slim://node:47357/agntcy/shadi/copilot-a2a",
                "{endpoint}"
            );
        }
    }

    #[test]
    fn the_card_names_the_listener_after_its_did() {
        let card = build_agent_card(
            "copilot",
            Some("did:key:zKey"),
            Some("node:47357"),
            None,
            A2ABinding::Grpc,
        );
        assert_eq!(
            card.supported_interfaces[0].url,
            "slim://node:47357/agntcy/shadi/zKey-a2a"
        );
    }

    /// The point of `--slim-advertise`: what the card tells a reader to dial
    /// is the advertised node, and the loopback address this agent attaches
    /// to appears nowhere in it.
    #[test]
    fn an_advertised_node_replaces_the_dialled_one_in_the_card() {
        let listeners = ListenerOptions {
            slim_endpoint: Some("127.0.0.1:47660"),
            slim_advertise: Some("slim.example.org:443"),
            a2a_listen: None,
            a2a_binding: A2ABinding::Grpc,
            admission_policy: None,
            verbose: false,
        };
        let card = build_agent_card(
            "copilot",
            Some("did:key:zKey"),
            listeners.advertised_slim(),
            None,
            A2ABinding::Grpc,
        );
        assert_eq!(
            card.supported_interfaces[0].url,
            "slim://slim.example.org:443/agntcy/shadi/zKey-a2a"
        );
        let card = serde_json::to_string(&card).expect("card serializes");
        assert!(!card.contains("127.0.0.1"), "{card}");
    }

    /// The node is the only half that moves: the name stays the agent's DID,
    /// which reads the same from anywhere.
    #[test]
    fn advertising_another_node_keeps_the_did_derived_name() {
        for (endpoint, advertise) in [
            (Some("127.0.0.1:47660"), None),
            (Some("127.0.0.1:47660"), Some("slim.example.org:443")),
            (Some("127.0.0.1:47660"), Some("https://node-b:47357/")),
        ] {
            let listeners = ListenerOptions {
                slim_endpoint: endpoint,
                slim_advertise: advertise,
                a2a_listen: None,
                a2a_binding: A2ABinding::Grpc,
                admission_policy: None,
                verbose: false,
            };
            let card = build_agent_card(
                "copilot",
                Some("did:key:zKey"),
                listeners.advertised_slim(),
                None,
                A2ABinding::Grpc,
            );
            assert!(
                card.supported_interfaces[0].url.ends_with("/agntcy/shadi/zKey-a2a"),
                "{advertise:?}: {}",
                card.supported_interfaces[0].url
            );
        }
    }

    /// Without the flag the two questions still share one answer, so nothing
    /// an existing run publishes changes.
    #[test]
    fn without_the_flag_the_dialled_node_is_the_advertised_one() {
        let listeners = ListenerOptions {
            slim_endpoint: Some("127.0.0.1:47660"),
            slim_advertise: None,
            a2a_listen: None,
            a2a_binding: A2ABinding::Grpc,
            admission_policy: None,
            verbose: false,
        };
        assert_eq!(listeners.advertised_slim(), Some("127.0.0.1:47660"));
        // And an advertised node never conjures a listener that isn't there,
        // which `slim_advertisable` refuses at the command line anyway.
        let none = ListenerOptions {
            slim_endpoint: None,
            slim_advertise: Some("slim.example.org:443"),
            ..listeners
        };
        assert_eq!(none.advertised_slim(), None);
    }

    #[test]
    fn names_local_host_covers_loopback_link_local_and_localhost_in_every_form() {
        for local in [
            "127.0.0.1:47660",
            "127.0.0.1",
            "localhost:8888",
            "localhost",
            "LOCALHOST",
            "[::1]:47357",
            "[::1]",
            "::1",
            "169.254.1.2:9000",
            "[fe80::1]:9000",
            "http://127.0.0.1:47660",
            "https://localhost:8888/",
        ] {
            assert!(names_local_host(local), "{local} should be local");
        }
        for networked in [
            "slim.example.org:443",
            "https://slim.example.org:443",
            "prod.gateway.ads.outshift.io:443",
            "10.0.0.5:47660",
            "203.0.113.7:8080",
            "0.0.0.0:8080",
            "[::]:8080",
        ] {
            assert!(!names_local_host(networked), "{networked} should not be local");
        }
    }

    /// The scenario #616 reported: a loopback SLIM node reused as-is in a
    /// record published to a real Directory.
    #[test]
    fn warns_when_the_slim_node_is_loopback_but_the_directory_is_not() {
        let mut messages = Vec::new();
        warn_on_unreachable_locators_into(
            &[("SLIM node", "127.0.0.1:47660")],
            &[("the Directory it's published to", "prod.gateway.ads.outshift.io:443")],
            &mut messages,
        );
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("127.0.0.1:47660"), "{messages:?}");
        assert!(messages[0].contains("prod.gateway.ads.outshift.io:443"), "{messages:?}");
    }

    /// The `dir-group-discovery.md` demo: a loopback SLIM node published to a
    /// loopback Directory. Both are local, so nothing is wrong and nothing
    /// should warn — the false positive a flag-gated rule would produce.
    #[test]
    fn stays_silent_when_the_directory_is_loopback_too() {
        let mut messages = Vec::new();
        warn_on_unreachable_locators_into(
            &[("SLIM node", "127.0.0.1:47660")],
            &[("the Directory it's published to", "localhost:8888")],
            &mut messages,
        );
        assert!(messages.is_empty(), "{messages:?}");
    }

    /// #616's highest-rated case: no `--dir` flag at all, a card merely
    /// served and probed over a non-loopback A2A listener.
    #[test]
    fn warns_when_a_card_probed_over_a_networked_a2a_listener_carries_a_loopback_slim_node() {
        let mut messages = Vec::new();
        warn_on_unreachable_locators_into(
            &[("SLIM node", "127.0.0.1:47660")],
            &[("the A2A listener", "0.0.0.0:8080")],
            &mut messages,
        );
        assert_eq!(messages.len(), 1, "{messages:?}");
    }

    /// A routable node is never the problem: only a local front door with a
    /// local-only published address is checked for, not the reverse.
    #[test]
    fn a_networked_slim_node_is_never_flagged_by_a_loopback_front_door() {
        let mut messages = Vec::new();
        warn_on_unreachable_locators_into(
            &[("SLIM node", "slim.example.org:443")],
            &[("the A2A listener", "127.0.0.1:0")],
            &mut messages,
        );
        assert!(messages.is_empty(), "{messages:?}");
    }

    #[test]
    fn build_agent_card_has_no_interfaces_without_endpoint() {
        let card = build_agent_card("copilot", None, None, None, A2ABinding::Grpc);
        assert!(card.supported_interfaces.is_empty());
    }

    #[test]
    fn build_agent_card_has_no_hardcoded_skills() {
        let card = build_agent_card("codex", None, None, None, A2ABinding::Grpc);
        assert!(card.skills.is_empty());
        let extensions = card.capabilities.extensions.unwrap_or_default();
        assert!(extensions.is_empty(), "no skill given, no discovery extension");
    }

    #[test]
    fn build_agent_card_sets_grpc_interface_when_listen_given() {
        let card = build_agent_card(
            "copilot",
            None,
            None,
            Some("127.0.0.1:50051"),
            A2ABinding::Grpc,
        );
        assert_eq!(card.supported_interfaces.len(), 1);
        let iface = &card.supported_interfaces[0];
        assert_eq!(iface.protocol_binding, TRANSPORT_PROTOCOL_GRPC);
        // a2a-lf strips `http://` on GRPC interfaces (A2A card convention).
        assert_eq!(iface.url, "127.0.0.1:50051");
    }

    #[test]
    fn build_agent_card_sets_jsonrpc_interface_when_binding_given() {
        let card = build_agent_card(
            "copilot",
            None,
            None,
            Some("127.0.0.1:8080"),
            A2ABinding::Jsonrpc,
        );
        let iface = &card.supported_interfaces[0];
        assert_eq!(iface.protocol_binding, TRANSPORT_PROTOCOL_JSONRPC);
        assert!(iface.url.contains("127.0.0.1:8080"), "{}", iface.url);
    }

    #[test]
    fn build_agent_card_advertises_https_for_a_non_loopback_listener() {
        let card = build_agent_card(
            "copilot",
            None,
            None,
            Some("0.0.0.0:8443"),
            A2ABinding::HttpJson,
        );
        assert_eq!(card.supported_interfaces[0].url, "https://0.0.0.0:8443");
    }

    #[test]
    fn build_agent_card_uses_the_advertise_url_override() {
        let config = super::super::card::CardConfig::from_options(&super::super::card::CardOptions {
            advertise_url: Some("https://127.0.0.1:28443".into()),
            ..Default::default()
        });
        let card = agent_card_with(
            &config,
            "copilot",
            None,
            Some("127.0.0.1:47357"),
            Some("0.0.0.0:8443"),
            A2ABinding::HttpJson,
        );
        assert_eq!(card.supported_interfaces.len(), 2);
        assert_eq!(card.supported_interfaces[1].url, "https://127.0.0.1:28443");
    }

    #[test]
    fn an_address_in_use_is_refused_with_an_explanation() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap().to_string();

        let err = ensure_listen_address_free(&addr).unwrap_err().to_string();
        assert!(err.contains("already in use"), "{err}");
        assert!(err.contains("--a2a-listen"), "{err}");

        drop(taken);
        ensure_listen_address_free(&addr).expect("free once released");
        ensure_listen_address_free("not an address").expect("left to the listener");
    }

    #[test]
    fn a_refused_bind_points_at_the_sandbox_allow_list() {
        let addr: SocketAddr = "127.0.0.1:19962".parse().unwrap();
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let msg = bind_error(addr, &denied);
        assert!(msg.contains("--net-allow 127.0.0.1:19962"), "{msg}");
    }

    #[test]
    fn advertised_a2a_url_uses_http_on_loopback_and_https_elsewhere() {
        assert_eq!(
            advertised_a2a_url("127.0.0.1:50051"),
            "http://127.0.0.1:50051"
        );
        assert_eq!(advertised_a2a_url("[::1]:50051"), "http://[::1]:50051");
        assert_eq!(
            advertised_a2a_url("0.0.0.0:50051"),
            "https://0.0.0.0:50051"
        );
        assert_eq!(
            advertised_a2a_url("https://example.test:443"),
            "https://example.test:443"
        );
    }

    // `A2A_TLS_CERT` / `A2A_TLS_KEY` are process-global and
    // `a2a_server_tls_paths` reads them inside the call under test, so these
    // tests hold `test_env_lock` across both the mutation and the call.
    // Guarding only the mutation still lets a sibling's value reach the reader.

    #[test]
    fn grpc_server_tls_loopback_is_plaintext() {
        let loopback: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(grpc_server_tls_config(&loopback).unwrap().is_none());
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        assert!(grpc_server_tls_config(&v6).unwrap().is_none());
    }

    #[test]
    fn grpc_server_tls_non_loopback_requires_cert_files() {
        let _guard = super::super::test_env_lock();
        let prev_cert = std::env::var_os("A2A_TLS_CERT");
        let prev_key = std::env::var_os("A2A_TLS_KEY");
        let prev_tmp = std::env::var_os("SHADI_TMP_DIR");
        std::env::remove_var("A2A_TLS_CERT");
        std::env::remove_var("A2A_TLS_KEY");
        let tmp = std::env::temp_dir().join(format!(
            "shadi-a2a-tls-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&tmp);
        std::env::set_var("SHADI_TMP_DIR", &tmp);
        let addr: SocketAddr = "0.0.0.0:9443".parse().unwrap();
        let err = grpc_server_tls_config(&addr).expect_err("non-loopback needs cert files");
        assert!(err.contains("TLS 1.3"), "{err}");
        assert!(err.contains("A2A_TLS_CERT"), "{err}");
        assert!(err.contains("Do not reuse SLIM_TLS_"), "{err}");
        match prev_cert {
            Some(v) => std::env::set_var("A2A_TLS_CERT", v),
            None => std::env::remove_var("A2A_TLS_CERT"),
        }
        match prev_key {
            Some(v) => std::env::set_var("A2A_TLS_KEY", v),
            None => std::env::remove_var("A2A_TLS_KEY"),
        }
        match prev_tmp {
            Some(v) => std::env::set_var("SHADI_TMP_DIR", v),
            None => std::env::remove_var("SHADI_TMP_DIR"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn grpc_server_tls_rejects_empty_pem() {
        let _guard = super::super::test_env_lock();
        let prev_cert = std::env::var_os("A2A_TLS_CERT");
        let prev_key = std::env::var_os("A2A_TLS_KEY");
        let tmp = std::env::temp_dir().join(format!(
            "shadi-a2a-tls-empty-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&tmp);
        let cert = tmp.join("empty.crt");
        let key = tmp.join("empty.key");
        fs::write(&cert, b"").unwrap();
        fs::write(&key, b"").unwrap();
        std::env::set_var("A2A_TLS_CERT", &cert);
        std::env::set_var("A2A_TLS_KEY", &key);
        let addr: SocketAddr = "0.0.0.0:9443".parse().unwrap();
        let err = grpc_server_tls_config(&addr).expect_err("empty PEM is not a cert");
        assert!(
            err.contains("has no certificates"),
            "{err}"
        );
        match prev_cert {
            Some(v) => std::env::set_var("A2A_TLS_CERT", v),
            None => std::env::remove_var("A2A_TLS_CERT"),
        }
        match prev_key {
            Some(v) => std::env::set_var("A2A_TLS_KEY", v),
            None => std::env::remove_var("A2A_TLS_KEY"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }
    /// Answers a task with its prompt.
    #[cfg(not(windows))]
    struct EchoAdapter(shadi_mas::AgentId);

    #[cfg(not(windows))]
    impl CliAdapter for EchoAdapter {
        fn agent_id(&self) -> &shadi_mas::AgentId {
            &self.0
        }
        fn snapshot_context(
            &self,
        ) -> Result<agentbridge::ContextPacket, agentbridge::CliAdapterError> {
            Err(agentbridge::CliAdapterError::Subprocess("not used".into()))
        }
        fn inject_context(
            &self,
            _: &agentbridge::ContextPacket,
        ) -> Result<(), agentbridge::CliAdapterError> {
            Ok(())
        }
        fn execute_prompt(&self, prompt: &str) -> Result<String, agentbridge::CliAdapterError> {
            Ok(format!("{} heard: {prompt}", self.0 .0))
        }
    }

    /// A SLIM listener for `agent_id` that echoes its tasks, as `register` runs one,
    /// including its startup refusal of an open listener with no message gate.
    #[cfg(not(windows))]
    fn serve_echo(
        agent_id: &str,
        endpoint: &str,
        admission: shadi_identity::SlimAdmission,
    ) -> (
        std::thread::JoinHandle<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        open_admission_gate_check(admission, false, allowed_human_dids().len()).unwrap();
        let service = Service::new(format!("echo-listener-{agent_id}"));
        let access = ClientAccess::from_env(Some(agent_id)).unwrap();
        let connection_id = service.connect(access.client_config(endpoint)).unwrap();
        let ListenerApp { app, did, .. } =
            open_listener_app(&service, agent_id, connection_id, admission).unwrap();
        let server = Arc::new(Server::new_with_shared_rx_and_connection(
            app.inner(),
            app.name().as_slim_name(),
            None,
            app.notification_receiver(),
            Some(slim_bindings::get_runtime()),
        ));
        let handler = Arc::new(AgentBridgeRequestHandler::new(
            Arc::new(EchoAdapter(shadi_mas::AgentId(agent_id.to_string()))),
            agent_id,
            Some(did.as_str()),
            Some(SlimNode {
                dial: endpoint,
                advertised: endpoint,
            }),
            None,
            A2ABinding::Grpc,
            Arc::new(Notify::new()),
            false,
            egress::policy(),
            None,
            listener_session_bound(admission),
            default_replay_cache(),
        ));
        SlimRpcHandler::new(handler).register(server.as_ref());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = TokioRuntimeBuilder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let srv = server.clone();
                let serving = tokio::spawn(async move { srv.serve().await });
                let _ = stopped.await;
                server.shutdown().await;
                let _ = serving.await;
            });
            let _ = service.shutdown();
        });
        (thread, stop)
    }

    /// A listening agent calls out under its own DID while its listener holds
    /// its name, three times at once (agntcy/shadi#570). Each send is given the
    /// listener's name, as `delegate` used to pass, to show the adapter keeps
    /// them apart anyway.
    ///
    /// The body runs in a child process: SLIM installs the global tracing
    /// subscriber the span tests above rely on, and the body sets the env.
    #[cfg(not(windows))]
    #[test]
    fn a_listening_agent_calls_out_while_its_listener_runs() {
        const CHILD: &str = "AGENTBRIDGE_TEST_570_CHILD";
        let _guard = super::super::test_env_lock();
        if !in_child_process("a_listening_agent_calls_out_while_its_listener_runs", CHILD) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let tls = generate_slim_mtls(dir.path());

        let seed = "shadi-570-test-seed";
        let did = |id: &str| {
            shadi_identity::AgentIdentity::derive(seed.as_bytes(), id)
                .unwrap()
                .did()
        };
        let saved = set_env(&mtls_mesh_env(
            &tls,
            dir.path(),
            seed,
            None,
            Some(format!("{},{}", did("caller"), did("callee"))),
        ));
        let (node, endpoint) = run_mtls_node(&tls);

        let listeners = [
            serve_echo("caller", &endpoint, shadi_identity::SlimAdmission::Closed),
            serve_echo("callee", &endpoint, shadi_identity::SlimAdmission::Closed),
        ];
        std::thread::sleep(Duration::from_millis(500));

        // The first three address the callee by its DID (agntcy/shadi#563); the
        // last by its tool name, as a caller from before #563 does.
        let sends: Vec<_> = (0..4)
            .map(|i| {
                let endpoint = endpoint.clone();
                let callee = did("callee");
                let destination = if i < 3 {
                    agentbridge::member_source::did_slim_name(&callee).unwrap()
                } else {
                    "agntcy/shadi/callee-a2a".to_string()
                };
                std::thread::spawn(move || {
                    let adapter = egress::live_adapter(LiveA2ATaskAdapterConfig {
                        endpoint,
                        agent_id: "caller".to_string(),
                        local_name: Some("agntcy/shadi/caller-a2a".to_string()),
                        peer_agent_id: "callee".to_string(),
                        destination: Some(destination),
                        a2a_url: None,
                        a2a_binding: None,
                        peer_did: Some(callee),
                    });
                    adapter
                        .dispatch(TaskEnvelope {
                            task_id: format!("issue-570-{i}"),
                            pattern: PatternKind::Development,
                            epoch: Epoch(0),
                            correlation_id: None,
                            body: format!("ping {i}").into_bytes(),
                        })
                        .map(|()| adapter.dispatches().unwrap().remove(0).response)
                })
            })
            .collect();
        let replies: Vec<_> = sends.into_iter().map(|send| send.join().unwrap()).collect();

        for (thread, stop) in listeners {
            let _ = stop.send(());
            let _ = thread.join();
        }
        let _ = node.stop_server(endpoint);
        let _ = node.shutdown();
        restore_env(saved);

        for (i, reply) in replies.into_iter().enumerate() {
            let reply = reply.unwrap_or_else(|err| panic!("send {i} failed: {err}"));
            assert!(
                reply.contains(&format!("callee heard: ping {i}")),
                "{reply}"
            );
        }
    }

    /// Open admission over real SLIM, through the listener `register` runs: no
    /// allow-list (`SLIM_MEMBER_DIDS` is unset), the human-DID gate its startup
    /// requires, and a caller it has never been told about. The transport admits
    /// the caller; its bound message passes the session-bound check and the human
    /// gate, and the echo proves the task ran.
    #[cfg(not(windows))]
    #[test]
    fn an_open_listener_admits_a_caller_it_has_never_seen() {
        const CHILD: &str = "AGENTBRIDGE_TEST_OPEN_ADMISSION_CHILD";
        let _guard = super::super::test_env_lock();
        if !in_child_process("an_open_listener_admits_a_caller_it_has_never_seen", CHILD) {
            return;
        }
        let reply = with_open_listener("shadi-open-admission-test-seed", |mesh| {
            let stranger = mesh.agent("stranger");
            mesh.send_bound("stranger", &stranger, b"ping open")
        });
        let reply = reply.unwrap_or_else(|err| {
            panic!("the open listener refused a caller it has never seen: {err}")
        });
        let json = response_json(&reply);
        assert!(json.contains("callee heard: ping open"), "{json}");
    }

    /// Open admission binds each message to its SLIM session: a caller the
    /// transport admitted cannot pass off another agent's signed, bound message.
    /// The envelope is valid (the agent it names signed it, and its human is
    /// admitted), so the session binding is the only thing refusing it.
    #[cfg(not(windows))]
    #[test]
    fn an_open_listener_refuses_a_message_relayed_over_another_callers_session() {
        const CHILD: &str = "AGENTBRIDGE_TEST_OPEN_RELAY_CHILD";
        let _guard = super::super::test_env_lock();
        if !in_child_process(
            "an_open_listener_refuses_a_message_relayed_over_another_callers_session",
            CHILD,
        ) {
            return;
        }
        let relayed = with_open_listener("shadi-open-relay-test-seed", |mesh| {
            let stranger = mesh.agent("stranger");
            mesh.send_bound("relay", &stranger, b"ping relayed")
        });
        let relayed = relayed.unwrap_or_else(|err| panic!("the relayed send failed: {err}"));
        let a2a::SendMessageResponse::Task(task) = &relayed else {
            panic!("expected a refused task: {relayed:?}");
        };
        assert_eq!(task.status.state, TaskState::Rejected, "{relayed:?}");
        let json = response_json(&relayed);
        assert!(json.contains("arrived over the SLIM session of"), "{json}");
        assert!(!json.contains("callee heard"), "{json}");
    }

    /// An open SLIM mesh for one test: the env, the node, and `callee` listening
    /// under open admission with the human-DID gate set to `human`.
    #[cfg(not(windows))]
    struct OpenMesh {
        seed: &'static str,
        endpoint: String,
        human: shadi_identity::AgentIdentity,
    }

    #[cfg(not(windows))]
    impl OpenMesh {
        /// The agent `id` derives to under this mesh's seed, as the env derives it.
        fn agent(&self, id: &str) -> shadi_identity::AgentIdentity {
            shadi_identity::AgentIdentity::derive(self.seed.as_bytes(), id).unwrap()
        }

        /// Sends, over a session `sender` opens to `callee`, a message `signer`
        /// signed carrying `payload` and a binding from this mesh's human.
        fn send_bound(
            &self,
            sender: &str,
            signer: &shadi_identity::AgentIdentity,
            payload: &[u8],
        ) -> Result<a2a::SendMessageResponse, String> {
            let callee = self.agent("callee").did();
            // The listener only admits a sealed body: bind, then seal to its DID.
            let mut inner = shadi_identity::issue_binding(
                &self.human,
                &signer.did(),
                "agent",
                now_unix() + 300,
            )
            .expect("issue binding");
            inner.push(b'\n');
            inner.extend_from_slice(payload);
            let envelope = shadi_identity::seal_and_sign(signer, Some(&callee), &inner, None)
                .expect("seal and sign");
            send_text_over_slim(
                &self.endpoint,
                sender,
                &callee,
                String::from_utf8(envelope).unwrap(),
            )
        }
    }

    /// Runs `body` against an open mesh, then tears it down and restores the env.
    #[cfg(not(windows))]
    fn with_open_listener<T>(seed: &'static str, body: impl FnOnce(&OpenMesh) -> T) -> T {
        let dir = tempfile::tempdir().unwrap();
        let tls = generate_slim_mtls(dir.path());
        let human = shadi_identity::AgentIdentity::generate().unwrap();
        let mut env = mtls_mesh_env(&tls, dir.path(), seed, Some("open"), None);
        for (key, value) in &mut env {
            if *key == "SHADI_MEMBER_HUMAN_DIDS" {
                *value = Some(human.did());
            }
        }
        let saved = set_env(&env);
        let (node, endpoint) = run_mtls_node(&tls);
        let (listener, stop) = serve_echo("callee", &endpoint, shadi_identity::SlimAdmission::Open);
        std::thread::sleep(Duration::from_millis(500));

        let mesh = OpenMesh {
            seed,
            endpoint: endpoint.clone(),
            human,
        };
        let result = body(&mesh);

        let _ = stop.send(());
        let _ = listener.join();
        let _ = node.stop_server(endpoint);
        let _ = node.shutdown();
        restore_env(saved);
        result
    }

    /// Sends `text` as one A2A message over a SLIM session `agent_id` opens to the
    /// listener of `peer_did`, pinned to that DID as an open-admission caller is.
    /// Unlike the live adapter it sends the text as given, so a test chooses whose
    /// DID-proof envelope rides on whose session.
    #[cfg(not(windows))]
    fn send_text_over_slim(
        endpoint: &str,
        agent_id: &str,
        peer_did: &str,
        text: String,
    ) -> Result<a2a::SendMessageResponse, String> {
        use a2a_client::transport::{ServiceParams, Transport};

        let service = Service::new(format!("text-sender-{agent_id}-{}", std::process::id()));
        let sent = (|| -> Result<a2a::SendMessageResponse, String> {
            let access = ClientAccess::from_env(Some(agent_id))?;
            let connection_id = service
                .connect(access.client_config(endpoint))
                .map_err(|e| e.to_string())?;
            let local = Arc::new(parse_name(&format!("agntcy/shadi/{agent_id}-text-sender"))?);
            let remote = agentbridge::member_source::did_slim_name(peer_did)
                .ok_or_else(|| format!("{peer_did} has no SLIM name"))?;
            let remote = Arc::new(parse_name(&remote)?);
            let auth = shadi_identity::require_did_auth_for_peer(agent_id, peer_did)
                .map_err(|e| e.to_string())?;
            let shadi_identity::SlimAuth::Did { did, .. } = &auth else {
                return Err("an open-admission caller authenticates with its DID".to_string());
            };
            let session = agent_secrets::SessionContext::new(agent_id, "text-sender")
                .with_proven_did(did.clone());
            let app = shadi_identity::create_app(&service, local.clone(), &auth)
                .map_err(|e| e.to_string())?;
            app.subscribe(local, Some(connection_id))
                .map_err(|e| e.to_string())?;
            let runtime = TokioRuntimeBuilder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            // slim_rpc captures the current runtime handle when the channel is built.
            let channel = {
                let _enter = runtime.enter();
                shadi_a2a::A2AChannelBuilder::new(
                    app,
                    remote,
                    Arc::new(agent_secrets::DidProofVerifier),
                    session,
                )
                .connection_id(connection_id)
                .build()
            };
            let request = a2a::SendMessageRequest {
                message: shadi_a2a::insert_dest_did(
                    Message::new(Role::User, vec![Part::text(text)]),
                    peer_did,
                ),
                configuration: None,
                metadata: None,
                tenant: None,
            };
            runtime
                .block_on(channel.send_message(&ServiceParams::new(), &request))
                .map_err(|e| e.to_string())
        })();
        let _ = service.shutdown();
        sent
    }

    /// The response as JSON, to assert on the text a listener sent back.
    #[cfg(not(windows))]
    fn response_json(response: &a2a::SendMessageResponse) -> String {
        serde_json::to_string(response).unwrap()
    }

    /// Runs a test body in a child process, which SLIM needs: it installs a global
    /// tracing subscriber, and these bodies set process-wide env. Returns `true` in
    /// the child, where the body runs; in the parent it runs the test again as the
    /// child and returns `false`.
    #[cfg(not(windows))]
    fn in_child_process(test: &str, child_var: &str) -> bool {
        if std::env::var_os(child_var).is_some() {
            return true;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
            .env(child_var, "1")
            .status()
            .unwrap();
        assert!(status.success(), "the child run failed: {status}");
        false
    }

    /// A fresh directory's mTLS certificates, from `tools/generate_slim_mtls_certs.sh`.
    #[cfg(not(windows))]
    fn generate_slim_mtls(dir: &Path) -> PathBuf {
        let tls = dir.join("shadi-slim-mtls");
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/generate_slim_mtls_certs.sh");
        let generated = std::process::Command::new("bash")
            .arg(&script)
            .arg(&tls)
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
        tls
    }

    /// The env a SLIM mesh test runs under: DID auth, the given admission switch
    /// and allow-list (`None`: unset), the test certs, and no other gates.
    #[cfg(not(windows))]
    fn mtls_mesh_env(
        tls: &Path,
        tmp: &Path,
        seed: &str,
        admission: Option<&str>,
        members: Option<String>,
    ) -> Vec<(&'static str, Option<String>)> {
        vec![
            ("SHADI_SLIM_AUTH", Some("did".to_string())),
            ("SHADI_SLIM_ADMISSION", admission.map(str::to_string)),
            ("SLIM_HUMAN_SEED", Some(seed.to_string())),
            ("SLIM_MEMBER_DIDS", members),
            (
                "SLIM_TLS_CERT",
                Some(tls.join("client-avatar.crt").display().to_string()),
            ),
            (
                "SLIM_TLS_KEY",
                Some(tls.join("client-avatar.key").display().to_string()),
            ),
            (
                "SLIM_TLS_CA",
                Some(tls.join("ca.crt").display().to_string()),
            ),
            ("SHADI_TMP_DIR", Some(tmp.display().to_string())),
            ("SLIM_AUTH_TOKEN_FILE", None),
            ("SHADI_MEMBER_HUMAN_DIDS", None),
        ]
    }

    /// Sets each variable (`None`: removes it) and returns the previous values,
    /// for [`restore_env`].
    #[cfg(not(windows))]
    fn set_env(
        vars: &[(&'static str, Option<String>)],
    ) -> Vec<(&'static str, Option<std::ffi::OsString>)> {
        let saved = vars
            .iter()
            .map(|(key, _)| (*key, std::env::var_os(key)))
            .collect();
        for (key, value) in vars {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        saved
    }

    #[cfg(not(windows))]
    fn restore_env(saved: Vec<(&'static str, Option<std::ffi::OsString>)>) {
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }

    /// A SLIM node on a free loopback port, serving mTLS with the certs in `tls`.
    /// Returns the node and its endpoint.
    #[cfg(not(windows))]
    fn run_mtls_node(tls: &Path) -> (Service, String) {
        let endpoint = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let node = Service::new(format!("mtls-node-{}", std::process::id()));
        let server_config = slim_bindings::ServerConfig {
            endpoint: endpoint.clone(),
            tls: slim_bindings::TlsServerConfig {
                insecure: false,
                source: slim_bindings::TlsSource::File {
                    cert: tls.join("server.crt").display().to_string(),
                    key: tls.join("server.key").display().to_string(),
                },
                client_ca: slim_bindings::CaSource::File {
                    path: tls.join("ca.crt").display().to_string(),
                },
                include_system_ca_certs_pool: Some(false),
                tls_version: Some("tls1.3".to_string()),
                reload_client_ca_file: Some(false),
            },
            ..Default::default()
        };
        node.run_server(server_config).unwrap();
        std::thread::sleep(Duration::from_millis(250));
        (node, endpoint)
    }
}
