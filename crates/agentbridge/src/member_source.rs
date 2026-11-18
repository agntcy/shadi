// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! Pluggable resolution of SLIM group member candidates.
//!
//! A group moderator can build up who's trusted/invitable in more than one
//! way: by searching the Agent Directory for a skill, by looking up an
//! already-known DID, or by naming exact `{name, did, endpoint}` triples by
//! hand. [`MemberSource`] is the common abstraction — each technique is a
//! small, independent implementation, and a group's candidate pool can come
//! from any combination of them.

use std::collections::HashSet;
use std::process::Command;

use serde_json::Value;
use shadi_a2a::{A2ABinding, A2ALocator};

use crate::dir_registry::dirctl_binary;

/// A directory-resolved (or manually-named) agent, ready to be admitted into
/// a group's DID trust set and/or invited into a live session.
///
/// `did` is the portable name. `slim_endpoint` / `a2a_url` are locators that
/// can change when the agent moves; look the DID up again to refresh them.
/// Local aliases for the DID: the tool name and the SLIM channel
/// (`agntcy/shadi/<name>-a2a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateMember {
    pub name: String,
    pub did: String,
    pub slim_endpoint: Option<String>,
    pub a2a_url: Option<String>,
    /// Official unicast binding for [`Self::a2a_url`] (`GRPC`, `JSONRPC`,
    /// `HTTP+JSON`). `None` when there is no HTTP locator.
    pub a2a_binding: Option<A2ABinding>,
    /// The SLIM name the agent advertises. `None` when nothing advertises one;
    /// [`slim_destination`] then derives it from the DID.
    pub slim_name: Option<String>,
}

impl CandidateMember {
    /// SLIM locator: the local node this agent attached to.
    pub fn slim_locator(&self) -> Option<A2ALocator> {
        let node = self.slim_endpoint.as_deref()?.trim();
        if node.is_empty() {
            return None;
        }
        Some(A2ALocator::slim(node))
    }

    /// Current official A2A unicast locator, if this candidate advertises one.
    pub fn unicast_locator(&self) -> Option<A2ALocator> {
        let url = self.a2a_url.as_deref()?.trim();
        if url.is_empty() {
            return None;
        }
        let binding = self.a2a_binding.unwrap_or(A2ABinding::Grpc);
        if !binding.is_unicast() {
            return None;
        }
        Some(A2ALocator::new(binding, url))
    }

    /// Every current locator (SLIM node first, then unicast).
    pub fn locators(&self) -> Vec<A2ALocator> {
        let mut out = Vec::new();
        if let Some(locator) = self.slim_locator() {
            out.push(locator);
        }
        if let Some(locator) = self.unicast_locator() {
            out.push(locator);
        }
        out
    }

    /// What two announcements must share to be one agent: name, DID and
    /// every locator.
    ///
    /// Locators are compared, never the endpoints they came from. An
    /// announcing workload spells its endpoint as it likes, and
    /// `A2ALocator` is what settles the scheme and trailing slash. Built
    /// once per candidate, so deduplicating a list the runtime sized is a
    /// single hashing pass rather than a growing scan.
    pub fn identity_key(&self) -> (String, String, Vec<(A2ABinding, String)>) {
        (
            self.name.clone(),
            self.did.clone(),
            self.locators()
                .into_iter()
                .map(|l| (l.binding, l.url))
                .collect(),
        )
    }

    /// The same agent to talk to.
    pub fn same_agent(&self, other: &Self) -> bool {
        self.identity_key() == other.identity_key()
    }

    /// Dispatch locator: prefer unicast when both exist (same as NEXT).
    pub fn preferred_locator(&self) -> Option<A2ALocator> {
        self.unicast_locator().or_else(|| self.slim_locator())
    }
}

/// A technique for resolving a set of candidate group members.
pub trait MemberSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String>;
}

/// Server/auth used by every Agent Directory-backed `MemberSource`.
#[derive(Debug, Clone)]
pub struct DirLookupOptions {
    pub server_addr: String,
    pub gh_token: Option<String>,
    pub limit: usize,
}

/// Discover candidates by capability: `dirctl search --skill <skill>`, then
/// pull each matching record for its real A2A card and DID.
pub struct SkillSearchSource {
    pub skill: String,
    pub dir: DirLookupOptions,
}

impl MemberSource for SkillSearchSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String> {
        resolve_via_dirctl_query(&["--skill", &self.skill], &self.dir)
    }
}

/// Discover A2A agents in the Directory: records with an `integration/a2a`
/// module, narrowed to those with any of `skills` when given (`dirctl search
/// --module integration/a2a [--skill …]`). Nothing is assumed about which
/// skills an agent has.
pub struct A2AAgentSearchSource {
    pub skills: Vec<String>,
    pub dir: DirLookupOptions,
}

impl A2AAgentSearchSource {
    /// The candidates, and how many records the search returned (at most
    /// `dir.limit`), including ones skipped as unusable: a full page means
    /// there may be more.
    pub fn resolve_counted(&self) -> Result<(Vec<CandidateMember>, usize), String> {
        let mut args = vec!["--module", "integration/a2a"];
        for skill in &self.skills {
            args.extend(["--skill", skill.as_str()]);
        }
        resolve_via_dirctl_query_counted(&args, &self.dir)
    }
}

impl MemberSource for A2AAgentSearchSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String> {
        self.resolve_counted().map(|(members, _)| members)
    }
}

/// Discover running agents through runtime discovery: `dirctl runtime list
/// --output json`, with any of `skills` when given, against the dir-runtime at
/// `runtime.server_addr` (e.g. a local `dirctl daemon`). Only agentbridge
/// listeners that announced their DID (`register --dir-announce`) become
/// candidates; containers and other workloads without one are skipped.
pub struct RunningAgentSource {
    pub skills: Vec<String>,
    pub runtime: DirLookupOptions,
}

impl MemberSource for RunningAgentSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String> {
        let mut cmd = Command::new(dirctl_binary());
        cmd.args(["runtime", "list", "--output", "json"]);
        for skill in &self.skills {
            cmd.args(["--skill", skill]);
        }
        cmd.args(["--server-addr", &self.runtime.server_addr]);
        without_dir_auth(&mut cmd);
        crate::subprocess::withhold_shadi_secrets(&mut cmd);

        let output = match run_bounded(cmd, RUNTIME_LIST_TIMEOUT, RUNTIME_LIST_MAX_BYTES) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err("dirctl not found in PATH".to_string());
            }
            Err(e) => return Err(format!("dirctl runtime list failed: {e}")),
            Ok(o) => o,
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("unknown command \"runtime\"") {
            return Err(format!(
                "{} has no `runtime` command; runtime discovery needs dirctl 1.8.0 or later \
                 (set SHADI_DIRCTL_BINARY to point at one)",
                dirctl_binary()
            ));
        }
        if !output.status.success() {
            return Err(stderr.trim().to_string());
        }
        // Deduplicate before the limit, not after it: an agent that
        // announces itself repeatedly would otherwise fill the page and
        // push the other agents off it. The runtime decides how long this
        // list is, so the pass is keyed rather than quadratic.
        let mut seen = HashSet::new();
        let mut candidates: Vec<CandidateMember> = Vec::new();
        for c in running_candidates(&output.stdout)? {
            if seen.insert(c.identity_key()) {
                candidates.push(c);
            }
        }
        if self.runtime.limit > 0 {
            candidates.truncate(self.runtime.limit);
        }
        Ok(candidates)
    }
}

/// How long a dir-runtime may take to answer, and how much it may print: a
/// blackholed `--runtime` must not hang `delegate`, which asks it before DIR.
const RUNTIME_LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const RUNTIME_LIST_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Run `cmd`, killing it after `timeout`, keeping at most `max_bytes` of
/// stdout (more is an error) and of stderr.
fn run_bounded(
    mut cmd: Command,
    timeout: std::time::Duration,
    max_bytes: u64,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;

    // Its own process group, so a helper it leaves behind holding the pipes
    // open is killed with it.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = pipe {
                let _ = pipe.take(max_bytes + 1).read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        rx
    };
    let stdout = read(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let stderr = read(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));

    let deadline = std::time::Instant::now() + timeout;
    let timed_out = |child: &mut std::process::Child| {
        #[cfg(unix)]
        // SAFETY: killpg only sends a signal to the group the child leads.
        unsafe {
            libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no answer within {}s", timeout.as_secs()),
        )
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            return Err(timed_out(&mut child));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // The deadline holds for the output too: something that outlives the
    // child can keep its pipes open.
    let collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        rx.recv_timeout(left).map_err(|_| ())
    };
    let (Ok(stdout), Ok(stderr)) = (collect(stdout), collect(stderr)) else {
        return Err(timed_out(&mut child));
    };
    if stdout.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("printed more than {max_bytes} bytes"),
        ));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// True when asking a dir-runtime failed only because none is listening there
/// (it's optional). A TLS or certificate failure is a real error, even though
/// gRPC reports it as `Unavailable` too.
pub fn runtime_not_running(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    let refused = lower.contains("connection refused") || lower.contains("connect: no such file");
    let tls = ["tls", "certificate", "handshake", "x509"]
        .iter()
        .any(|w| lower.contains(w));
    refused && !tls
}

/// Candidates in `dirctl runtime list --output json` output: the workloads
/// themselves, or (dirctl 1.8.0) summaries carrying each in `workload`.
fn running_candidates(stdout: &[u8]) -> Result<Vec<CandidateMember>, String> {
    let workloads: Vec<Value> = serde_json::from_slice(stdout)
        .map_err(|e| format!("dirctl runtime list printed no workload list: {e}"))?;
    Ok(workloads
        .iter()
        .map(|w| w.get("workload").filter(|w| w.is_object()).unwrap_or(w))
        .filter_map(candidate_from_workload)
        .collect())
}

const AGENT_TYPE_LABEL: &str = "org.agntcy/agent-type";

/// The agentbridge listener a dir-runtime workload describes: labelled
/// `org.agntcy/agent-type=a2a`, with its DID, A2A binding and SLIM endpoint in
/// the annotations `register --dir-announce` writes.
fn candidate_from_workload(workload: &Value) -> Option<CandidateMember> {
    let text = |map: &str, key: &str| {
        workload
            .get(map)
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
    };
    if text("labels", AGENT_TYPE_LABEL) != Some("a2a") {
        return None;
    }
    // Everything here is written by the workload about itself: take only
    // what can't smuggle extra entries into SLIM_MEMBER_DIDS, rows into
    // `list`, or a NUL into the environment.
    let did = text("annotations", crate::local_registry::IDENTITY_ANNOTATION)
        .filter(|did| is_plain_did(did))?;
    let name = workload
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| crate::local_registry::is_safe_agent_name(name))?;
    let binding = text("annotations", crate::local_registry::A2A_BINDING_ANNOTATION)
        .and_then(|b| A2ABinding::parse_unicast(b).ok());
    // The endpoint as given to register, scheme included; the `slim://`
    // locator only keeps host:port.
    let slim_endpoint = text(
        "annotations",
        crate::local_registry::SLIM_ENDPOINT_ANNOTATION,
    )
    .filter(|endpoint| is_plain_endpoint(endpoint));

    let mut candidate = CandidateMember {
        name: name.to_string(),
        did: did.to_string(),
        slim_endpoint: slim_endpoint.map(str::to_string),
        a2a_url: None,
        a2a_binding: None,
        slim_name: None,
    };
    for locator in workload.get("locators").and_then(Value::as_array)? {
        let protocol = locator.get("protocol").and_then(Value::as_str);
        let Some(url) = locator.get("url").and_then(Value::as_str) else {
            continue;
        };
        match protocol {
            // slim://<endpoint>/<org>/<ns>/<name>; the annotation, when set,
            // already holds the endpoint with its scheme.
            Some("slim") => {
                let (node, name) = slim_url_parts(url)
                    .unwrap_or_else(|| (url.split('/').next().unwrap_or(url), None));
                candidate.slim_name = candidate.slim_name.take().or(name);
                if candidate.slim_endpoint.is_none() && is_plain_endpoint(node) {
                    candidate.slim_endpoint = Some(node.to_string());
                }
            }
            // The first unicast locator is the A2A listener; a later `http`
            // one is the card listener.
            Some(_) if candidate.a2a_url.is_none() && binding.is_some() && is_http_url(url) => {
                candidate.a2a_url = Some(url.to_string());
                candidate.a2a_binding = binding;
            }
            _ => {}
        }
    }
    if candidate.slim_endpoint.is_none() && candidate.a2a_url.is_none() {
        return None;
    }
    Some(candidate)
}

/// A DID with nothing that would split or end it once joined into a list.
fn is_plain_did(did: &str) -> bool {
    parse_peer_did(did).as_deref() == Some(did)
        && !did
            .chars()
            .any(|c| c == ',' || c.is_whitespace() || c.is_control())
}

/// A `host:port` (or scheme://host:port) endpoint without separators.
fn is_plain_endpoint(endpoint: &str) -> bool {
    !endpoint.is_empty()
        && !endpoint
            .chars()
            .any(|c| c == ',' || c.is_whitespace() || c.is_control())
}

/// An absolute http(s) URL with a host.
fn is_http_url(url: &str) -> bool {
    !url.chars().any(|c| c.is_whitespace() || c.is_control())
        && url::Url::parse(url)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

/// The running agent `query` (a DID, or an agent name as in `list`) names
/// among what the dir-runtime at `runtime.server_addr` reports. `Ok(None)`
/// when none matches; an error when several instances do, since a name alone
/// doesn't say which.
pub fn find_running_peer(
    query: &str,
    runtime: &DirLookupOptions,
) -> Result<Option<CandidateMember>, String> {
    find_running_peer_at(query, runtime, None)
}

/// [`find_running_peer`], where `at` (`--a2a-url`) picks among several
/// matching instances the one with that locator, so the instance keeps its
/// announced name, endpoint and binding.
pub fn find_running_peer_at(
    query: &str,
    runtime: &DirLookupOptions,
    at: Option<&A2ALocator>,
) -> Result<Option<CandidateMember>, String> {
    let running = RunningAgentSource {
        skills: Vec::new(),
        runtime: runtime.clone(),
    }
    .resolve()?;
    pick_running_peer(&running, query, at, &runtime.server_addr)
}

/// [`find_running_peer_at`] over a list already fetched, so a caller asking
/// about several agents spawns one `dirctl runtime list` rather than one per
/// agent. `server_addr` only names the runtime in the ambiguity error.
pub fn pick_running_peer(
    running: &[CandidateMember],
    query: &str,
    at: Option<&A2ALocator>,
    server_addr: &str,
) -> Result<Option<CandidateMember>, String> {
    let did = parse_peer_did(query);
    // `resolve` already merged the workloads that say the same thing, so
    // narrowing its answer cannot bring a duplicate back.
    let matches: Vec<CandidateMember> = running
        .iter()
        .filter(|c| match &did {
            Some(did) => &c.did == did,
            None => matches_local_alias(&c.name, query),
        })
        .cloned()
        .collect();
    let picked: Vec<&CandidateMember> = match at {
        Some(at) if matches.len() > 1 => matches.iter().filter(|c| has_locator(c, at)).collect(),
        _ => Vec::new(),
    };
    if let [one] = picked.as_slice() {
        return Ok(Some((*one).clone()));
    }
    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.into_iter().next()),
        n => {
            let rows: Vec<String> = matches.iter().map(instance_row).collect();
            let hint = if did.is_some() {
                "Pass --a2a-url with one of these URLs to pick an instance"
            } else {
                "Pass --to <did> to pick one (and --a2a-url if a DID runs twice)"
            };
            Err(format!(
                "ambiguous: {n} running agents match '{query}' at dir-runtime {server_addr}:\n{}\n{hint}",
                rows.join("\n")
            ))
        }
    }
}

/// One instance in an ambiguity error, with the locator `--a2a-url` takes to
/// pick it (`slim://node:47357` for a SLIM-only one).
fn instance_row(c: &CandidateMember) -> String {
    let locator = c
        .a2a_url
        .clone()
        .or_else(|| c.slim_locator().map(|l| l.url))
        .unwrap_or_else(|| "-".to_string());
    format!("  {}  {}  {locator}", c.name, c.did)
}

/// Whether `candidate` is reachable at `at`: the same SLIM node, or the same
/// unicast URL whatever binding `at` was parsed with.
pub fn has_locator(candidate: &CandidateMember, at: &A2ALocator) -> bool {
    let own = if at.binding == A2ABinding::Slim {
        candidate.slim_locator()
    } else {
        candidate.unicast_locator()
    };
    own.is_some_and(|own| own.url == at.url)
}

/// Discover a candidate by an already-known DID: `dirctl search --author
/// <did>` resolves its current name/skills/SLIM endpoint from the Directory
/// without the moderator needing to know anything but the DID up front.
pub struct DidLookupSource {
    pub did: String,
    pub dir: DirLookupOptions,
}

impl MemberSource for DidLookupSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String> {
        resolve_via_dirctl_query(&["--author", &self.did], &self.dir)
    }
}

/// The fully-manual technique: candidates named directly, no Directory
/// round-trip at all. Formalizes what a moderator could already do by hand
/// into the same abstraction as the discovery-based sources.
pub struct ExplicitListSource {
    pub entries: Vec<CandidateMember>,
}

impl MemberSource for ExplicitListSource {
    fn resolve(&self) -> Result<Vec<CandidateMember>, String> {
        Ok(self.entries.clone())
    }
}

// ---------------------------------------------------------------------------
// `--members <spec>` parsing — the CLI-facing surface shared by every call
// site that lets a moderator name member sources on the command line
// (`shadictl slim create-group --members ...`, `/slim invite-from <spec>`).
// ---------------------------------------------------------------------------

/// Where `running:` asks by default: a local `dirctl daemon`.
pub const DEFAULT_RUNTIME_ADDR: &str = "localhost:8888";

/// [`parse_member_spec_at`] with `running:` asking [`DEFAULT_RUNTIME_ADDR`].
pub fn parse_member_spec(
    spec: &str,
    dir: &DirLookupOptions,
) -> Result<Box<dyn MemberSource>, String> {
    parse_member_spec_at(spec, dir, DEFAULT_RUNTIME_ADDR)
}

/// Parse one `--members`/`invite-from` spec into the `MemberSource` it names:
/// `skill:<skill>` → [`SkillSearchSource`] (DIR records), `running:<skill>` →
/// [`RunningAgentSource`] (running agents, through the dir-runtime at
/// `runtime`, without the DIR token), `did:<did>` → [`DidLookupSource`],
/// `explicit:<name>=<did>[@<endpoint>]` → [`ExplicitListSource`].
///
/// A `running:` agent's skills and DID are what it says about itself, so any
/// workload that claims a matching skill gets its DID into the group's trust
/// set: use it only where every workload the runtime reports is trusted.
pub fn parse_member_spec_at(
    spec: &str,
    dir: &DirLookupOptions,
    runtime: &str,
) -> Result<Box<dyn MemberSource>, String> {
    if let Some(skill) = spec.strip_prefix("skill:") {
        if skill.is_empty() {
            return Err(format!(
                "invalid member spec '{spec}': skill: needs a skill name"
            ));
        }
        return Ok(Box::new(SkillSearchSource {
            skill: skill.to_string(),
            dir: dir.clone(),
        }));
    }

    if let Some(skill) = spec.strip_prefix("running:") {
        if skill.is_empty() {
            return Err(format!(
                "invalid member spec '{spec}': running: needs a skill name (or *)"
            ));
        }
        return Ok(Box::new(RunningAgentSource {
            skills: vec![skill.to_string()],
            runtime: DirLookupOptions {
                server_addr: runtime.to_string(),
                gh_token: None,
                limit: dir.limit,
            },
        }));
    }

    if let Some(did) = spec.strip_prefix("did:") {
        if did.is_empty() {
            return Err(format!("invalid member spec '{spec}': did: needs a DID"));
        }
        return Ok(Box::new(DidLookupSource {
            did: did.to_string(),
            dir: dir.clone(),
        }));
    }

    if let Some(rest) = spec.strip_prefix("explicit:") {
        let (name, did_and_endpoint) = rest.split_once('=').ok_or_else(|| {
            format!("invalid member spec '{spec}': expected explicit:<name>=<did>[@<endpoint>]")
        })?;
        if name.is_empty() {
            return Err(format!(
                "invalid member spec '{spec}': explicit: needs a name"
            ));
        }
        let (did, endpoint) = match did_and_endpoint.split_once('@') {
            Some((did, endpoint)) => (did, Some(endpoint.to_string())),
            None => (did_and_endpoint, None),
        };
        if did.is_empty() {
            return Err(format!(
                "invalid member spec '{spec}': explicit: needs a DID"
            ));
        }
        return Ok(Box::new(ExplicitListSource {
            entries: vec![CandidateMember {
                name: name.to_string(),
                did: did.to_string(),
                slim_endpoint: endpoint,
                a2a_url: None,
                a2a_binding: None,
                slim_name: None,
            }],
        }));
    }

    Err(format!(
        "invalid member spec '{spec}': expected skill:<skill>, did:<did>, or explicit:<name>=<did>[@<endpoint>]"
    ))
}

/// Resolve every `--members` spec and concatenate their candidates. Specs are
/// resolved independently, in order — a group's candidate pool can come from
/// any combination of techniques at once.
pub fn resolve_members(
    specs: &[String],
    dir: &DirLookupOptions,
) -> Result<Vec<CandidateMember>, String> {
    resolve_members_at(specs, dir, DEFAULT_RUNTIME_ADDR)
}

/// [`resolve_members`] with `running:` specs asking the dir-runtime at
/// `runtime`.
pub fn resolve_members_at(
    specs: &[String],
    dir: &DirLookupOptions,
    runtime: &str,
) -> Result<Vec<CandidateMember>, String> {
    let mut resolved = Vec::new();
    for spec in specs {
        let source = parse_member_spec_at(spec, dir, runtime)?;
        resolved.extend(source.resolve()?);
    }
    Ok(resolved)
}

/// SLIM channel advertised for a registered adapter (`agntcy/shadi/<id>-a2a`).
/// A listener is named after its DID ([`did_slim_name`]), since two people's
/// `copilot` share a tool name, but still answers here for one release, so
/// until then callers that use this name can still reach either.
pub fn slim_channel_name(agent_id: &str) -> String {
    format!("agntcy/shadi/{agent_id}-a2a")
}

/// The SLIM name a listener with `did` holds: `agntcy/shadi/<key>-a2a`, `<key>`
/// being the `did:key` without its prefix, so whoever holds the DID can
/// address it without a lookup. `None` for any other DID.
pub fn did_slim_name(did: &str) -> Option<String> {
    let key = did.trim().strip_prefix("did:key:")?;
    (!key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric()))
        .then(|| format!("agntcy/shadi/{key}-a2a"))
}

/// Where to send to `name`: its DID's name, else its tool's.
pub fn peer_slim_name(name: &str, did: Option<&str>) -> String {
    did.and_then(did_slim_name)
        .unwrap_or_else(|| slim_channel_name(name))
}

/// Where to send to `peer`: the name it advertises, so a listener from before
/// agntcy/shadi#563, which holds its tool's name, is still reached; else its
/// DID's.
pub fn slim_destination(peer: &CandidateMember) -> String {
    peer.slim_name
        .clone()
        .unwrap_or_else(|| peer_slim_name(&peer.name, Some(&peer.did)))
}

/// The DID whose listener holds `name` ([`did_slim_name`]'s inverse), when
/// `name` holds a valid `did:key`.
pub fn did_from_slim_name(name: &str) -> Option<String> {
    let key = name.strip_prefix("agntcy/shadi/")?.strip_suffix("-a2a")?;
    let did = format!("did:key:{key}");
    shadi_identity::parse_did_key(&did).is_ok().then_some(did)
}

/// [`slim_destination`] for an agent given by its id or DID: the name its
/// leases on this host give, when they agree (several leases of one agent
/// do); else the DID's, else the tool's.
pub fn local_slim_name(
    agent_id: &str,
    registry: &crate::local_registry::LocalAdapterRegistry,
) -> String {
    let mut names: Vec<String> = registry
        .find_live(agent_id)
        .unwrap_or_default()
        .iter()
        .map(|record| slim_destination(&record.to_candidate()))
        .collect();
    names.sort();
    names.dedup();
    match names.as_slice() {
        [name] => name.clone(),
        _ => peer_slim_name(agent_id, parse_peer_did(agent_id).as_deref()),
    }
}

/// The node of a `slim://node/org/ns/name` URL, and its `org/ns/name` when it
/// has one.
fn slim_url_parts(url: &str) -> Option<(&str, Option<String>)> {
    let rest = url.strip_prefix("slim://")?;
    let (node, name) = match rest.split_once('/') {
        Some((node, name)) => (node, Some(name)),
        None => (rest, None),
    };
    let name = name
        .filter(|name| name.split('/').count() == 3 && name.split('/').all(|p| !p.is_empty()))
        .map(str::to_string);
    Some((node, name))
}

/// True when `query` is the tool name or its SLIM channel (aliases for the DID).
pub fn matches_local_alias(name: &str, query: &str) -> bool {
    let query = query.trim();
    query == name || query == slim_channel_name(name) || query == format!("{name}-a2a")
}

/// True when `query` is a DID (`did:key:…`, `did:web:…`, …), including the
/// member-spec form `did:did:key:…` and a listener's SLIM name
/// ([`did_from_slim_name`]).
pub fn parse_peer_did(query: &str) -> Option<String> {
    let trimmed = query.trim();
    if let Some(rest) = trimmed.strip_prefix("did:did:") {
        if rest.is_empty() {
            return None;
        }
        return Some(format!("did:{rest}"));
    }
    if trimmed.starts_with("did:") {
        let method_and_id = &trimmed["did:".len()..];
        if method_and_id.contains(':') && !method_and_id.starts_with(':') {
            return Some(trimmed.to_string());
        }
    }
    did_from_slim_name(trimmed)
}

/// Resolve an agent by DID (portable name) or local adapter name.
///
/// Order: on-host leases, then Agent Directory by author DID. A URL is never
/// the name — pass it separately as a locator override after this returns.
pub fn resolve_adapter_peer(
    query: &str,
    registry: &crate::local_registry::LocalAdapterRegistry,
    dir: Option<&DirLookupOptions>,
) -> Result<CandidateMember, String> {
    match registry.resolve_live(query) {
        Ok(record) => return Ok(record.to_candidate()),
        Err(err) if crate::local_registry::is_ambiguous(&err) => return Err(err),
        Err(_) => {}
    }
    let Some(did) = parse_peer_did(query) else {
        return Err(format!(
            "no live adapter named '{query}' on this host or at the dir-runtime. Use \
             its DID from `agentbridge list` (`--to did:key:…`) so a URL change still \
             finds the same agent"
        ));
    };
    let Some(dir) = dir else {
        return Err(format!(
            "DID {did} is not listening on this host. Publish it to DIR or \
             pass --a2a-url as a locator override (the DID remains the name)"
        ));
    };
    let (members, records) = resolve_via_dirctl_query_counted(&["--author", &did], dir)?;
    let unread = records.saturating_sub(members.len());
    if let Some(peer) = members.into_iter().find(|c| c.did == did) {
        return Ok(peer);
    }
    if unread > 0 {
        // Records that couldn't be pulled or read: not an answer that the
        // Directory has none, so callers don't fall back to another source.
        return Err(format!(
            "{unread} Agent Directory record(s) by DID {did} could not be read as an A2A agent \
             (see above)"
        ));
    }
    Err(format!(
        "DID {did} {NOT_IN_DIRECTORY}. \
         Re-register the adapter (new URL, same DID) or pass --a2a-url"
    ))
}

const NOT_IN_DIRECTORY: &str = "was not found locally or in the Agent Directory";

/// Whether [`resolve_adapter_peer`]'s error says the Directory answered and has
/// no record for the DID, as opposed to the lookup failing (no `dirctl`, the
/// gateway down, auth).
pub fn not_in_directory(err: &str) -> bool {
    err.contains(NOT_IN_DIRECTORY)
}

/// Resolve a portable name (DID, tool name, or SLIM channel) to locators.
///
/// The name stays the DID. Locators are the current SLIM node and/or unicast
/// `{binding, url}` from the live lease or DIR card.
pub fn resolve_locator(
    query: &str,
    registry: &crate::local_registry::LocalAdapterRegistry,
    dir: Option<&DirLookupOptions>,
) -> Result<(CandidateMember, Vec<A2ALocator>), String> {
    let peer = resolve_adapter_peer(query, registry, dir)?;
    let locators = peer.locators();
    Ok((peer, locators))
}

/// Resolve a portable name to the current unicast locator only.
pub fn resolve_unicast_locator(
    query: &str,
    registry: &crate::local_registry::LocalAdapterRegistry,
    dir: Option<&DirLookupOptions>,
) -> Result<(CandidateMember, Option<A2ALocator>), String> {
    let peer = resolve_adapter_peer(query, registry, dir)?;
    let locator = peer.unicast_locator();
    Ok((peer, locator))
}

// ---------------------------------------------------------------------------
// dirctl-backed resolution
// ---------------------------------------------------------------------------

/// Keep DIR credentials away from a dir-runtime: drop every inherited
/// `DIRECTORY_CLIENT_*` setting (the token, the auth mode, OIDC) and set
/// `insecure`, which dir-runtime serves and which skips dirctl's
/// auto-detection of a cached `dirctl auth login` token. A saved context
/// can't put them back, since the environment overrides it.
fn without_dir_auth(cmd: &mut Command) {
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("DIRECTORY_CLIENT_") {
            cmd.env_remove(name);
        }
    }
    cmd.env("DIRECTORY_CLIENT_AUTH_MODE", "insecure");
}

fn apply_dir_auth(cmd: &mut Command, dir: &DirLookupOptions) {
    crate::subprocess::withhold_for_dirctl(cmd);
    if let Some(token) = &dir.gh_token {
        cmd.env("DIRECTORY_CLIENT_AUTH_MODE", "github")
            .env("DIRECTORY_CLIENT_GITHUB_TOKEN", token);
    }
}

/// Run `dirctl search <query_args> --output jsonl`, then pull and parse each
/// matching CID for a real `{name, did, slim_endpoint}` candidate.
fn resolve_via_dirctl_query(
    query_args: &[&str],
    dir: &DirLookupOptions,
) -> Result<Vec<CandidateMember>, String> {
    resolve_via_dirctl_query_counted(query_args, dir).map(|(members, _)| members)
}

/// [`resolve_via_dirctl_query`], with how many records the search returned
/// before unusable ones were skipped.
fn resolve_via_dirctl_query_counted(
    query_args: &[&str],
    dir: &DirLookupOptions,
) -> Result<(Vec<CandidateMember>, usize), String> {
    let cids = search_cids(query_args, dir)?;
    let found = cids.len();
    let mut members = Vec::with_capacity(cids.len());
    for cid in cids {
        match pull_record_json(&cid, dir) {
            Ok(record) => {
                if let Some(candidate) = extract_candidate(&record) {
                    members.push(candidate);
                } else {
                    eprintln!(
                        "[member_source] {cid}: no DID (authors) or integration/a2a card — skipped"
                    );
                }
            }
            Err(e) => eprintln!("[member_source] failed to pull {cid}: {e}"),
        }
    }
    Ok((members, found))
}

/// The CIDs `dirctl search <query_args>` finds.
pub fn search_cids(query_args: &[&str], dir: &DirLookupOptions) -> Result<Vec<String>, String> {
    let mut cmd = Command::new(dirctl_binary());
    cmd.arg("search");
    for arg in query_args {
        cmd.arg(arg);
    }
    cmd.arg("--limit")
        .arg(dir.limit.to_string())
        .arg("--server-addr")
        .arg(&dir.server_addr)
        .arg("--output")
        .arg("jsonl");
    apply_dir_auth(&mut cmd, dir);

    let output = match cmd.output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("dirctl not found in PATH".to_string());
        }
        Err(e) => return Err(format!("dirctl search failed: {e}")),
        Ok(o) => o,
    };
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<String>(l.trim()).ok())
        .collect())
}

/// The OASF record `dirctl pull` returns for `cid`.
pub fn pull_record_json(cid: &str, dir: &DirLookupOptions) -> Result<Value, String> {
    let mut cmd = Command::new(dirctl_binary());
    cmd.arg("pull")
        .arg(cid)
        .arg("--server-addr")
        .arg(&dir.server_addr)
        .arg("--output")
        .arg("json");
    apply_dir_auth(&mut cmd, dir);

    let output = match cmd.output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("dirctl not found in PATH".to_string());
        }
        Err(e) => return Err(format!("dirctl pull failed: {e}")),
        Ok(o) => o,
    };
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }

    serde_json::from_slice(&output.stdout).map_err(|e| format!("parse pulled record: {e}"))
}

/// Extract `{name, did, slim_endpoint}` from a pulled OASF record: the DID is
/// the record's own `authors[0]`, the name/endpoint come from the
/// `integration/a2a` module's `card_data` (see [`crate::dir_registry::wrap_agent_card`]
/// for the shape this mirrors). Returns `None` if either is missing — a
/// record without a DID or without a real A2A card isn't a usable candidate.
fn extract_candidate(record: &Value) -> Option<CandidateMember> {
    let did = record
        .get("authors")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)?
        .to_string();

    let card = record
        .get("modules")
        .and_then(Value::as_array)?
        .iter()
        .find(|m| m.get("name").and_then(Value::as_str) == Some("integration/a2a"))
        .and_then(|m| m.get("data"))
        .and_then(|d| d.get("card_data"))?;

    let name = card
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("(unnamed)")
        .to_string();

    let supported = card
        .get("supportedInterfaces")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let (slim_endpoint, slim_name) = supported
        .iter()
        .find_map(|iface| slim_url_parts(iface.get("url")?.as_str()?))
        .map(|(node, name)| (Some(node.to_string()), name))
        .unwrap_or((None, None));
    let (a2a_binding, a2a_url) = supported
        .iter()
        .find_map(unicast_locator_from_interface)
        .map(|(binding, url)| (Some(binding), Some(url)))
        .unwrap_or((None, None));

    Some(CandidateMember {
        name,
        did,
        slim_endpoint,
        a2a_url,
        a2a_binding,
        slim_name,
    })
}

fn unicast_locator_from_interface(iface: &Value) -> Option<(A2ABinding, String)> {
    let url = iface.get("url")?.as_str()?;
    if url.starts_with("slim://") {
        return None;
    }
    let binding_raw = iface
        .get("protocolBinding")
        .and_then(Value::as_str)
        .unwrap_or("");
    let binding = if binding_raw.is_empty() {
        if url.starts_with("http://") || url.starts_with("https://") {
            A2ABinding::Grpc
        } else {
            return None;
        }
    } else {
        A2ABinding::parse(binding_raw).ok()?
    };
    if !binding.is_unicast() {
        return None;
    }
    let url = if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else if url.contains("://") {
        url.to_string()
    } else {
        // a2a-lf strips `http://` on some agent-card URLs.
        format!("http://{url}")
    };
    Some((binding, url))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a2a_record(name: &str, did: &str, endpoint: &str) -> Value {
        serde_json::json!({
            "authors": [did],
            "modules": [{
                "name": "integration/a2a",
                "data": {
                    "card_data": {
                        "name": name,
                        "supportedInterfaces": [{
                            "url": format!("slim://{endpoint}/agntcy/shadi/{name}-a2a"),
                            "protocolBinding": "SLIMRPC",
                            "protocolVersion": "0.3.0",
                        }],
                    },
                    "card_schema_version": "v1.0.0",
                },
            }],
        })
    }

    #[test]
    fn extract_candidate_reads_did_and_slim_endpoint_from_module() {
        let record = a2a_record("copilot", "did:key:z6Mk...", "127.0.0.1:47357");
        let candidate = extract_candidate(&record).expect("candidate");
        assert_eq!(candidate.name, "copilot");
        assert_eq!(candidate.did, "did:key:z6Mk...");
        assert_eq!(candidate.slim_endpoint.as_deref(), Some("127.0.0.1:47357"));
    }

    #[test]
    fn extract_candidate_reads_grpc_url_even_when_http_prefix_was_stripped() {
        let record = serde_json::json!({
            "authors": ["did:key:zGrpc"],
            "modules": [{
                "name": "integration/a2a",
                "data": {
                    "card_data": {
                        "name": "copilot",
                        "supportedInterfaces": [{
                            "url": "127.0.0.1:50051",
                            "protocolBinding": "GRPC",
                            "protocolVersion": "1.0",
                        }],
                    },
                    "card_schema_version": "v1.0.0",
                },
            }],
        });
        let candidate = extract_candidate(&record).expect("candidate");
        assert_eq!(candidate.did, "did:key:zGrpc");
        assert_eq!(candidate.a2a_url.as_deref(), Some("http://127.0.0.1:50051"));
        assert_eq!(candidate.a2a_binding, Some(A2ABinding::Grpc));
        assert_eq!(candidate.slim_endpoint, None);
        assert_eq!(
            candidate.unicast_locator().unwrap().display_uri(),
            "grpc://127.0.0.1:50051"
        );
    }

    #[test]
    fn extract_candidate_reads_jsonrpc_and_http_json_bindings() {
        let jsonrpc = serde_json::json!({
            "authors": ["did:key:zJson"],
            "modules": [{
                "name": "integration/a2a",
                "data": {
                    "card_data": {
                        "name": "copilot",
                        "supportedInterfaces": [{
                            "url": "http://127.0.0.1:8080",
                            "protocolBinding": "JSONRPC",
                            "protocolVersion": "1.0",
                        }],
                    },
                    "card_schema_version": "v1.0.0",
                },
            }],
        });
        let candidate = extract_candidate(&jsonrpc).expect("jsonrpc");
        assert_eq!(candidate.a2a_binding, Some(A2ABinding::Jsonrpc));
        assert_eq!(candidate.a2a_url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(
            candidate.unicast_locator().unwrap().display_uri(),
            "jsonrpc://127.0.0.1:8080"
        );

        let rest = serde_json::json!({
            "authors": ["did:key:zRest"],
            "modules": [{
                "name": "integration/a2a",
                "data": {
                    "card_data": {
                        "name": "codex",
                        "supportedInterfaces": [{
                            "url": "127.0.0.1:8081",
                            "protocolBinding": "HTTP+JSON",
                            "protocolVersion": "1.0",
                        }],
                    },
                    "card_schema_version": "v1.0.0",
                },
            }],
        });
        let candidate = extract_candidate(&rest).expect("http+json");
        assert_eq!(candidate.a2a_binding, Some(A2ABinding::HttpJson));
        assert_eq!(candidate.a2a_url.as_deref(), Some("http://127.0.0.1:8081"));
    }

    #[test]
    fn parse_peer_did_accepts_did_key_and_member_spec_form() {
        assert_eq!(
            parse_peer_did("did:key:z6Mkabc").as_deref(),
            Some("did:key:z6Mkabc")
        );
        assert_eq!(
            parse_peer_did("did:did:key:z6Mkabc").as_deref(),
            Some("did:key:z6Mkabc")
        );
        assert_eq!(parse_peer_did("copilot"), None);
        assert_eq!(parse_peer_did("did:"), None);
        assert_eq!(parse_peer_did("did:did:"), None);
        assert_eq!(
            parse_peer_did("  did:key:z6Mkabc  ").as_deref(),
            Some("did:key:z6Mkabc")
        );
    }

    #[test]
    fn locators_skip_empty_urls_and_slim_unicast_binding() {
        let empty = CandidateMember {
            name: "copilot".to_string(),
            did: "did:key:zEmpty".to_string(),
            slim_endpoint: Some("   ".to_string()),
            a2a_url: Some(String::new()),
            a2a_binding: None,
            slim_name: None,
        };
        assert!(empty.slim_locator().is_none());
        assert!(empty.unicast_locator().is_none());

        let slim_as_unicast = CandidateMember {
            name: "copilot".to_string(),
            did: "did:key:zSlim".to_string(),
            slim_endpoint: None,
            a2a_url: Some("http://127.0.0.1:9".to_string()),
            a2a_binding: Some(A2ABinding::Slim),
            slim_name: None,
        };
        assert!(slim_as_unicast.unicast_locator().is_none());
    }

    #[test]
    fn unicast_locator_from_interface_infers_http_and_skips_non_unicast() {
        let http = serde_json::json!({"url": "http://127.0.0.1:9"});
        assert_eq!(
            unicast_locator_from_interface(&http),
            Some((A2ABinding::Grpc, "http://127.0.0.1:9".to_string()))
        );
        let https = serde_json::json!({"url": "https://example.test"});
        assert_eq!(
            unicast_locator_from_interface(&https),
            Some((A2ABinding::Grpc, "https://example.test".to_string()))
        );
        let bare = serde_json::json!({"url": "127.0.0.1:9"});
        assert!(unicast_locator_from_interface(&bare).is_none());
        let slim = serde_json::json!({
            "url": "http://127.0.0.1:9",
            "protocolBinding": "SLIMRPC"
        });
        assert!(unicast_locator_from_interface(&slim).is_none());
        let grpc_scheme = serde_json::json!({
            "url": "grpc://127.0.0.1:9",
            "protocolBinding": "GRPC"
        });
        assert_eq!(
            unicast_locator_from_interface(&grpc_scheme),
            Some((A2ABinding::Grpc, "grpc://127.0.0.1:9".to_string()))
        );
    }

    #[test]
    fn resolve_adapter_peer_requires_dir_for_unknown_did() {
        let (_dir, registry) = temp_registry();
        let err = resolve_adapter_peer("did:key:zMissing", &registry, None).unwrap_err();
        assert!(err.contains("not listening on this host"), "{err}");
        assert!(err.contains("did:key:zMissing"), "{err}");
    }

    fn temp_registry() -> (tempfile::TempDir, crate::local_registry::LocalAdapterRegistry) {
        let dir = tempfile::tempdir().unwrap();
        let registry =
            crate::local_registry::LocalAdapterRegistry::with_dir(dir.path().to_path_buf());
        (dir, registry)
    }

    fn grpc_lease(name: &str, did: &str, url: &str) -> crate::local_registry::LocalAdapterRecord {
        crate::local_registry::LocalAdapterRecord {
            name: name.to_string(),
            did: did.to_string(),
            slim_endpoint: String::new(),
            a2a_url: url.to_string(),
            a2a_binding: A2ABinding::Grpc,
            pid: std::process::id(),
            slim_name: String::new(),
        }
    }

    #[test]
    fn resolve_adapter_peer_uses_local_lease_by_name_or_did() {
        let (_dir, registry) = temp_registry();
        let _lease = registry
            .publish(&grpc_lease(
                "copilot",
                "did:key:zCopilot",
                "http://127.0.0.1:50151",
            ))
            .unwrap();
        let by_name = resolve_adapter_peer("copilot", &registry, None).expect("name");
        assert_eq!(by_name.did, "did:key:zCopilot");
        assert_eq!(
            by_name.a2a_url.as_deref(),
            Some("http://127.0.0.1:50151")
        );
        let by_did = resolve_adapter_peer("did:key:zCopilot", &registry, None).expect("did");
        assert_eq!(by_did.name, "copilot");
        assert_eq!(by_did.a2a_url, by_name.a2a_url);
    }

    #[test]
    fn resolve_adapter_peer_follows_did_after_url_change() {
        let (_dir, registry) = temp_registry();
        let mut record = grpc_lease("copilot", "did:key:zSame", "http://127.0.0.1:50151");
        let _first = registry.publish(&record).unwrap();
        record.a2a_url = "http://127.0.0.1:50152".to_string();
        let _second = registry.publish(&record).unwrap();
        let found = resolve_adapter_peer("did:key:zSame", &registry, None).expect("moved");
        assert_eq!(found.a2a_url.as_deref(), Some("http://127.0.0.1:50152"));
        assert_eq!(found.a2a_binding, Some(A2ABinding::Grpc));
        assert_eq!(found.name, "copilot");
    }

    #[test]
    fn resolve_unicast_locator_follows_did_when_binding_changes() {
        let (_dir, registry) = temp_registry();
        let mut record = grpc_lease("copilot", "did:key:zSame", "http://127.0.0.1:50151");
        let _first = registry.publish(&record).unwrap();
        record.a2a_url = "http://127.0.0.1:8080".to_string();
        record.a2a_binding = A2ABinding::Jsonrpc;
        let _second = registry.publish(&record).unwrap();
        let (peer, locator) =
            resolve_unicast_locator("did:key:zSame", &registry, None).expect("moved");
        assert_eq!(peer.name, "copilot");
        let locator = locator.expect("unicast locator");
        assert_eq!(locator.binding, A2ABinding::Jsonrpc);
        assert_eq!(locator.url, "http://127.0.0.1:8080");
        assert_eq!(locator.display_uri(), "jsonrpc://127.0.0.1:8080");
    }

    #[test]
    fn resolve_locator_returns_slim_node_for_slim_only_lease() {
        let (_dir, registry) = temp_registry();
        let mut record = grpc_lease("copilot", "did:key:zSlim", "");
        record.a2a_url.clear();
        record.slim_endpoint = "127.0.0.1:47357".to_string();
        let _lease = registry.publish(&record).unwrap();
        let (peer, locators) =
            resolve_locator("agntcy/shadi/copilot-a2a", &registry, None).expect("channel alias");
        assert_eq!(peer.did, "did:key:zSlim");
        assert_eq!(locators.len(), 1);
        assert_eq!(locators[0].binding, A2ABinding::Slim);
        assert_eq!(locators[0].display_uri(), "slim://127.0.0.1:47357");
        assert_eq!(peer.preferred_locator(), Some(locators[0].clone()));
    }

    #[test]
    fn a_listener_is_named_after_its_did_key() {
        assert_eq!(
            did_slim_name("did:key:z6MkAbc").as_deref(),
            Some("agntcy/shadi/z6MkAbc-a2a")
        );
        assert_eq!(did_slim_name("did:web:example.com"), None);
        assert_eq!(did_slim_name("did:key:"), None);
        assert_eq!(did_slim_name("did:key:z6/../x"), None);
        assert_eq!(
            peer_slim_name("copilot", Some("did:key:z6MkAbc")),
            "agntcy/shadi/z6MkAbc-a2a"
        );
        assert_eq!(peer_slim_name("copilot", None), "agntcy/shadi/copilot-a2a");
        assert_eq!(
            peer_slim_name("copilot", Some("")),
            "agntcy/shadi/copilot-a2a"
        );
    }

    #[test]
    fn a_local_listener_is_addressed_by_the_name_its_lease_gives() {
        let (_dir, registry) = temp_registry();
        let mut record = grpc_lease("copilot", "did:key:zLeased", "");
        record.slim_endpoint = "127.0.0.1:47357".to_string();
        record.slim_name = "agntcy/shadi/zLeased-a2a".to_string();
        let _lease = registry.publish(&record).unwrap();
        assert_eq!(
            local_slim_name("copilot", &registry),
            "agntcy/shadi/zLeased-a2a"
        );

        // A lease from before agntcy/shadi#563 names no SLIM name: its
        // listener holds its tool's.
        let mut old = grpc_lease("codex", "did:key:zOld", "");
        old.slim_endpoint = "127.0.0.1:47357".to_string();
        let _old = registry.publish(&old).unwrap();
        assert_eq!(
            local_slim_name("codex", &registry),
            "agntcy/shadi/codex-a2a"
        );
        assert_eq!(
            local_slim_name("goose", &registry),
            "agntcy/shadi/goose-a2a"
        );

        // A DID with no lease here: its listener's name comes from the DID.
        let did = shadi_identity::AgentIdentity::generate().unwrap().did();
        let key = did.strip_prefix("did:key:").unwrap();
        assert_eq!(
            local_slim_name(&did, &registry),
            format!("agntcy/shadi/{key}-a2a")
        );

        // Two leases of one agent give one name, not an ambiguity.
        #[cfg(unix)]
        {
            let mut second = record.clone();
            second.pid = std::os::unix::process::parent_id();
            let _second = registry.publish(&second).unwrap();
            assert_eq!(
                local_slim_name("copilot", &registry),
                "agntcy/shadi/zLeased-a2a"
            );
        }
    }

    #[test]
    fn a_listeners_slim_name_is_a_name_for_its_did() {
        let did = shadi_identity::AgentIdentity::generate().unwrap().did();
        let name = did_slim_name(&did).unwrap();
        assert_eq!(did_from_slim_name(&name).as_deref(), Some(did.as_str()));
        assert_eq!(parse_peer_did(&name).as_deref(), Some(did.as_str()));
        // A tool's name is not a DID's, even when it is a valid multibase id.
        assert_eq!(parse_peer_did("agntcy/shadi/copilot-a2a"), None);
        assert_eq!(did_from_slim_name("agntcy/shadi/zLeased-a2a"), None);
    }

    #[test]
    fn a_card_or_workload_gives_the_slim_name_its_listener_holds() {
        assert_eq!(
            slim_url_parts("slim://node:47357/agntcy/shadi/zKey-a2a"),
            Some(("node:47357", Some("agntcy/shadi/zKey-a2a".to_string())))
        );
        assert_eq!(
            slim_url_parts("slim://node:47357"),
            Some(("node:47357", None))
        );
        assert_eq!(
            slim_url_parts("slim://node:47357/agntcy/shadi"),
            Some(("node:47357", None))
        );
        assert_eq!(slim_url_parts("http://node:47357"), None);

        let old = a2a_record("codex", "did:key:zCodex", "node:47357");
        let peer = extract_candidate(&old).unwrap();
        assert_eq!(slim_destination(&peer), "agntcy/shadi/codex-a2a");
    }

    #[test]
    fn an_ambiguous_slim_instance_is_listed_with_its_slim_locator() {
        let slim = CandidateMember {
            name: "codex".to_string(),
            did: "did:key:zCodex".to_string(),
            slim_endpoint: Some("https://node-a:47357".to_string()),
            a2a_url: None,
            a2a_binding: None,
            slim_name: None,
        };
        let row = instance_row(&slim);
        assert!(row.ends_with("slim://node-a:47357"), "{row}");
        let at = A2ALocator::parse("slim://node-a:47357").unwrap();
        assert!(has_locator(&slim, &at), "the listed locator picks it");
    }

    #[test]
    fn resolve_adapter_peer_rejects_ambiguous_did_and_missing_name() {
        let (_dir, registry) = temp_registry();
        let _a = registry
            .publish(&grpc_lease(
                "copilot",
                "did:key:zShared",
                "http://127.0.0.1:50151",
            ))
            .unwrap();
        let _b = registry
            .publish(&grpc_lease(
                "codex",
                "did:key:zShared",
                "http://127.0.0.1:50152",
            ))
            .unwrap();
        let err = resolve_adapter_peer("did:key:zShared", &registry, None).unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        let missing = resolve_adapter_peer("goose", &registry, None).unwrap_err();
        assert!(missing.contains("did:key"), "{missing}");
    }

    #[test]
    fn extract_candidate_returns_none_without_authors() {
        let mut record = a2a_record("copilot", "did:key:z6Mk...", "127.0.0.1:47357");
        record.as_object_mut().unwrap().remove("authors");
        assert!(extract_candidate(&record).is_none());
    }

    #[test]
    fn extract_candidate_returns_none_without_a2a_module() {
        let record = serde_json::json!({"authors": ["did:key:z6Mk..."], "modules": []});
        assert!(extract_candidate(&record).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn runtime_discovery_gets_no_dir_credentials() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("env.log");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(
            &path,
            format!("#!/bin/sh\nenv | grep ^DIRECTORY_CLIENT_ > '{}'\necho '[]'\n", log.display()),
        )
        .expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        std::env::set_var("SHADI_DIRCTL_BINARY", &path);
        std::env::set_var("DIRECTORY_CLIENT_AUTH_MODE", "github");
        std::env::set_var("DIRECTORY_CLIENT_GITHUB_TOKEN", "dir-token");
        std::env::set_var("DIRECTORY_CLIENT_AUTH_TOKEN", "oidc-token");

        let result = RunningAgentSource {
            skills: Vec::new(),
            runtime: DirLookupOptions {
                gh_token: Some("passed-token".to_string()),
                ..test_dir()
            },
        }
        .resolve();

        for name in [
            "SHADI_DIRCTL_BINARY",
            "DIRECTORY_CLIENT_AUTH_MODE",
            "DIRECTORY_CLIENT_GITHUB_TOKEN",
            "DIRECTORY_CLIENT_AUTH_TOKEN",
        ] {
            std::env::remove_var(name);
        }
        assert!(result.expect("no workloads").is_empty());
        let env = std::fs::read_to_string(&log).expect("dirctl was called");
        assert_eq!(env.trim(), "DIRECTORY_CLIENT_AUTH_MODE=insecure");
    }

    #[test]
    #[cfg(unix)]
    fn dirctl_does_not_inherit_shadi_secrets() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("env.log");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nenv | grep -E '^(SHADI_AGENT_KEY|SLIM_HUMAN_SEED|DIRECTORY_CLIENT_GITHUB_TOKEN)=' >> '{}'\necho '[]'\n",
                log.display()
            ),
        )
        .expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        std::env::set_var("SHADI_DIRCTL_BINARY", &path);
        std::env::set_var("SHADI_AGENT_KEY", "agent-key");
        std::env::set_var("SLIM_HUMAN_SEED", "seed");

        let searched = search_cids(&["--skill", "s"], &test_dir());
        let listed = RunningAgentSource {
            skills: Vec::new(),
            runtime: test_dir(),
        }
        .resolve();
        let pulled = pull_record_json("cid", &test_dir());

        for name in ["SHADI_DIRCTL_BINARY", "SHADI_AGENT_KEY", "SLIM_HUMAN_SEED"] {
            std::env::remove_var(name);
        }
        assert!(searched.is_ok() && listed.is_ok() && pulled.is_ok());
        let env = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(env, "");
    }

    /// The bug this guards: the limit was applied to the raw list, so one
    /// agent announcing itself repeatedly pushed the others off the page.
    #[test]
    #[cfg(unix)]
    fn repeated_announcements_do_not_crowd_out_other_agents() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let workload = |name: &str, did: &str, endpoint: &str| {
            serde_json::json!({
                "name": name,
                "labels": { "org.agntcy/agent-type": "a2a" },
                "annotations": {
                    "agntcy.dir/identity": did,
                    "org.agntcy/slim-endpoint": endpoint
                },
                "locators": []
            })
        };
        let workloads = serde_json::json!([
            workload("noisy", "did:key:zNoisy", "node:47357"),
            workload("noisy", "did:key:zNoisy", "https://node:47357"),
            workload("noisy", "did:key:zNoisy", "slim://node:47357/"),
            workload("wanted", "did:key:zWanted", "node:47358"),
        ]);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(
            &path,
            format!("#!/bin/sh\ncat <<'JSON'\n{workloads}\nJSON\n"),
        )
        .expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        std::env::set_var("SHADI_DIRCTL_BINARY", &path);

        let resolved = RunningAgentSource {
            skills: Vec::new(),
            runtime: DirLookupOptions {
                limit: 2,
                ..test_dir()
            },
        }
        .resolve();
        std::env::remove_var("SHADI_DIRCTL_BINARY");

        let names: Vec<String> = resolved
            .expect("resolve")
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(
            names,
            ["noisy", "wanted"],
            "an agent takes one slot however often it announces"
        );
    }

    fn test_dir() -> DirLookupOptions {
        DirLookupOptions {
            server_addr: "localhost:9999".to_string(),
            gh_token: None,
            limit: 10,
        }
    }

    #[test]
    #[cfg(unix)]
    fn parse_member_spec_skill_builds_a_working_skill_search_source() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let record = a2a_record("copilot", "did:key:z6Mk...", "127.0.0.1:47357");
        let (script, _dir) = fake_dirctl_script("bafkreitest", &record.to_string());
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let source =
            parse_member_spec("skill:code_generation/implementation", &test_dir()).expect("parse");
        let candidates = source.resolve().expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "copilot");
    }

    #[test]
    #[cfg(unix)]
    fn parse_member_spec_did_builds_a_working_did_lookup_source() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let record = a2a_record("claude-code", "did:key:z6Mkagent", "127.0.0.1:47560");
        let (script, _dir) = fake_dirctl_script("bafkreiagent", &record.to_string());
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let source = parse_member_spec("did:did:key:z6Mkagent", &test_dir()).expect("parse");
        let candidates = source.resolve().expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].did, "did:key:z6Mkagent");
    }

    #[test]
    fn parse_member_spec_explicit_with_endpoint() {
        let source =
            parse_member_spec("explicit:avatar=did:key:human@127.0.0.1:47560", &test_dir())
                .expect("parse");
        let candidates = source.resolve().expect("resolve");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "avatar");
        assert_eq!(candidates[0].did, "did:key:human");
        assert_eq!(
            candidates[0].slim_endpoint.as_deref(),
            Some("127.0.0.1:47560")
        );
    }

    #[test]
    fn parse_member_spec_explicit_without_endpoint() {
        let source =
            parse_member_spec("explicit:avatar=did:key:human", &test_dir()).expect("parse");
        let candidates = source.resolve().expect("resolve");
        assert_eq!(candidates[0].slim_endpoint, None);
    }

    #[test]
    fn parse_member_spec_rejects_unknown_prefix() {
        assert!(parse_member_spec("bogus:whatever", &test_dir()).is_err());
    }

    #[test]
    fn parse_member_spec_rejects_explicit_without_equals() {
        assert!(parse_member_spec("explicit:avatar", &test_dir()).is_err());
    }

    #[test]
    fn parse_member_spec_rejects_empty_skill_name() {
        let err = parse_member_spec("skill:", &test_dir()).err().unwrap();
        assert!(err.contains("needs a skill name"));
    }

    #[test]
    fn parse_member_spec_rejects_empty_did() {
        let err = parse_member_spec("did:", &test_dir()).err().unwrap();
        assert!(err.contains("needs a DID"));
    }

    #[test]
    fn parse_member_spec_rejects_explicit_with_empty_name() {
        let err = parse_member_spec("explicit:=did:key:human", &test_dir())
            .err()
            .unwrap();
        assert!(err.contains("needs a name"));
    }

    #[test]
    fn parse_member_spec_rejects_explicit_with_empty_did() {
        let err = parse_member_spec("explicit:avatar=", &test_dir())
            .err()
            .unwrap();
        assert!(err.contains("needs a DID"));
    }

    #[test]
    fn resolve_members_concatenates_multiple_specs() {
        let specs = vec![
            "explicit:avatar=did:key:human".to_string(),
            "explicit:claude-code=did:key:agent@127.0.0.1:47560".to_string(),
        ];
        let resolved = resolve_members(&specs, &test_dir()).expect("resolve");
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].name, "avatar");
        assert_eq!(resolved[1].name, "claude-code");
    }

    #[test]
    fn explicit_list_source_returns_configured_entries_verbatim() {
        let entries = vec![
            CandidateMember {
                name: "avatar".to_string(),
                did: "did:key:human".to_string(),
                slim_endpoint: None,
                a2a_url: None,
                a2a_binding: None,
                slim_name: None,
            },
            CandidateMember {
                name: "claude-code".to_string(),
                did: "did:key:agent".to_string(),
                slim_endpoint: Some("127.0.0.1:47560".to_string()),
                a2a_url: None,
                a2a_binding: None,
                slim_name: None,
            },
        ];
        let source = ExplicitListSource {
            entries: entries.clone(),
        };
        assert_eq!(source.resolve().expect("resolve"), entries);
    }

    // ── dirctl-backed sources against a fake dirctl script ────────────────────
    //
    // These tests mutate the process-global SHADI_DIRCTL_BINARY env var, so
    // they share a crate-wide lock with dir_registry's own dirctl-faking tests
    // rather than a module-local one — two different locks guarding the same
    // global would race under parallel test execution.

    use crate::dir_registry::dirctl_env_lock as env_lock;

    /// A fake `dirctl` that responds to `search ... --output jsonl` with one
    /// CID and to `pull <cid> ... --output json` with a full a2a-module record,
    /// so `SkillSearchSource`/`DidLookupSource` can be exercised end to end
    /// without a real Directory server.
    /// Wait out the ETXTBSY window after writing an executable.
    ///
    /// Writing a file and then exec'ing it is racy in a threaded test binary:
    /// a child forked by another test inherits the writable fd for the instant
    /// before its own exec, and exec'ing the file inside that window is
    /// refused. The production code under test execs whatever path an env var
    /// names, so the invocation cannot be routed through a shell here — probe
    /// until the kernel allows the exec instead.
    /// True when a spawn failed because the file is still open for writing.
    ///
    /// Split out so the decision is testable without manufacturing the race:
    /// Linux reports ETXTBSY for a writable fd held anywhere, macOS does not.
    #[cfg(unix)]
    fn is_text_file_busy(err: &std::io::Error) -> bool {
        // ETXTBSY, 26 on both Linux and macOS.
        err.raw_os_error() == Some(26)
    }

    #[cfg(unix)]
    fn wait_until_executable(path: &std::path::Path) {
        for _ in 0..200 {
            let Err(err) = std::process::Command::new(path)
                .arg("--shadi-exec-probe")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            else {
                return;
            };
            if !is_text_file_busy(&err) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_a_busy_text_file_is_worth_waiting_for() {
        assert!(is_text_file_busy(&std::io::Error::from_raw_os_error(26)));
        assert!(!is_text_file_busy(&std::io::Error::from_raw_os_error(2)));
        assert!(!is_text_file_busy(&std::io::Error::other("nope")));
    }

    #[cfg(unix)]
    #[test]
    fn waiting_gives_up_on_a_failure_that_is_not_the_race() {
        // ENOENT, not ETXTBSY: there is nothing to wait for, so this must
        // return rather than spin for a second.
        let started = std::time::Instant::now();
        wait_until_executable(std::path::Path::new("/nonexistent-shadi-exec-probe"));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "should not retry a spawn failure it cannot fix"
        );
    }

    #[cfg(unix)]
    #[test]
    fn waiting_returns_once_the_script_can_run() {
        let (path, _dir) = fake_dirctl_script_search_fails();
        wait_until_executable(&path);
        assert!(
            std::process::Command::new(&path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok(),
            "the script should be runnable once the wait returns"
        );
    }

    #[cfg(unix)]
    #[test]
    #[cfg(unix)]
    fn a2a_agent_search_asks_dirctl_for_the_a2a_module_and_each_skill() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("args.log");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(
            &path,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n", log.display()),
        )
        .expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        std::env::set_var("SHADI_DIRCTL_BINARY", &path);

        let result = A2AAgentSearchSource {
            skills: vec![
                "software_engineering/code_generation".to_string(),
                "language_processing/language_generation/summarization".to_string(),
            ],
            dir: test_dir(),
        }
        .resolve();

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert!(result.expect("no records").is_empty());
        let args: Vec<String> = std::fs::read_to_string(&log)
            .expect("dirctl was called")
            .lines()
            .skip_while(|a| *a != "search") // after wait_until_executable's probe
            .map(str::to_string)
            .collect();
        let pair = |flag: &str, value: &str| {
            args.windows(2).any(|w| w[0] == flag && w[1] == value)
        };
        assert_eq!(args.first().map(String::as_str), Some("search"), "{args:?}");
        assert!(pair("--module", "integration/a2a"), "{args:?}");
        assert!(pair("--skill", "software_engineering/code_generation"), "{args:?}");
        assert!(
            pair("--skill", "language_processing/language_generation/summarization"),
            "{args:?}"
        );
    }

    #[cfg(unix)]
    fn fake_dirctl_script(cid: &str, record_json: &str) -> (std::path::PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fake_dirctl.sh");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  search) echo '"{cid}"' ;;
  pull) echo '{record_json}' ;;
  *) exit 1 ;;
esac
"#
        );
        std::fs::write(&path, script).expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        (path, dir)
    }

    /// A fake `dirctl` where `search` always reports one CID, but the
    /// caller controls what `pull` does with it — exits with `pull_exit`,
    /// printing `pull_stdout`. Used to exercise `pull_record_json`'s and
    /// `resolve_via_dirctl_query`'s failure/skip branches.
    #[cfg(unix)]
    fn fake_dirctl_script_pull_behavior(
        cid: &str,
        pull_exit: i32,
        pull_stdout: &str,
    ) -> (std::path::PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fake_dirctl.sh");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  search) echo '"{cid}"' ;;
  pull) echo '{pull_stdout}'; exit {pull_exit} ;;
  *) exit 1 ;;
esac
"#
        );
        std::fs::write(&path, script).expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        (path, dir)
    }

    /// A fake `dirctl` where `search` itself fails (nonzero exit).
    #[cfg(unix)]
    fn fake_dirctl_script_search_fails() -> (std::path::PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(&path, "#!/bin/sh\necho 'boom' >&2\nexit 1\n").expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        (path, dir)
    }

    #[test]
    #[cfg(unix)]
    fn skill_search_source_resolves_candidate_via_search_then_pull() {
        let _guard = env_lock().lock().expect("lock");
        let record = a2a_record("copilot", "did:key:z6Mk...", "127.0.0.1:47357");
        let (script, _dir) = fake_dirctl_script("bafkreitest", &record.to_string());
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let source = SkillSearchSource {
            skill: "code_generation/implementation".to_string(),
            dir: DirLookupOptions {
                server_addr: "localhost:9999".to_string(),
                gh_token: Some("tok".to_string()),
                limit: 10,
            },
        };
        let candidates = source.resolve().expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "copilot");
        assert_eq!(candidates[0].did, "did:key:z6Mk...");
    }

    #[test]
    #[cfg(unix)]
    fn search_cids_returns_err_when_search_exits_nonzero() {
        let _guard = env_lock().lock().expect("lock");
        let (script, _dir) = fake_dirctl_script_search_fails();
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let result = search_cids(&["--skill", "x"], &test_dir());

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        let err = result.unwrap_err();
        assert!(err.contains("boom"));
    }

    #[test]
    #[cfg(unix)]
    fn resolve_via_dirctl_query_skips_a_cid_that_pulls_but_has_no_usable_card() {
        let _guard = env_lock().lock().expect("lock");
        // Pull succeeds, but the record has neither `authors` nor an
        // `integration/a2a` module — extract_candidate returns None, so
        // this CID is skipped rather than producing a bogus candidate.
        let (script, _dir) = fake_dirctl_script_pull_behavior("bafkreiempty", 0, "{}");
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let candidates = resolve_via_dirctl_query(&["--skill", "x"], &test_dir()).expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert!(candidates.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn resolve_via_dirctl_query_skips_a_cid_whose_pull_fails() {
        let _guard = env_lock().lock().expect("lock");
        let (script, _dir) = fake_dirctl_script_pull_behavior("bafkreifail", 1, "pull boom");
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let candidates = resolve_via_dirctl_query(&["--skill", "x"], &test_dir()).expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert!(candidates.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn did_lookup_source_resolves_candidate_via_author_search() {
        let _guard = env_lock().lock().expect("lock");
        let record = a2a_record("claude-code", "did:key:z6Mkagent", "127.0.0.1:47560");
        let (script, _dir) = fake_dirctl_script("bafkreiagent", &record.to_string());
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let source = DidLookupSource {
            did: "did:key:z6Mkagent".to_string(),
            dir: DirLookupOptions {
                server_addr: "localhost:9999".to_string(),
                gh_token: None,
                limit: 10,
            },
        };
        let candidates = source.resolve().expect("resolve");

        std::env::remove_var("SHADI_DIRCTL_BINARY");

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "claude-code");
        assert_eq!(
            candidates[0].slim_endpoint.as_deref(),
            Some("127.0.0.1:47560")
        );
    }

    #[test]
    #[cfg(unix)]
    fn resolve_adapter_peer_reports_dir_miss_when_card_did_differs() {
        let _guard = env_lock().lock().expect("lock");
        let record = a2a_record("copilot", "did:key:zOther", "127.0.0.1:47357");
        let (script, _dir) = fake_dirctl_script("bafkreiother", &record.to_string());
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);
        let (_tmp, registry) = temp_registry();
        let err = resolve_adapter_peer("did:key:zWanted", &registry, Some(&test_dir())).unwrap_err();
        std::env::remove_var("SHADI_DIRCTL_BINARY");
        assert!(err.contains("was not found"), "{err}");
        assert!(err.contains("did:key:zWanted"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn an_unreadable_dir_record_isnt_reported_as_missing() {
        let _guard = env_lock().lock().expect("lock");
        let (script, _dir) = fake_dirctl_script_pull_behavior("bafkreiwanted", 1, "pull failed");
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);
        let (_tmp, registry) = temp_registry();
        let err = resolve_adapter_peer("did:key:zWanted", &registry, Some(&test_dir())).unwrap_err();
        std::env::remove_var("SHADI_DIRCTL_BINARY");
        assert!(err.contains("could not be read"), "{err}");
        assert!(!not_in_directory(&err), "{err}");
    }

    #[test]
    fn search_cids_returns_dirctl_not_found_when_missing() {
        let _guard = env_lock().lock().expect("lock");
        std::env::set_var("SHADI_DIRCTL_BINARY", "/nonexistent/shadi_test_dirctl");
        let result = search_cids(
            &["--skill", "x"],
            &DirLookupOptions {
                server_addr: "localhost:9999".to_string(),
                gh_token: None,
                limit: 10,
            },
        );
        std::env::remove_var("SHADI_DIRCTL_BINARY");
        assert!(result.is_err());
    }

    #[test]
    fn running_spec_parses_to_runtime_discovery() {
        assert!(parse_member_spec("running:software_engineering/*", &test_dir()).is_ok());
        assert!(parse_member_spec("running:", &test_dir()).is_err());
    }

    #[test]
    fn running_candidates_are_announced_listeners_with_a_did() {
        let workloads = serde_json::json!([
            {
                "id": "copilot-xyz-1", "name": "copilot", "runtime": "process",
                "labels": { "org.agntcy/discover": "true", "org.agntcy/agent-type": "a2a" },
                "annotations": {
                    "agntcy.dir/identity": "did:key:zCopilot",
                    "org.agntcy/a2a-binding": "HTTP+JSON"
                },
                "locators": [
                    { "protocol": "slim", "url": "slim://127.0.0.1:47357/agntcy/shadi/copilot-a2a" },
                    { "protocol": "http", "url": "http://127.0.0.1:19960" }
                ]
            },
            {
                "id": "94d1", "name": "agentbridge-container-debugger-1", "runtime": "docker",
                "labels": { "org.agntcy/discover": "true", "org.agntcy/agent-type": "a2a" },
                "locators": [{ "protocol": "tcp", "url": "tcp://0.0.0.0:18443" }]
            }
        ]);

        let candidates = running_candidates(workloads.to_string().as_bytes()).unwrap();
        assert_eq!(candidates.len(), 1, "the container has no DID");
        let c = &candidates[0];
        assert_eq!(
            (c.name.as_str(), c.did.as_str()),
            ("copilot", "did:key:zCopilot")
        );
        assert_eq!(c.slim_endpoint.as_deref(), Some("127.0.0.1:47357"));
        assert_eq!(c.a2a_url.as_deref(), Some("http://127.0.0.1:19960"));
        assert_eq!(c.a2a_binding, Some(A2ABinding::HttpJson));
        assert!(running_candidates(b"not json").is_err());
    }

    #[test]
    fn running_candidates_read_dirctl_1_8_summaries() {
        // dirctl 1.8.0 prints a summary with the workload nested in `workload`.
        let summaries = serde_json::json!([{
            "id": "codex-1", "name": "codex", "runtime": "process", "type": "process",
            "locators": [{ "protocol": "slim", "url": "slim://node:47357/agntcy/shadi/codex-a2a" }],
            "agent": { "name": "codex" },
            "workload": {
                "id": "codex-1", "name": "codex", "runtime": "process",
                "labels": { "org.agntcy/discover": "true", "org.agntcy/agent-type": "a2a" },
                "annotations": {
                    "agntcy.dir/identity": "did:key:zCodex",
                    "org.agntcy/slim-endpoint": "http://node:47357"
                },
                "locators": [{ "protocol": "slim", "url": "slim://node:47357/agntcy/shadi/codex-a2a" }]
            }
        }]);

        let candidates = running_candidates(summaries.to_string().as_bytes()).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].did, "did:key:zCodex");
        assert_eq!(
            candidates[0].slim_endpoint.as_deref(),
            Some("http://node:47357"),
            "the annotated endpoint keeps its scheme"
        );
        assert_eq!(
            candidates[0].slim_name.as_deref(),
            Some("agntcy/shadi/codex-a2a")
        );
    }

    #[test]
    fn workload_fields_that_could_forge_entries_are_dropped() {
        let workload = |name: &str, did: &str, url: &str| {
            serde_json::json!({
                "name": name,
                "labels": { "org.agntcy/agent-type": "a2a" },
                "annotations": {
                    "agntcy.dir/identity": did,
                    "org.agntcy/a2a-binding": "HTTP+JSON"
                },
                "locators": [{ "protocol": "http", "url": url }]
            })
        };
        let ok = "http://127.0.0.1:1";
        let cases = [
            ("comma in DID", workload("a", "did:key:zA,did:key:zB", ok)),
            ("NUL in DID", workload("a", "did:key:zA\u{0}", ok)),
            ("not a DID", workload("a", "zA", ok)),
            ("newline in name", workload("a\nb  did:key:zFake", "did:key:zA", ok)),
            ("unsafe name", workload("-a", "did:key:zA", ok)),
        ];
        for (what, w) in cases {
            assert!(candidate_from_workload(&w).is_none(), "{what}");
        }

        // A non-http locator is ignored, leaving nothing to reach.
        assert!(candidate_from_workload(&workload("a", "did:key:zA", "file:///etc/x")).is_none());
        assert!(candidate_from_workload(&workload("a", "did:key:zA", ok)).is_some());
    }

    #[test]
    fn only_a_refused_connection_means_no_runtime_is_running() {
        assert!(runtime_not_running(
            "rpc error: code = Unavailable desc = connection error: dial tcp 127.0.0.1:8888: \
             connect: connection refused"
        ));
        assert!(!runtime_not_running(
            "rpc error: code = Unavailable desc = connection error: desc = \"transport: \
             authentication handshake failed: tls: failed to verify certificate\""
        ));
        assert!(!runtime_not_running("rpc error: code = Unavailable desc = no answer"));
    }

    #[cfg(unix)]
    #[test]
    fn a_runtime_that_doesnt_answer_is_given_up_on() {
        let mut cmd = Command::new("sleep");
        cmd.arg("5");
        let started = std::time::Instant::now();
        let err = run_bounded(cmd, std::time::Duration::from_millis(200), 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "head -c 4096 /dev/zero"]);
        let err = run_bounded(cmd, std::time::Duration::from_secs(5), 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // It exits at once, but a helper it started keeps stdout open.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 5 & echo '[]'"]);
        let started = std::time::Instant::now();
        let err = run_bounded(cmd, std::time::Duration::from_millis(300), 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    #[cfg(unix)]
    fn running_specs_ask_the_runtime_without_the_dir_token() {
        let _guard = crate::dir_registry::dirctl_env_lock().lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("args.log");
        let path = dir.path().join("fake_dirctl.sh");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nenv | grep -c GITHUB_TOKEN >> '{}'\necho '[]'\n",
                log.display(),
                log.display()
            ),
        )
        .expect("write script");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_executable(&path);
        std::env::set_var("SHADI_DIRCTL_BINARY", &path);

        let dir_opts = DirLookupOptions {
            server_addr: "prod.example:443".to_string(),
            gh_token: Some("ghp_secret".to_string()),
            limit: 10,
        };
        let result = parse_member_spec_at("running:*", &dir_opts, "lab:8888")
            .expect("parse")
            .resolve();

        std::env::remove_var("SHADI_DIRCTL_BINARY");
        assert!(result.expect("resolve").is_empty());
        let logged = std::fs::read_to_string(&log).expect("dirctl was called");
        let args: Vec<&str> = logged.lines().skip_while(|a| *a != "runtime").collect();
        assert!(args.windows(2).any(|w| w == ["--server-addr", "lab:8888"]), "{args:?}");
        assert!(!logged.contains("prod.example"), "{logged}");
        assert!(!logged.contains("ghp_secret"), "{logged}");
    }

    #[test]
    fn an_annotated_slim_endpoint_leaves_the_unicast_locator_alone() {
        let workloads = serde_json::json!([{
            "name": "codex",
            "labels": { "org.agntcy/agent-type": "a2a" },
            "annotations": {
                "agntcy.dir/identity": "did:key:zCodex",
                "org.agntcy/a2a-binding": "HTTP+JSON",
                "org.agntcy/slim-endpoint": "https://node:47357"
            },
            "locators": [
                { "protocol": "slim", "url": "slim://node:47357/agntcy/shadi/codex-a2a" },
                { "protocol": "http", "url": "http://127.0.0.1:19960" }
            ]
        }]);

        let candidates = running_candidates(workloads.to_string().as_bytes()).unwrap();
        let c = &candidates[0];
        assert_eq!(c.slim_endpoint.as_deref(), Some("https://node:47357"));
        assert_eq!(c.a2a_url.as_deref(), Some("http://127.0.0.1:19960"));
        assert_eq!(c.a2a_binding, Some(A2ABinding::HttpJson));
    }

    #[cfg(unix)]
    #[test]
    fn find_running_peer_matches_by_name_or_did_through_dir_runtime() {
        let _guard = env_lock().lock().expect("lock");
        let workload = |port: u16| {
            serde_json::json!({
                "name": "copilot",
                "labels": { "org.agntcy/agent-type": "a2a" },
                "annotations": {
                    "agntcy.dir/identity": "did:key:zCopilot",
                    "org.agntcy/a2a-binding": "HTTP+JSON"
                },
                "locators": [{ "protocol": "http", "url": format!("http://127.0.0.1:{port}") }]
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("dirctl");
        let one = serde_json::json!([workload(1)]).to_string();
        std::fs::write(&script, format!("#!/bin/sh\necho '{one}'\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        wait_until_executable(&script);
        std::env::set_var("SHADI_DIRCTL_BINARY", &script);

        let by_name = find_running_peer("copilot", &test_dir()).unwrap().unwrap();
        let by_did = find_running_peer("did:key:zCopilot", &test_dir())
            .unwrap()
            .unwrap();
        let none = find_running_peer("codex", &test_dir()).unwrap();

        // Two workloads announcing the same agent at the same locator are one.
        let same = serde_json::json!([workload(1), workload(1)]).to_string();
        std::fs::write(&script, format!("#!/bin/sh\necho '{same}'\n")).unwrap();
        let deduplicated = find_running_peer("copilot", &test_dir()).unwrap();

        let two = serde_json::json!([workload(1), workload(2)]).to_string();
        std::fs::write(&script, format!("#!/bin/sh\necho '{two}'\n")).unwrap();
        let ambiguous = find_running_peer("copilot", &test_dir()).unwrap_err();
        let at = A2ALocator::parse("http://127.0.0.1:2").unwrap();
        let picked = find_running_peer_at("did:key:zCopilot", &test_dir(), Some(&at))
            .unwrap()
            .unwrap();
        let elsewhere = A2ALocator::parse("http://127.0.0.1:3").unwrap();
        let still_ambiguous =
            find_running_peer_at("copilot", &test_dir(), Some(&elsewhere)).unwrap_err();
        std::env::remove_var("SHADI_DIRCTL_BINARY");

        // Picked by URL, with its announced name and binding.
        assert_eq!(picked.name, "copilot");
        assert_eq!(picked.a2a_url.as_deref(), Some("http://127.0.0.1:2"));
        assert_eq!(picked.a2a_binding, Some(A2ABinding::HttpJson));
        assert!(still_ambiguous.contains("ambiguous"), "{still_ambiguous}");

        assert_eq!(by_name.a2a_url.as_deref(), Some("http://127.0.0.1:1"));
        assert_eq!(by_did.did, "did:key:zCopilot");
        assert!(none.is_none());
        assert!(deduplicated.is_some(), "identical instances aren't ambiguous");
        assert!(ambiguous.contains("ambiguous"), "{ambiguous}");
    }

    /// The bug this guards: a workload spells its endpoint as it likes, and
    /// comparing those strings split one agent into two ambiguous matches.
    #[test]
    fn endpoint_spelling_does_not_split_one_agent() {
        let slim_at = |endpoint: &str| CandidateMember {
            name: "copilot".to_string(),
            did: "did:key:zCopilot".to_string(),
            slim_endpoint: Some(endpoint.to_string()),
            a2a_url: None,
            a2a_binding: None,
            slim_name: None,
        };
        let plain = slim_at("node:47357");
        for other in [
            "https://node:47357",
            "https://node:47357/",
            "http://node:47357",
            "slim://node:47357",
        ] {
            assert!(plain.same_agent(&slim_at(other)), "{other}");
        }
        assert!(!plain.same_agent(&slim_at("node:47358")));

        let http_at = |url: &str| CandidateMember {
            name: "copilot".to_string(),
            did: "did:key:zCopilot".to_string(),
            slim_endpoint: None,
            a2a_url: Some(url.to_string()),
            a2a_binding: Some(A2ABinding::HttpJson),
            slim_name: None,
        };
        assert!(http_at("http://127.0.0.1:9").same_agent(&http_at("http://127.0.0.1:9/")));
        assert!(!http_at("http://127.0.0.1:9").same_agent(&http_at("http://127.0.0.1:8")));
    }
}
