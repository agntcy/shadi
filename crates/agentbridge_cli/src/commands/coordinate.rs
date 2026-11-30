use agentbridge::{
    adapter::CliToolAdapter,
    adapters::generic_stdio::GenericStdioAdapter,
    local_registry::LocalAdapterRegistry,
    mas::{
        derive, infer_pattern, parse_announce, parse_converge_vote, AgentId, AssemblySession,
        CascadeEngine, CascadeEngineConfig, ConvergeBallot, ConvergeController, ConvergeHalt,
        ConvergeSurface, CoordinationEngine, Derivation, DevelopmentEngine,
        DevelopmentEngineConfig, Epoch, EventId, EventMetadata, EventOutcome, EventSource,
        MasRuntime, PatternKind, PreferenceEngine, PreferenceEngineConfig, ResourceEngine,
        ResourceEngineConfig, SemanticEvent, SemanticPayload, UpdateRule,
    },
    member_source::{
        has_locator, parse_peer_did, peer_slim_name, pick_running_peer, runtime_not_running,
        slim_destination, CandidateMember, DirLookupOptions, MemberSource, RunningAgentSource,
    },
    open_profile_adapter,
};
use shadi_a2a::A2ALocator;
use shadi_mas::{
    experiments::{LiveA2ATaskAdapter, LiveA2ATaskAdapterConfig},
    TaskAdapter, ToolAdapter, ToolCall, ToolProvider, ToolResult,
};
use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

/// One finalized epoch, as the controller scored it.
struct EpochRecord {
    epoch: u64,
    metric: f64,
    delta: f64,
    improved: bool,
}

/// One agent's ASSEMBLY rule, scored against its class's reference.
struct DerivationRecord {
    agent: String,
    rule: Option<String>,
    derivation: Derivation,
}

/// How faithfully one agent applied its own rule in CONVERGE: the gap between
/// what it announced and what its rule gives, and the gap to the reference.
#[derive(Default)]
struct ExecutionRecord {
    announcements: usize,
    max_rule_gap: f64,
    rule_gap_sum: f64,
    reference_gap_sum: f64,
}

impl ExecutionRecord {
    fn record(&mut self, announced: f64, own_rule: Option<f64>, reference: Option<f64>) {
        self.announcements += 1;
        if let Some(expected) = own_rule {
            let gap = (announced - expected).abs();
            self.max_rule_gap = self.max_rule_gap.max(gap);
            self.rule_gap_sum += gap;
        }
        if let Some(reference) = reference {
            self.reference_gap_sum += (announced - reference).abs();
        }
    }

    fn mean(&self, sum: f64) -> f64 {
        if self.announcements == 0 {
            0.0
        } else {
            sum / self.announcements as f64
        }
    }
}

/// What a coordination run produced, for `--report`.
///
/// Derivation (did the agent find the rule?) and execution (did it apply its
/// own rule?) are reported apart, so a wrong rule applied faithfully is not
/// mistaken for a right rule applied badly.
#[derive(Default)]
struct RunSummary {
    halt: String,
    epochs: Vec<EpochRecord>,
    terminal_metric: Option<f64>,
    lower_is_better: bool,
    agent_values: Vec<(String, f64)>,
    applied: usize,
    finalized: usize,
    rejected: usize,
    deferred: usize,
    reprompted: usize,
    unreadable_announcements: usize,
    derivations: Vec<DerivationRecord>,
    execution: Vec<(String, ExecutionRecord)>,
}

impl RunSummary {
    fn unmapped() -> Self {
        Self {
            halt: "unmapped".to_string(),
            ..Self::default()
        }
    }
}

fn write_report(
    path: &str,
    session: &str,
    pattern: PatternKind,
    summary: &RunSummary,
) -> anyhow::Result<()> {
    let epochs: Vec<serde_json::Value> = summary
        .epochs
        .iter()
        .map(|e| {
            serde_json::json!({
                "epoch": e.epoch,
                "metric": e.metric,
                "delta": e.delta,
                "improved": e.improved,
            })
        })
        .collect();
    let agent_values: serde_json::Map<String, serde_json::Value> = summary
        .agent_values
        .iter()
        .map(|(id, v)| (id.clone(), serde_json::json!(v)))
        .collect();
    let derivation: serde_json::Map<String, serde_json::Value> = summary
        .derivations
        .iter()
        .map(|d| {
            let (worst_gap, error) = match &d.derivation {
                Derivation::Differs { worst_gap } => (Some(*worst_gap), None),
                Derivation::Invalid(err) => (None, Some(err.clone())),
                _ => (None, None),
            };
            let entry = serde_json::json!({
                "rule": d.rule,
                "verdict": d.derivation.as_str(),
                "worst_gap": worst_gap,
                "error": error,
            });
            (d.agent.clone(), entry)
        })
        .collect();
    let execution: serde_json::Map<String, serde_json::Value> = summary
        .execution
        .iter()
        .map(|(agent, e)| {
            let entry = serde_json::json!({
                "announcements": e.announcements,
                "max_rule_gap": e.max_rule_gap,
                "mean_rule_gap": e.mean(e.rule_gap_sum),
                "mean_reference_gap": e.mean(e.reference_gap_sum),
            });
            (agent.clone(), entry)
        })
        .collect();
    let doc = serde_json::json!({
        "session": session,
        "pattern": pattern.as_str(),
        "halt": summary.halt,
        "epochs": epochs,
        "terminal_metric": summary.terminal_metric,
        "lower_is_better": summary.lower_is_better,
        "agent_values": agent_values,
        "derivation": derivation,
        "execution": execution,
        "counters": {
            "applied": summary.applied,
            "finalized": summary.finalized,
            "rejected": summary.rejected,
            "deferred": summary.deferred,
            "reprompted": summary.reprompted,
            "unreadable_announcements": summary.unreadable_announcements,
        },
    });
    std::fs::write(path, serde_json::to_string_pretty(&doc)? + "\n")
        .map_err(|e| anyhow::anyhow!("failed to write report to {path}: {e}"))
}

struct AgentEntry {
    id: AgentId,
    tool: Arc<dyn ToolAdapter>,
}

/// Run autonomous multi-round coordination toward a programming goal.
///
/// ## Staggered proposal + endorsement loop
///
/// With N agents and quorum = N:
///
/// 1. Agent 1 proposes → engine: Applied (1/N)
/// 2. Agent 2 proposes → engine: Applied (2/N), then a vote round
/// 3. Agent 3 proposes → engine: Applied (3/N), then a vote round
/// 4. Agent N proposes → engine: FINALIZED (votes already counted)
///
/// This guarantees the endorsement phase actually runs before finalization,
/// so the winner is the agent whose implementation earned the most peer votes.
pub struct Options<'a> {
    pub goal: &'a str,
    pub agent_specs: &'a [String],
    pub quorum: usize,
    pub max_rounds: u64,
    pub output: Option<&'a str>,
    pub require_human: bool,
    pub slim_endpoint: &'a str,
    pub pattern: PatternKind,
    pub assembly: bool,
    pub session: Option<String>,
    pub report: Option<&'a str>,
    /// dir-runtime to look `slim:<name>` specs up in, for agents announced
    /// with `register --dir-announce` rather than leased on this host.
    pub runtime: &'a str,
}

pub fn run(opts: Options<'_>) -> anyhow::Result<()> {
    let Options {
        goal,
        agent_specs,
        quorum,
        max_rounds,
        output,
        require_human,
        slim_endpoint,
        pattern,
        assembly,
        session,
        report,
        runtime,
    } = opts;

    let session = session.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    println!("session={session}");

    let agents = build_agents(agent_specs, slim_endpoint, &session, runtime)?;
    if agents.is_empty() {
        anyhow::bail!(
            "no agents specified — use --agents claude-code,cursor-agent,copilot,codex \
             or --agents generic-stdio:<cmd>"
        );
    }

    let mut pattern = pattern;
    // CONVERGE runs on the rules agents derive here, so it never starts
    // without an ASSEMBLY.
    let mut replies = Vec::new();
    if assembly || pattern == PatternKind::Unmapped || pattern.is_converge_class() {
        (pattern, replies) = run_assembly(goal, &agents, pattern)?;
    }
    if pattern.is_converge_class() {
        let summary = run_converge(goal, &agents, max_rounds, pattern, &replies)?;
        if let Some(path) = report {
            write_report(path, &session, pattern, &summary)?;
        }
        return Ok(());
    }
    if pattern == PatternKind::Unmapped {
        if let Some(path) = report {
            write_report(path, &session, pattern, &RunSummary::unmapped())?;
        }
        anyhow::bail!("ASSEMBLY inferred an unmapped class; CONVERGE will not start");
    }

    let (runtime, epoch) = run_development(goal, &agents, quorum.min(agents.len()), max_rounds)?;
    finish(&runtime, epoch, output, require_human)
}

/// Rounds of proposals and ballots until one selects an artifact. Returns
/// the runtime and the epoch to read the artifact from.
fn run_development(
    goal: &str,
    agents: &[AgentEntry],
    quorum: usize,
    max_rounds: u64,
) -> anyhow::Result<(MasRuntime<DevelopmentEngine>, u64)> {
    let config =
        DevelopmentEngineConfig::new(agents.iter().map(|a| a.id.clone()), quorum, max_rounds);
    let mut runtime = MasRuntime::new(DevelopmentEngine::new(Epoch(0), config));

    println!(
        "Starting autonomous coordination: {} agents, quorum={quorum}, max_rounds={max_rounds}",
        agents.len()
    );
    println!("Goal: {goal}\n");

    for epoch in 0..max_rounds {
        println!("─── Epoch {epoch}: proposal phase ───");

        // Collect all proposals for this epoch (sequential — each agent calls its LLM).
        let mut proposals: Vec<(AgentId, String)> = Vec::new();
        for agent in agents {
            let prompt = proposal_prompt(goal, epoch, &proposals);
            match invoke_tool(&agent.tool, &prompt, &agent.id.0, "prop", epoch) {
                Ok(code) => {
                    println!("  [{}] proposed {} bytes", agent.id.0, code.len());
                    proposals.push((agent.id.clone(), code));
                }
                Err(e) => println!("  [{}] proposal failed: {e}", agent.id.0),
            }
        }

        if proposals.is_empty() {
            anyhow::bail!("all agents failed to propose at epoch {epoch}");
        }
        for (proposer_id, code) in &proposals {
            runtime.apply(proposal_event(proposer_id, epoch, code.as_bytes()));
        }

        // Every agent casts a ballot, an abstention when its vote fails, so
        // the round closes on the last one.
        println!("\n─── Epoch {epoch}: endorsement phase ───");
        let proposal_list = build_proposal_list(&proposals);
        let vote_prompt_str = vote_prompt(goal, &proposal_list, epoch);
        let mut finalized = None;
        for voter in agents {
            let reply = invoke_tool(&voter.tool, &vote_prompt_str, &voter.id.0, "vote", epoch);
            let ballot = match reply {
                Ok(endorsee_raw) => {
                    let endorsee = endorsee_raw.trim().to_string();
                    let valid = proposals.iter().any(|(id, _)| id.0 == endorsee);
                    println!(
                        "  [{}] endorses '{}'{}",
                        voter.id.0,
                        endorsee,
                        if valid {
                            ""
                        } else {
                            " (unrecognised — counted as an abstention)"
                        }
                    );
                    vote_event(&voter.id, &endorsee, epoch, valid)
                }
                Err(e) => {
                    println!("  [{}] vote failed: {e}", voter.id.0);
                    vote_event(&voter.id, "", epoch, false)
                }
            };
            if let EventOutcome::Finalized(summary) = runtime.apply(ballot) {
                finalized = Some(summary);
            }
        }

        match finalized {
            Some(s) if s.selected_value as usize >= quorum => {
                println!(
                    "\n  🏆 Finalized at epoch {} ({} endorsements of {})",
                    s.epoch.0,
                    s.selected_value,
                    agents.len()
                );
                return Ok((runtime, epoch));
            }
            Some(s) => {
                println!(
                    "\n  Max rounds reached — selected the most endorsed artifact \
                     ({} endorsements, quorum {quorum})",
                    s.selected_value
                );
                return Ok((runtime, epoch));
            }
            None => println!("\n  (quorum not met — will retry next round)\n"),
        }
    }

    Ok((runtime, max_rounds.saturating_sub(1)))
}

fn run_assembly(
    goal: &str,
    agents: &[AgentEntry],
    seed: PatternKind,
) -> anyhow::Result<(PatternKind, Vec<String>)> {
    let mut session = AssemblySession::default();
    if seed.is_converge_class() {
        session.inferred = Some(seed);
    }
    println!("─── ASSEMBLY: model the problem ───");
    println!("Goal: {goal}\n");
    let mut replies = Vec::with_capacity(agents.len());
    for agent in agents {
        let reply = match invoke_tool(
            &agent.tool,
            &assembly_prompt(goal),
            &agent.id.0,
            "assembly",
            0,
        ) {
            Ok(text) => {
                println!("  [{}] {}", agent.id.0, truncate(&text, 160));
                session.ingest(text.clone());
                text
            }
            Err(e) => {
                println!("  [{}] ASSEMBLY failed: {e}", agent.id.0);
                String::new()
            }
        };
        replies.push(reply);
    }
    let inferred = session
        .inferred
        .or_else(|| infer_pattern(goal))
        .unwrap_or(PatternKind::Unmapped);
    println!("ASSEMBLY inferred {}\n", inferred.as_str());
    Ok((inferred, replies))
}

fn run_converge(
    goal: &str,
    agents: &[AgentEntry],
    max_rounds: u64,
    pattern: PatternKind,
    replies: &[String],
) -> anyhow::Result<RunSummary> {
    let ids: Vec<AgentId> = agents.iter().map(|a| a.id.clone()).collect();
    match pattern {
        PatternKind::Preference => {
            let cfg = PreferenceEngineConfig::line_with_participants(ids.clone(), 8.0, 0.75)
                .map_err(anyhow::Error::msg)?;
            let engine = PreferenceEngine::new(Epoch(0), cfg);
            drive_converge(goal, agents, engine, max_rounds.max(1), replies)
        }
        PatternKind::Cascade => {
            let cfg = CascadeEngineConfig::scaled(ids.clone()).map_err(anyhow::Error::msg)?;
            let horizon = max_rounds.min(cfg.paper_horizon()).max(1);
            let engine = CascadeEngine::new(Epoch(0), cfg);
            drive_converge(goal, agents, engine, horizon, replies)
        }
        PatternKind::Resource => {
            let cfg = ResourceEngineConfig::scaled(ids.clone()).map_err(anyhow::Error::msg)?;
            let horizon = max_rounds.min(cfg.paper_horizon).max(1);
            let engine = ResourceEngine::new(Epoch(0), cfg);
            drive_converge(goal, agents, engine, horizon, replies)
        }
        _ => anyhow::bail!("CONVERGE requires preference, cascade, or resource"),
    }
}

/// Each agent's own rule for class `E`, from its ASSEMBLY reply.
fn derive_rules<E: ConvergeSurface>(
    agents: &[AgentEntry],
    replies: &[String],
) -> (Vec<Option<UpdateRule>>, Vec<DerivationRecord>) {
    let mut rules = Vec::with_capacity(agents.len());
    let mut records = Vec::with_capacity(agents.len());
    for (i, agent) in agents.iter().enumerate() {
        let (rule, derivation) = derive::<E>(replies.get(i).map_or("", String::as_str));
        println!(
            "  [{}] rule {}: {}",
            agent.id.0,
            derivation.as_str(),
            rule.as_ref().map_or("-", UpdateRule::source)
        );
        records.push(DerivationRecord {
            agent: agent.id.0.clone(),
            rule: rule.as_ref().map(|r| r.source().to_string()),
            derivation,
        });
        rules.push(rule);
    }
    (rules, records)
}

fn drive_converge<E: ConvergeSurface>(
    goal: &str,
    agents: &[AgentEntry],
    engine: E,
    horizon: u64,
    replies: &[String],
) -> anyhow::Result<RunSummary> {
    let mut summary = RunSummary::default();
    let ids: Vec<AgentId> = agents.iter().map(|a| a.id.clone()).collect();
    let mut runtime = MasRuntime::new(engine);
    let mut ctl = ConvergeController::new(ids, horizon, runtime.engine().lower_is_better(), 3);
    println!(
        "Starting CONVERGE: {} agents, pattern={}, horizon={horizon}",
        agents.len(),
        runtime.engine().pattern().as_str()
    );
    println!("Goal: {goal}\n");

    let (rules, derivations) = derive_rules::<E>(agents, replies);
    summary.derivations = derivations;
    summary.execution = agents
        .iter()
        .map(|a| (a.id.0.clone(), ExecutionRecord::default()))
        .collect();
    // Each agent applies the rule it derived, so one without a rule cannot
    // take part, and the framework will not supply one.
    let mut halt_override = rules
        .iter()
        .any(Option::is_none)
        .then_some("missing-update-rule");

    'epochs: for epoch in 0..horizon {
        if halt_override.is_some() || ctl.halt().is_some() {
            break;
        }
        println!("─── CONVERGE epoch {epoch}: announce ───");
        ctl.begin_epoch();
        let mut last = EventOutcome::Applied;
        for (i, agent) in agents.iter().enumerate() {
            let Some(rule) = &rules[i] else { continue };
            let quantities = runtime.engine().quantities(&agent.id).unwrap_or_default();
            let own_rule = rule.eval(&quantities).ok();
            // Scoring only: what the reference rule gives this agent now.
            let reference = runtime.engine().reference_value(&agent.id);
            let view = runtime.engine().local_view(&agent.id);
            let prompt = converge_prompt(goal, epoch, &view, rule.source(), &agent.id.0);
            let Some((announced, reply)) = ask_for_announce(agent, &prompt, epoch, &mut summary)
            else {
                summary.unreadable_announcements += 1;
                halt_override = Some("unreadable-announcement");
                break 'epochs;
            };
            if let Some(decision) = parse_converge_vote(&reply) {
                ctl.vote(ConvergeBallot {
                    participant: agent.id.clone(),
                    decision,
                });
            }
            summary.execution[i]
                .1
                .record(announced, own_rule, reference);
            let ev = runtime.engine().announce_event(
                &agent.id,
                epoch,
                announced,
                &format!("ann-{}-e{epoch}", agent.id.0),
            );
            last = runtime.apply(ev);
        }
        if let EventOutcome::Finalized(ref finalized) = last {
            let metric = runtime.engine().metric();
            let signal = ctl.record_metric(finalized.epoch, metric);
            println!(
                "  finalized epoch {} metric={:.6} delta={:.6} improved={}",
                finalized.epoch.0, signal.metric, signal.delta, signal.improved
            );
            summary.epochs.push(EpochRecord {
                epoch: finalized.epoch.0,
                metric: signal.metric,
                delta: signal.delta,
                improved: signal.improved,
            });
        }
        if ctl.conclude_votes().is_some() {
            break;
        }
    }

    let halt = halt_override.unwrap_or(match ctl.halt() {
        Some(ConvergeHalt::MajorityStop) => "majority-stop",
        Some(ConvergeHalt::Plateau) => "plateau",
        Some(ConvergeHalt::PaperHorizon) => "paper-horizon",
        Some(ConvergeHalt::NoSolution) => "no-solution",
        Some(ConvergeHalt::Unmapped) => "unmapped",
        None => "max-rounds",
    });
    println!("CONVERGE halt: {halt}");
    summary.halt = halt.to_string();
    summary.terminal_metric = Some(runtime.engine().metric());
    summary.lower_is_better = runtime.engine().lower_is_better();
    summary.agent_values = agents
        .iter()
        .map(|a| {
            (
                a.id.0.clone(),
                runtime.engine().current_value(&a.id).unwrap_or(f64::NAN),
            )
        })
        .collect();
    let c = runtime.engine().counters();
    println!(
        "Counters: applied={} finalized={} rejected={} deferred={}",
        c.applied, c.finalized, c.rejected, c.deferred
    );
    summary.applied = c.applied;
    summary.finalized = c.finalized;
    summary.rejected = c.rejected;
    summary.deferred = c.deferred;
    Ok(summary)
}

/// Ask for an announcement, and once more, quoting what was wrong, if the
/// first reply has none. Nothing is substituted: `None` means both failed.
fn ask_for_announce(
    agent: &AgentEntry,
    prompt: &str,
    epoch: u64,
    summary: &mut RunSummary,
) -> Option<(f64, String)> {
    let mut problem: Option<String> = None;
    for _ in 0..2 {
        let asked = match &problem {
            None => prompt.to_string(),
            Some(problem) => {
                summary.reprompted += 1;
                format!(
                    "{prompt}\nYour last reply could not be used: {problem}. \
                     Reply again, ending with the ANNOUNCE line."
                )
            }
        };
        match invoke_tool(&agent.tool, &asked, &agent.id.0, "converge", epoch) {
            Ok(text) => {
                println!("  [{}] {}", agent.id.0, truncate(&text, 120));
                if let Some(value) = parse_announce(&text) {
                    return Some((value, text));
                }
                problem = Some("it had no ANNOUNCE line with a finite value".to_string());
            }
            Err(e) => {
                println!("  [{}] announce failed: {e}", agent.id.0);
                problem = Some(format!("it failed ({e})"));
            }
        }
    }
    None
}

// ─── Prompt builders ─────────────────────────────────────────────────────────

// The instructions live in the `assembly` and `converge` skills, which the
// agent's host loads; these carry only what changes per call and the lines
// this command parses.

fn assembly_prompt(goal: &str) -> String {
    format!(
        "phase=ASSEMBLY\nGoal: {goal}\n\
         Follow the assembly skill. End with two lines:\n\
         CLASS <name>\nUPDATE <expression>\n"
    )
}

fn converge_prompt(goal: &str, epoch: u64, view: &str, rule: &str, agent: &str) -> String {
    format!(
        "phase=CONVERGE\nGoal: {goal}\nepoch={epoch}\n\
         Follow the converge skill.\nYour update rule: {rule}\n{view}\n\
         ANNOUNCE value=<f64> agent={agent} epoch={epoch}\n\
         Then VOTE CONTINUE or VOTE STOP.\n"
    )
}

fn proposal_prompt(goal: &str, epoch: u64, prior: &[(AgentId, String)]) -> String {
    if prior.is_empty() {
        format!(
            "Epoch {epoch}. Goal: {goal}\n\n\
             Produce a complete, compilable implementation. \
             Reply with ONLY source code — no markdown fences, no explanations."
        )
    } else {
        // After seeing prior proposals, agents can improve or differentiate.
        let prior_summary = prior
            .iter()
            .map(|(id, code)| {
                let preview = &code[..code.len().min(80)];
                format!("  [{}]: {}…", id.0, preview)
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "Epoch {epoch}. Goal: {goal}\n\n\
             You have seen these prior proposals from other agents:\n{prior_summary}\n\n\
             Now produce your own complete, compilable implementation. \
             Aim to differentiate from or improve on the proposals above. \
             Reply with ONLY source code — no markdown fences, no explanations."
        )
    }
}

fn vote_prompt(goal: &str, proposal_list: &str, epoch: u64) -> String {
    format!(
        "Epoch {epoch}. Goal: {goal}\n\n\
         Review these proposed implementations:\n{proposal_list}\n\n\
         Which agent produced the best implementation for the stated goal? \
         Consider: correctness, idiomatic style, error handling, and API design.\n\
         Reply with ONLY the agent name (e.g. \"claude-code\"). No other words."
    )
}

fn build_proposal_list(proposals: &[(AgentId, String)]) -> String {
    proposals
        .iter()
        .map(|(id, code)| {
            // First non-empty line gives the function signature — most diagnostic.
            let first_line = code
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim();
            let preview = if first_line.len() > 100 {
                format!("{}…", &first_line[..100])
            } else {
                first_line.to_string()
            };
            format!("[{}]: {}", id.0, preview)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ─── Engine event builders ────────────────────────────────────────────────────

fn proposal_event(agent: &AgentId, epoch: u64, code: &[u8]) -> SemanticEvent {
    SemanticEvent {
        pattern: PatternKind::Development,
        metadata: EventMetadata {
            event_id: EventId(format!("prop-{}-e{epoch}", agent.0)),
            correlation_id: None,
            epoch: Epoch(epoch),
            source: EventSource::Peer(agent.clone()),
        },
        payload: SemanticPayload::ExternalBytes(code.to_vec()),
    }
}

fn vote_event(voter: &AgentId, endorsee: &str, epoch: u64, accepted: bool) -> SemanticEvent {
    SemanticEvent {
        pattern: PatternKind::Development,
        metadata: EventMetadata {
            event_id: EventId(format!("vote-{}-e{epoch}", voter.0)),
            correlation_id: None,
            epoch: Epoch(epoch),
            source: EventSource::Peer(voter.clone()),
        },
        payload: SemanticPayload::ToolResult {
            tool_name: endorsee.to_string(),
            accepted,
        },
    }
}

// ─── Tool call helper ─────────────────────────────────────────────────────────

fn invoke_tool(
    tool: &Arc<dyn ToolAdapter>,
    prompt: &str,
    agent_label: &str,
    phase: &str,
    epoch: u64,
) -> Result<String, String> {
    let call = shadi_mas::ToolCall {
        provider: shadi_mas::ToolProvider::AgentSkills,
        tool_name: "execute_prompt".to_string(),
        arguments: prompt.as_bytes().to_vec(),
        target: None,
        correlation_id: Some(format!("{phase}-{agent_label}-e{epoch}")),
        epoch: Epoch(epoch),
    };
    tool.call(call)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
}

// ─── Finish ───────────────────────────────────────────────────────────────────

fn finish(
    runtime: &MasRuntime<DevelopmentEngine>,
    epoch: u64,
    output: Option<&str>,
    require_human: bool,
) -> anyhow::Result<()> {
    let artifact = runtime
        .engine()
        .selected_artifact(Epoch(epoch))
        .map(|b| String::from_utf8_lossy(b).into_owned());

    match artifact {
        None => println!("No artifact finalized."),
        Some(code) => {
            println!("\n══ Winning artifact ({} bytes) ══\n", code.len());
            println!("{code}");

            if require_human {
                print!("\nAccept this artifact? [y/N] ");
                use std::io::BufRead;
                let line = std::io::stdin()
                    .lock()
                    .lines()
                    .next()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
                    println!("Rejected by operator.");
                    return Ok(());
                }
            }

            if let Some(path) = output {
                std::fs::write(path, code.as_bytes())?;
                println!("Saved to {path}.");
            }
        }
    }

    let c = runtime.engine().counters();
    println!(
        "\nCounters: applied={} finalized={} rejected={} deferred={}",
        c.applied, c.finalized, c.rejected, c.deferred
    );
    Ok(())
}

// ─── SLIM remote tool adapter ─────────────────────────────────────────────────

struct SlimToolAdapter {
    agent_id: String,
    inner: LiveA2ATaskAdapter,
    dispatch_count: Mutex<usize>,
}

impl ToolAdapter for SlimToolAdapter {
    fn provider(&self) -> ToolProvider {
        ToolProvider::AgentSkills
    }

    fn call(&self, request: ToolCall) -> Result<ToolResult, String> {
        let idx = {
            let mut count = self.dispatch_count.lock().map_err(|_| "lock poisoned")?;
            let v = *count;
            *count += 1;
            v
        };
        let prompt = String::from_utf8_lossy(&request.arguments);
        let phase = request
            .correlation_id
            .as_deref()
            .and_then(|c| c.split('-').next())
            .unwrap_or("?");
        let epoch = request.epoch.0;

        println!("\n┌─ A2A ─→ {} [{}] epoch {}", self.agent_id, phase, epoch);
        println!("│  {}", truncate(&prompt, 120));
        println!("└─────────────────────────────────────────────────────────");

        let task = shadi_mas::TaskEnvelope {
            task_id: format!("slim-tool-{idx}"),
            pattern: PatternKind::Development,
            epoch: request.epoch,
            correlation_id: request.correlation_id.clone(),
            body: request.arguments,
        };

        let started = std::time::Instant::now();
        self.inner.dispatch(task)?;
        let elapsed_ms = started.elapsed().as_millis();

        let dispatches = self.inner.dispatches()?;
        let record = dispatches.last();
        let response_str = record.map(|r| r.response.as_str()).unwrap_or("");

        println!("\n┌─ A2A ←─ {} ({} ms)", self.agent_id, elapsed_ms);
        println!("│  {}", truncate(response_str, 120));
        println!("└─────────────────────────────────────────────────────────\n");

        let payload = record
            .map(|r| r.response.as_bytes().to_vec())
            .unwrap_or_default();
        Ok(ToolResult {
            provider: ToolProvider::AgentSkills,
            tool_name: request.tool_name,
            payload,
            target: request.target,
            correlation_id: request.correlation_id,
            epoch: request.epoch,
        })
    }
}

fn truncate(s: &str, max: usize) -> String {
    let first_line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s);
    if first_line.len() > max {
        format!("{}…", &first_line[..max])
    } else {
        first_line.to_string()
    }
}

// ─── Agent spec parser ────────────────────────────────────────────────────────

/// The agent behind a `slim:` spec: the DID the spec names, else the live
/// lease on this host, else what dir-runtime reports.
///
/// One answer carries the DID, the SLIM name to send to and the node the
/// agent attached to, so the three cannot come from different agents the way
/// they did when only the DID was looked up here.
///
/// A credential-gated listener challenges the caller, and the caller refuses
/// to answer a challenge it cannot check the audience of, so without the DID
/// the agent drops out of every round. `None` keeps the unauthenticated path
/// working, which is all a listener without an admission policy needs.
fn resolve_peer(
    agent_id: &str,
    at: Option<&A2ALocator>,
    registry: &LocalAdapterRegistry,
    running: &RunningAgents,
) -> Option<CandidateMember> {
    resolve_peer_from(
        agent_id,
        || {
            registry
                .find_live(agent_id)
                .map(|records| records.iter().map(|r| r.to_candidate()).collect())
        },
        || running.find(agent_id, at),
        at,
        &running.runtime.server_addr,
    )
}

/// Every agent a dir-runtime reports, asked for at most once.
///
/// `dirctl runtime list` is a process spawn that waits up to ten seconds on a
/// runtime that doesn't answer, and a run asks about each of its `slim:`
/// agents, so asking per agent costs that again for every one of them.
struct RunningAgents {
    runtime: DirLookupOptions,
    listed: OnceCell<Result<Vec<CandidateMember>, String>>,
}

impl RunningAgents {
    fn at(runtime: &str) -> Self {
        Self {
            runtime: DirLookupOptions {
                server_addr: runtime.to_string(),
                gh_token: None,
                limit: 0,
            },
            listed: OnceCell::new(),
        }
    }

    /// The agent `agent_id` names among them, listing them on first use. A
    /// failed list is kept too: it would fail the same way for every agent.
    fn find(
        &self,
        agent_id: &str,
        at: Option<&A2ALocator>,
    ) -> Result<Option<CandidateMember>, String> {
        let listed = self.listed.get_or_init(|| {
            RunningAgentSource {
                skills: Vec::new(),
                runtime: self.runtime.clone(),
            }
            .resolve()
        });
        match listed {
            Ok(running) => pick_running_peer(running, agent_id, at, &self.runtime.server_addr),
            Err(e) => Err(e.clone()),
        }
    }
}

/// [`resolve_peer`] over lookups passed in: `leased`, this host's live
/// listeners for the name, and `running`, what a dir-runtime reports. Split
/// out so the choice between them is exercised without a lease directory or
/// a `dirctl` on PATH, the way `delegate` splits `resolve_peer_found` out.
fn resolve_peer_from(
    agent_id: &str,
    leased: impl FnOnce() -> Result<Vec<CandidateMember>, String>,
    running: impl FnOnce() -> Result<Option<CandidateMember>, String>,
    at: Option<&A2ALocator>,
    runtime: &str,
) -> Option<CandidateMember> {
    // A spec that names the DID has already answered this, and no lookup
    // can disagree: each one matches on the DID it was given. It carries no
    // locator, so the listener is addressed by the name its DID gives it,
    // on the endpoint the run was told to use.
    if let Some(did) = parse_peer_did(agent_id) {
        return Some(CandidateMember {
            name: did.clone(),
            did,
            slim_endpoint: None,
            a2a_url: None,
            a2a_binding: None,
            slim_name: None,
        });
    }

    // Several live leases of one agent are one answer, not the ambiguity
    // `resolve_live` reports: they are deduplicated on what makes two
    // announcements one agent, the same way the dir-runtime list is. Leases
    // that differ are the ambiguous case, and asking a second source which
    // of them was meant would answer a question neither was asked.
    let mut seen = HashSet::new();
    let leased: Vec<CandidateMember> = match leased() {
        Ok(candidates) => candidates
            .into_iter()
            .filter(|candidate| seen.insert(candidate.identity_key()))
            .collect(),
        Err(e) => {
            eprintln!("[agentbridge] couldn't read this host's leases for '{agent_id}': {e}");
            Vec::new()
        }
    };
    // The spec's `@host:port` picks among several, as `--a2a-url` does for
    // `delegate`.
    let picked: Vec<&CandidateMember> = match at {
        Some(at) if leased.len() > 1 => leased.iter().filter(|c| has_locator(c, at)).collect(),
        _ => Vec::new(),
    };
    match (picked.as_slice(), leased.as_slice()) {
        ([peer], _) => return Some((*peer).clone()),
        (_, [peer]) => return Some(peer.clone()),
        (_, []) => {}
        (_, several) => {
            // One agent listening on more than one node: which node is
            // unknown, but who it is isn't, and the endpoint has a fallback
            // where the DID and the listener's name have none.
            if let Some(peer) = one_agent_on_several_nodes(several) {
                return Some(peer);
            }
            let n = several.len();
            match at {
                Some(at) => eprintln!(
                    "[agentbridge] '{agent_id}' is {n} live listeners on this host that are not \
                     one agent, and {} at {}: name it by its did:key. {}",
                    if picked.is_empty() {
                        "none of them is"
                    } else {
                        "more than one is"
                    },
                    at.display_uri(),
                    no_did_consequence()
                ),
                None => eprintln!(
                    "[agentbridge] '{agent_id}' is {n} live listeners on this host that are not \
                     one agent: name it by its did:key, or add @host:port to the spec to pick \
                     one. {}",
                    no_did_consequence()
                ),
            }
            return None;
        }
    }

    // An agent registered with `--dir-announce` has no local lease, so a
    // name only resolves here.
    match running() {
        // Everything a dir-runtime reports, the workload wrote about itself:
        // the same claim `delegate` reports before it dispatches, and the
        // DID this run then puts in a credential's audience. Drop this once
        // agntcy/shadi#504 checks that the DID answers there.
        Ok(Some(peer)) => {
            eprintln!(
                "[agentbridge] '{}' ({}) was found through dir-runtime {runtime}: its DID and \
                 address are what it announced about itself, and nothing checks that the DID \
                 answers there yet",
                peer.name, peer.did
            );
            Some(peer)
        }
        Ok(None) => {
            eprintln!(
                "[agentbridge] nothing on this host leases '{agent_id}' and dir-runtime \
                 {runtime} doesn't report it. {}",
                no_did_consequence()
            );
            None
        }
        // No dir-runtime running is normal — it's optional — but with no
        // lease either there is still no DID, so say so.
        Err(e) if runtime_not_running(&e) => {
            eprintln!(
                "[agentbridge] nothing on this host leases '{agent_id}' and no dir-runtime is \
                 listening at {runtime} to ask. {}",
                no_did_consequence()
            );
            None
        }
        Err(e) => {
            eprintln!("[agentbridge] couldn't ask dir-runtime {runtime} about '{agent_id}': {e}");
            eprintln!("[agentbridge] {}", no_did_consequence());
            None
        }
    }
}

/// The one agent `leases` all describe, when they differ only in where it is
/// listening: same DID, same name to send to. Its endpoint is dropped, so the
/// spec's `@host:port` or the run's `--slim-endpoint` picks the node, which is
/// the only thing the leases don't agree on.
fn one_agent_on_several_nodes(leases: &[CandidateMember]) -> Option<CandidateMember> {
    let first = leases.first()?;
    let destination = slim_destination(first);
    leases
        .iter()
        .all(|lease| lease.did == first.did && slim_destination(lease) == destination)
        .then(|| CandidateMember {
            slim_endpoint: None,
            a2a_url: None,
            a2a_binding: None,
            ..first.clone()
        })
}

/// What follows from having no DID for a peer, which the admission mode
/// decides. Closed: the listener's challenge goes unanswered and the run
/// finalizes without that agent. Open, or a mode that won't parse:
/// `require_peer_did_when_open` refuses the spec and no run starts.
fn no_did_consequence() -> &'static str {
    match shadi_identity::slim_admission_from_env() {
        Ok(shadi_identity::SlimAdmission::Closed) => {
            "It will be called without a credential, which a listener registered with an \
             admission policy refuses, and the run will finalize without it"
        }
        _ => "Open admission has nothing else to pin the call to, so the run will not start",
    }
}

/// How to reach a `slim:` agent: the SLIM node to attach to, the name to send
/// to there, and the DID to prove a credential's audience against.
#[derive(Debug, PartialEq, Eq)]
struct SlimTarget {
    endpoint: String,
    destination: String,
    peer_did: Option<String>,
}

/// Where a `slim:<agent-id>[@<host:port>]` spec dials, given what `peer`
/// resolved to and the run's `--slim-endpoint` default.
///
/// All three come from one `peer`, so a DID is never paired with another
/// agent's name or node.
fn slim_target(
    agent_id: &str,
    spec_endpoint: Option<&str>,
    peer: Option<&CandidateMember>,
    slim_endpoint: &str,
) -> SlimTarget {
    SlimTarget {
        // The spec's `@host:port` is the caller's override; else the node the
        // agent says it attached to, spelled as it gave it, since the scheme
        // says whether to use TLS.
        endpoint: spec_endpoint
            .map(str::to_string)
            .or_else(|| peer.and_then(|p| p.slim_endpoint.clone()))
            .unwrap_or_else(|| slim_endpoint.to_string()),
        destination: match peer {
            Some(peer) => slim_destination(peer),
            // Nothing here knows it: its tool's channel, which a listener
            // still answers on for one release.
            None => peer_slim_name(agent_id, None),
        },
        peer_did: peer.map(|p| p.did.clone()),
    }
}

fn build_agents(
    specs: &[String],
    slim_endpoint: &str,
    session: &str,
    runtime: &str,
) -> anyhow::Result<Vec<AgentEntry>> {
    let registry = LocalAdapterRegistry::from_env();
    let running = RunningAgents::at(runtime);
    build_agents_with(specs, slim_endpoint, session, |agent_id, at| {
        resolve_peer(agent_id, at, &registry, &running)
    })
}

/// [`build_agents`], with how a `slim:` spec's peer is resolved passed in, so
/// a test can build the specs without this host's leases or a `dirctl`.
fn build_agents_with(
    specs: &[String],
    slim_endpoint: &str,
    session: &str,
    resolve: impl Fn(&str, Option<&A2ALocator>) -> Option<CandidateMember>,
) -> anyhow::Result<Vec<AgentEntry>> {
    let mut agents = Vec::new();
    for spec in specs {
        let (id_str, tool): (String, Arc<dyn ToolAdapter>) = if let Some((id, adapter)) =
            open_profile_adapter(spec).map_err(|e| anyhow::anyhow!("{e}"))?
        {
            (
                id,
                Arc::new(CliToolAdapter::new(Arc::new(adapter))) as Arc<dyn ToolAdapter>,
            )
        } else if let Some(cmd) = spec.strip_prefix("generic-stdio:") {
            let parts: Vec<&str> = cmd.splitn(2, ' ').collect();
            let prog = parts[0];
            let args: Vec<&str> = if parts.len() > 1 {
                parts[1].split_whitespace().collect()
            } else {
                vec![]
            };
            let adapter = Arc::new(
                GenericStdioAdapter::spawn(spec, prog, &args)
                    .map_err(|e| anyhow::anyhow!("failed to spawn {spec}: {e}"))?,
            );
            (spec.clone(), Arc::new(CliToolAdapter::new(adapter)))
        } else if let Some(rest) = spec.strip_prefix("slim:") {
            // Format: slim:<agent-id>  or  slim:<agent-id>@<host:port>
            let (agent_id, spec_endpoint) = match rest.split_once('@') {
                Some((id, ep)) => (id.to_string(), Some(ep.to_string())),
                None => (rest.to_string(), None),
            };
            // It names a node, so it also says which instance of an agent
            // that runs more than once was meant.
            let at = spec_endpoint.as_deref().map(A2ALocator::slim);
            let peer = resolve(&agent_id, at.as_ref());
            let target = slim_target(
                &agent_id,
                spec_endpoint.as_deref(),
                peer.as_ref(),
                slim_endpoint,
            );
            // Under open admission the peer's DID is the only pin there is, so
            // a lookup that found none is refused here rather than at the first
            // dispatch.
            shadi_mas::experiments::require_peer_did_when_open(
                target.peer_did.as_deref(),
                &format!("coordinate slim:{agent_id}"),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let config = LiveA2ATaskAdapterConfig {
                endpoint: target.endpoint,
                agent_id: "coordinator".to_string(),
                local_name: Some(format!("agntcy/shadi/coordinator-{session}-a2a-client")),
                peer_agent_id: agent_id.clone(),
                destination: Some(target.destination),
                a2a_url: None,
                a2a_binding: None,
                peer_did: target.peer_did,
            };
            let slim_adapter = Arc::new(SlimToolAdapter {
                agent_id: agent_id.clone(),
                inner: super::egress::caller_adapter(config),
                dispatch_count: Mutex::new(0),
            });
            (agent_id, slim_adapter as Arc<dyn ToolAdapter>)
        } else {
            anyhow::bail!(
                "unknown agent spec '{spec}'. Supported: a profile id \
                 (claude-code[:/path], …), generic-stdio:<command>, \
                 slim:<agent-id>[@ <host:port>]"
            );
        };
        agents.push(AgentEntry {
            id: AgentId(id_str),
            tool,
        });
    }
    Ok(agents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentbridge::mas::UpdateClass;
    use shadi_mas::{SemanticPayload, ToolResult};

    /// A listener as a lease or a dir-runtime workload describes it.
    fn candidate(name: &str, did: &str, endpoint: Option<&str>, slim_name: Option<&str>) -> CandidateMember {
        CandidateMember {
            name: name.to_string(),
            did: did.to_string(),
            slim_endpoint: endpoint.map(str::to_string),
            a2a_url: None,
            a2a_binding: None,
            slim_name: slim_name.map(str::to_string),
        }
    }

    fn no_leases() -> Result<Vec<CandidateMember>, String> {
        Ok(Vec::new())
    }

    fn nothing_running() -> Result<Option<CandidateMember>, String> {
        Ok(None)
    }

    /// The bug this guards (agntcy/shadi#595): the spec named the DID, and
    /// the DID was dropped because nothing here had heard of it, leaving the
    /// caller unable to check a listener's challenge.
    #[test]
    fn a_spec_that_names_a_did_is_addressed_under_it_even_when_nothing_knows_it() {
        let peer = resolve_peer_from(
            "did:key:z6MkUnknown",
            no_leases,
            nothing_running,
            None,
            "localhost:8888",
        )
        .expect("the spec named the DID");
        assert_eq!(peer.did, "did:key:z6MkUnknown");
        // Its listener's name comes from the DID, and the node is the run's.
        let target = slim_target("did:key:z6MkUnknown", None, Some(&peer), "127.0.0.1:47357");
        assert_eq!(target.destination, "agntcy/shadi/z6MkUnknown-a2a");
        assert_eq!(target.endpoint, "127.0.0.1:47357");
        assert_eq!(target.peer_did.as_deref(), Some("did:key:z6MkUnknown"));
    }

    /// A listener's SLIM name is a name for its DID, so the spec may give it
    /// instead, and no lookup is needed to know whose it is.
    #[test]
    fn a_spec_that_names_a_listeners_slim_channel_resolves_to_its_did() {
        let did = shadi_identity::AgentIdentity::generate().expect("identity").did();
        let channel = agentbridge::member_source::did_slim_name(&did).expect("slim name");
        let peer = resolve_peer_from(&channel, no_leases, nothing_running, None, "localhost:8888")
            .expect("the channel names the DID");
        assert_eq!(peer.did, did);
    }

    #[test]
    fn leases_of_one_agent_are_one_answer_and_leases_that_differ_are_none() {
        let one = || Ok(vec![candidate("copilot", "did:key:zOne", Some("node:47357"), None)]);
        let twice = || {
            Ok(vec![
                candidate("copilot", "did:key:zOne", Some("node:47357"), None),
                // The same agent, leased by a second process.
                candidate("copilot", "did:key:zOne", Some("node:47357"), None),
            ])
        };
        let two_agents = || {
            Ok(vec![
                candidate("copilot", "did:key:zOne", Some("node:47357"), None),
                candidate("copilot", "did:key:zTwo", Some("node:47358"), None),
            ])
        };
        let resolve = |leases: &dyn Fn() -> Result<Vec<CandidateMember>, String>| {
            resolve_peer_from("copilot", leases, nothing_running, None, "localhost:8888")
        };
        assert_eq!(resolve(&one).expect("one lease").did, "did:key:zOne");
        assert_eq!(
            resolve(&twice).expect("one agent, leased twice").did,
            "did:key:zOne",
            "a second lease of one agent is not an ambiguity"
        );
        assert!(
            resolve(&two_agents).is_none(),
            "two agents sharing a name have no single DID"
        );
    }

    /// The bug this guards: leases are deduplicated on everything that makes
    /// two announcements one agent, locators included, so one agent on two
    /// nodes looked like two agents and lost both its DID and the name its
    /// listener holds — the tool's channel is only answered for one release.
    #[test]
    fn one_agent_listening_on_two_nodes_keeps_its_did_and_name() {
        let two_nodes = || {
            Ok(vec![
                candidate(
                    "copilot",
                    "did:key:zOne",
                    Some("node-a:47357"),
                    Some("agntcy/shadi/zOne-a2a"),
                ),
                candidate(
                    "copilot",
                    "did:key:zOne",
                    Some("node-b:47357"),
                    Some("agntcy/shadi/zOne-a2a"),
                ),
            ])
        };
        let peer = resolve_peer_from("copilot", two_nodes, nothing_running, None, "localhost:8888")
            .expect("one agent, two nodes");
        assert_eq!(peer.did, "did:key:zOne");
        // Only the node was in doubt, so the run's own endpoint decides it.
        let target = slim_target("copilot", None, Some(&peer), "run-node:47357");
        assert_eq!(target.destination, "agntcy/shadi/zOne-a2a");
        assert_eq!(target.endpoint, "run-node:47357");
        assert_eq!(target.peer_did.as_deref(), Some("did:key:zOne"));
    }

    /// The spec's `@host:port` names an instance, not just an address.
    #[test]
    fn the_specs_endpoint_picks_between_two_listeners_of_one_name() {
        let two = || {
            Ok(vec![
                candidate("copilot", "did:key:zOne", Some("node:47357"), None),
                candidate("copilot", "did:key:zTwo", Some("node:47358"), None),
            ])
        };
        let at = A2ALocator::slim("node:47358");
        let peer = resolve_peer_from("copilot", two, nothing_running, Some(&at), "localhost:8888")
            .expect("the endpoint picks one");
        assert_eq!(peer.did, "did:key:zTwo");
    }

    /// The bug this guards: the DID came from dir-runtime while the name and
    /// node came from elsewhere, so the task went to the tool's channel on
    /// the run's own node under a DID announced for another one.
    #[test]
    fn an_announced_peer_is_dialled_where_and_as_it_announced() {
        let announced = candidate(
            "copilot",
            "did:key:zAnnounced",
            Some("https://node-b:47357"),
            Some("agntcy/shadi/zAnnounced-a2a"),
        );
        let peer = resolve_peer_from(
            "copilot",
            no_leases,
            || Ok(Some(announced.clone())),
            None,
            "localhost:8888",
        )
        .expect("dir-runtime reported it");
        let target = slim_target("copilot", None, Some(&peer), "127.0.0.1:47357");
        assert_eq!(target.destination, "agntcy/shadi/zAnnounced-a2a");
        assert_eq!(
            target.endpoint, "https://node-b:47357",
            "the announced node keeps its scheme"
        );
        assert_eq!(target.peer_did.as_deref(), Some("did:key:zAnnounced"));
    }

    #[test]
    fn a_failed_lookup_leaves_the_tools_channel_and_no_did() {
        let peer = resolve_peer_from(
            "copilot",
            || Err("lease dir unreadable".to_string()),
            || Err("dirctl not found in PATH".to_string()),
            None,
            "localhost:8888",
        );
        assert!(peer.is_none());
        let target = slim_target("copilot", None, None, "127.0.0.1:47357");
        assert_eq!(target.destination, "agntcy/shadi/copilot-a2a");
        assert_eq!(target.peer_did, None);
    }

    /// Having no DID costs different things in the two modes: closed drops
    /// that one agent and runs on, open refuses the spec and never starts.
    /// One sentence for both would be wrong half the time.
    #[test]
    fn the_consequence_of_no_did_follows_the_admission_mode() {
        {
            let _env = crate::commands::AdmissionEnv::closed("did:key:zMember");
            assert!(no_did_consequence().contains("finalize without it"));
        }
        {
            let _env = crate::commands::AdmissionEnv::open();
            assert!(no_did_consequence().contains("will not start"));
        }
        // A mode that can't be read refuses the spec too, whatever the DID is.
        let _env = crate::commands::AdmissionEnv::set(Some("sideways"), None);
        assert!(no_did_consequence().contains("will not start"));
    }

    /// The spec's `@host:port` outranks what the peer announced.
    #[test]
    fn the_specs_endpoint_outranks_the_announced_one() {
        let peer = candidate(
            "copilot",
            "did:key:zOne",
            Some("node-b:47357"),
            Some("agntcy/shadi/zOne-a2a"),
        );
        let target = slim_target("copilot", Some("node-c:47357"), Some(&peer), "node-a:47357");
        assert_eq!(target.endpoint, "node-c:47357");
        assert_eq!(target.destination, "agntcy/shadi/zOne-a2a");
    }

    struct MockTool;

    impl ToolAdapter for MockTool {
        fn provider(&self) -> ToolProvider {
            ToolProvider::AgentSkills
        }

        fn call(&self, request: ToolCall) -> Result<ToolResult, String> {
            Ok(ToolResult {
                provider: ToolProvider::AgentSkills,
                tool_name: request.tool_name,
                payload: b"mock-response".to_vec(),
                target: request.target,
                correlation_id: request.correlation_id,
                epoch: request.epoch,
            })
        }
    }

    #[test]
    fn proposal_prompt_without_prior_requests_fresh_implementation() {
        let prompt = proposal_prompt("build a parser", 0, &[]);
        assert!(prompt.contains("Goal: build a parser"));
        assert!(prompt.contains("Epoch 0"));
        assert!(prompt.contains("ONLY source code"));
    }

    #[test]
    fn proposal_prompt_with_prior_references_other_agents() {
        let prior = vec![(
            AgentId("claude-code".to_string()),
            "fn main() {}".to_string(),
        )];
        let prompt = proposal_prompt("build a parser", 1, &prior);
        assert!(prompt.contains("prior proposals"));
        assert!(prompt.contains("claude-code"));
    }

    #[test]
    fn vote_prompt_asks_for_a_single_agent_name() {
        let prompt = vote_prompt("build a parser", "[claude-code]: fn main()", 2);
        assert!(prompt.contains("Which agent"));
        assert!(prompt.contains("ONLY the agent name"));
    }

    #[test]
    fn build_proposal_list_previews_first_signature_line() {
        let proposals = vec![
            (
                AgentId("a".to_string()),
                "\nfn solve() -> u8 { 0 }\nmore".to_string(),
            ),
            (AgentId("b".to_string()), "struct S;".to_string()),
        ];
        let list = build_proposal_list(&proposals);
        assert!(list.contains("[a]: fn solve() -> u8 { 0 }"));
        assert!(list.contains("[b]: struct S;"));
    }

    #[test]
    fn proposal_event_carries_development_pattern_and_bytes() {
        let event = proposal_event(&AgentId("a".to_string()), 4, b"code");
        assert_eq!(event.pattern, PatternKind::Development);
        assert_eq!(event.metadata.event_id.0, "prop-a-e4");
        assert!(matches!(event.payload, SemanticPayload::ExternalBytes(ref b) if b == b"code"));
        assert!(matches!(event.metadata.source, EventSource::Peer(ref id) if id.0 == "a"));
    }

    #[test]
    fn vote_event_records_endorsement_as_tool_result() {
        let event = vote_event(&AgentId("voter".to_string()), "winner", 1, true);
        assert_eq!(event.metadata.event_id.0, "vote-voter-e1");
        match event.payload {
            SemanticPayload::ToolResult {
                tool_name,
                accepted,
            } => {
                assert_eq!(tool_name, "winner");
                assert!(accepted);
            }
            _ => panic!("expected tool-result payload"),
        }
    }

    #[test]
    fn truncate_shortens_long_single_lines() {
        assert_eq!(truncate("hello world", 5), "hello…");
        assert_eq!(truncate("short", 20), "short");
    }

    #[test]
    fn invoke_tool_returns_adapter_payload_as_string() {
        let tool: Arc<dyn ToolAdapter> = Arc::new(MockTool);
        let out = invoke_tool(&tool, "do it", "claude-code", "prop", 0).expect("call");
        assert_eq!(out, "mock-response");
    }

    #[test]
    fn build_agents_constructs_native_and_slim_specs() {
        let _env = crate::commands::AdmissionEnv::closed("did:key:zMember");
        let specs = vec![
            "claude-code".to_string(),
            "copilot".to_string(),
            "codex".to_string(),
            "cursor-agent".to_string(),
            "slim:peer@127.0.0.1:47357".to_string(),
        ];
        let agents = build_agents_with(&specs, "127.0.0.1:47357", "test-session", |_, _| None)
            .expect("build");
        let ids: Vec<&str> = agents.iter().map(|a| a.id.0.as_str()).collect();
        assert_eq!(
            ids,
            ["claude-code", "copilot", "codex", "cursor-agent", "peer"]
        );
    }

    #[test]
    fn report_keeps_derivation_and_execution_apart() {
        let dir = std::env::temp_dir().join(format!("ab-report-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("report.json");

        let summary = RunSummary {
            halt: "plateau".to_string(),
            epochs: vec![EpochRecord {
                epoch: 0,
                metric: 2.5,
                delta: -0.5,
                improved: true,
            }],
            terminal_metric: Some(2.5),
            lower_is_better: true,
            agent_values: vec![("goose-0".to_string(), 1.25)],
            applied: 3,
            finalized: 1,
            rejected: 0,
            deferred: 0,
            reprompted: 2,
            unreadable_announcements: 1,
            derivations: vec![DerivationRecord {
                agent: "goose-0".to_string(),
                rule: Some("state".to_string()),
                derivation: Derivation::Differs { worst_gap: 3.5 },
            }],
            execution: vec![(
                "goose-0".to_string(),
                ExecutionRecord {
                    announcements: 2,
                    max_rule_gap: 0.5,
                    rule_gap_sum: 0.5,
                    reference_gap_sum: 4.0,
                },
            )],
        };
        write_report(
            path.to_str().expect("utf8 path"),
            "sess-1",
            PatternKind::Preference,
            &summary,
        )
        .expect("write report");

        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(doc["session"], "sess-1");
        assert_eq!(doc["halt"], "plateau");
        assert_eq!(doc["epochs"][0]["improved"], true);
        assert_eq!(doc["agent_values"]["goose-0"], 1.25);
        assert_eq!(doc["counters"]["reprompted"], 2);
        assert_eq!(doc["counters"]["unreadable_announcements"], 1);
        let derived = &doc["derivation"]["goose-0"];
        assert_eq!(derived["verdict"], "differs");
        assert_eq!(derived["worst_gap"], 3.5);
        let executed = &doc["execution"]["goose-0"];
        assert_eq!(executed["mean_rule_gap"], 0.25);
        assert_eq!(executed["mean_reference_gap"], 2.0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn build_agents_refuses_a_slim_spec_without_a_peer_did_under_open_admission() {
        let specs = vec![
            "claude-code".to_string(),
            "slim:peer@127.0.0.1:47357".to_string(),
        ];
        {
            let _env = crate::commands::AdmissionEnv::open();
            let err = build_agents_with(&specs, "127.0.0.1:47357", "test-session", |_, _| None)
                .err()
                .expect("open admission needs a peer DID");
            let err = err.to_string();
            assert!(
                err.starts_with("coordinate slim:peer: open admission"),
                "{err}"
            );
            assert!(err.contains("did:key"), "{err}");
            // Specs that never dial a peer are unaffected.
            let local = vec!["claude-code".to_string()];
            assert!(
                build_agents_with(&local, "127.0.0.1:47357", "test-session", |_, _| None).is_ok()
            );
            // A lookup that does find the peer leaves something to pin, which
            // is the whole point of resolving it.
            let found = build_agents_with(&specs, "127.0.0.1:47357", "test-session", |_, _| {
                Some(candidate("peer", "did:key:z6MkPeer", None, None))
            })
            .expect("the peer's DID is the pin");
            assert_eq!(found.len(), 2);
        }
        let _env = crate::commands::AdmissionEnv::closed("did:key:zMember");
        let agents = build_agents_with(&specs, "127.0.0.1:47357", "test-session", |_, _| None)
            .expect("closed");
        assert_eq!(agents.len(), 2);
    }

    #[test]
    fn build_agents_rejects_unknown_specs() {
        let specs = vec!["totally-unknown".to_string()];
        assert!(
            build_agents_with(&specs, "127.0.0.1:47357", "test-session", |_, _| None).is_err()
        );
    }

    struct ReplyTool(&'static str);

    impl ToolAdapter for ReplyTool {
        fn provider(&self) -> ToolProvider {
            ToolProvider::AgentSkills
        }

        fn call(&self, request: ToolCall) -> Result<ToolResult, String> {
            Ok(ToolResult {
                provider: ToolProvider::AgentSkills,
                tool_name: request.tool_name,
                payload: self.0.as_bytes().to_vec(),
                target: request.target,
                correlation_id: request.correlation_id,
                epoch: request.epoch,
            })
        }
    }

    fn mock_agents(reply: &'static str, n: usize) -> Vec<AgentEntry> {
        (0..n)
            .map(|i| AgentEntry {
                id: AgentId::from(i.to_string().as_str()),
                tool: Arc::new(ReplyTool(reply)),
            })
            .collect()
    }

    /// Agents named after `replies`' keys, each answering every prompt with
    /// its value: the artifact it proposes and the agent it endorses.
    fn named_agents(replies: &[(&'static str, &'static str)]) -> Vec<AgentEntry> {
        replies
            .iter()
            .map(|(id, reply)| AgentEntry {
                id: AgentId::from(*id),
                tool: Arc::new(ReplyTool(reply)),
            })
            .collect()
    }

    /// agntcy/shadi#319: with `--quorum` below the agent count, every vote
    /// arrived after the round had closed on proposals.
    #[test]
    fn a_quorum_below_the_agent_count_counts_the_votes() {
        let agents = named_agents(&[
            ("alpha", "charlie"),
            ("bravo", "charlie"),
            ("charlie", "charlie"),
        ]);
        let (runtime, epoch) = run_development("goal", &agents, 2, 5).expect("run");

        assert_eq!(epoch, 0);
        assert_eq!(
            runtime.engine().selected_artifact(Epoch(0)),
            Some(b"charlie".as_slice())
        );
        let counters = runtime.engine().counters();
        assert_eq!((counters.applied, counters.rejected), (6, 0));
    }

    #[test]
    fn a_round_without_quorum_is_retried_and_the_last_takes_the_most_endorsed() {
        let agents = named_agents(&[
            ("alpha", "alpha"),
            ("bravo", "bravo"),
            ("charlie", "charlie"),
        ]);
        let (runtime, epoch) = run_development("goal", &agents, 2, 2).expect("run");

        assert_eq!(epoch, 1);
        assert_eq!(runtime.engine().selected_artifact(Epoch(0)), None);
        assert_eq!(
            runtime.engine().selected_artifact(Epoch(1)),
            Some(b"alpha".as_slice())
        );
    }

    #[test]
    fn assembly_infers_preference_from_class_line() {
        let inferred = run_assembly(
            "share scores",
            &mock_agents("CLASS preference\nNEXT 1", 2),
            PatternKind::Unmapped,
        )
        .expect("assembly")
        .0;
        assert_eq!(inferred, PatternKind::Preference);
    }

    #[test]
    fn assembly_unknown_class_is_unmapped() {
        let inferred = run_assembly(
            "open markets",
            &mock_agents("CLASS matching-markets\nDONE", 2),
            PatternKind::Unmapped,
        )
        .expect("assembly")
        .0;
        assert_eq!(inferred, PatternKind::Unmapped);
    }

    #[test]
    fn unmapped_assembly_does_not_select_a_converge_engine() {
        let inferred = run_assembly(
            "matching markets",
            &mock_agents("CLASS matching-markets", 2),
            PatternKind::Unmapped,
        )
        .unwrap()
        .0;
        assert_eq!(inferred, PatternKind::Unmapped);
        assert!(!inferred.is_converge_class());
    }

    #[test]
    fn drive_converge_halts_when_all_vote_stop() {
        let agents = mock_agents("ANNOUNCE value=0.0\nVOTE STOP", 2);
        let ids: Vec<AgentId> = agents.iter().map(|a| a.id.clone()).collect();
        let cfg = PreferenceEngineConfig::line_with_participants(ids, 8.0, 0.75).expect("cfg");
        let engine = PreferenceEngine::new(Epoch(0), cfg);
        let replies = vec!["UPDATE target".to_string(); 2];
        let summary = drive_converge("share scores", &agents, engine, 8, &replies).expect("run");
        assert_eq!(summary.halt, "majority-stop");
    }

    /// Does what the skills ask: in ASSEMBLY it states `rule`; in CONVERGE it
    /// applies the rule printed in its prompt to the quantities printed there.
    /// It first answers `garbled` times with no ANNOUNCE line.
    struct RuleAgent {
        rule: &'static str,
        garbled: Mutex<usize>,
    }

    impl RuleAgent {
        fn reply(&self, prompt: &str) -> String {
            if prompt.starts_with("phase=ASSEMBLY") {
                return format!("A line of peers.\nCLASS preference\nUPDATE {}", self.rule);
            }
            let mut garbled = self.garbled.lock().unwrap();
            if *garbled > 0 {
                *garbled -= 1;
                return "I need to think about this.".to_string();
            }
            let field = |key: &str| {
                prompt
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .expect(key)
                    .trim()
            };
            let rule = UpdateRule::parse(field("Your update rule:"), PreferenceEngine::QUANTITIES)
                .expect("the printed rule parses");
            let quantities = PreferenceEngine::QUANTITIES
                .iter()
                .map(|name| (*name, field(&format!("{name}=")).parse().expect("number")))
                .collect();
            let next = rule.eval(&quantities).expect("rule evaluates");
            format!(
                "Applying the rule: {next}\nANNOUNCE value={next} agent={} epoch={}\nVOTE CONTINUE",
                field("agent="),
                field("epoch=")
            )
        }
    }

    impl ToolAdapter for RuleAgent {
        fn provider(&self) -> ToolProvider {
            ToolProvider::AgentSkills
        }

        fn call(&self, request: ToolCall) -> Result<ToolResult, String> {
            let reply = self.reply(&String::from_utf8_lossy(&request.arguments));
            Ok(ToolResult {
                provider: ToolProvider::AgentSkills,
                tool_name: request.tool_name,
                payload: reply.into_bytes(),
                target: request.target,
                correlation_id: request.correlation_id,
                epoch: request.epoch,
            })
        }
    }

    const REFERENCE_RULE: &str = "(target + 2*beta*neighbour_sum) / (1 + 2*beta*degree)";
    const KEEPS_STATE: &str = "(state + 2*beta*neighbour_sum) / (1 + 2*beta*degree)";

    fn team(rules: &[&'static str], garbled: &[usize]) -> Vec<AgentEntry> {
        rules
            .iter()
            .zip(garbled)
            .enumerate()
            .map(|(i, (rule, garbled))| AgentEntry {
                id: AgentId::from(format!("goose-{i}").as_str()),
                tool: Arc::new(RuleAgent {
                    rule,
                    garbled: Mutex::new(*garbled),
                }),
            })
            .collect()
    }

    fn run_team(agents: &[AgentEntry], rounds: u64) -> RunSummary {
        let (pattern, replies) =
            run_assembly("share scores", agents, PatternKind::Unmapped).expect("assembly");
        assert_eq!(pattern, PatternKind::Preference);
        run_converge("share scores", agents, rounds, pattern, &replies).expect("converge")
    }

    #[test]
    fn a_team_with_the_right_rule_converges_on_its_own_values() {
        let summary = run_team(&team(&[REFERENCE_RULE; 3], &[0; 3]), 30);
        assert!(summary
            .derivations
            .iter()
            .all(|d| d.derivation == Derivation::Matches));
        for (_, execution) in &summary.execution {
            assert!(execution.announcements > 0);
            assert!(execution.max_rule_gap < 1e-9);
            assert!(execution.mean(execution.reference_gap_sum) < 1e-9);
        }
        assert!(
            summary.terminal_metric.unwrap() < 1e-3,
            "{:?}",
            summary.terminal_metric
        );
    }

    /// A wrong rule applied faithfully moves the run off the reference, and
    /// the report says the derivation was wrong, not the execution.
    #[test]
    fn a_wrong_rule_shows_as_a_wrong_trajectory() {
        let right = run_team(&team(&[REFERENCE_RULE; 3], &[0; 3]), 6);
        // The end of the line: its state leaves its target after one epoch, so
        // keeping `state` in place of `target` starts to matter there.
        let wrong = run_team(
            &team(&[KEEPS_STATE, REFERENCE_RULE, REFERENCE_RULE], &[0; 3]),
            6,
        );
        assert!(matches!(
            wrong.derivations[0].derivation,
            Derivation::Differs { .. }
        ));
        let (_, faithful) = &wrong.execution[0];
        assert!(
            faithful.max_rule_gap < 1e-9,
            "the agent applied its own rule"
        );
        assert!(
            faithful.mean(faithful.reference_gap_sum) > 1e-6,
            "but not the reference"
        );
        // The others ran their own, right rule on values the wrong one moved.
        for (_, other) in &wrong.execution[1..] {
            assert!(other.mean(other.reference_gap_sum) < 1e-9);
        }
        assert_ne!(right.agent_values, wrong.agent_values);
    }

    #[test]
    fn an_unreadable_reply_is_asked_again_once() {
        let summary = run_team(&team(&[REFERENCE_RULE; 2], &[1, 0]), 3);
        assert_eq!(summary.reprompted, 1);
        assert_eq!(summary.unreadable_announcements, 0);
        assert_ne!(summary.halt, "unreadable-announcement");
    }

    #[test]
    fn a_second_unreadable_reply_halts_without_substituting() {
        let summary = run_team(&team(&[REFERENCE_RULE; 2], &[2, 0]), 3);
        assert_eq!(summary.halt, "unreadable-announcement");
        assert_eq!(summary.unreadable_announcements, 1);
        assert!(
            summary.epochs.is_empty(),
            "no epoch finalizes on a held value"
        );
        assert_eq!(summary.applied, 0);
    }

    #[test]
    fn an_agent_without_a_rule_stops_converge_before_it_starts() {
        let agents = vec![
            AgentEntry {
                id: AgentId::from("goose-0"),
                tool: Arc::new(ReplyTool("CLASS preference")),
            },
            AgentEntry {
                id: AgentId::from("goose-1"),
                tool: Arc::new(RuleAgent {
                    rule: REFERENCE_RULE,
                    garbled: Mutex::new(0),
                }),
            },
        ];
        let summary = run_team(&agents, 3);
        assert_eq!(summary.halt, "missing-update-rule");
        assert_eq!(summary.derivations[0].derivation, Derivation::Missing);
        assert!(summary.epochs.is_empty());
    }

    /// The agent learns the names from the installed skill and this command
    /// parses them from the engine, so the two must not drift apart.
    #[test]
    fn the_assembly_skill_names_each_engines_quantities() {
        let skill =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skills/assembly/SKILL.md");
        let skill = std::fs::read_to_string(skill).expect("assembly skill");
        let row = |class: &str| -> Vec<String> {
            let line = skill
                .lines()
                .find(|line| line.starts_with(&format!("| `{class}` |")))
                .unwrap_or_else(|| panic!("no row for {class}"));
            let cell = line.split('|').nth(2).expect("quantities cell");
            cell.split('`')
                .skip(1)
                .step_by(2)
                .map(str::to_string)
                .collect()
        };
        assert_eq!(row("preference"), PreferenceEngine::QUANTITIES);
        assert_eq!(row("cascade"), CascadeEngine::QUANTITIES);
        assert_eq!(row("resource"), ResourceEngine::QUANTITIES);
    }

    #[test]
    fn prompts_carry_the_parsed_lines_and_not_a_next_value() {
        let assembly = assembly_prompt("share scores");
        assert!(assembly.starts_with("phase=ASSEMBLY"));
        assert!(assembly.contains("CLASS <name>\nUPDATE <expression>"));
        let converge = converge_prompt("g", 2, "agent=a\nstate=1.000000", "state", "a");
        assert!(converge.starts_with("phase=CONVERGE"));
        assert!(converge.contains("Your update rule: state\n"));
        assert!(converge.contains("ANNOUNCE value=<f64> agent=a epoch=2"));
    }
}
