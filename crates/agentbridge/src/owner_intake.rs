// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! Agents ask a channel's owner over A2A to let someone in.
//!
//! A request is a `SHADI-CHANNEL-REQUEST/1` body, signed by the requesting
//! agent like any task, optionally behind the agent's human binding. The
//! owner's SHADI serves [`OwnerExecutor`] at [`owner_service_name`], decides
//! each request by its standing rules (see [`crate::owner`]), and answers
//! with one line. A granted request becomes an invite.

use std::sync::{Arc, Mutex};

use a2a::event::StreamResponse;
use a2a::*;
use a2a_server::{AgentExecutor, ExecutorContext};
use futures::stream::BoxStream;
use shadi_identity::{GrantAction, ReplayCache};

use crate::owner::{InviteRequest, Outcome, Owner};

const MAGIC: &str = "SHADI-CHANNEL-REQUEST/1";

/// The SLIM name an owner serves requests at, next to its own.
pub fn owner_service_name(owner_name: &str) -> String {
    format!("{owner_name}-owner")
}

/// The body an agent signs to ask for `invitee_name` (`invitee_did`) to be
/// let into `channel`.
pub fn render_request(channel: &str, invitee_name: &str, invitee_did: &str) -> String {
    format!("{MAGIC}\nchannel: {channel}\ninvitee: {invitee_name}\ninvitee_did: {invitee_did}")
}

/// Admit a request from the text a task carried: the DID proof names the
/// requester, and a binding inside it names the requester's human.
///
/// `self_did` is the owner's own DID, so a request sealed for a different
/// owner (or replayed) is refused the same way a forged one is.
///
/// The returned [`shadi_identity::Opened`] has not yet spent its replay
/// slot — call [`shadi_identity::Opened::confirm`] once the owner's policy
/// has actually acted on the request. A `did:key` is free to mint and this
/// endpoint is deliberately open to strangers, so charging the shared,
/// bounded replay cache for every syntactically valid envelope (whatever
/// the owner's policy would do with it) would let a flood of fresh
/// identities lock out a genuine first-time requester.
pub fn admit(
    signed: &[u8],
    now: u64,
    self_did: Option<&str>,
    replay: &ReplayCache,
) -> Result<(InviteRequest, shadi_identity::Opened), String> {
    if !shadi_identity::looks_like_did_proof(signed) {
        return Err("a channel request must carry the requester's DID proof".to_string());
    }
    let (requester_did, opened) =
        shadi_identity::verify_and_open_deferred(signed, self_did, replay)?;
    let (requester_human_did, payload) = if shadi_identity::looks_like_binding(opened.body()) {
        let (certificate, rest) =
            shadi_identity::split_binding(opened.body()).map_err(|e| e.to_string())?;
        let binding = shadi_identity::verify_binding(certificate, now)
            .map_err(|e| format!("agent binding rejected: {e}"))?;
        if binding.agent_did != requester_did {
            return Err(format!(
                "agent binding is for {}, but the request was signed by {}",
                binding.agent_did, requester_did
            ));
        }
        (Some(binding.human_did), rest.to_vec())
    } else {
        (None, opened.body().to_vec())
    };
    // Only the framing matters here; presentations are checked by the
    // credential-gated listener, not by owner intake.
    let (_, payload) = shadi_identity::split_vp(&payload).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(payload).map_err(|_| "request is not UTF-8".to_string())?;
    // A request sent as a task has the task header before its body.
    let body = text.split_once("\nbody:\n").map_or(text, |(_, body)| body);
    let (channel, invitee_name, invitee_did) = parse_request(body)?;
    Ok((
        InviteRequest {
            channel,
            invitee_name,
            invitee_did: Some(invitee_did),
            action: GrantAction::Add,
            requester: requester_did,
            requester_human_did,
        },
        opened,
    ))
}

fn parse_request(body: &str) -> Result<(String, String, String), String> {
    let mut lines = body.lines();
    if lines.next() != Some(MAGIC) {
        return Err(format!("not a {MAGIC} request"));
    }
    let mut field = |key: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(key)?.strip_prefix(": "))
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("request is missing `{key}:`"))
    };
    let channel = field("channel")?;
    let invitee_name = field("invitee")?;
    let invitee_did = field("invitee_did")?;
    shadi_identity::parse_did_key(&invitee_did).map_err(|e| format!("invitee_did: {e}"))?;
    Ok((channel, invitee_name, invitee_did))
}

/// Sends the SLIM invite once the owner has signed a grant.
pub trait Inviter: Send + Sync {
    fn invite(&self, grant: &[u8], request: &InviteRequest) -> Result<(), String>;
}

/// Live senders this process tracks replay nonces for, and how many live
/// nonces each may hold at once.
const REPLAY_MAX_SENDERS: usize = 1024;
const REPLAY_PER_SENDER_CAPACITY: usize = 256;

/// Serves channel requests for one owner.
#[derive(Clone)]
pub struct OwnerExecutor {
    owner: Arc<Mutex<Owner>>,
    inviter: Arc<dyn Inviter>,
    replay: Arc<ReplayCache>,
}

impl OwnerExecutor {
    pub fn new(owner: Arc<Mutex<Owner>>, inviter: Arc<dyn Inviter>) -> Self {
        Self {
            owner,
            inviter,
            replay: Arc::new(ReplayCache::new(
                REPLAY_MAX_SENDERS,
                REPLAY_PER_SENDER_CAPACITY,
            )),
        }
    }

    /// Decide one signed request, inviting when it is granted. Returns the
    /// state the requester's task ends in and the line it is told.
    pub fn handle(&self, signed: &[u8], now: u64) -> (TaskState, String) {
        // A poisoned lock must not silently drop the audience check: `admit`
        // treats `None` as "we don't know our own DID", not "refuse".
        let self_did = match self.owner.lock() {
            Ok(owner) => owner.owner_did(),
            Err(_) => {
                return (
                    TaskState::Rejected,
                    "refused: owner state is poisoned".to_string(),
                )
            }
        };
        let (request, opened) = match admit(signed, now, Some(self_did.as_str()), &self.replay) {
            Ok(result) => result,
            Err(reason) => {
                tracing::warn!(%reason, "refused a channel request before the owner's policy");
                return (TaskState::Rejected, format!("refused: {reason}"));
            }
        };
        // Check, decide, and commit under one hold of the owner lock. The
        // policy is not idempotent (Allow signs a grant per copy, Ask queues
        // a pending ask per copy), so two copies of one envelope sent at once
        // must not both reach it: the second one waits here, then finds the
        // first one's slot spent. Every commit to `self.replay` happens
        // under this lock, and the cache is private to this executor.
        let outcome = {
            let mut owner = match self.owner.lock() {
                Ok(owner) => owner,
                Err(_) => {
                    return (
                        TaskState::Failed,
                        "error: owner state is poisoned".to_string(),
                    )
                }
            };
            // A full cache (or a replay) refuses the request before the
            // policy sees it, so nothing is left pending for a request the
            // requester was told was refused.
            if let Err(reason) = opened.ensure_committable(&self.replay) {
                tracing::warn!(%reason, "refused a channel request before the owner's policy");
                return (TaskState::Rejected, format!("refused: {reason}"));
            }
            let outcome = owner
                .request(request.clone(), now)
                .map_err(|e| e.to_string());
            // The replay slot is spent only once the policy actually acted on
            // the request (granted it or parked it for the owner) — a request
            // for a channel this owner doesn't hold, or one its policy blocks,
            // never costs a slot, so it can't be used to exhaust the cache.
            if matches!(
                outcome,
                Ok(Outcome::Granted(_)) | Ok(Outcome::Pending { .. })
            ) {
                // Cannot fail after `ensure_committable` under the same lock;
                // if it somehow does, don't invite on the strength of a grant
                // whose slot could not be spent.
                if let Err(reason) = opened.confirm(&self.replay) {
                    return (TaskState::Rejected, format!("refused: {reason}"));
                }
            }
            outcome
            // `owner` is released here: the invite below blocks on SLIM.
        };
        match outcome {
            Ok(Outcome::Granted(grant)) => match self.inviter.invite(&grant, &request) {
                Ok(()) => (
                    TaskState::Completed,
                    format!(
                        "granted: {} invited to {}",
                        request.invitee_name, request.channel
                    ),
                ),
                Err(err) => (
                    TaskState::Failed,
                    format!("granted, but the invite failed: {err}"),
                ),
            },
            Ok(Outcome::Pending { ask_id, expires_at }) => (
                TaskState::Completed,
                format!("pending: the owner decides ask {ask_id} by {expires_at}"),
            ),
            Ok(Outcome::Refused(reason)) => (TaskState::Rejected, format!("refused: {reason}")),
            Err(err) => (TaskState::Failed, format!("error: {err}")),
        }
    }
}

impl AgentExecutor for OwnerExecutor {
    fn execute(
        &self,
        ctx: ExecutorContext,
    ) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
        let text = ctx
            .message
            .as_ref()
            .map(|message| {
                let parts = message.parts.iter().filter_map(Part::as_text);
                parts.collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_default();
        let executor = self.clone();
        Box::pin(futures::stream::once(async move {
            // Deciding may invite, and an invite blocks on SLIM's own runtime,
            // which can't be entered from an async worker.
            let decided =
                tokio::task::spawn_blocking(move || executor.handle(text.as_bytes(), now_unix()))
                    .await;
            let (state, reply) =
                decided.unwrap_or_else(|err| (TaskState::Failed, format!("error: {err}")));
            Ok(StreamResponse::Task(task(ctx, state, Some(reply))))
        }))
    }

    fn cancel(&self, ctx: ExecutorContext) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
        task_stream(ctx, TaskState::Canceled, None)
    }
}

fn task_stream(
    ctx: ExecutorContext,
    state: TaskState,
    reply: Option<String>,
) -> BoxStream<'static, Result<StreamResponse, A2AError>> {
    let task = task(ctx, state, reply);
    Box::pin(futures::stream::once(async move {
        Ok(StreamResponse::Task(task))
    }))
}

fn task(ctx: ExecutorContext, state: TaskState, reply: Option<String>) -> Task {
    Task {
        id: ctx.task_id,
        context_id: ctx.context_id,
        status: TaskStatus {
            state,
            message: reply.map(|text| Message::new(Role::Agent, vec![Part::text(text)])),
            timestamp: None,
        },
        artifacts: None,
        history: None,
        metadata: None,
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::OwnerPolicy;
    use shadi_identity::{issue_binding, seal_and_sign, verify_grant, AgentIdentity};

    const NOW: u64 = 1_700_000_000;
    const ROOM: &str = "agntcy/shadi/review-room";
    const PEER: &str = "agntcy/shadi/copilot";

    #[derive(Default)]
    struct Invites(Mutex<Vec<(Vec<u8>, InviteRequest)>>);

    impl Inviter for Invites {
        fn invite(&self, grant: &[u8], request: &InviteRequest) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push((grant.to_vec(), request.clone()));
            Ok(())
        }
    }

    struct Failing;

    impl Inviter for Failing {
        fn invite(&self, _grant: &[u8], _request: &InviteRequest) -> Result<(), String> {
            Err("node unreachable".to_string())
        }
    }

    struct Setup {
        owner_did: String,
        agent: AgentIdentity,
        human: AgentIdentity,
        peer_did: String,
        executor: OwnerExecutor,
        invites: Arc<Invites>,
    }

    fn setup(policy: &str) -> Setup {
        let owner_key = AgentIdentity::generate().unwrap();
        let owner_did = owner_key.did();
        let mut owner = Owner::new(owner_key, OwnerPolicy::from_json(policy).unwrap(), None);
        owner.hold(ROOM);
        let invites = Arc::new(Invites::default());
        Setup {
            owner_did,
            agent: AgentIdentity::generate().unwrap(),
            human: AgentIdentity::generate().unwrap(),
            peer_did: AgentIdentity::generate().unwrap().did(),
            executor: OwnerExecutor::new(Arc::new(Mutex::new(owner)), invites.clone()),
            invites,
        }
    }

    fn signed(setup: &Setup, body: &str, bound: bool) -> Vec<u8> {
        let mut payload = Vec::new();
        if bound {
            payload =
                issue_binding(&setup.human, &setup.agent.did(), "claude-code", NOW + 60).unwrap();
            payload.push(b'\n');
        }
        payload.extend_from_slice(body.as_bytes());
        seal_and_sign(&setup.agent, Some(&setup.owner_did), &payload, None).unwrap()
    }

    fn as_task(setup: &Setup, bound: bool) -> Vec<u8> {
        as_task_for(setup, ROOM, bound)
    }

    fn as_task_for(setup: &Setup, channel: &str, bound: bool) -> Vec<u8> {
        let body = render_request(channel, PEER, &setup.peer_did);
        signed(
            setup,
            &format!("task_id: t-1\npattern: Development\nepoch: 0\nbody:\n{body}"),
            bound,
        )
    }

    #[test]
    fn an_allowed_request_from_a_bound_agent_is_granted_and_invited() {
        let setup = setup("{}");
        let policy = format!(
            r#"{{"rules": [{{"channel": "*", "requested_by_human": "{}", "decision": "allow"}}]}}"#,
            setup.human.did()
        );
        setup
            .executor
            .owner
            .lock()
            .unwrap()
            .set_policy(OwnerPolicy::from_json(&policy).unwrap());

        let (state, reply) = setup.executor.handle(&as_task(&setup, true), NOW);
        assert_eq!(state, TaskState::Completed, "{reply}");
        assert_eq!(reply, format!("granted: {PEER} invited to {ROOM}"));

        let invites = setup.invites.0.lock().unwrap();
        let (grant, request) = &invites[0];
        assert_eq!(request.requester, setup.agent.did());
        assert_eq!(request.requester_human_did, Some(setup.human.did()));
        assert_eq!(
            (request.invitee_name.as_str(), &request.invitee_did),
            (PEER, &Some(setup.peer_did.clone()))
        );
        let grant = verify_grant(grant, &setup.owner_did, NOW).unwrap();
        assert_eq!(grant.invitee, PEER);
    }

    #[test]
    fn a_presentation_layer_is_stripped_before_the_request_is_read() {
        let setup = setup("{}");
        let body = render_request(ROOM, PEER, &setup.peer_did);
        let task = format!("task_id: t-1\npattern: Development\nepoch: 0\nbody:\n{body}");
        let framed = shadi_identity::wrap_vp(
            "eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJkaWQ6d2ViOngifQ.c2ln~ZGlzYw~",
            task.as_bytes(),
        )
        .unwrap();
        let carried = seal_and_sign(&setup.agent, Some(&setup.owner_did), &framed, None).unwrap();

        let (plain, _) = admit(
            &as_task(&setup, false),
            NOW,
            Some(&setup.owner_did),
            &ReplayCache::new(REPLAY_MAX_SENDERS, REPLAY_PER_SENDER_CAPACITY),
        )
        .unwrap();
        let (with_vp, _) = admit(
            &carried,
            NOW,
            Some(&setup.owner_did),
            &ReplayCache::new(REPLAY_MAX_SENDERS, REPLAY_PER_SENDER_CAPACITY),
        )
        .unwrap();
        assert_eq!(with_vp.channel, plain.channel);
        assert_eq!(with_vp.invitee_did, plain.invitee_did);
        assert_eq!(with_vp.requester, plain.requester);
    }

    #[test]
    fn by_default_the_request_waits_for_the_owner() {
        let setup = setup("{}");
        let (state, reply) = setup.executor.handle(&as_task(&setup, false), NOW);
        assert_eq!(state, TaskState::Completed);
        assert!(
            reply.starts_with("pending: the owner decides ask 1 by "),
            "{reply}"
        );
        assert!(setup.invites.0.lock().unwrap().is_empty());
        assert_eq!(setup.executor.owner.lock().unwrap().pending().count(), 1);
    }

    #[test]
    fn a_blocked_request_or_a_failed_invite_is_reported() {
        let blocked = setup(r#"{"default": "block"}"#);
        let (state, reply) = blocked.executor.handle(&as_task(&blocked, false), NOW);
        assert_eq!(
            (state, reply.as_str()),
            (
                TaskState::Rejected,
                "refused: refused by the owner's policy"
            )
        );

        let mut failing = setup(r#"{"default": "allow"}"#);
        failing.executor.inviter = Arc::new(Failing);
        let (state, reply) = failing.executor.handle(&as_task(&failing, false), NOW);
        assert_eq!(state, TaskState::Failed);
        assert!(reply.contains("node unreachable"), "{reply}");
    }

    #[test]
    fn a_blocked_requests_envelope_is_never_treated_as_a_replay() {
        // The replay slot is only spent on Granted/Pending, so a request the
        // policy refuses can be resent — by a retry, or by a flood of fresh
        // DIDs doing the same — without exhausting the shared cache.
        let blocked = setup(r#"{"default": "block"}"#);
        let task = as_task(&blocked, false);
        for _ in 0..3 {
            let (state, reply) = blocked.executor.handle(&task, NOW);
            assert_eq!(
                (state, reply.as_str()),
                (
                    TaskState::Rejected,
                    "refused: refused by the owner's policy"
                )
            );
        }
    }

    #[test]
    fn a_granted_requests_envelope_is_rejected_as_a_replay_on_resend() {
        let setup = setup("{}");
        let policy = format!(
            r#"{{"rules": [{{"channel": "*", "requested_by_human": "{}", "decision": "allow"}}]}}"#,
            setup.human.did()
        );
        setup
            .executor
            .owner
            .lock()
            .unwrap()
            .set_policy(OwnerPolicy::from_json(&policy).unwrap());
        let task = as_task(&setup, true);

        let (state, _) = setup.executor.handle(&task, NOW);
        assert_eq!(state, TaskState::Completed);
        assert_eq!(setup.invites.0.lock().unwrap().len(), 1);

        // Deferring the commit to Granted doesn't weaken replay protection
        // for the case it exists for: the same envelope resent is still a
        // replay, not a second grant.
        let (state, reply) = setup.executor.handle(&task, NOW);
        assert_eq!(state, TaskState::Rejected);
        assert!(reply.contains("replay"), "{reply}");
        assert_eq!(setup.invites.0.lock().unwrap().len(), 1, "no second invite");
    }

    /// Submit `task` to `executor` from two threads at once.
    fn handle_concurrently(executor: &OwnerExecutor, task: &[u8]) -> Vec<(TaskState, String)> {
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        executor.handle(task, NOW)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    }

    #[test]
    fn two_concurrent_copies_of_one_request_queue_exactly_one_ask() {
        for _ in 0..20 {
            let setup = setup("{}");
            let task = as_task(&setup, false);
            let results = handle_concurrently(&setup.executor, &task);

            let pending: Vec<_> = results
                .iter()
                .filter(|(state, reply)| {
                    *state == TaskState::Completed && reply.starts_with("pending:")
                })
                .collect();
            let rejected: Vec<_> = results
                .iter()
                .filter(|(state, reply)| *state == TaskState::Rejected && reply.contains("replay"))
                .collect();
            assert_eq!(pending.len(), 1, "{results:?}");
            assert_eq!(rejected.len(), 1, "{results:?}");
            assert_eq!(setup.executor.owner.lock().unwrap().pending().count(), 1);
        }
    }

    #[test]
    fn two_concurrent_copies_of_one_request_are_granted_and_invited_once() {
        for _ in 0..20 {
            let setup = setup(r#"{"default": "allow"}"#);
            let task = as_task(&setup, false);
            let results = handle_concurrently(&setup.executor, &task);

            let granted = results
                .iter()
                .filter(|(state, reply)| {
                    *state == TaskState::Completed && reply.starts_with("granted:")
                })
                .count();
            let rejected = results
                .iter()
                .filter(|(state, reply)| *state == TaskState::Rejected && reply.contains("replay"))
                .count();
            assert_eq!((granted, rejected), (1, 1), "{results:?}");
            assert_eq!(setup.invites.0.lock().unwrap().len(), 1, "one invite");
            let owner = setup.executor.owner.lock().unwrap();
            assert_eq!(
                owner.audit().len(),
                1,
                "the policy acted on one copy only: {:?}",
                owner.audit()
            );
        }
    }

    #[test]
    fn a_refused_request_spends_no_replay_slot() {
        // A cache with room for exactly one entry from this sender: if any
        // refused request had spent a slot, the real one could not follow.
        let tight = || Arc::new(ReplayCache::new(1, 1));

        // A channel this owner does not hold.
        let mut unheld = setup("{}");
        unheld.executor.replay = tight();
        for _ in 0..5 {
            let (state, reply) = unheld
                .executor
                .handle(&as_task_for(&unheld, "agntcy/shadi/elsewhere", false), NOW);
            assert_eq!(state, TaskState::Rejected, "{reply}");
            assert!(!reply.contains("replay"), "{reply}");
        }
        let (state, reply) = unheld.executor.handle(&as_task(&unheld, false), NOW);
        assert_eq!(state, TaskState::Completed, "{reply}");
        assert!(reply.starts_with("pending:"), "{reply}");

        // A request the owner's policy blocks.
        let mut blocked = setup(r#"{"default": "block"}"#);
        blocked.executor.replay = tight();
        for _ in 0..5 {
            let (state, reply) = blocked.executor.handle(&as_task(&blocked, false), NOW);
            assert_eq!(state, TaskState::Rejected, "{reply}");
            assert!(!reply.contains("replay"), "{reply}");
        }
        blocked
            .executor
            .owner
            .lock()
            .unwrap()
            .set_policy(OwnerPolicy::from_json(r#"{"default": "allow"}"#).unwrap());
        let (state, reply) = blocked.executor.handle(&as_task(&blocked, false), NOW);
        assert_eq!(state, TaskState::Completed, "{reply}");
        assert!(reply.starts_with("granted:"), "{reply}");
    }

    #[test]
    fn a_full_cache_refuses_a_request_before_it_reaches_the_policy() {
        let mut setup = setup("{}");
        setup.executor.replay = Arc::new(ReplayCache::new(1, 1));

        let (state, reply) = setup.executor.handle(&as_task(&setup, false), NOW);
        assert_eq!(state, TaskState::Completed, "{reply}");
        assert_eq!(setup.executor.owner.lock().unwrap().pending().count(), 1);

        // Same sender, new envelope: the sender's one slot is spent.
        let (state, reply) = setup.executor.handle(&as_task(&setup, false), NOW);
        assert_eq!(state, TaskState::Rejected);
        assert_eq!(
            reply,
            "refused: replay cache is full for this sender; retry after the retention window"
        );
        assert_eq!(
            setup.executor.owner.lock().unwrap().pending().count(),
            1,
            "the refused request left no pending ask behind"
        );

        // A second sender: the sender table is full of live senders.
        let stranger = AgentIdentity::generate().unwrap();
        let body = render_request(ROOM, PEER, &setup.peer_did);
        let envelope =
            seal_and_sign(&stranger, Some(&setup.owner_did), body.as_bytes(), None).unwrap();
        let (state, reply) = setup.executor.handle(&envelope, NOW);
        assert_eq!(state, TaskState::Rejected);
        assert_eq!(
            reply,
            "refused: replay cache is at its sender limit; retry later"
        );
        assert_eq!(setup.executor.owner.lock().unwrap().pending().count(), 1);
        assert!(setup.invites.0.lock().unwrap().is_empty());
    }

    #[test]
    fn requests_that_prove_nothing_never_reach_the_policy() {
        let setup = setup(r#"{"default": "allow"}"#);
        let body = render_request(ROOM, PEER, &setup.peer_did);

        let impostor = AgentIdentity::generate().unwrap();
        let theirs = signed(&setup, &body, false);
        let forged = String::from_utf8(theirs)
            .unwrap()
            .replacen(&setup.agent.did(), &impostor.did(), 1)
            .into_bytes();
        let other_agent = AgentIdentity::generate().unwrap();
        let mut stolen = issue_binding(&setup.human, &other_agent.did(), "x", NOW + 60).unwrap();
        stolen.push(b'\n');
        stolen.extend_from_slice(body.as_bytes());
        let stolen = seal_and_sign(&setup.agent, Some(&setup.owner_did), &stolen, None).unwrap();
        let mut lapsed = issue_binding(&setup.human, &setup.agent.did(), "x", NOW - 1).unwrap();
        lapsed.push(b'\n');
        lapsed.extend_from_slice(body.as_bytes());
        let lapsed = seal_and_sign(&setup.agent, Some(&setup.owner_did), &lapsed, None).unwrap();

        for (bad, why) in [
            (body.as_bytes().to_vec(), "DID proof"),
            (forged, "forged"),
            (stolen, "binding is for"),
            (lapsed, "agent binding rejected"),
            (
                signed(&setup, "hello", false),
                "not a SHADI-CHANNEL-REQUEST/1",
            ),
            (
                signed(
                    &setup,
                    &format!("{MAGIC}\nchannel: {ROOM}\ninvitee: {PEER}"),
                    false,
                ),
                "invitee_did",
            ),
            (
                signed(&setup, &render_request(ROOM, PEER, "did:web:x"), false),
                "invitee_did:",
            ),
        ] {
            let (state, reply) = setup.executor.handle(&bad, NOW);
            assert_eq!(state, TaskState::Rejected, "{why}: {reply}");
            assert!(reply.contains(why), "{why}: {reply}");
        }
        assert!(setup.invites.0.lock().unwrap().is_empty());
        assert!(setup.executor.owner.lock().unwrap().audit().is_empty());
    }

    fn context(text: Option<String>) -> ExecutorContext {
        ExecutorContext {
            message: text.map(|text| Message::new(Role::User, vec![Part::text(text)])),
            task_id: "task-1".to_string(),
            stored_task: None,
            context_id: "ctx-1".to_string(),
            metadata: None,
            user: None,
            service_params: Default::default(),
            tenant: None,
        }
    }

    fn only_task(events: BoxStream<'static, Result<StreamResponse, A2AError>>) -> Task {
        use futures::StreamExt as _;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let events: Vec<_> = runtime.block_on(events.collect());
        match events.as_slice() {
            [Ok(StreamResponse::Task(task))] => task.clone(),
            other => panic!("expected one task, got {other:?}"),
        }
    }

    #[test]
    fn a_cancelled_or_empty_request_ends_without_reaching_the_policy() {
        let setup = setup(r#"{"default": "allow"}"#);
        let cancelled = only_task(setup.executor.cancel(context(None)));
        assert_eq!(cancelled.status.state, TaskState::Canceled);
        assert!(cancelled.status.message.is_none());

        let empty = only_task(setup.executor.execute(context(None)));
        assert_eq!(empty.status.state, TaskState::Rejected);
        assert!(setup.executor.owner.lock().unwrap().audit().is_empty());
    }

    #[test]
    fn the_executor_answers_with_one_task_carrying_the_reply() {
        let setup = setup(r#"{"default": "block"}"#);
        let text = String::from_utf8(as_task(&setup, false)).unwrap();
        let task = only_task(setup.executor.execute(context(Some(text))));
        assert_eq!(task.status.state, TaskState::Rejected);
        assert_eq!(task.id, "task-1");
        let message = task.status.message.as_ref().expect("a reply");
        assert_eq!(
            message.parts[0].as_text(),
            Some("refused: refused by the owner's policy")
        );
        assert_eq!(
            owner_service_name("agntcy/shadi/avatar"),
            "agntcy/shadi/avatar-owner"
        );
    }
}
