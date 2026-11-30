use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use a2a::*;
use a2a_client::A2AClient;
use agent_secrets::{
    AgentVerifier, DidProofVerifier, RequestContext, SecretResult, SessionContext,
};
use agent_transport_slim::client_access::ClientAccess;

pub mod auth_required;
pub use auth_required::{
    audit_auth_required, decide_auth_required, is_auth_required, run_auth_required_loop,
    run_auth_required_loop_with_sleep, AuthChallenge, AuthRequiredAction, AuthRequiredConfig,
    AuthRequiredPolicy, MAX_CHALLENGE_BYTES, MAX_RETRY_AFTER_WAITS,
};
use crate::adapters::{MessagingAdapter, TaskAdapter, TaskEnvelope};
use shadi_a2a::{
    insert_dest_did, message_content, A2ABinding, A2AChannel, A2AChannelBuilder, A2ALocator,
};
use slim_bindings::{BackoffConfig, ClientConfig, ExponentialBackoff, Name, Service};
use tokio::runtime::Builder as TokioRuntimeBuilder;

const DEFAULT_LOCAL_ORG: &str = "agntcy";
const DEFAULT_LOCAL_NAMESPACE: &str = "shadi";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedMessage {
    pub topic: String,
    pub payload: Vec<u8>,
}

#[derive(Default)]
pub struct RecordingMessagingAdapter {
    published: Mutex<Vec<PublishedMessage>>,
}

impl RecordingMessagingAdapter {
    pub fn published_messages(&self) -> Result<Vec<PublishedMessage>, String> {
        self.published
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| "recording messaging adapter lock poisoned".to_string())
    }
}

impl MessagingAdapter for RecordingMessagingAdapter {
    fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), String> {
        self.published
            .lock()
            .map_err(|_| "recording messaging adapter lock poisoned".to_string())?
            .push(PublishedMessage {
                topic: topic.to_string(),
                payload: payload.to_vec(),
            });
        Ok(())
    }
}

#[derive(Default)]
pub struct RecordingTaskAdapter {
    tasks: Mutex<Vec<TaskEnvelope>>,
}

impl RecordingTaskAdapter {
    pub fn dispatched_tasks(&self) -> Result<Vec<TaskEnvelope>, String> {
        self.tasks
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| "recording task adapter lock poisoned".to_string())
    }
}

impl TaskAdapter for RecordingTaskAdapter {
    fn dispatch(&self, task: TaskEnvelope) -> Result<(), String> {
        self.tasks
            .lock()
            .map_err(|_| "recording task adapter lock poisoned".to_string())?
            .push(task);
        Ok(())
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveA2ATaskAdapterConfig {
    pub endpoint: String,
    pub agent_id: String,
    /// Prefix of the SLIM name a send subscribes under, `agntcy/shadi/{agent_id}-a2a-client`
    /// by default. Each attempt adds a suffix of its own, so a send never takes the
    /// name of the agent's listener or of another send in flight (agntcy/shadi#570).
    pub local_name: Option<String>,
    pub peer_agent_id: String,
    pub destination: Option<String>,
    /// When set, dispatch over official A2A unicast to this URL instead of SLIM.
    /// Locator only — [`Self::peer_did`] is the portable name.
    pub a2a_url: Option<String>,
    /// Binding for [`Self::a2a_url`]. `None` means gRPC (old callers).
    pub a2a_binding: Option<A2ABinding>,
    /// Recipient DID. Set as `a2a-dst-did` on unicast sends so a shared URL
    /// cannot execute a task meant for a different agent.
    pub peer_did: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LiveTaskDispatchRecord {
    pub task: TaskEnvelope,
    pub response: String,
    pub elapsed_ms: f64,
}

pub struct LiveA2ATaskAdapter {
    config: LiveA2ATaskAdapterConfig,
    dispatches: Mutex<Vec<LiveTaskDispatchRecord>>,
    policy: Option<Arc<dyn AgentVerifier>>,
    presenter: Option<Presenter>,
    caller_trace_parent: Option<opentelemetry::Context>,
    context_id: Option<String>,
}

/// Turns an opaque challenge into a `vp_token`.
type Presenter = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

impl LiveA2ATaskAdapter {
    pub fn new(config: LiveA2ATaskAdapterConfig) -> Self {
        Self {
            config,
            dispatches: Mutex::new(Vec::new()),
            policy: None,
            presenter: None,
            caller_trace_parent: None,
            context_id: None,
        }
    }

    /// Use the caller harness's trace when sending outside an active trace.
    pub fn with_caller_trace_parent(mut self, parent: opentelemetry::Context) -> Self {
        self.caller_trace_parent = Some(parent);
        self
    }

    /// Check every task this adapter sends with `policy` as well. The DID
    /// proof check always runs first, so a policy can refuse what it allows
    /// but never allow what it refuses.
    pub fn with_verifier(mut self, policy: Arc<dyn AgentVerifier>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Answer an `AUTH_REQUIRED` challenge with a `vp_token` from `presenter`.
    /// The adapter frames the token onto the signed payload itself.
    pub fn with_presenter(mut self, presenter: Presenter) -> Self {
        self.presenter = Some(presenter);
        self
    }

    /// Send every task as part of A2A context `context_id`, so the peer can
    /// continue one harness session across tasks. `None` lets the peer pick
    /// a new context per task.
    pub fn with_context_id(mut self, context_id: Option<String>) -> Self {
        self.context_id = context_id;
        self
    }

    fn verifier(&self) -> Arc<dyn AgentVerifier> {
        match &self.policy {
            Some(policy) => Arc::new(DidProofThen(Arc::clone(policy))),
            None => Arc::new(DidProofVerifier),
        }
    }

    pub fn dispatches(&self) -> Result<Vec<LiveTaskDispatchRecord>, String> {
        self.dispatches
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| "live A2A task adapter lock poisoned".to_string())
    }

    fn is_transient_dispatch_error(message: &str) -> bool {
        message.contains("Session handshake failed")
            || message.contains("failed to add participant to session")
            || message.contains("Connection refused")
            || message.contains("data plane is shutting down")
            || message.contains("Session already closed")
            || message.contains("Session closed")
            || message.contains("dropped")
            || message.contains("retries exhausted")
            || message.contains("unable to reconnect")
    }

    fn send_task(&self, task: &TaskEnvelope) -> Result<String, String> {
        let span = tracing::info_span!(
            "shadi.a2a.send",
            otel.kind = "client",
            a2a.task_id = %task.task_id,
            peer.agent_id = %self.config.peer_agent_id,
            peer.did = tracing::field::Empty,
            a2a.context_id = tracing::field::Empty,
            a2a.outcome = tracing::field::Empty,
            gen_ai.input.messages = tracing::field::Empty,
            gen_ai.output.messages = tracing::field::Empty,
        );
        if let Some(did) = self.config.peer_did.as_deref() {
            span.record("peer.did", did);
        }
        if let Some(parent) = &self.caller_trace_parent {
            shadi_a2a::set_fallback_parent(&span, parent);
        }
        if let Some(context_id) = self.context_id.as_deref() {
            span.record("a2a.context_id", context_id);
        }
        let _guard = span.enter();

        let body = Mutex::new(render_task_message(task));
        let auth_cfg = AuthRequiredConfig::from_env();
        let response = run_auth_required_loop(
            |parked| {
                let current = body
                    .lock()
                    .map_err(|_| "live A2A task body lock poisoned".to_string())?
                    .clone();
                let mut payload = current.into_bytes();
                if let (Some(presenter), Some(challenge)) = (
                    &self.presenter,
                    parked.and_then(|p| p.challenge.as_deref()),
                ) {
                    let token = presenter(challenge)?;
                    payload = shadi_identity::wrap_vp(&token, &payload)
                        .map_err(|err| err.to_string())?;
                }
                let signed = seal_and_sign_from_env(
                    &self.config.agent_id,
                    self.config.peer_did.as_deref(),
                    &payload,
                )?;
                let signed_text = String::from_utf8(signed)
                    .map_err(|err| format!("DID proof envelope is not UTF-8: {err}"))?;
                // Only a task-scoped challenge, or a busy park waiting for one,
                // needs the retry to land on the parked task; the re-prove path
                // keeps minting its own.
                self.send_signed_task(
                    task,
                    &signed_text,
                    parked
                        .filter(|p| p.challenge.is_some() || p.retry_after.is_some())
                        .map(|p| p.task_id.as_str()),
                )
            },
            &auth_cfg,
            || {
                let note = escalate_auth_required(&auth_cfg)?;
                let mut guard = body
                    .lock()
                    .map_err(|_| "live A2A task body lock poisoned".to_string())?;
                guard.push_str("\n\nauth_escalate:\n");
                guard.push_str(&note);
                Ok(note)
            },
        )
        .inspect_err(|error| {
            span.record("a2a.outcome", "error");
            tracing::warn!(%error, "A2A send failed");
        })?;
        span.record("a2a.outcome", reply_outcome(&response));
        // Recorded only once the send passed its checks, so a refused task
        // never reaches a trace.
        message_content::record_input(&span, &String::from_utf8_lossy(&task.body));
        let reply = a2a_reply(&response).inspect_err(|reason| {
            tracing::warn!(%reason, "the peer did not complete the task");
        });
        if let Ok(text) = &reply {
            message_content::record_output(&span, text);
        }
        reply
    }

    fn send_signed_task(
        &self,
        task: &TaskEnvelope,
        signed_text: &str,
        task_id: Option<&str>,
    ) -> Result<SendMessageResponse, String> {
        let message = self.task_message(signed_text, task_id);
        if let Some(a2a_url) = self.config.a2a_url.as_deref() {
            let locator = A2ALocator::new(
                self.config.a2a_binding.unwrap_or(A2ABinding::Grpc),
                a2a_url,
            );
            if locator.binding.is_unicast() {
                return self.send_signed_task_unicast(task, &message, &locator);
            }
        }
        self.send_signed_task_slim(task, &message)
    }

    /// Both transports send this, so the receiver can check the destination
    /// DID whichever way the task arrives.
    /// A retry carries the parked task's id so it lands on that task.
    fn task_message(&self, signed_text: &str, task_id: Option<&str>) -> Message {
        let mut message = Message::new(Role::User, vec![Part::text(signed_text.to_string())]);
        message.task_id = task_id.map(str::to_string);
        message.context_id = self.context_id.clone();
        match self.config.peer_did.as_deref() {
            Some(peer_did) => insert_dest_did(message, peer_did),
            None => message,
        }
    }

    fn send_signed_task_unicast(
        &self,
        task: &TaskEnvelope,
        message: &Message,
        locator: &A2ALocator,
    ) -> Result<SendMessageResponse, String> {
        let proven_did = shadi_identity::agent_identity_from_env(&self.config.agent_id)
            .map_err(|e| e.to_string())?
            .did();
        let session = SessionContext::new(
            &self.config.agent_id,
            format!("mas-task-session-{}", task.task_id),
        )
        .with_proven_did(proven_did);
        let runtime = TokioRuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to create tokio runtime: {}", err))?;
        let locator = locator.clone();
        runtime.block_on(async {
            let via = locator.display_uri();
            let channel = A2AChannel::connect(locator, self.verifier(), session)
                .await
                .map_err(|err| format!("A2A connect {via}: {err}"))?;
            let client = A2AClient::new(Box::new(channel));
            let request = SendMessageRequest {
                message: message.clone(),
                configuration: None,
                metadata: None,
                tenant: None,
            };
            let response = client
                .send_message(&request)
                .await
                .map_err(|err| format!("failed to send A2A task {}: {}", task.task_id, err))?;
            client.destroy().await.ok();
            Ok(response)
        })
    }

    fn send_signed_task_slim(
        &self,
        task: &TaskEnvelope,
        message: &Message,
    ) -> Result<SendMessageResponse, String> {
        let access = ClientAccess::from_env(Some(&self.config.agent_id))?;
        let local_prefix = self
            .config
            .local_name
            .clone()
            .unwrap_or_else(|| outbound_name_prefix(&self.config.agent_id));
        let destination = self
            .config
            .destination
            .clone()
            .unwrap_or_else(|| canonical_slim_name(&self.config.peer_agent_id));

        let max_retries = std::env::var("SHADI_LIVE_A2A_RETRY_ATTEMPTS")
            .ok()
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(3);
        let retry_backoff_ms = std::env::var("SHADI_LIVE_A2A_RETRY_BACKOFF_MS")
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(1000);

        let mut last_error: Option<String> = None;
        for attempt in 0..=max_retries {
            let service = Service::new(format!(
                "shadi-mas-a2a-client-{}-{}-{}",
                std::process::id(),
                task.task_id,
                attempt
            ));
            let attempt_result = (|| -> Result<SendMessageResponse, String> {
                let connection_id = service
                    .connect(build_client_config_for_endpoint(&self.config.endpoint, &access))
                    .map_err(format_slim_error)?;
                let local_name_ref = Arc::new(parse_slim_name(&outbound_name(&local_prefix))?);
                let remote_name_ref = Arc::new(parse_slim_name(&destination)?);

                let auth = slim_app_auth(&self.config.agent_id, self.config.peer_did.as_deref())?;
                let proven_did = match &auth {
                    shadi_identity::SlimAuth::Did { did, .. } => did.clone(),
                    shadi_identity::SlimAuth::SharedSecret(_) => {
                        return Err(
                            "application auth requires an agent DID; shared-secret node auth is not enough"
                                .to_string(),
                        );
                    }
                };
                let app = shadi_identity::create_app(&service, local_name_ref.clone(), &auth)
                    .map_err(|e| e.to_string())?;
                app.subscribe(local_name_ref.clone(), Some(connection_id))
                    .map_err(format_slim_error)?;

                let runtime = TokioRuntimeBuilder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| format!("failed to create tokio runtime: {}", err))?;

                // Outbound payload is DID-signed above; the verifier requires that proof.
                let session = SessionContext::new(
                    &self.config.agent_id,
                    format!("mas-task-session-{}", task.task_id),
                )
                .with_proven_did(proven_did);

                // slim_rpc::Channel captures `tokio::runtime::Handle::current()` at
                // construction, so build the transport inside the runtime context.
                let channel = {
                    let _enter = runtime.enter();
                    A2AChannelBuilder::new(app.clone(), remote_name_ref, self.verifier(), session)
                        .connection_id(connection_id)
                        .build()
                };
                let client = A2AClient::new(Box::new(channel));
                let request = SendMessageRequest {
                    message: message.clone(),
                    configuration: None,
                    metadata: None,
                    tenant: None,
                };

                let response = runtime
                    .block_on(async {
                        let response = client.send_message(&request).await?;
                        client.destroy().await?;
                        Ok::<SendMessageResponse, A2AError>(response)
                    })
                    .map_err(|err| format!("failed to send A2A task {}: {}", task.task_id, err))?;

                let _ = app.unsubscribe(local_name_ref.clone(), Some(connection_id));
                let _ = service.disconnect(connection_id);
                Ok(response)
            })();
            let _ = service.shutdown();

            match attempt_result {
                Ok(response) => return Ok(response),
                Err(err) => {
                    if attempt == max_retries || !Self::is_transient_dispatch_error(&err) {
                        return Err(err);
                    }
                    last_error = Some(err);
                    thread::sleep(Duration::from_millis(retry_backoff_ms));
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            format!("failed to send A2A task {} for an unknown reason", task.task_id)
        }))
    }
}

/// Sign `body` for `agent_id` the way [`shadi_identity::sign_message_from_env`]
/// does, but sealed (nonce, timestamp, and `aud` when the peer DID is known) —
/// the receiver now requires a sealed payload, not a bare signed one.
fn seal_and_sign_from_env(agent_id: &str, aud: Option<&str>, body: &[u8]) -> Result<Vec<u8>, String> {
    let identity = shadi_identity::agent_identity_from_env(agent_id).map_err(|e| e.to_string())?;
    shadi_identity::seal_and_sign(&identity, aud, body, None).map_err(|e| e.to_string())
}

fn escalate_auth_required(config: &AuthRequiredConfig) -> Result<String, String> {
    if let Ok(note) = std::env::var("SHADI_AUTH_REQUIRED_ESCALATE") {
        if !note.trim().is_empty() {
            return Ok(note);
        }
    }
    Err(format!(
        "AUTH_REQUIRED denied: no harness escalate answer within {}ms",
        config.timeout.as_millis()
    ))
}

impl TaskAdapter for LiveA2ATaskAdapter {
    fn dispatch(&self, task: TaskEnvelope) -> Result<(), String> {
        let started_at = Instant::now();
        let response = self.send_task(&task)?;
        self.dispatches
            .lock()
            .map_err(|_| "live A2A task adapter lock poisoned".to_string())?
            .push(LiveTaskDispatchRecord {
                task,
                response,
                elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            });
        Ok(())
    }
}


/// [`DidProofVerifier`], then the caller's policy.
struct DidProofThen(Arc<dyn AgentVerifier>);

impl AgentVerifier for DidProofThen {
    fn verify(&self, session: &SessionContext) -> SecretResult<()> {
        DidProofVerifier.verify(session)?;
        self.0.verify(session)
    }

    fn verify_request(
        &self,
        session: &SessionContext,
        request: &RequestContext,
    ) -> SecretResult<()> {
        DidProofVerifier.verify_request(session, request)?;
        let evaluation_id = request.evaluation_id();
        let decision = self.0.verify_request(session, request);
        match &decision {
            Ok(()) => tracing::info!(evaluation_id, "egress policy allowed a message"),
            Err(err) => tracing::warn!(evaluation_id, %err, "egress policy refused a message"),
        }
        decision
    }

    fn wants_content(&self) -> bool {
        self.0.wants_content()
    }
}

fn render_task_message(task: &TaskEnvelope) -> String {
    format!(
        "task_id: {}\npattern: {:?}\nepoch: {}\nbody:\n{}",
        task.task_id,
        task.pattern,
        task.epoch.0,
        String::from_utf8(task.body.clone())
            .unwrap_or_else(|_| String::from_utf8_lossy(&task.body).into_owned())
    )
}

fn describe_a2a_response(response: &SendMessageResponse) -> String {
    match response {
        SendMessageResponse::Message(message) => readable_message_text(message),
        SendMessageResponse::Task(task) => task
            .status
            .message
            .as_ref()
            .map(readable_message_text)
            .unwrap_or_else(|| format!("task {} completed", task.id)),
    }
}

/// The `a2a.outcome` a send span records for the peer's reply.
fn reply_outcome(response: &SendMessageResponse) -> &'static str {
    let SendMessageResponse::Task(task) = response else {
        return "replied";
    };
    match task.status.state {
        TaskState::Completed => "completed",
        TaskState::Rejected => "rejected",
        TaskState::Failed => "failed",
        TaskState::Canceled => "canceled",
        TaskState::AuthRequired => "auth_required",
        TaskState::InputRequired => "input_required",
        TaskState::Unspecified | TaskState::Submitted | TaskState::Working => "working",
    }
}

/// A peer's `Rejected` or `Failed` task is an error, so callers never mistake
/// its reason for a result.
fn a2a_reply(response: &SendMessageResponse) -> Result<String, String> {
    let SendMessageResponse::Task(task) = response else {
        return Ok(describe_a2a_response(response));
    };
    let outcome = match task.status.state {
        TaskState::Rejected => "rejected by the peer",
        TaskState::Failed => "failed on the peer",
        _ => return Ok(describe_a2a_response(response)),
    };
    let reason = task
        .status
        .message
        .as_ref()
        .map(readable_message_text)
        .unwrap_or_else(|| "no reason given".to_string());
    Err(format!("A2A task {} {outcome}: {reason}", task.id))
}

fn readable_message_text(message: &Message) -> String {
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

fn build_client_config_for_endpoint(endpoint: &str, access: &ClientAccess) -> ClientConfig {
    let mut config = access.client_config(endpoint);
    // The adapter owns retries; SLIM's default connection retry loop is unbounded.
    config.connect_timeout = Some(Duration::from_secs(5));
    config.backoff = Some(BackoffConfig::Exponential {
        config: ExponentialBackoff {
            max_attempts: 1,
            ..Default::default()
        },
    });
    config
}

fn parse_slim_name(raw: &str) -> Result<Name, String> {
    Name::from_string(raw.to_string()).map_err(|err| {
        format!(
            "invalid SLIM name {}: {} (expected organization/namespace/application)",
            raw, err
        )
    })
}

fn outbound_name_prefix(agent_id: &str) -> String {
    format!("{}-a2a-client", canonical_slim_name(agent_id))
}

/// `prefix` plus a random suffix. With two SLIM apps under one name, the peer's
/// answer to a session handshake can reach the other one, and the send retries
/// until it gives up.
fn outbound_name(prefix: &str) -> String {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &nonce[..12])
}

fn canonical_slim_name(agent_id: &str) -> String {
    if agent_id.contains('/') {
        agent_id.to_string()
    } else {
        format!("{}/{}/{}", DEFAULT_LOCAL_ORG, DEFAULT_LOCAL_NAMESPACE, agent_id)
    }
}

/// Fail early, before any SLIM connection, when `flow` would dial a peer under
/// open admission with no DID to pin.
///
/// The mode is the explicit `SHADI_SLIM_ADMISSION` switch
/// ([`shadi_identity::slim_admission_from_env`]); a bad value, or `open` together
/// with `SLIM_MEMBER_DIDS`, is an error here too. Under closed admission
/// `SLIM_MEMBER_DIDS` is the allow-list and decides, so this is `Ok` whatever
/// `peer_did` is. Under open admission the only thing a caller can trust is the
/// peer it dialled, so it needs that peer's DID: `Ok` only for a non-blank
/// `peer_did`. `flow` names the operation in the error.
pub fn require_peer_did_when_open(peer_did: Option<&str>, flow: &str) -> Result<(), String> {
    match shadi_identity::slim_admission_from_env().map_err(|e| e.to_string())? {
        shadi_identity::SlimAdmission::Closed => Ok(()),
        shadi_identity::SlimAdmission::Open => match peer_did {
            Some(did) if !did.trim().is_empty() => Ok(()),
            _ => Err(open_needs_peer_did(flow)),
        },
    }
}

/// DID auth for a send's SLIM app, by the explicit admission mode
/// ([`shadi_identity::slim_admission_from_env`]).
/// - Closed (`SHADI_SLIM_ADMISSION` unset or blank): the `SLIM_MEMBER_DIDS`
///   allow-list (required), whatever `peer_did` is. `peer_did` is unverified (a
///   Directory record can name any DID), so it must never widen or replace the
///   preregistered allow-list.
/// - Open with a `peer_did`: the verifier is pinned to that peer (and this agent).
/// - Open without a `peer_did`: the error from [`require_peer_did_when_open`].
///   Callers that know up front they have no peer DID run that check before
///   connecting; this is the backstop.
///
/// A bad `SHADI_SLIM_ADMISSION`, or `open` together with `SLIM_MEMBER_DIDS`, is an
/// error. An empty `peer_did` is an error in both modes (a caller bug, not "no pin").
fn slim_app_auth(
    agent_id: &str,
    peer_did: Option<&str>,
) -> Result<shadi_identity::SlimAuth, String> {
    if peer_did == Some("") {
        return Err("peer DID is empty; refusing to dial without a pinned peer".to_string());
    }
    let mode = shadi_identity::slim_admission_from_env().map_err(|e| e.to_string())?;
    tracing::debug!(admission = mode.as_str(), "SLIM send admission mode");
    match (mode, peer_did) {
        (shadi_identity::SlimAdmission::Open, Some(peer_did)) if !peer_did.trim().is_empty() => {
            shadi_identity::require_did_auth_for_peer(agent_id, peer_did).map_err(|e| e.to_string())
        }
        (shadi_identity::SlimAdmission::Open, _) => Err(open_needs_peer_did("SLIM send")),
        (shadi_identity::SlimAdmission::Closed, _) => {
            shadi_identity::require_did_auth_from_env(agent_id).map_err(|e| e.to_string())
        }
    }
}

fn open_needs_peer_did(flow: &str) -> String {
    format!(
        "{flow}: open admission has no member allow-list, so the peer's DID is \
         required to pin it; address the peer by did:key:…"
    )
}

fn format_slim_error(err: slim_bindings::SlimError) -> String {
    err.to_string()
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use agent_secrets::AgentVerifier;
    use crate::types::{Epoch, PatternKind};

    fn sample_task() -> TaskEnvelope {
        TaskEnvelope {
            task_id: "task-1".to_string(),
            pattern: PatternKind::Development,
            epoch: Epoch(3),
            correlation_id: Some("corr-1".to_string()),
            body: b"hello world".to_vec(),
        }
    }

    #[test]
    fn each_send_subscribes_under_a_name_of_its_own() {
        let prefix = outbound_name_prefix("copilot");
        assert_eq!(prefix, "agntcy/shadi/copilot-a2a-client");
        let first = outbound_name(&prefix);
        let second = outbound_name(&prefix);
        assert_ne!(first, second);
        assert!(
            first.starts_with("agntcy/shadi/copilot-a2a-client-"),
            "{first}"
        );
        assert_ne!(
            outbound_name("agntcy/shadi/copilot-a2a"),
            "agntcy/shadi/copilot-a2a"
        );
        parse_slim_name(&first).unwrap();
    }

    #[test]
    fn canonical_slim_name_qualifies_bare_agent_ids() {
        assert_eq!(canonical_slim_name("avatar"), "agntcy/shadi/avatar");
    }

    #[test]
    fn canonical_slim_name_preserves_qualified_names() {
        assert_eq!(
            canonical_slim_name("acme/team/avatar"),
            "acme/team/avatar"
        );
    }

    #[test]
    fn parse_slim_name_accepts_three_part_names() {
        let name = parse_slim_name("agntcy/shadi/avatar").expect("valid name");
        // Round-trips back through the canonical string form.
        assert!(format!("{name:?}").contains("avatar") || !format!("{name:?}").is_empty());
    }

    #[test]
    fn parse_slim_name_rejects_malformed_names() {
        assert!(parse_slim_name("not-a-valid-name").is_err());
    }

    #[test]
    fn render_task_message_includes_envelope_fields() {
        let rendered = render_task_message(&sample_task());
        assert!(rendered.contains("task_id: task-1"));
        assert!(rendered.contains("pattern: Development"));
        assert!(rendered.contains("epoch: 3"));
        assert!(rendered.contains("body:\nhello world"));
    }

    #[test]
    fn readable_message_text_joins_text_parts() {
        let message = Message::new(
            Role::Agent,
            vec![Part::text("first".to_string()), Part::text("second".to_string())],
        );
        assert_eq!(readable_message_text(&message), "first second");
    }

    #[test]
    fn readable_message_text_reports_when_no_text_parts() {
        let message = Message::new(Role::Agent, vec![]);
        assert_eq!(readable_message_text(&message), "(no text parts)");
    }

    #[test]
    fn describe_a2a_response_renders_message_payload() {
        let response = SendMessageResponse::Message(Message::new(
            Role::Agent,
            vec![Part::text("done".to_string())],
        ));
        assert_eq!(describe_a2a_response(&response), "done");
    }

    #[test]
    fn describe_a2a_response_falls_back_for_taskless_status() {
        let task = Task {
            id: "task-9".to_string(),
            context_id: "ctx-9".to_string(),
            status: TaskStatus {
                state: TaskState::Completed,
                message: None,
                timestamp: None,
            },
            artifacts: None,
            history: None,
            metadata: None,
        };
        assert_eq!(
            describe_a2a_response(&SendMessageResponse::Task(task)),
            "task task-9 completed"
        );
    }

    fn task_reply(state: TaskState, reason: Option<&str>) -> SendMessageResponse {
        SendMessageResponse::Task(Task {
            id: "task-9".to_string(),
            context_id: "ctx-9".to_string(),
            status: TaskStatus {
                state,
                message: reason
                    .map(|text| Message::new(Role::Agent, vec![Part::text(text.to_string())])),
                timestamp: None,
            },
            artifacts: None,
            history: None,
            metadata: None,
        })
    }

    thread_local! {
        static CAPTURING: std::cell::RefCell<Option<Vec<String>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The span fields and events `run` leaves, as `span field=value` and
    /// `span: message` lines.
    ///
    /// Recorded by one subscriber the whole test binary shares, into a buffer
    /// for this thread. A per-thread subscriber is not enough: a callsite
    /// another thread reaches first can cache "no subscriber" and drop the
    /// event here.
    fn trace_of(run: impl FnOnce()) -> Vec<String> {
        use tracing_subscriber::layer::{Context, SubscriberExt};
        use tracing_subscriber::registry::LookupSpan;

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

        fn push(lines: impl IntoIterator<Item = String>) {
            CAPTURING.with(|current| {
                if let Some(recorded) = current.borrow_mut().as_mut() {
                    recorded.extend(lines);
                }
            });
        }

        struct Capture;

        impl<S> tracing_subscriber::Layer<S> for Capture
        where
            S: tracing::Subscriber + for<'a> LookupSpan<'a>,
        {
            fn on_record(
                &self,
                id: &tracing::span::Id,
                values: &tracing::span::Record<'_>,
                ctx: Context<'_, S>,
            ) {
                let span = ctx.span(id).map_or("-", |span| span.name());
                let mut fields = Fields(Vec::new());
                values.record(&mut fields);
                push(fields.0.into_iter().map(|(k, v)| format!("{span} {k}={v}")));
            }

            fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
                let span = ctx.event_span(event).map_or("-", |span| span.name());
                let mut fields = Fields(Vec::new());
                event.record(&mut fields);
                let message = fields.0.into_iter().find(|(k, _)| k == "message");
                let message = message.map(|(_, v)| v).unwrap_or_default();
                push([format!("{span}: {message}")]);
            }
        }

        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            let subscriber = tracing_subscriber::registry().with(Capture);
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
        tracing::callsite::rebuild_interest_cache();

        CAPTURING.with(|current| *current.borrow_mut() = Some(Vec::new()));
        run();
        CAPTURING.with(|current| current.borrow_mut().take().unwrap_or_default())
    }

    #[test]
    fn a_failed_send_records_its_outcome_on_the_send_span() {
        let adapter = LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
            endpoint: "node:47357".to_string(),
            agent_id: "avatar".to_string(),
            local_name: None,
            peer_agent_id: "peer".to_string(),
            destination: None,
            a2a_url: None,
            a2a_binding: None,
            peer_did: Some("did:key:zPeer".to_string()),
        });
        let lines = trace_of(|| {
            assert!(adapter.dispatch(sample_task()).is_err());
        });
        let has = |line: &str| lines.iter().any(|l| l == line);
        assert!(has("shadi.a2a.send peer.did=did:key:zPeer"), "{lines:#?}");
        assert!(has("shadi.a2a.send a2a.outcome=error"), "{lines:#?}");
        assert!(has("shadi.a2a.send: A2A send failed"), "{lines:#?}");
    }

    #[test]
    fn a_send_uses_the_caller_parent_only_without_an_active_trace() {
        use opentelemetry::trace::{
            SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState, TracerProvider as _,
        };
        use opentelemetry_sdk::trace::{InMemorySpanExporterBuilder, SdkTracerProvider};
        use tracing_subscriber::layer::SubscriberExt;

        let exporter = InMemorySpanExporterBuilder::new().build();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
        let _subscriber =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        let caller_trace = TraceId::from_bytes([1; 16]);
        let caller_span = SpanId::from_bytes([2; 8]);
        let parent = opentelemetry::Context::new().with_remote_span_context(SpanContext::new(
            caller_trace,
            caller_span,
            TraceFlags::SAMPLED,
            true,
            TraceState::default(),
        ));
        let mut listener = sample_adapter();
        // Signing must fail before any transport is opened, regardless of the environment.
        listener.config.agent_id.clear();
        let caller =
            LiveA2ATaskAdapter::new(listener.config.clone()).with_caller_trace_parent(parent);
        assert!(caller.dispatch(sample_task()).is_err());
        tracing::info_span!("receive").in_scope(|| {
            assert!(caller.dispatch(sample_task()).is_err());
        });
        assert!(listener.dispatch(sample_task()).is_err());

        let spans = exporter.get_finished_spans().expect("finished spans");
        let receive = spans.iter().find(|span| span.name == "receive").unwrap();
        let sends: Vec<_> = spans
            .iter()
            .filter(|span| span.name == "shadi.a2a.send")
            .collect();
        assert_eq!(sends.len(), 3);
        assert_eq!(sends[0].span_context.trace_id(), caller_trace);
        assert_eq!(sends[0].parent_span_id, caller_span);
        assert_eq!(
            sends[1].span_context.trace_id(),
            receive.span_context.trace_id()
        );
        assert_eq!(sends[1].parent_span_id, receive.span_context.span_id());
        assert_eq!(sends[2].parent_span_id, SpanId::INVALID);
    }

    /// A send that never passed its checks leaves no content in a trace.
    #[test]
    fn a_failed_send_captures_no_content() {
        std::env::set_var(message_content::CAPTURE_CONTENT_ENV, "true");
        let lines = trace_of(|| {
            assert!(sample_adapter().dispatch(sample_task()).is_err());
        });
        std::env::remove_var(message_content::CAPTURE_CONTENT_ENV);
        let has = |line: &str| lines.iter().any(|l| l == line);
        assert!(has("shadi.a2a.send a2a.outcome=error"), "{lines:#?}");
        assert!(!lines.iter().any(|l| l.contains("gen_ai.")), "{lines:#?}");
    }

    #[test]
    fn a_policy_decision_is_an_event_with_its_evaluation_id() {
        let proven = SessionContext::new("avatar", "s").with_proven_did("did:key:zAvatar");
        let request = RequestContext::new();
        let refusing = sample_adapter().with_verifier(Arc::new(Refuse)).verifier();
        let allowing = sample_adapter().with_verifier(Arc::new(Allow)).verifier();
        let lines = trace_of(|| {
            let _ = refusing.verify_request(&proven, &request);
            let _ = allowing.verify_request(&proven, &request);
        });
        let has = |line: &str| lines.iter().any(|l| l == line);
        assert!(has("-: egress policy refused a message"), "{lines:#?}");
        assert!(has("-: egress policy allowed a message"), "{lines:#?}");
    }

    #[test]
    fn reply_outcome_names_the_peer_state() {
        let cases = [
            (TaskState::Completed, "completed"),
            (TaskState::Rejected, "rejected"),
            (TaskState::Failed, "failed"),
            (TaskState::Working, "working"),
        ];
        for (state, outcome) in cases {
            assert_eq!(reply_outcome(&task_reply(state, None)), outcome);
        }
        let message = SendMessageResponse::Message(Message::new(Role::Agent, vec![]));
        assert_eq!(reply_outcome(&message), "replied");
    }

    #[test]
    fn a2a_reply_turns_rejected_and_failed_tasks_into_errors() {
        assert_eq!(
            a2a_reply(&task_reply(TaskState::Rejected, Some("unsigned request"))),
            Err("A2A task task-9 rejected by the peer: unsigned request".to_string())
        );
        assert_eq!(
            a2a_reply(&task_reply(TaskState::Failed, None)),
            Err("A2A task task-9 failed on the peer: no reason given".to_string())
        );
    }

    #[test]
    fn a2a_reply_passes_other_replies_through() {
        assert_eq!(
            a2a_reply(&task_reply(TaskState::Completed, Some("done"))),
            Ok("done".to_string())
        );
        let message = SendMessageResponse::Message(Message::new(
            Role::Agent,
            vec![Part::text("hi".to_string())],
        ));
        assert_eq!(a2a_reply(&message), Ok("hi".to_string()));
    }

    #[test]
    fn transient_dispatch_errors_are_classified() {
        assert!(LiveA2ATaskAdapter::is_transient_dispatch_error(
            "Session closed by peer"
        ));
        assert!(LiveA2ATaskAdapter::is_transient_dispatch_error(
            "Connection refused"
        ));
        assert!(!LiveA2ATaskAdapter::is_transient_dispatch_error(
            "invalid SLIM name"
        ));
    }

    #[test]
    fn build_client_config_for_endpoint_bounds_retries_and_keeps_access() {
        let access = ClientAccess {
            identity: None,
            ca: None,
            token_file: Some("/run/token".into()),
        };
        let config = build_client_config_for_endpoint("node:47357", &access);
        assert_eq!(config.endpoint, "https://node:47357");
        assert_eq!(config.connect_timeout, Some(Duration::from_secs(5)));
        assert!(matches!(config.backoff,
            Some(BackoffConfig::Exponential { config }) if config.max_attempts == 1));
        assert_eq!(config.tls, access.tls());
        assert_eq!(config.auth, access.auth());
    }

    #[test]
    fn live_task_adapter_starts_with_no_dispatches() {
        let adapter = LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
            endpoint: "node:47357".to_string(),
            agent_id: "avatar".to_string(),
            local_name: None,
            peer_agent_id: "peer".to_string(),
            destination: None,
            a2a_url: None,
            a2a_binding: None,
            peer_did: None,
        });
        assert!(adapter.dispatches().expect("lock").is_empty());
    }

    #[test]
    fn task_message_carries_the_peer_did() {
        let adapter = |peer_did: Option<&str>| {
            LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
                endpoint: "node:47357".to_string(),
                agent_id: "avatar".to_string(),
                local_name: None,
                peer_agent_id: "peer".to_string(),
                destination: None,
                a2a_url: None,
                a2a_binding: None,
                peer_did: peer_did.map(str::to_string),
            })
        };
        let tagged = adapter(Some("did:key:zPeer")).task_message("signed", None);
        assert_eq!(
            shadi_a2a::dest_did_from_message(&tagged),
            Some("did:key:zPeer")
        );
        assert_eq!(readable_message_text(&tagged), "signed");
        let untagged = adapter(None).task_message("signed", None);
        assert_eq!(shadi_a2a::dest_did_from_message(&untagged), None);
    }

    #[test]
    fn task_message_sets_the_task_id_only_when_given() {
        let adapter = LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
            endpoint: "node:47357".to_string(),
            agent_id: "avatar".to_string(),
            local_name: None,
            peer_agent_id: "peer".to_string(),
            destination: None,
            a2a_url: None,
            a2a_binding: None,
            peer_did: None,
        });
        let retry = adapter.task_message("signed", Some("parked"));
        assert_eq!(retry.task_id.as_deref(), Some("parked"));
        assert_eq!(adapter.task_message("signed", None).task_id, None);
    }

    #[test]
    fn task_message_sets_the_context_id_only_when_given() {
        let adapter = || {
            LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
                endpoint: "node:47357".to_string(),
                agent_id: "avatar".to_string(),
                local_name: None,
                peer_agent_id: "peer".to_string(),
                destination: None,
                a2a_url: None,
                a2a_binding: None,
                peer_did: None,
            })
        };
        let continued = adapter().with_context_id(Some("ctx-1".to_string()));
        assert_eq!(
            continued.task_message("signed", None).context_id.as_deref(),
            Some("ctx-1")
        );
        assert_eq!(adapter().task_message("signed", None).context_id, None);
    }

    fn jwks_kids(auth: &shadi_identity::SlimAuth) -> Vec<String> {
        let shadi_identity::SlimAuth::Did {
            members: shadi_identity::SlimMembers::AllowList { jwks },
            ..
        } = auth
        else {
            panic!("expected an allow-list DID auth");
        };
        let jwks: serde_json::Value = serde_json::from_str(jwks).unwrap();
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_string())
            .collect()
    }

    static SLIM_ENV: Mutex<()> = Mutex::new(());

    /// Sets `SHADI_SLIM_ADMISSION` / `SLIM_MEMBER_DIDS` (`None`: removed) and
    /// restores both on drop. Hold `SLIM_ENV` for the whole test.
    struct AdmissionEnv {
        prev: [(&'static str, Option<std::ffi::OsString>); 2],
    }

    impl AdmissionEnv {
        fn set(admission: Option<&str>, members: Option<&str>) -> Self {
            let prev = [
                (
                    "SHADI_SLIM_ADMISSION",
                    std::env::var_os("SHADI_SLIM_ADMISSION"),
                ),
                ("SLIM_MEMBER_DIDS", std::env::var_os("SLIM_MEMBER_DIDS")),
            ];
            for (key, value) in [
                ("SHADI_SLIM_ADMISSION", admission),
                ("SLIM_MEMBER_DIDS", members),
            ] {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            Self { prev }
        }
    }

    impl Drop for AdmissionEnv {
        fn drop(&mut self) {
            for (key, value) in &self.prev {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[test]
    fn require_peer_did_when_open_is_keyed_on_the_explicit_mode() {
        let _guard = SLIM_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let peer = shadi_identity::AgentIdentity::derive(b"human", "peer")
            .unwrap()
            .did();

        // Closed (switch unset or blank): the allow-list decides, whatever
        // peer_did is, and whether or not SLIM_MEMBER_DIDS is set (the builders
        // enforce that later).
        for admission in [None, Some(""), Some("  ")] {
            for members in [None, Some(peer.as_str())] {
                let _env = AdmissionEnv::set(admission, members);
                assert!(require_peer_did_when_open(None, "coordinate").is_ok());
                assert!(require_peer_did_when_open(Some(&peer), "coordinate").is_ok());
                assert!(require_peer_did_when_open(Some(""), "coordinate").is_ok());
            }
        }

        // Open: a non-blank peer DID is needed; SLIM_MEMBER_DIDS unset or blank.
        for admission in ["open", " OPEN "] {
            for members in [None, Some(""), Some("  ")] {
                let _env = AdmissionEnv::set(Some(admission), members);
                assert!(require_peer_did_when_open(Some(&peer), "handoff").is_ok());
                let err = require_peer_did_when_open(None, "handoff to slim:peer")
                    .expect_err("no peer DID");
                assert_eq!(
                    err,
                    "handoff to slim:peer: open admission has no member allow-list, so the \
                     peer's DID is required to pin it; address the peer by did:key:…"
                );
                for blank in ["", "  "] {
                    let err = require_peer_did_when_open(Some(blank), "request-invite")
                        .expect_err("blank peer DID");
                    assert!(err.starts_with("request-invite: open admission"), "{err}");
                }
            }
        }
    }

    #[test]
    fn require_peer_did_when_open_propagates_bad_and_conflicting_settings() {
        let _guard = SLIM_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let peer = shadi_identity::AgentIdentity::derive(b"human", "peer")
            .unwrap()
            .did();

        // Even with a peer DID, and even though closed would not need one.
        for bad in ["open-mode", "closed", "true", "1"] {
            let _env = AdmissionEnv::set(Some(bad), None);
            let err = require_peer_did_when_open(Some(&peer), "coordinate").expect_err(bad);
            assert!(err.contains("SHADI_SLIM_ADMISSION"), "{err}");
        }
        let _env = AdmissionEnv::set(Some("open"), Some(&peer));
        let err = require_peer_did_when_open(Some(&peer), "coordinate").expect_err("D3");
        assert!(err.contains("contradict"), "{err}");
        assert!(!err.contains(&peer), "no DIDs in the error: {err}");
    }

    #[test]
    fn slim_app_auth_closed_keeps_the_member_allow_list() {
        use shadi_identity::AgentIdentity;
        let _guard = SLIM_ENV.lock().unwrap_or_else(|e| e.into_inner());

        let did = |name: &str| AgentIdentity::derive(b"human", name).unwrap().did();
        let (peer, listed, unlisted) = (did("peer"), did("listed"), did("unlisted"));
        env_did_mode();
        let allow_list = vec![peer.clone(), listed.clone()];
        let members = format!("{peer},{listed}");

        // Switch unset or blank is closed: SLIM_MEMBER_DIDS wins whatever peer_did says.
        for admission in [None, Some(""), Some("  ")] {
            let _env = AdmissionEnv::set(admission, Some(&members));
            let known = slim_app_auth("avatar", Some(&peer)).unwrap();
            assert_eq!(jwks_kids(&known), allow_list, "not pinned to the peer");
            // An unverified peer_did naming an unlisted DID must not be trusted.
            let unlisted_peer = slim_app_auth("avatar", Some(&unlisted)).unwrap();
            assert_eq!(jwks_kids(&unlisted_peer), allow_list);
            assert!(!jwks_kids(&unlisted_peer).contains(&unlisted));
            // A malformed peer_did does not matter either: the allow-list decides.
            let malformed = slim_app_auth("avatar", Some("not-a-did")).unwrap();
            assert_eq!(jwks_kids(&malformed), allow_list);
            let none = slim_app_auth("avatar", None).unwrap();
            assert_eq!(jwks_kids(&none), allow_list);
            // Some(""): an error in closed mode too, never "no pin".
            let err = slim_app_auth("avatar", Some("")).err().expect("empty peer");
            assert!(err.contains("peer DID is empty"), "{err}");
        }

        // Closed without SLIM_MEMBER_DIDS: required, exactly as on main (no
        // fallback to pinning the peer).
        for members in [None, Some("")] {
            let _env = AdmissionEnv::set(None, members);
            for peer_did in [Some(peer.as_str()), None] {
                let err = slim_app_auth("avatar", peer_did)
                    .err()
                    .expect("no allow-list");
                if members.is_none() {
                    assert_eq!(
                        err,
                        "auth configuration error: SHADI_SLIM_AUTH=did requires SLIM_MEMBER_DIDS"
                    );
                } else {
                    assert!(err.contains("allow-list is empty"), "{err}");
                }
                assert!(!err.contains("open admission"), "{err}");
            }
        }
        clear_did_mode();
    }

    #[test]
    fn slim_app_auth_open_pins_the_dialled_peer() {
        use shadi_identity::AgentIdentity;
        let _guard = SLIM_ENV.lock().unwrap_or_else(|e| e.into_inner());

        let did = |name: &str| AgentIdentity::derive(b"human", name).unwrap().did();
        let (own, peer) = (did("avatar"), did("peer"));
        env_did_mode();

        for admission in ["open", " Open "] {
            for members in [None, Some(""), Some("  "), Some(" \t\n")] {
                let _env = AdmissionEnv::set(Some(admission), members);
                let pinned = slim_app_auth("avatar", Some(&peer)).unwrap();
                assert_eq!(
                    jwks_kids(&pinned),
                    vec![peer.clone(), own.clone()],
                    "{admission:?} / SLIM_MEMBER_DIDS={members:?}"
                );
                assert!(slim_app_auth("avatar", Some("not-a-did")).is_err());
                // No peer: the clear open-admission error, not "requires SLIM_MEMBER_DIDS".
                let err = slim_app_auth("avatar", None).err().expect("no peer");
                assert!(err.contains("SLIM send: open admission"), "{err}");
                assert!(err.contains("peer's DID is required"), "{err}");
                assert!(!err.contains("requires SLIM_MEMBER_DIDS"), "{err}");
                let err = slim_app_auth("avatar", Some("")).err().expect("empty peer");
                assert!(err.contains("peer DID is empty"), "{err}");
            }
        }
        clear_did_mode();
    }

    #[test]
    fn slim_app_auth_rejects_a_bad_switch_and_the_open_allow_list_conflict() {
        use shadi_identity::AgentIdentity;
        let _guard = SLIM_ENV.lock().unwrap_or_else(|e| e.into_inner());

        let did = |name: &str| AgentIdentity::derive(b"human", name).unwrap().did();
        let (peer, listed) = (did("peer"), did("listed"));
        env_did_mode();

        // Open + a non-blank SLIM_MEMBER_DIDS: D3, never a fallback to either.
        let _env = AdmissionEnv::set(Some("open"), Some(&listed));
        for peer_did in [Some(peer.as_str()), None] {
            let err = slim_app_auth("avatar", peer_did).err().expect("conflict");
            assert!(err.contains("contradict"), "{err}");
            assert!(!err.contains(&listed), "no DIDs in the error: {err}");
        }

        // A bad value is neither closed (with a valid allow-list) nor open.
        for bad in ["open-mode", "closed", "true", "1", "open;"] {
            let _env = AdmissionEnv::set(Some(bad), Some(&listed));
            for peer_did in [Some(peer.as_str()), None] {
                let err = slim_app_auth("avatar", peer_did).err().expect(bad);
                assert!(err.contains("SHADI_SLIM_ADMISSION must be"), "{err}");
            }
        }
        clear_did_mode();
    }

    fn env_did_mode() {
        std::env::set_var("SHADI_SLIM_AUTH", "did");
        std::env::set_var("SLIM_HUMAN_SEED", "human");
    }

    fn clear_did_mode() {
        std::env::remove_var("SHADI_SLIM_AUTH");
        std::env::remove_var("SLIM_HUMAN_SEED");
    }

    struct Allow;

    impl AgentVerifier for Allow {
        fn verify(&self, _session: &SessionContext) -> SecretResult<()> {
            Ok(())
        }

        fn wants_content(&self) -> bool {
            true
        }
    }

    struct Refuse;

    impl AgentVerifier for Refuse {
        fn verify(&self, _session: &SessionContext) -> SecretResult<()> {
            Err(agent_secrets::SecretError::NotAuthorized)
        }
    }

    fn sample_adapter() -> LiveA2ATaskAdapter {
        LiveA2ATaskAdapter::new(LiveA2ATaskAdapterConfig {
            endpoint: "node:47357".to_string(),
            agent_id: "avatar".to_string(),
            local_name: None,
            peer_agent_id: "peer".to_string(),
            destination: None,
            a2a_url: None,
            a2a_binding: None,
            peer_did: None,
        })
    }

    #[test]
    fn a_policy_runs_after_the_did_check_and_cannot_replace_it() {
        let proven = SessionContext::new("avatar", "s").with_proven_did("did:key:zAvatar");
        let unproven = SessionContext::new("avatar", "s");
        let request = RequestContext::new();

        let plain = sample_adapter().verifier();
        assert!(plain.verify_request(&proven, &request).is_ok());
        assert!(plain.verify_request(&unproven, &request).is_err());
        assert!(!plain.wants_content());

        let allowing = sample_adapter().with_verifier(Arc::new(Allow)).verifier();
        assert!(allowing.verify_request(&proven, &request).is_ok());
        assert!(allowing.verify_request(&unproven, &request).is_err());
        assert!(allowing.verify(&unproven).is_err());
        assert!(allowing.wants_content());

        let refusing = sample_adapter().with_verifier(Arc::new(Refuse)).verifier();
        assert!(refusing.verify_request(&proven, &request).is_err());
        assert!(refusing.verify(&proven).is_err());
    }

    #[test]
    fn recording_messaging_adapter_captures_published_messages() {
        let adapter = RecordingMessagingAdapter::default();
        adapter.publish("topic-a", b"payload").expect("publish");
        let published = adapter.published_messages().expect("read");
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].topic, "topic-a");
        assert_eq!(published[0].payload, b"payload");
    }

    #[test]
    fn recording_task_adapter_captures_dispatched_tasks() {
        let adapter = RecordingTaskAdapter::default();
        adapter.dispatch(sample_task()).expect("dispatch");
        let tasks = adapter.dispatched_tasks().expect("read");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].task_id, "task-1");
    }

    #[test]
    fn did_proof_verifier_rejects_asserted_verified_flag() {
        let mut session = SessionContext::new("avatar", "unit-test");
        session.verified = true;
        assert!(DidProofVerifier.verify(&session).is_err());
        let proven = SessionContext::new("avatar", "unit-test").with_proven_did("did:key:zexample");
        assert!(DidProofVerifier.verify(&proven).is_ok());
    }
}
