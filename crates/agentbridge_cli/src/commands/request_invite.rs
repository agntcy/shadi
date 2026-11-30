use agentbridge::owner_intake::{owner_service_name, render_request};
use shadi_mas::{
    experiments::LiveA2ATaskAdapterConfig, Epoch, PatternKind, TaskAdapter, TaskEnvelope,
};

/// The adapter config for the request to `owner`'s intake service.
///
/// `owner_did` is sealed into the signed request as its audience. Without it
/// the owner is addressed by name only, so under open admission there is
/// nothing to pin and this refuses before anything is dialled.
fn owner_config(
    owner: &str,
    agent_id: &str,
    endpoint: &str,
    owner_did: Option<&str>,
) -> anyhow::Result<LiveA2ATaskAdapterConfig> {
    shadi_mas::experiments::require_peer_did_when_open(owner_did, "request-invite")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(LiveA2ATaskAdapterConfig {
        endpoint: endpoint.to_string(),
        agent_id: agent_id.to_string(),
        local_name: None,
        peer_agent_id: owner.to_string(),
        destination: Some(owner_service_name(owner)),
        a2a_url: None,
        a2a_binding: None,
        peer_did: owner_did.map(str::to_string),
    })
}

/// Ask a channel's owner to let `invitee_name` (`invitee_did`) into `channel`.
///
/// `owner` is the owner's SLIM name; the request goes to its
/// `<owner>-owner` service, signed with this agent's DID like any task. The
/// owner's standing rules grant it, refuse it, or hold it for the owner.
pub fn run(
    owner: &str,
    channel: &str,
    invitee_name: &str,
    invitee_did: &str,
    agent_id: &str,
    endpoint: &str,
    owner_did: Option<&str>,
) -> anyhow::Result<()> {
    let config = owner_config(owner, agent_id, endpoint, owner_did)?;
    let adapter = super::egress::caller_adapter(config);

    let task_id = uuid::Uuid::new_v4().to_string();
    let task = TaskEnvelope {
        task_id: task_id.clone(),
        pattern: PatternKind::Development,
        epoch: Epoch(0),
        correlation_id: Some(format!("agentbridge-request-invite-{task_id}")),
        body: render_request(channel, invitee_name, invitee_did).into_bytes(),
    };
    adapter.dispatch(task).map_err(|e| anyhow::anyhow!("{e}"))?;

    let dispatches = adapter
        .dispatches()
        .map_err(|e| anyhow::anyhow!("failed to read dispatches: {e}"))?;
    match dispatches.first() {
        Some(record) => println!("{}", record.response),
        None => println!("request sent to {}", owner_service_name(owner)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_invite_needs_a_peer_did_under_open_admission() {
        {
            let _env = crate::commands::AdmissionEnv::open();
            let err = owner_config("owner", "avatar", "127.0.0.1:47357", None)
                .expect_err("open admission needs a peer DID")
                .to_string();
            assert!(err.starts_with("request-invite: open admission"), "{err}");
            assert!(err.contains("did:key"), "{err}");
            // `run` stops there, before it builds an adapter or dials.
            let err = run(
                "owner",
                "chan",
                "bob",
                "did:key:zBob",
                "avatar",
                "127.0.0.1:1",
                None,
            )
            .expect_err("run refuses")
            .to_string();
            assert!(err.starts_with("request-invite: open admission"), "{err}");

            let config = owner_config("owner", "avatar", "127.0.0.1:47357", Some("did:key:zOwner"))
                .expect("a did:key owner satisfies open admission");
            assert_eq!(config.peer_did.as_deref(), Some("did:key:zOwner"));
        }
    }

    #[test]
    fn owner_did_seals_into_peer_did_when_given() {
        let _env = crate::commands::AdmissionEnv::closed("did:key:zMember");
        let config = owner_config(
            "avatar",
            "copilot",
            "127.0.0.1:47357",
            Some("did:key:zOwner"),
        )
        .expect("closed admission");
        assert_eq!(config.peer_agent_id, "avatar");
        assert_eq!(config.destination, Some(owner_service_name("avatar")));
        assert_eq!(config.peer_did.as_deref(), Some("did:key:zOwner"));
    }

    #[test]
    fn missing_owner_did_leaves_peer_did_none() {
        let _env = crate::commands::AdmissionEnv::closed("did:key:zMember");
        let config =
            owner_config("avatar", "copilot", "127.0.0.1:47357", None).expect("closed admission");
        assert_eq!(config.peer_did, None);
    }
}
