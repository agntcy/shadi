# API and Integration Guide

This guide describes SHADI APIs and integration patterns for applications.

## Quickstart flow

```bash
# 1) Fetch human public key from GitHub and store DID artifacts.
cargo run -p agntcy-shadi-cli -- did-from-github --user alice --out human.did.json

# 2) Store the human OpenPGP secret key locally.
cargo run -p agntcy-shadi-cli -- put-key --key human/gpg --in /path/to/human-secret.asc

# 3) Derive agent identities and keys.
cargo run -p agntcy-shadi-cli -- derive-agent-did --secret human/gpg --name agent-a --prefix agents
```

```mermaid
flowchart LR
  A[GitHub GPG public key] --> B[did-from-github]
  B --> C[Human DID + DID doc]
  D[Local OpenPGP secret key] --> E[put-key]
  E --> F[Secret store: human/gpg]
  F --> G[derive-agent-did]
  G --> H[Agent keys + DIDs]
  H --> I[Secret store: agents/*]
```

## Listing context and long-term memory

To list secrets stored for an app or agent, use `shadictl`:

```bash
cargo run -p agntcy-shadi-cli -- --list-keychain --list-prefix agents/
cargo run -p agntcy-shadi-cli -- --list-keychain --list-prefix apps/
```

Avoid printing secret values. Pass key names to helpers that resolve secrets
inside SHADI.

To list or search long-term memory in the encrypted SQLCipher store, use the
`shadictl memory` helper so keys stay in SHADI:

```bash
cargo run -p agntcy-shadi-cli -- memory list \
  --db "${SHADI_TMP_DIR:-./.tmp}/shadi-memory.db" \
  --key-name shadi/memory/sqlcipher_key \
  --scope app --limit 50
```

```bash
cargo run -p agntcy-shadi-cli -- memory search \
  --db "${SHADI_TMP_DIR:-./.tmp}/shadi-memory.db" \
  --key-name shadi/memory/sqlcipher_key \
  --scope app --query policy --limit 10
```

## Integration overview

Most applications integrate SHADI in three layers:

1. **Identity and session verification**: validate a DID/VC presentation.
2. **Secrets access**: gate reads and writes to the secret store.
3. **Sandbox execution** (optional): run agents with OS-level restrictions.

## Rust API

The Rust integration surface lives in `agent_secrets`.

### Core traits and types

- `SecretStore`: storage backend (platform keychain by default).
- `AgentVerifier`: verifies a session before secret access, and each A2A
  request before it is sent (`verify_request`, which defaults to `verify`).
- `SessionContext`: session metadata used by `AgentVerifier`.
- `RequestContext`: one A2A request as `verify_request` sees it: a locally
  generated `evaluation_id`, the sender-chosen message id, the destination
  DID, and the message text only when the verifier's `wants_content` is true.
- `AgentSecretAccess`: gatekeeper for per-session secret access.
- `SecretBytes`: zeroizing wrapper for secret material.

### Example: verify then access secrets

```rust
use agent_secrets::{AgentSecretAccess, AgentVerifier, SecretError, SessionContext};

struct AllowVerifier;

impl AgentVerifier for AllowVerifier {
    fn verify(&self, session: &SessionContext) -> Result<(), SecretError> {
        if session.verified {
            Ok(())
        } else {
            Err(SecretError::NotAuthorized)
        }
    }
}

fn main() -> Result<(), SecretError> {
    let store = agent_secrets::default_store();
    let verifier = AllowVerifier;
    let access = AgentSecretAccess::new(store.as_ref(), &verifier);

    let mut session = SessionContext::new("agent-1", "session-1");
    session.verified = true;

    access.put_for_session(&session, "app/config", b"secret")?;
    let secret = access.get_for_session(&session, "app/config")?;
    let value = secret.expose(|bytes| bytes.to_vec());

    println!("secret len: {}", value.len());
    Ok(())
}
```

### SessionContext fields

`SessionContext` includes:

- `agent_id`: logical agent identifier
- `session_id`: per-session identifier
- `verified`: whether verification succeeded
- `claims`: list of DID/VC claims
- `did`: the session's derived agent DID, if identity verification set one

Your verifier should set `verified` after validating a DID/VC presentation.

## Key provisioning for agents

Use `shadictl` to ingest OpenPGP keys and derive agent DIDs without invoking
OS `gpg`:

```bash
cargo run -p agntcy-shadi-cli -- \
  put-key --key human/gpg --in /path/to/human-secret.asc

cargo run -p agntcy-shadi-cli -- \
  derive-agent-did --secret human/gpg --name agent-a --prefix agents
```

Generated keys and DID artifacts are stored under:

- `agents/agent-a/private`
- `agents/agent-a/public`
- `agents/agent-a/did`
- `agents/agent-a/diddoc`

## End-to-end flow: GitHub GPG identity to agent DIDs

This flow starts from a human's GitHub GPG identity and produces a collection
of agent DIDs and key material stored in the SHADI secret store.

1. Fetch the public OpenPGP key from GitHub and create a DID document:

    ```bash
    cargo run -p agntcy-shadi-cli -- \
      did-from-github --user alice --out human.did.json
    ```

    This stores the human DID and DID document under:

    - `github/alice/did`
    - `github/alice/diddoc`

2. Import the human OpenPGP secret key locally (private material never comes
from GitHub):

    ```bash
    cargo run -p agntcy-shadi-cli -- \
      put-key --key human/gpg --in /path/to/human-secret.asc
    ```

3. Derive agent identities and keys from the human secret key:

    ```bash
    cargo run -p agntcy-shadi-cli -- \
      derive-agent-did --secret human/gpg --name agent-a --prefix agents

    cargo run -p agntcy-shadi-cli -- \
      derive-agent-did --secret human/gpg --name agent-b --prefix agents
    ```

    Each derived agent writes keys and DID artifacts to:

    - `agents/<agent>/private`
    - `agents/<agent>/public`
    - `agents/<agent>/did`
    - `agents/<agent>/diddoc`

4. In your app, verify sessions using the human DID/VC and then grant secrets
access to the agent sessions.

## Sandbox integration (fundamental)

The sandbox launcher is a core SHADI feature. Agents should run under an OS
sandbox by default to enforce least-privilege execution.

Invoke `shadictl` with policy flags and a command to execute:

```bash
cargo run -p agntcy-shadi-cli -- \
  --allow . \
  --read / \
  --net-block \
  -- \
  ./your-agent --arg value
```

If keychain access is restricted in the sandbox, broker a secret outside the
sandbox and inject it as an environment variable:

```bash
cargo run -p agntcy-shadi-cli -- \
  --inject-keychain app/config=APP_CONFIG \
  -- \
  ./your-agent
```

## Error handling

Rust APIs return `SecretError`:

- `NotSupported`: operation not supported by the selected backend
- `NotAuthorized`: session verification failed
- `InvalidInput`: key does not exist or malformed input
- `StorageFailure`: backend failure or OS error

## Recommended integration steps

1. Generate or import a human OpenPGP key and store it with `put-key`.
2. Derive agent DIDs and keypairs with `derive-agent-did`.
3. Implement a DID/VC verification callback in your app.
4. Set `session.verified = true` only after verification succeeds.
5. Use `AgentSecretAccess` to access secrets.
6. Run the agent under a sandbox policy if needed.

## Next steps

- See the full flag/command reference in the [CLI Reference](cli.md).
- Review sandbox profiles and policy files in [Sandbox and Policies](sandbox.md).
- Connect agents to each other with [agentbridge](https://github.com/agntcy/agentbridge).
