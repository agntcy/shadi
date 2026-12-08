# Design Overview

## What SHADI owns

- **shadi_sandbox** — OS sandbox enforcement (Seatbelt, Landlock, AppContainer).
- **shadi_memory** — SQLCipher-backed encrypted memory store.
- **shadictl** — the CLI: policy, sandbox execution, secrets, memory, trace
  and directory access.

Platform-specific secret backends live in polis, under
`polis_secrets/src/platform`.

## What moved out

The split is done. Identity, trust policy and credentials are
[polis](https://github.com/a2aproject/polis); the bridge, MAS, A2A and the SLIM
transport are [agentbridge](https://github.com/a2aproject/agentbridge). Each
repository publishes its own crates.

| Was | Is now | Repository |
| --- | --- | --- |
| `agntcy-shadi-agent-secrets` | `agntcy-polis-secrets` | polis |
| `agntcy-shadi-identity` | `agntcy-polis-identity` | polis |
| `agntcy-shadi-credential` | `agntcy-polis-credential` | polis |
| `agntcy-shadi-telemetry` | `agntcy-polis-telemetry` | polis |
| `agntcy-shadi-a2a` | `agntcy-agentbridge-a2a` | agentbridge |
| `agntcy-shadi-mas` | `agntcy-agentbridge-mas` | agentbridge |
| `agntcy-shadi-agent-transport-slim` | `agntcy-agentbridge-transport-slim` | agentbridge |

`agntcy-agentbridge` and `agntcy-agentbridge-cli` kept their names and moved
repository. The old names keep resolving at the versions already released, so
nothing depending on them has to move.

## Documentation

The site is built with MkDocs. See `docs/README.md` for running it locally.

## Next steps

- See how these crates fit together in [Architecture](architecture.md).
- Start using the sandbox with [Getting Started](getting_started.md).
