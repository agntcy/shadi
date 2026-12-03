# Design Overview

## What SHADI owns

- **shadi_sandbox** — OS sandbox enforcement (Seatbelt, Landlock, AppContainer).
- **shadi_memory** — SQLCipher-backed encrypted memory store.
- **shadictl** — the CLI: policy, sandbox execution, secrets, memory, trace
  and directory access.

Platform-specific secret backends live under `agent_secrets/src/platform`.

## What is still built here but owned elsewhere

The workspace has not finished splitting. These crates are still built and
published from this repository, and go dormant once their new homes publish —
tracked in [#650](https://github.com/agntcy/shadi/issues/650) and
[#647](https://github.com/agntcy/shadi/issues/647).

| Crate | Moves to |
| --- | --- |
| `agent_secrets` | [polis](https://github.com/agntcy/polis) |
| `shadi_identity` | polis |
| `shadi_credential` | polis |
| `shadi_telemetry` | polis |
| `agentbridge`, `agentbridge_cli` | [agentbridge](https://github.com/agntcy/agentbridge) |
| `shadi_a2a` | agentbridge |
| `shadi_mas` | agentbridge |
| `agent_transport_slim` | agentbridge |

The versions already released under their old names keep resolving, so
nothing depending on them has to move.

## Documentation

The site is built with MkDocs. See `docs/README.md` for running it locally.

## Next steps

- See how these crates fit together in [Architecture](architecture.md).
- Start using the sandbox with [Getting Started](getting_started.md).
