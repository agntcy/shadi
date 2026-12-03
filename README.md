# SHADI

[![Docs](https://github.com/agntcy/shadi/actions/workflows/docs-pages.yml/badge.svg?branch=main)](https://github.com/agntcy/shadi/actions/workflows/docs-pages.yml)
[![Docs Site](https://img.shields.io/badge/docs-agntcy.github.io%2Fshadi-blue)](https://agntcy.github.io/shadi)
[![codecov](https://codecov.io/gh/agntcy/shadi/branch/main/graph/badge.svg)](https://codecov.io/gh/agntcy/shadi)
[![CI](https://github.com/agntcy/shadi/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/agntcy/shadi/actions/workflows/ci.yml)
[![Crates](https://github.com/agntcy/shadi/actions/workflows/release-rust.yml/badge.svg?branch=main)](https://github.com/agntcy/shadi/actions/workflows/release-rust.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/agntcy/shadi/badge)](https://scorecard.dev/viewer/?uri=github.com/agntcy/shadi)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14437/badge)](https://www.bestpractices.dev/projects/14437)

**SHADI** (Secure Host for Agentic AI Dynamic Instantiation) hardens *this*
machine. It is the local security boundary: identity verification, gated
secret access, OS-level sandboxing, encrypted local memory, and the SLIM
node this host admits. It does not control a remote agent's process, files,
or sandbox — only what runs here.

Reaching agents on *other* hosts is
[AgentBridge](https://github.com/agntcy/agentbridge)'s job, and it is its own
project now. This repository still builds and publishes the pre-split
`agntcy-agentbridge` and `agntcy-agentbridge-cli` crates until
[#650](https://github.com/agntcy/shadi/issues/650) retires them, and still
produces the `agentbridge` archives, Homebrew formula and WinGet manifest until
[agntcy/agentbridge#42](https://github.com/agntcy/agentbridge/issues/42) moves
them. How to install that CLI is documented in
[its own repository](https://github.com/agntcy/agentbridge); this page covers
`shadictl` only. New work on the interconnect happens there, under
`agntcy-agentbridge-*`.

## Being split into three

This repository is being separated into three, each releasing its own
crates. Everything still builds and ships from here while that happens, and
nothing *this* repository publishes has been renamed or moved.

- **shadi** keeps the host side: the sandbox, `shadictl`, and encrypted local
  memory.
- [**polis**](https://github.com/agntcy/polis) has taken identity and trust —
  `did:key` identities, trust policy, credentials and the secret store — and
  `polisctl` now carries the commands that used to live in `shadictl`. Its
  crates are renamed `agntcy-polis-*` and are awaiting their first release.
- [**agentbridge**](https://github.com/agntcy/agentbridge) has taken the
  interconnect: the bridge, MAS, A2A and the SLIM transport, including
  `agentbridge slim`. Its crates are renamed `agntcy-agentbridge-*`; the ones
  published so far still ship from here.

So some of what this page describes below is on its way elsewhere: identity
verification and credentials to polis, the SLIM node and the A2A
interconnect to agentbridge. Until [#650](https://github.com/agntcy/shadi/issues/650)
retires the transferred crates, they are still built and released here.
Progress is tracked in [#647](https://github.com/agntcy/shadi/issues/647).

## Why this repo

For teams that want a locked-down host for the agents they run locally, and
a way to pass work to agents that are not on that host.

- Verify who a local agent is before releasing secrets on this machine.
- Constrain what a local process can read, write, execute, and reach.
- Keep this host's memory encrypted at rest.
- Admit only authenticated SLIM peers onto this host's node.
- Reach agents on other hosts over A2A ([agentbridge](https://github.com/agntcy/agentbridge)), not ad-hoc pipes.
- Audit local changes with snapshots and runtime inspection tools.

## What You Get

- [`shadictl`](https://agntcy.github.io/shadi/cli/#shadictl-shadi): the main CLI for policy, sandbox execution, secrets, memory, and shell control. Identity and credential commands are `polisctl`'s now.
- [`agentbridge`](https://github.com/agntcy/agentbridge): the A2A interconnect across hosts — coding CLIs (Claude Code, Copilot, Codex, Cursor Agent) are the flagship peers. Developed there; its crates still ship from here until [#650](https://github.com/agntcy/shadi/issues/650), and its binaries until [agntcy/agentbridge#42](https://github.com/agntcy/agentbridge/issues/42).
- [`shadi_sandbox`](https://agntcy.github.io/shadi/architecture/#sandbox-layer): OS-enforced sandbox policy.
- [`agent_secrets`](https://agntcy.github.io/shadi/architecture/#secrets-layer): keychain-backed secret storage and verification gates.
- [`shadi_memory`](https://agntcy.github.io/shadi/architecture/#memory-layer): SQLCipher-backed local memory.
- [`agent_transport_slim`](https://agntcy.github.io/shadi/architecture/#transport-layer): secure transport and stdio bridge support.
- [`examples/shadi_demo_bot`](examples/shadi_demo_bot/README.md): a Rust demo bot that exercises the main SHADI features, including SLIM messaging.

## Install the CLI

On Linux, install the latest released `shadictl` with:

```bash
curl -fsSL https://agntcy.github.io/shadi/install.sh | bash
```

For pinned versions, custom install paths, and installer environment overrides,
see [Install the CLI](https://agntcy.github.io/shadi/install/).

On macOS, install the latest released `shadictl` formula with Homebrew:

```bash
brew tap agntcy/shadi https://github.com/agntcy/shadi
brew install agntcy/shadi/shadictl
```

On Windows, once the matching WinGet manifest has landed in the default source,
install or upgrade with:

```powershell
winget install --id AGNTCY.shadictl -e
winget upgrade --id AGNTCY.shadictl -e
```

The formula builds from the published `agntcy-shadi-cli` release tag, which also
carries prebuilt archives for Linux (`x86_64` and `aarch64`), macOS (`arm64` and
`x86_64`), and Windows (`x86_64`). For unreleased changes or any other host, use
the source build flow below.

Installing the `agentbridge` CLI is documented in
[agentbridge](https://github.com/agntcy/agentbridge). Its archives, formula and
WinGet manifest are still built here for now, as noted above.

## Quick Start

```bash
cargo build
cargo test
cargo run -p shadi_demo_bot -- feature-bot
```

The demo bot runs a compact end-to-end check across secrets, memory, sandboxing, and local SLIM messaging.

## Learn More

- Start here: [Getting Started](https://agntcy.github.io/shadi/getting_started/)
- Agent interconnect: [AgentBridge](https://github.com/agntcy/agentbridge)
- Token-passing coding demo: [Round-robin Rust](https://agntcy.github.io/shadi/demos/collab-rust/)
- System model: [Architecture](https://agntcy.github.io/shadi/architecture/)
- Security model: [Security Notes](https://agntcy.github.io/shadi/security/)
- CLI reference: [CLI Reference](https://agntcy.github.io/shadi/cli/)
- Sandbox and policy details: [Sandbox and Policies](https://agntcy.github.io/shadi/sandbox/)
- Shell and demo workflows: [examples/shell_demo/README.md](examples/shell_demo/README.md) and [examples/shadi_demo_bot/README.md](examples/shadi_demo_bot/README.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

See [LICENSE.md](LICENSE.md).
