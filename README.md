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
[AgentBridge](https://github.com/a2aproject/agentbridge)'s job, and it is its own
project now: it builds, releases and documents its own crates, CLI and
installers. This page covers `shadictl` only.

## Being split into three

This repository is being separated into three, each releasing its own
crates. Everything still builds and ships from here while that happens, and
nothing *this* repository publishes has been renamed or moved.

- **shadi** keeps the host side: the sandbox, `shadictl`, and encrypted local
  memory.
- [**polis**](https://github.com/a2aproject/polis) has taken identity and trust —
  `did:key` identities, trust policy, credentials and the secret store — and
  `polisctl` now carries the commands that used to live in `shadictl`. Its
  crates are published as `agntcy-polis-*`, and `shadictl` depends on them.
- [**agentbridge**](https://github.com/a2aproject/agentbridge) has taken the
  interconnect: the bridge, MAS, A2A and the SLIM transport, including
  `agentbridge slim`. Its crates are renamed `agntcy-agentbridge-*` and it
  releases them itself.

This repository no longer builds or releases anything for the other two: it
depends on the published `agntcy-polis-*` crates and ships `shadictl` alone.
Progress is tracked in [#647](https://github.com/agntcy/shadi/issues/647).

## Why this repo

For teams that want a locked-down host for the agents they run locally, and
a way to pass work to agents that are not on that host.

- Verify who a local agent is before releasing secrets on this machine.
- Constrain what a local process can read, write, execute, and reach.
- Keep this host's memory encrypted at rest.
- Reach agents on other hosts over A2A ([agentbridge](https://github.com/a2aproject/agentbridge)), not ad-hoc pipes.
- Audit local changes with snapshots and runtime inspection tools.

## What You Get

- [`shadictl`](https://agntcy.github.io/shadi/cli/#shadictl-shadi): the main CLI for policy, sandbox execution, secrets, memory, and shell control. Identity and credential commands are `polisctl`'s now.
- [`agentbridge`](https://github.com/a2aproject/agentbridge): the A2A interconnect across hosts — coding CLIs (Claude Code, Copilot, Codex, Cursor Agent) are the flagship peers. Developed, built and released there.
- [`shadi_sandbox`](https://agntcy.github.io/shadi/architecture/#sandbox-layer): OS-enforced sandbox policy.
- [`agntcy-polis-secrets`](https://github.com/a2aproject/polis): keychain-backed secret storage and verification gates, consumed from crates.io.
- [`shadi_memory`](https://agntcy.github.io/shadi/architecture/#memory-layer): SQLCipher-backed local memory.

## Install the CLI

On macOS, install the latest released `shadictl` with Homebrew:

```bash
brew tap agntcy/shadi https://github.com/agntcy/shadi
brew trust agntcy/shadi
brew install shadictl
```

On Linux, install the latest released `shadictl` with the install script:

```bash
curl -fsSL https://agntcy.github.io/shadi/install.sh | bash
```

On Windows, install `shadictl` with WinGet:

```powershell
winget install --id AGNTCY.shadictl -e
```

Or use the install script, which installs the native x64 or ARM64 build:

```powershell
irm https://agntcy.github.io/shadi/install.ps1 | iex
```

For pinned versions, custom install paths, manual downloads, and signature
checks, see [Install the CLI](https://agntcy.github.io/shadi/install/).

The formula builds from the published `agntcy-shadi-cli` release tag, which also
carries prebuilt archives for Linux (`x86_64` and `aarch64`), macOS (`arm64`),
and Windows (`x86_64` and `aarch64`). Releases before the Windows `aarch64`
build shipped only the `x86_64` Windows archive. There is no Intel macOS build.
For unreleased changes or any other host, use the source build flow below.

Installing the `agentbridge` CLI is documented in
[agentbridge](https://github.com/a2aproject/agentbridge), which builds and
publishes its own archives, formula and WinGet manifest.

## Quick Start

```bash
cargo build
cargo test
```

## Learn More

- Start here: [Getting Started](https://agntcy.github.io/shadi/getting_started/)
- Agent interconnect: [AgentBridge](https://github.com/a2aproject/agentbridge)
- Token-passing coding demo: [Round-robin Rust](https://a2aproject.github.io/agentbridge/demos/collab-rust/)
- System model: [Architecture](https://agntcy.github.io/shadi/architecture/)
- Security model: [Security Notes](https://agntcy.github.io/shadi/security/)
- CLI reference: [CLI Reference](https://agntcy.github.io/shadi/cli/)
- Sandbox and policy details: [Sandbox and Policies](https://agntcy.github.io/shadi/sandbox/)
- Demo: [Change a running sandbox's policy](docs/content/demos/live-policy.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

See [LICENSE.md](LICENSE.md).
