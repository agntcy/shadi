# SHADI CLI Preset Demos

How to run a coding agent under SHADI sandboxing with the policy presets in
`policies/presets/`. A walkthrough of the workflow is in
[Sandbox a coding agent with a preset](../../docs/content/demos/preset-sandbox.md).

Each preset allows the agent's working directory, lists the network hosts it
may reach by name, and blocks `curl`, `wget`, `nc` and `netcat` as commands.
The host entries are bare names, so pass `--watch-policy`: without it
`shadictl` rejects a host without a port. `--watch-policy` starts the local
name-checking proxy and creates a control socket; add `--name <session>` if
you want to attach with `shadictl shell --attach <session>`. `--allow` grants
read and write access to a path; `--read` grants read-only access.

## Prerequisites

```bash
cargo build -p agntcy-shadi-cli
```

Install the agent CLI you want to run, for example:

```bash
npm install -g @openai/codex            # Codex
npm install -g @github/copilot-cli      # GitHub Copilot CLI
```

The commands below use `shadictl`. From a checkout, replace it with
`cargo run -p agntcy-shadi-cli --`.

---

## Claude Code

Preset: [`policies/presets/claude.json`](../../policies/presets/claude.json)

```bash
shadictl --watch-policy --name claude \
  --policy policies/presets/claude.json \
  --allow ~/.claude --allow ~/.local/bin --allow ~/.local/share/claude \
  -- claude
```

On Windows add `--allow %LOCALAPPDATA%\claude --allow %LOCALAPPDATA%\Programs\claude`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`), `/tmp`, `/private/tmp`, and the `--allow` paths above |
| Network | `api.anthropic.com`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## Codex

Preset: [`policies/presets/codex.json`](../../policies/presets/codex.json)

```bash
shadictl --watch-policy --name codex \
  --policy policies/presets/codex.json \
  --read ~/.nvm \
  -- codex
```

On Windows add `--read %APPDATA%\nvm`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) only |
| Network | `api.openai.com`, `chatgpt.com`, `registry.npmjs.org`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## GitHub Copilot CLI

Preset: [`policies/presets/copilot-cli.json`](../../policies/presets/copilot-cli.json)

```bash
shadictl --watch-policy --name copilot \
  --policy policies/presets/copilot-cli.json \
  -- copilot
```

The preset removes `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy` and `http_proxy`
from the child environment (Node SEA exits when they are set); use the
sandbox's own proxy enforcement rather than those variables.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) only |
| Network | `api.github.com`, `copilot-proxy.githubusercontent.com`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## Cursor Agent

Preset: [`policies/presets/cursor-agent.json`](../../policies/presets/cursor-agent.json)

```bash
shadictl --watch-policy --name cursor \
  --policy policies/presets/cursor-agent.json \
  --allow ~/.cursor --allow ~/.local/bin --allow ~/.local/share/cursor-agent \
  -- cursor-agent
```

On Windows add `--allow %APPDATA%\Cursor`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) and the `--allow` paths above |
| Network | `*.cursor.sh`, `cursor.com`, `*.cursor.com`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## Gemini CLI

Preset: [`policies/presets/gemini.json`](../../policies/presets/gemini.json)

```bash
shadictl --watch-policy --name gemini \
  --policy policies/presets/gemini.json \
  --read ~/.nvm --allow ~/.gemini \
  -- gemini
```

On Windows add `--read %APPDATA%\nvm --allow %USERPROFILE%\.gemini`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) and `~/.gemini` (via `--allow`) |
| Network | `generativelanguage.googleapis.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `accounts.google.com`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## Goose

Preset: [`policies/presets/goose.json`](../../policies/presets/goose.json)

```bash
shadictl --watch-policy --name goose \
  --policy policies/presets/goose.json \
  --allow ~/.config/goose --allow ~/.local/share/goose --allow ~/.local/state/goose \
  --read /opt/homebrew \
  -- goose
```

Add your model-provider host at launch with `--net-allow`, for example
`--net-allow api.openai.com` (or copy the preset and edit `net_allow`). On
Windows add `--allow %APPDATA%\goose --allow %LOCALAPPDATA%\goose`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) and the `--allow` paths above |
| Network | `github.com`, `*.github.com`, `*.githubusercontent.com`, `cisco.com`, `*.cisco.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## OpenClaw

Preset: [`policies/presets/openclaw.json`](../../policies/presets/openclaw.json)

```bash
shadictl --watch-policy --name openclaw \
  --policy policies/presets/openclaw.json \
  --read ~/.nvm --allow ~/.openclaw \
  -- openclaw gateway --port 18789
```

On Windows add `--read %APPDATA%\nvm --allow %USERPROFILE%\.openclaw`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) and `~/.openclaw` (via `--allow`) |
| Network | `api.openai.com`, `chatgpt.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `oauth2.googleapis.com`, `openrouter.ai`, `openclaw.ai`, `*.openclaw.ai`, `clawhub.com`, `registry.npmjs.org`, `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

## OpenCode

Preset: [`policies/presets/opencode.json`](../../policies/presets/opencode.json)

```bash
shadictl --watch-policy --name opencode \
  --policy policies/presets/opencode.json \
  --allow ~/.config/opencode --read /opt/homebrew \
  -- opencode
```

Add your model-provider host at launch with `--net-allow`, for example
`--net-allow api.anthropic.com`. On Windows add
`--allow %APPDATA%\opencode --allow %LOCALAPPDATA%\opencode`.

| Axis | Behaviour |
|---|---|
| Write paths | workspace (`.`) and `~/.config/opencode` (via `--allow`) |
| Network | `github.com`, `*.github.com`, `*.githubusercontent.com` via the name-checking proxy; all other hosts blocked |
| Blocked commands | `curl`, `wget`, `nc`, `netcat` |

---

## Attach and patch the live policy (no restart)

With `--watch-policy`, attach to a named session from a second terminal:

```bash
shadictl shell --attach codex
```

Inside the shell, network allowlist changes apply on the next connection:

```text
shadi(codex)> /policy patch --force --add-net-allow example.com
shadi(codex)> /policy patch --force --remove-net-allow example.com
```

`/status` shows the attached session, `/policy query` shows the effective
policy, and `/sessions` lists every running session.

Outside the shell, `shadictl policy patch` takes the control socket path with
`--socket` (the socket is `${TMPDIR:-/tmp}/shadi-ctl-<session>.sock`):

```bash
shadictl policy patch \
  --socket "${TMPDIR:-/tmp}/shadi-ctl-codex.sock" \
  --add-net-allow example.com

shadictl policy patch \
  --socket "${TMPDIR:-/tmp}/shadi-ctl-codex.sock" \
  --remove-net-allow example.com
```

Filesystem patches (`--add-read`, `--add-write`, `--add-allow`) are staged and
`shadictl` restarts the agent so the new kernel rules apply. See
[Change a running sandbox's policy](../../docs/content/demos/live-policy.md)
and [Sandbox and Policies → Dynamic Policy Updates](../../docs/content/sandbox.md#dynamic-policy-updates)
for the full patch flags and behaviour.
