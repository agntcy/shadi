# Sandbox a coding agent with a preset

A preset is a policy file in `policies/presets/` that gives a coding agent the
filesystem paths and network hosts it needs and blocks the rest. This
walkthrough runs `codex` under `policies/presets/codex.json`, shows what the
sandbox allows, and changes its network allowlist while it runs.

The same steps work for every preset. The launch line for each of the eight
presets, including the filesystem flags each agent needs, is in
[the preset demo README](https://github.com/agntcy/shadi/blob/main/examples/cli_presets_demo/README.md).

## Before you start

[Install `shadictl`](../install.md), get the example files and install the agent
CLI you want to run:

```bash
git clone https://github.com/agntcy/shadi.git
cd shadi
npm install -g @openai/codex
```

From a checkout you can also build it yourself: replace `shadictl` with
`cargo run -p agntcy-shadi-cli --` in every command.

## 1. Pick a preset

| Agent | Preset |
|---|---|
| Claude Code | `policies/presets/claude.json` |
| Codex | `policies/presets/codex.json` |
| GitHub Copilot CLI | `policies/presets/copilot-cli.json` |
| Cursor Agent | `policies/presets/cursor-agent.json` |
| Gemini CLI | `policies/presets/gemini.json` |
| Goose | `policies/presets/goose.json` |
| OpenClaw | `policies/presets/openclaw.json` |
| OpenCode | `policies/presets/opencode.json` |

Each preset sets the paths the agent may read and write, lists the network
hosts it may reach by name, and blocks `curl`, `wget`, `nc` and `netcat` as
commands. Because the host entries are names without ports, launch with
`--watch-policy`: without it `shadictl` rejects an entry that has no port. With
it, outbound TCP goes through a local proxy that checks the hostname, and
`--name` gives the session a control socket you can attach to.

Print the resolved policy first to see what the preset and your flags add up
to:

```bash
shadictl --watch-policy --name codex-demo \
  --policy policies/presets/codex.json \
  --read ~/.nvm \
  --print-policy
```

The output lists the read and write paths the policy allows, the allowed hosts,
the blocked commands, and the effective network setting. The `codex` preset
allows the working directory and these hosts: `api.openai.com`, `chatgpt.com`,
`registry.npmjs.org`, `github.com`, `*.github.com`, `*.githubusercontent.com`.
Any other host is refused by the proxy.

## 2. Run the agent in the sandbox

```bash
shadictl --watch-policy --name codex-demo \
  --policy policies/presets/codex.json \
  --read ~/.nvm \
  -- codex
```

On startup `shadictl` prints the proxy address, the session name and the
control socket path. The agent runs with write access to the working directory
only, can reach the preset's hosts, and cannot reach any other host or run the
blocked commands.

## 3. Attach from a second terminal

```bash
shadictl shell --attach codex-demo
```

`/status` shows the attached session, and `/policy query` shows the policy in
effect right now:

```text
shadi(codex-demo)> /status
shadi(codex-demo)> /policy query
{
  "allow_read": ["/path/to/shadi"],
  "allow_write": ["/path/to/shadi"],
  "net_allow": [
    "api.openai.com",
    "chatgpt.com",
    "registry.npmjs.org",
    "github.com",
    "*.github.com",
    "*.githubusercontent.com"
  ],
  "net_blocked": true,
  ...
}
```

`/sessions` lists every running sandbox with a control socket so you can find
the name or socket path from another terminal.

## 4. Change the allowlist while the agent runs

Inside the attached shell, add a host and watch it take effect on the next
connection, without restarting the agent:

```text
shadi(codex-demo)> /policy patch --force --add-net-allow example.com
```

Remove it again:

```text
shadi(codex-demo)> /policy patch --force --remove-net-allow example.com
```

Outside the shell, `shadictl policy patch` takes the socket path:

```bash
shadictl policy patch \
  --socket "${TMPDIR:-/tmp}/shadi-ctl-codex-demo.sock" \
  --add-net-allow example.com
```

Network changes apply at once. Filesystem changes (`--add-read`, `--add-write`
and `--add-allow`) are staged and `shadictl` restarts the agent to apply them,
because the kernel rules were fixed when the process started. See
[Sandbox and Policies → Dynamic Policy Updates](../sandbox.md#dynamic-policy-updates)
for the full patch-axis behaviour.

## 5. Stop

In the shell, `/kill` stops the sandboxed agent and `/exit` leaves the shell.
Pressing Ctrl-C in the first terminal also stops the agent and removes the
control socket. [Change a running sandbox's policy](live-policy.md) shows the
same patch workflow with a script you can edit and watch tick by tick.
