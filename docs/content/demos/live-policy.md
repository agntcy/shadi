# Change a running sandbox's policy

A small script plays the agent. Every few seconds it tries to reach two hosts,
read a directory outside its workspace and write a file in `/tmp`, and prints
what the sandbox let through. You attach to the running sandbox, open each of
those up and watch the next tick change, all without stopping the script
yourself.

The script and its policy are in
[`examples/shell_demo/`](https://github.com/agntcy/shadi/tree/main/examples/shell_demo).
The commands below run on macOS and Linux.

## Before you start

[Install `shadictl`](../install.md), then get the example files:

```bash
git clone https://github.com/agntcy/shadi.git
cd shadi
```

From a checkout you can also build it yourself: replace `shadictl` with
`cargo run -p agntcy-shadi-cli --` in every command.

## 1. Start the agent in a sandbox

In a first terminal:

```bash
shadictl --policy examples/shell_demo/policy.json --watch-policy --name demo \
  -- bash examples/shell_demo/demo_agent.sh
```

The policy allows the working directory and blocks the network.
`--watch-policy` opens a control socket so you can change the policy while the
script runs, and `--name demo` names that socket so you can attach by name.
Everything is denied at first:

```text
network proxy (DNS-name enforcement gate): 127.0.0.1:60138
session name: demo
[demo-agent] pid=41265 cwd=/path/to/shadi
[demo-agent] tick 1  10:45:25
[demo-agent]   host   http://example.com/      HTTP 403
[demo-agent]   ip     http://1.1.1.1/          HTTP 403
[demo-agent]   read   /usr/sbin                denied
[demo-agent]   write  /tmp/shadi-demo-marker   denied
```

With `--watch-policy`, the script's outbound TCP goes through a proxy that
`shadictl` starts, and `HTTP_PROXY` and `ALL_PROXY` point at it. The proxy
checks each hostname against the allowlist before any DNS lookup and answers
`403` for one that is not on it. On Linux the read probe is `/var/log` instead
of `/usr/sbin`, since `/etc` and `/usr` are readable by default there.

Leave it running.

## 2. Attach from a second terminal

```bash
shadictl shell --attach demo
```

`/sessions` lists every running sandbox with a control socket, and
`/policy query` shows what this one allows right now:

```text
shadi(demo)> /policy query
{
  "allow_read": ["/path/to/shadi"],
  "allow_write": ["/path/to/shadi"],
  "net_allow": [],
  "net_allow_live": [],
  "net_blocked": true,
  "staged_allow": [],
  "staged_read": [],
  "staged_write": [],
  ...
}
```

## 3. Allow a host without a restart

```text
shadi(demo)> /policy patch --force --add-net-allow example.com
{
  "accepted": true,
  "filesystem": "unchanged",
  "commands": "unchanged",
  "network": "applied",
  "message": "patch applied",
  "pending_restart": []
}
```

The proxy picks up the new allowlist at once, and on the next tick the same
process gets through:

```text
[demo-agent]   host   http://example.com/      HTTP 200
[demo-agent]   ip     http://1.1.1.1/          HTTP 403
```

An IP address works the same way:

```text
shadi(demo)> /policy patch --force --add-net-allow 1.1.1.1
```

```text
[demo-agent]   ip     http://1.1.1.1/          HTTP 301
```

`301` is `1.1.1.1` redirecting to HTTPS: any code other than the proxy's `403`
means the request left the machine.

## 4. Grant file access, which restarts the agent

```text
shadi(demo)> /policy patch --force --add-read /usr/sbin --add-allow /tmp
{
  "accepted": true,
  "filesystem": "pending_restart",
  ...
  "pending_restart": ["filesystem"]
}
```

On Linux, use `--add-read /var/log`. `--add-allow` grants read and write.

!!! note "Linux and `/dev/null`"

    On Linux the sandbox currently refuses writes to `/dev/null`
    ([#569](https://github.com/agntcy/shadi/issues/569)). The demo script
    redirects its probes to `/dev/null`, so on Linux the read and write probes
    keep printing `denied` even after this patch, although `/var/log` and
    `/tmp/shadi-demo-marker` are allowed. Add `--add-allow /dev/null` to the
    patch (or run the two commands without the redirect) to see `allowed`.

The kernel rules a process starts with can't be widened afterwards, so
`shadictl` stops the script and starts it again under the new policy. The
hosts allowed in step 3 stay allowed:

```text
policy update requires sandbox relaunch; restarting process
[demo-agent] pid=43629 cwd=/path/to/shadi
[demo-agent] tick 1  10:47:00
[demo-agent]   host   http://example.com/      HTTP 200
[demo-agent]   ip     http://1.1.1.1/          HTTP 301
[demo-agent]   read   /usr/sbin                allowed
[demo-agent]   write  /tmp/shadi-demo-marker   allowed
```

| Change | Takes effect |
|---|---|
| `--add-net-allow`, `--remove-net-allow` | on the next connection |
| `--add-read`, `--add-write`, `--add-allow` | after `shadictl` restarts the program |

## 5. Do the same from a script

`/policy patch --dry-run ...` in the shell prints the patch without sending it.
Outside the shell, `shadictl policy patch` takes the socket path. Here it takes
`example.com` off the list again:

```bash
shadictl policy patch --socket "${TMPDIR:-/tmp}/shadi-ctl-demo.sock" \
  --remove-net-allow example.com
```

```text
[demo-agent]   host   http://example.com/      HTTP 403
```

## 6. Stop

In the shell, `/kill` stops the sandboxed script and `/exit` leaves the shell.
Pressing Ctrl-C in the first terminal also stops the script. Then remove the
file the write probe created:

```bash
rm -f /tmp/shadi-demo-marker
```

`/help` in the shell lists the other commands, such as `/resources` and
`/trace list`. [Sandbox and Policies](../sandbox.md) covers the policy file
format, and the [CLI Reference](../cli.md) every flag.
