# Change a running sandbox's policy

A demo agent that keeps trying to reach two hosts, read a directory outside its
workspace and write a file in `/tmp`, so you can watch each one change as you
patch its policy from `shadictl shell`.

The walkthrough is
[Change a running sandbox's policy](../../docs/content/demos/live-policy.md).
In short, from the repo root:

```bash
shadictl --policy examples/shell_demo/policy.json --watch-policy --name demo \
  -- bash examples/shell_demo/demo_agent.sh
```

and in a second terminal:

```bash
shadictl shell --attach demo
```

| File | Purpose |
|------|---------|
| `demo_agent.sh` | Prints a host, IP, read and write probe every `DEMO_TICK` seconds (default 3) |
| `policy.json` | Allows the working directory, blocks the network |
