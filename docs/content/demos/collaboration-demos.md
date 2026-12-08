# Collaboration demos

The demos that interconnect agents live in
**[agentbridge](https://github.com/a2aproject/agentbridge)**. They drive the
`agentbridge` CLI, not `shadictl`, which is sandboxing-only since
[#649](https://github.com/agntcy/shadi/issues/649).

| Demo | Now at |
|---|---|
| Secure Agent Group | [`demos/did-agent-group.md`](https://github.com/a2aproject/agentbridge/blob/main/docs/content/demos/did-agent-group.md) |
| Agent Directory Discovery | [`demos/dir-group-discovery.md`](https://github.com/a2aproject/agentbridge/blob/main/docs/content/demos/dir-group-discovery.md) |
| Runtime Discovery | [`demos/dir-runtime-discovery.md`](https://github.com/a2aproject/agentbridge/blob/main/docs/content/demos/dir-runtime-discovery.md) |
| A2A unicast | [`demos/a2a-grpc.md`](https://github.com/a2aproject/agentbridge/blob/main/docs/content/demos/a2a-grpc.md) |
| Round-robin Rust | [`demos/collab-rust.md`](https://github.com/a2aproject/agentbridge/blob/main/docs/content/demos/collab-rust.md) |

## SHADI's part in them

`agentbridge register --slim-endpoint` refuses to start unless the kernel
already confines the process's network. `shadictl --net-block` is one way to
satisfy that, which is why these demos still wrap the listener in a sandbox:

```bash
shadictl --net-block --net-allow 127.0.0.1:47357 -- agentbridge register ...
```

Any sandbox that blocks network by default works equally — agentbridge probes
the kernel rather than looking for SHADI. The sandboxing side is documented in
[Sandbox and Policies](../sandbox.md).
