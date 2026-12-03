# Collaboration demos

The SLIM group demos moved to **[agentbridge](https://github.com/agntcy/agentbridge)**
when `shadictl` became sandboxing-only
([#649](https://github.com/agntcy/shadi/issues/649)). They drove `shadictl shell`
and its `/slim` commands; that surface is gone, and the commands behind it now
live in the `agentbridge` CLI.

| Demo | Now at |
|---|---|
| Secure Agent Group | [agentbridge `demos/did-agent-group.md`](https://github.com/agntcy/agentbridge/blob/main/docs/content/demos/did-agent-group.md) |
| Agent Directory Discovery | [agentbridge `demos/dir-group-discovery.md`](https://github.com/agntcy/agentbridge/blob/main/docs/content/demos/dir-group-discovery.md) |
| Runtime Discovery | [agentbridge `demos/dir-runtime-discovery.md`](https://github.com/agntcy/agentbridge/blob/main/docs/content/demos/dir-runtime-discovery.md) |

SHADI still has a part in them: `agentbridge register --slim-endpoint` refuses to
start unless something already blocks its network by default, and `shadictl
--net-block` is one way to satisfy that. The sandboxing side of that is
documented in [Sandbox](../sandbox.md).

The demos that remain here — [A2A unicast](a2a-grpc.md) and
[Round-robin Rust](collab-rust.md) — are unaffected.
