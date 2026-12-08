# Security Notes

This library targets confidentiality for agent secrets at rest and in memory.
It does not assume a hostile OS for v1.

!!! info "Reporting a vulnerability"

    Report security issues privately to [security@agntcy.org](mailto:security@agntcy.org),
    not via the public issue tracker. The project tracks and publishes
    advisories in the [GitHub Security Advisories space](https://github.com/agntcy/shadi/security/advisories) —
    see [SECURITY.md](https://github.com/agntcy/shadi/blob/main/SECURITY.md) for
    the full disclosure and coordination process.

OpenPGP key handling is performed in-process via `sequoia-openpgp` rather than
shelling out to `gpg`.

## Identity is polis's

Deriving an agent key from a human identity, naming it as a `did:key`, and
verifying that derivation are [polis](https://github.com/a2aproject/polis)'s, and
so is the reasoning about what those proofs do and do not establish. SHADI
consumes a verified identity; it does not produce one.

Admitting remote peers over SLIM, and the auth layering that separates "may
this process join the mesh" from "which agent is speaking", are
[agentbridge](https://github.com/a2aproject/agentbridge)'s.

What follows is SHADI's own part: where secrets live on this host, how they
reach a process, and what the sandbox stops.

## Linux keyring file backend

On Linux the default secret store is an encrypted keyring file, a SQLCipher
database, unlocked with the password in the file named by
`POLIS_KEYRING_PASSWORD_FILE`. It needs no D-Bus or daemon, so it works
headless and in containers. Without that variable the store is unavailable.

- The keyring defaults to `~/.shadi/keyring/agent_secrets.db`
  (`POLIS_KEYRING_PATH` overrides it; shadictl 0.4.0 used `polis_secrets.db`,
  so rename that file or point the variable at it), outside the home
  directories the Compatibility profile grants (`~/.config`, `~/.local`,
  `~/.cache`).
- Relative paths are rejected, so the keyring can't land in a granted working
  directory by accident.
- Only key provisioning creates a keyring — `shadictl put-key`, or
  `polisctl derive-agent-identity` / `derive-agent-did`. Everything else
  fails with `StoreNotFound` until it exists.
- SQLCipher checks the password on every open, also for a keyring with no
  keys. An empty file would take any password, so it is refused instead of
  being written. A password file with a NUL byte is refused, so the password
  never reaches an error message.
- SQLite's file locks keep concurrent processes from losing updates; a write
  gives up after 10 seconds rather than hang on a stuck process. A keyring
  that is renamed or removed during a write reports `StoreNotFound` instead of
  writing to the old file. A read that finds an interrupted write rolls it
  back, which needs write access to the keyring.
- Each call opens the keyring and closes it again, so neither the derived key
  nor decrypted pages stay in memory between calls.
- The store counts as configured, and the credential vault picks it, whenever
  `POLIS_KEYRING_PASSWORD_FILE` is set, also inside a sandbox that denies the
  file. A credential issued on the host is then not silently missing in the
  sandbox: reading it fails until the sandbox can read the keyring, or both
  sides set `POLIS_CREDENTIAL_BACKEND=sqlcipher`.
- `POLIS_KEYRING_PATH` and `POLIS_KEYRING_PASSWORD_FILE` are withheld from the
  harness a consumer launches; agentbridge does.

Unlike the macOS keychain, there is no per-application access control: a
process that can read both the keyring and its password file can decrypt every
item, and one that can write the keyring can delete or roll back items. The only
protection is that the sandbox doesn't grant either file, and Landlock can't
carve a file out of a granted directory. Keep both files out of every grant:

- **The working directory.** Every profile and preset grants `.`, so launching
  `shadictl` from `$HOME` or `~/.shadi` exposes the default keyring.
- **Explicit grants** that contain them, read or write: `--allow $HOME`,
  `--read $HOME`, `--allow ~/.shadi`.
- **Paths every Linux sandbox can read:** `/etc`, `/usr` and `/lib*`; under
  the Compatibility profile also `/tmp`, `/var/tmp`, `/run`, `~/.config`,
  `~/.local` and `~/.cache`. Don't put the password file there, for example
  under `/run/secrets` with the Compatibility profile.

Create the password from random bytes and keep it private, for example
`(umask 077; head -c 32 /dev/urandom | base64 > keyring-password)`.

## 1Password backend

When `POLIS_SECRET_BACKEND=onepassword` is set, secrets are stored in a
1Password vault instead of the OS keychain. The backend shells out to the `op`
CLI (1Password CLI v2). No secrets are cached in memory beyond the lifetime of
each operation.

- Items are stored as Secure Notes with base64-encoded content, tagged `shadi`.
- For CI/headless environments, set `OP_SERVICE_ACCOUNT_TOKEN` (never stored
  by SHADI; consumed directly by `op`).
- The vault name defaults to `shadi` and can be overridden via `POLIS_OP_VAULT`.

## Secret delivery and disclosure modes

SHADI now separates secret storage from secret delivery.

The important distinction is not only whether a secret exists in the store, but
which executable is allowed to receive it and by what mechanism.

Current launch-time modes:

- `--inject-keychain` and `process_inject_keychain`: explicit disclosure as an environment variable.
- `process_trusted_secret`: process-scoped trusted delivery to the launched executable.
- `process_secret_policy`: action-based rules, including `delegate-to-child` for Unix/macOS final-consumer delivery.

### Secret actions

Policy should be expressed in terms of actions on a secret rather than a coarse secret category.

- `disclose`: the process may read the secret value directly.
- `use`: the policy may represent a narrower operation that depends on the secret without implying ambient plaintext disclosure.
- `delegate-to-child`: the process may request that SHADI deliver the secret to
  a specific child process, but the parent does not receive the secret.
- `sign` or `authenticate`: the process may invoke a narrower operation backed
  by the secret without receiving the raw secret when the platform integration
  supports that shape.

### Final-consumer delivery rule

The core enforcement rule is:

> A secret must be delivered by SHADI directly to the final authorized consumer
> process, not inherited through a parent process and not placed into a general
> environment visible to unrelated descendants.

This rule applies even when the process tree is parent-driven:

1. An agent or parent tool requests launch of child tool `T`.
2. SHADI validates that `T` is allowed to receive action `A` on secret `S`.
3. SHADI verifies the exact executable identity for `T`.
4. SHADI launches or mediates the final consumer boundary.
5. SHADI delivers the secret to `T` one time.
6. The parent does not receive the secret as an env var, inherited fd, handle,
   or reusable fetch token.

```mermaid
sequenceDiagram
  participant SHADI as SHADI runtime
  participant Parent as Parent workload
  participant Broker as Delivery broker
  participant Child as Authorized child tool
  participant Store as Secret store

  SHADI->>Store: Resolve secret rule and target identity
  SHADI->>Parent: Launch protected parent process
  SHADI->>Broker: Create launch-scoped delivery channel
  Broker-->>Parent: Endpoint reference and nonce
  Parent->>Child: Start authorized tool
  Child->>Broker: Request secret delivery
  Broker->>Broker: Verify process identity, executable path, and optional hash
  Broker->>Store: Read approved secret payload
  Store-->>Broker: Secret bytes
  Broker-->>Child: Release one-time secret payload
  Broker-->>Broker: Close channel and revoke reuse
```

### Why this matters

Two risks need different controls:

- **Wrong-process disclosure**: a secret reaches a parent or sibling process that was not the intended consumer.
- **Prompt-injection misuse**: an LLM-facing process that legitimately sees a secret is induced to exfiltrate it.

SHADI's current policy framework primarily improves the first risk by keeping
secret rules bound to the exact launched executable and, for delegated
Unix/macOS delivery, to a verified child executable plus a one-shot broker
protocol.

Prompt injection is a separate concern from wrong-process delivery:

- Process-boundary controls decide **which process can receive a secret**.
- Prompt-injection controls decide **whether that process should ever receive a
  raw secret at all**.

LLM-driven executables should default away from `disclose` whenever a safer
action is available — deterministic or tightly scoped tools may receive
`disclose` when necessary, but LLM-driven agents should more commonly receive
`delegate-to-child` or a narrower `use` capability. High-value provider
credentials should prefer mediation patterns where SHADI or a trusted adapter
performs the authenticated action and returns only the result.

### Current platform behavior

- Unix/macOS trusted delivery uses a launch-scoped broker endpoint, a companion nonce env (`*_NONCE`), peer-process verification, and one-shot release semantics.
- macOS temporarily opts into local Unix socket permissions only for launches that require trusted-secret delivery.
- Windows currently supports direct trusted-secret delivery through a compatibility inherited-handle path.
- Windows direct trusted-secret rules can optionally pin the launched executable hash with `exec_sha256` to avoid path-only trust.
- Windows ACL allowlist changes are journaled to disk before mutation and replayed on the next sandbox startup if a previous `shadictl` process crashes before cleanup. The journal directory is locked to owner + SYSTEM with a protected DACL, and each journal entry carries an HMAC-SHA256 tag verified before replay to prevent tampering.

### Compatibility mode

The existing env-injection and inherited-handle paths may still be kept as
explicit compatibility mechanisms, but they should be documented as disclosure
mode rather than the target secure design:

- env injection: explicit `disclose` to the target process,
- inherited Windows handles: compatibility path for direct trusted delivery,
- brokered final-consumer delivery: preferred secure path.

### Policy intent

Treat environment injection as explicit disclosure, not as the default secure
path. Prefer final-consumer delivery when the parent process only needs to
launch a child tool rather than directly hold the credential.

## Threat model

### Secrets and credential theft

- **Stopped**: Reading secrets without verification.
- **Stopped**: Exfiltration of secrets from disk when keystore access is denied.
- **Stopped**: Accidental logging of secrets by non-verified sessions.
- **Mitigated**: In-memory exposure via zeroization and limited lifetime.

### Filesystem abuse

- **Stopped**: Accessing paths outside allowlists (kernel enforcement).
- **Stopped**: Writing to disallowed paths in sandboxed processes.
- **Mitigated**: Destructive commands via CLI blocklist.

### Network abuse

- **Stopped**: Network access when `net_block` is enabled.

### Privilege escalation

- **Mitigated**: Prompt-level or path-level agent reasoning, by applying sandbox policy before launch.
- **Mitigated**: Running blocked commands, via the CLI blocklist when that feature is used.
- **Mitigated**: Kernel-level constraints remain even if the agent tries to evade application-layer logic.

### Threat-to-control mapping

| Threat | Control | Outcome |
| --- | --- | --- |
| Unverified secret access | Verifier + `AgentSecretAccess` | Blocked |
| Secret theft at rest | OS keystore storage | Blocked |
| Secret exfiltration in sandbox | OS sandbox + net block | Blocked |
| Unauthorized file access | Seatbelt/Landlock/AppContainer allowlists | Blocked |
| Destructive commands | CLI blocklist | Mitigated |
| Process escape | Kernel enforcement | Mitigated |

!!! warning "Non-goals and residual risks"

    - Protecting against a fully compromised host OS or kernel-level malware.
    - Establishing who an agent is. That is polis's, and SHADI relies on it.
    - ACL changes on Windows could be interrupted before rollback in a crash.
    - Application-level path deny rules are weaker than OS-enforced sandbox restrictions; do not rely on path matching alone for high-assurance policy. `shadictl --deny` is enforced by Seatbelt (first match) and Landlock (omit the grant). Landlock cannot carve one file out of a parent allow. Windows records deny in `--print-policy` but does not subtract AppContainer ACLs yet.

!!! tip "Deployment guidance"

    - Prefer running agents under the sandbox with a JSON policy file.
    - Use explicit disclosure only when a workload truly needs the secret in the parent process, and prefer process-scoped or delegated trusted delivery where possible.
    - Rotate secrets and use short-lived tokens whenever possible.

## Next steps

- See the high-level system model in [Architecture](architecture.md).
- Put this into practice with [Sandbox and Policies](sandbox.md).
- Review agentbridge's threat model in [its security notes](https://github.com/a2aproject/agentbridge/blob/main/docs/content/security.md).
