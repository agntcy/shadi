# Install the CLI

This page covers the supported released-install flows for `shadictl`.

## Linux

Install the latest released `shadictl` with a single command:

```bash
curl -fsSL https://agntcy.github.io/shadi/install.sh | bash
```

The installer currently supports these published Linux release archives:

- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`

For each install, it downloads the matching release archive and its `.sha256`
sidecar from the published `agntcy-shadi-cli-v*` GitHub release, verifies the
archive checksum, and only then installs `shadictl`.

## Install Paths

By default, the installer chooses a writable binary directory:

- non-root: `${XDG_BIN_HOME:-$HOME/.local/bin}`
- root: `/usr/local/bin`

To install somewhere else, set `SHADI_INSTALL_DIR` on the `bash` side of the
pipeline:

```bash
curl -fsSL https://agntcy.github.io/shadi/install.sh | env SHADI_INSTALL_DIR="$HOME/bin" bash
```

If the target directory is not already on `PATH`, the installer prints the
export command needed to add it.

## Pinning and Upgrades

With no version override, rerunning the installer upgrades `shadictl` to the
latest published CLI release.

To install or downgrade to a specific release, set `SHADI_VERSION`:

```bash
curl -fsSL https://agntcy.github.io/shadi/install.sh | env SHADI_VERSION=0.1.1 bash
```

`SHADI_VERSION` accepts `0.1.1`, `v0.1.1`, or the full release tag
`agntcy-shadi-cli-v0.1.1`.

The installer replaces the existing `shadictl` binary in place. If the archive
download or checksum validation fails, the existing binary is left untouched.

## Verifying release signatures

Every release archive is signed keylessly with [cosign](https://docs.sigstore.dev/)
during the release workflow, producing a `<archive>.sigstore.json` bundle
alongside the `.sha256` checksum. The install script only checks the
checksum; the signature is for anyone who wants to confirm the archive was
actually built by this repository's release workflow, not just that the
bytes match what the release page lists.

```bash
cosign verify-blob \
  --bundle shadictl-vX.Y.Z-<target>.zip.sigstore.json \
  --certificate-identity-regexp 'https://github.com/agntcy/shadi/\.github/workflows/release-rust\.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  shadictl-vX.Y.Z-<target>.zip
```

A successful verification prints `Verified OK`.

## Environment Overrides

These environment variables are supported by the installer:

- `SHADI_VERSION`: install a specific published CLI release instead of the latest one.
- `SHADI_INSTALL_DIR`: install `shadictl` into a specific directory.
- `SHADI_RELEASE_API_URL`: advanced override for the latest-release metadata endpoint.
- `SHADI_RELEASE_DOWNLOAD_BASE_URL`: advanced override for the release asset base URL.

The two advanced overrides are primarily useful for mirrors, staging, and local
validation of the installer script.

## macOS and Windows

On macOS, install the released CLI with Homebrew:

```bash
brew tap agntcy/shadi https://github.com/agntcy/shadi
brew install agntcy/shadi/shadictl
```

On Windows, once the matching manifest has landed in the default WinGet source,
install or upgrade with:

```powershell
winget install --id AGNTCY.shadictl -e
winget upgrade --id AGNTCY.shadictl -e
```

`shadictl` needs nothing else installed: OpenSSL is built into the Windows
binary, and the Visual C++ runtime it needs is declared as a WinGet dependency.

Or use the install script, in Windows PowerShell 5.1 or PowerShell 7+. It
downloads the release archive for your architecture (x64 or ARM64), verifies its
SHA-256 checksum and installs `shadictl.exe` to
`%LOCALAPPDATA%\Programs\shadictl`:

```powershell
irm https://agntcy.github.io/shadi/install.ps1 | iex
```

On ARM64 Windows the script installs the native build. Releases published
before that build existed carry only the `x86_64` archive, so the script falls
back to it, and ARM64 Windows runs it under emulation. It reads `SHADI_VERSION`
and `SHADI_INSTALL_DIR` like the Linux installer.

## Next steps

Once `shadictl` is installed, continue to [Getting Started](getting_started.md)
to build from source, inspect the sandbox policy, and run your first
sandboxed command.
