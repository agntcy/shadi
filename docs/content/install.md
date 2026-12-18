# Install the CLI

`shadictl` is the command-line tool for SHADI. It manages sandbox policy,
secrets, memory, and sandboxed command execution.

## Install

Install `shadictl` with Homebrew on macOS, the install script on Linux, and
WinGet or the install script on Windows. If you cannot use these methods,
download the archive from
the [GitHub releases page](https://github.com/agntcy/shadi/releases).

=== "macOS"

    ```bash
    brew tap agntcy/shadi https://github.com/agntcy/shadi
    brew trust agntcy/shadi
    brew install shadictl
    ```

    To upgrade, run `brew upgrade shadictl`.

    The release carries a macOS build for Apple Silicon only. On an Intel Mac,
    build from source.

=== "Linux"

    ```bash
    curl -fsSL https://agntcy.github.io/shadi/install.sh | bash
    ```

    The script installs the latest release for your CPU (`x86_64` or
    `aarch64`). It downloads the release archive and its `.sha256` file from
    the published `agntcy-shadi-cli-v*` GitHub release. It verifies the
    checksum, and only then installs `shadictl`.

    It puts `shadictl` in `/usr/local/bin` when you run it as root. Otherwise,
    it uses `${XDG_BIN_HOME:-$HOME/.local/bin}`. Make sure that directory is on
    your `PATH`. If it is not, the script prints the `export` command to add it.

    To change the install, set a variable on the `bash` side of the pipe:

    | Variable | Effect |
    | --- | --- |
    | `SHADI_VERSION` | Install a specific version, for example `0.6.0`. |
    | `SHADI_INSTALL_DIR` | Install to this directory. |

    ```bash
    curl -fsSL https://agntcy.github.io/shadi/install.sh | env SHADI_VERSION=0.6.0 bash
    ```

    !!! note "Put the variable after the pipe"
        A variable placed before `curl` does not reach the script. The script
        then ignores it.

    !!! tip "macOS"
        On macOS, use Homebrew. Do not install with both methods, or you will
        have two copies of `shadictl`.

=== "Linux manual"

    ```bash
    VERSION=0.6.0
    TARGET="$(uname -m)-unknown-linux-gnu"   # x86_64 or aarch64
    ARCHIVE="shadictl-v${VERSION}-${TARGET}"

    curl -LO "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v${VERSION}/${ARCHIVE}.tar.gz"
    tar -xzf "${ARCHIVE}.tar.gz"
    sudo mv "${ARCHIVE}/shadictl" /usr/local/bin/shadictl
    ```

    The `uname -m` command picks the archive for your CPU (`x86_64` or
    `aarch64`).

=== "Windows"

    ```powershell
    winget install --id AGNTCY.shadictl -e
    ```

    To upgrade, run `winget upgrade --id AGNTCY.shadictl -e`.

    `shadictl` needs nothing else installed. OpenSSL is built into the Windows
    binary. WinGet installs the Visual C++ runtime for you.

    !!! note "WinGet availability"
        The WinGet package is available after WinGet accepts the manifest for
        the release. If WinGet does not find the package yet, use the install
        script below or download the Windows `.zip` archive from the releases
        page.

    Or use the install script, in Windows PowerShell 5.1 or PowerShell 7+. It
    downloads the release archive for your architecture (x64 or ARM64),
    verifies its SHA-256 checksum and installs `shadictl.exe` to
    `%LOCALAPPDATA%\Programs\shadictl`:

    ```powershell
    irm https://agntcy.github.io/shadi/install.ps1 | iex
    ```

    On ARM64 Windows the script installs the native build. Releases published
    before that build existed carry only the `x86_64` archive, so the script
    falls back to it, and ARM64 Windows runs it under emulation. It reads
    `SHADI_VERSION` and `SHADI_INSTALL_DIR` like the Linux installer.

## Upgrade and Pin a Version

On Linux, run the install script again to upgrade to the latest release. On
Windows, run `winget upgrade --id AGNTCY.shadictl -e`, or run `install.ps1`
again.

To install or downgrade to a specific release, set `SHADI_VERSION`. It accepts
`0.6.0`, `v0.6.0`, or the full release tag `agntcy-shadi-cli-v0.6.0`.

The script replaces the existing `shadictl` binary in place. If the download or
the checksum check fails, the script does not change the existing binary.

## Verify Installation

```bash
shadictl --help
```

## Verify Release Signatures

Every release archive is signed keylessly with [cosign](https://docs.sigstore.dev/).
The release workflow creates a `<archive>.sigstore.json` bundle next to the
`.sha256` checksum. The install script checks only the checksum. Use the
signature to confirm that this repository's release workflow built the archive,
and not only that the bytes match the release page.

```bash
cosign verify-blob \
  --bundle shadictl-vX.Y.Z-<target>.<tar.gz|zip>.sigstore.json \
  --certificate-identity-regexp 'https://github.com/agntcy/shadi/\.github/workflows/release-rust\.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  shadictl-vX.Y.Z-<target>.<tar.gz|zip>
```

A successful check prints `Verified OK`. Use `.tar.gz` for Linux and macOS
archives, and `.zip` for Windows archives.

## Advanced Installer Overrides

These variables are for mirrors, staging, and local tests of the install
scripts. Most users do not need them. `install.ps1` reads the same variables as
`install.sh`, plus one more.

| Variable | Effect |
| --- | --- |
| `SHADI_RELEASE_API_URL` | Replace the latest-release metadata endpoint. |
| `SHADI_RELEASE_DOWNLOAD_BASE_URL` | Replace the release asset base URL. |
| `SHADI_RELEASES_FEED_URL` | `install.ps1` only: replace the releases Atom feed it tries first. |

## Building from Source

**Prerequisites**: [Rust toolchain](https://rustup.rs/) (the workspace pins a
specific version in `rust-toolchain.toml`)

Use this path if you develop SHADI or need changes that are not released yet.

```bash
git clone https://github.com/agntcy/shadi
cd shadi

# Binary location: target/release/shadictl
cargo build -p agntcy-shadi-cli --release
```

Or run directly without installing:

```bash
cargo run -p agntcy-shadi-cli -- --help
```

## Next Steps

- [Getting Started](getting_started.md) — Inspect the sandbox policy and run
  your first sandboxed command
- [CLI Reference](cli.md) — Full reference for all `shadictl` commands
