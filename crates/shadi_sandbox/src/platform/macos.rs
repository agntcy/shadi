// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CStr, CString};
#[cfg(not(any(test, feature = "coverage")))]
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::{PlatformSandboxProfile, SandboxError, SandboxPolicy, SandboxedChild};

// Compiled read floor for process start. `/etc` is included so TLS and
// resolver files work; `seatbelt_spellings` also emits `/private/etc`.
// A caller subtracts with `--deny /etc`. `/tmp` is not on this list.
const DEFAULT_READ_PATHS: &[&str] = &[
    "/System",
    "/usr/lib",
    "/usr/bin",
    "/usr/share",
    "/usr/libexec",
    "/bin",
    "/Library",
    "/etc",
    "/opt/homebrew",
];

/// macOS keeps the historical names as symlinks into `/private`. Seatbelt
/// matches the kernel-resolved path, so both spellings must be emitted.
const MACOS_PRIVATE_ALIASES: &[(&str, &str)] = &[
    ("/tmp", "/private/tmp"),
    ("/etc", "/private/etc"),
    ("/var", "/private/var"),
];

/// Essential Mach services needed by any sandboxed process on macOS.
/// Used in Minimal profile to replace the blanket `(allow mach-lookup)`.
const ESSENTIAL_MACH_SERVICES: &[&str] = &[
    // launchd / bootstrap (required for any child process)
    "com.apple.system.launchctl.system",
    // DNS resolution
    "com.apple.dnssd.service",
    "com.apple.mDNSResponder",
    // Security framework (code signing, keychain reads)
    "com.apple.SecurityServer",
    "com.apple.security.agent",
    "com.apple.security.authhost",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    // System logging
    "com.apple.system.logger",
    "com.apple.diagnosticd",
    // Core services / dyld
    "com.apple.CoreServices.coreservicesd",
    "com.apple.coreservices.launchservicesd",
    // CF preferences (many binaries read defaults)
    "com.apple.cfprefsd.daemon",
    "com.apple.cfprefsd.agent",
    // System Configuration framework (SCDynamicStore / configd).
    // Node.js and other runtimes call SCDynamicStoreCreate for network
    // interface enumeration; without this the call returns NULL and the
    // process panics on startup.
    "com.apple.SystemConfiguration.configd",
    "com.apple.SystemConfiguration.SCNetworkReachability",
];

/// Directories every profile lets a program stat (besides `/`), so a path
/// under them resolves.
const METADATA_READABLE_DIRS: [&str; 5] = ["/Users", "/opt", "/private", "/var", "/usr"];

#[cfg(not(any(test, feature = "coverage")))]
pub fn spawn_sandboxed(command: &mut Command, policy: &SandboxPolicy) -> Result<SandboxedChild, SandboxError> {
    let profile = build_profile(policy)?;
    let profile = with_program_readable(profile, resolve_program(command).as_deref(), policy);
    let profile_cstr = CString::new(profile).map_err(|_| SandboxError::InvalidConfig)?;

    unsafe {
        command.pre_exec(move || {
            apply_profile(&profile_cstr)
                .map_err(std::io::Error::other)?;
            // Create a new process group so the parent can kill the entire
            // tree with killpg(), mirroring the Windows Job-object pattern.
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command.spawn().map_err(|err| SandboxError::SpawnFailed(err.to_string()))?;
    Ok(SandboxedChild::from_std(child))
}

#[cfg(any(test, feature = "coverage"))]
pub fn spawn_sandboxed(command: &mut Command, policy: &SandboxPolicy) -> Result<SandboxedChild, SandboxError> {
    let profile = build_profile(policy)?;
    let profile = with_program_readable(profile, resolve_program(command).as_deref(), policy);
    let profile_cstr = CString::new(profile).map_err(|_| SandboxError::InvalidConfig)?;
    apply_profile(profile_cstr.as_c_str())?;
    let child = command.spawn().map_err(|err| SandboxError::SpawnFailed(err.to_string()))?;
    Ok(SandboxedChild::from_std(child))
}

pub(crate) fn build_profile(policy: &SandboxPolicy) -> Result<String, SandboxError> {
    let mut rules = Vec::new();
    let compatibility_profile = policy.platform_profile() == PlatformSandboxProfile::Compatibility;

    rules.push("(version 1)".to_string());
    rules.push("(deny default)".to_string());
    rules.push("(allow process*)".to_string());
    rules.push("(allow process-exec)".to_string());
    rules.push("(allow sysctl-read)".to_string());

    // Mach IPC gating: Minimal profile restricts mach-lookup to an
    // essential-services allowlist; Compatibility mode allows all lookups.
    if compatibility_profile {
        rules.push("(allow mach-lookup)".to_string());
    } else {
        // Essential system services needed for basic process execution,
        // DNS resolution, security framework, and logging.
        for svc in ESSENTIAL_MACH_SERVICES {
            rules.push(format!(
                "(allow mach-lookup (global-name \"{}\"))",
                svc
            ));
        }
    }

    rules.push("(allow file-read-data file-read-metadata (literal \"/\"))".to_string());
    // Node realpathSync lstats these parents before reading HOME or
    // /opt/homebrew. Metadata only — no directory listing or file contents.
    for ancestor in METADATA_READABLE_DIRS {
        rules.push(format!(
            "(allow file-read-metadata (literal \"{ancestor}\"))"
        ));
    }

    // Seatbelt is first-match. Emit caller denies before any allow so
    // `--deny /etc` can subtract a compiled default, and `--deny /etc/hosts`
    // can carve one file out of the `/etc` read default.
    for path in policy.deny() {
        for spelling in seatbelt_spellings(path) {
            let Some(s) = spelling.to_str() else {
                return Err(SandboxError::InvalidConfig);
            };
            let s = escape_profile_string(s)?;
            rules.push(format!(
                "(deny file-read* file-write* file-map-executable (subpath \"{s}\"))"
            ));
        }
    }

    for path in DEFAULT_READ_PATHS {
        for spelling in seatbelt_spellings(std::path::Path::new(path)) {
            let Some(s) = spelling.to_str() else {
                return Err(SandboxError::InvalidConfig);
            };
            let s = escape_profile_string(s)?;
            rules.push(format!(
                "(allow file-read* file-map-executable (subpath \"{s}\"))"
            ));
        }
    }

    if compatibility_profile {
        // Allow Mach IPC and POSIX IPC for child processes (op daemon, system services).
        rules.push("(allow ipc-posix-shm)".to_string());
    }

    // Allow /dev unconditionally (mirrors Linux behaviour). /dev/null, /dev/tty,
    // /dev/urandom, /dev/fd/* etc. are fundamental Unix primitives that any
    // process may need — shell redirects (2>/dev/null), curl output (-o /dev/null),
    // random number generation, and terminal I/O all depend on this.
    rules.push("(allow file-read* file-write* (subpath \"/dev\"))".to_string());

    // /tmp is not a compiled default. A caller that needs the shared
    // scratch dir opts in with `--allow /tmp`; seatbelt_spellings emits
    // both `/tmp` and `/private/tmp` so canonicalize cannot drop the
    // literal that `lstat("/tmp")` still uses.

    // The per-user TMPDIR (under /var/folders/…) is required by virtually
    // every runtime (Node.js, Python, Rust stdlib) for temp files, sqlite WAL
    // locks and IPC sockets, so it is always writable; the compatibility
    // profile adds its keychain, config and cache dirs.
    for path in implicit_write_paths(policy) {
        let Some(s) = path.to_str() else {
            return Err(SandboxError::InvalidConfig);
        };
        let s = escape_profile_string(s)?;
        rules.push(format!("(allow file-read* file-write* (subpath \"{s}\"))"));
    }
    // /private/var/select contains the `sh` symlink consulted when spawning
    // subprocesses via /bin/sh (e.g. child_process.execSync in Node.js).
    // Without this, any sandboxed process that forks a shell child fails
    // with EPERM trying to resolve /private/var/select/sh.
    rules.push("(allow file-read* (subpath \"/private/var/select\"))".to_string());
    rules.push("(allow file-read* (subpath \"/var/select\"))".to_string());

    // Allow terminal/pty control ioctls (TIOCGETA, TIOCSETA, etc.).
    // Without this any process that enters raw/cbreak mode (TUI apps, REPLs,
    // readline) fails with EPERM on setRawMode.  The file-read*/file-write*
    // rule for /dev covers the file path, but Seatbelt gates ioctl separately
    // via the `file-ioctl` operation class.
    rules.push("(allow file-ioctl (subpath \"/dev\"))".to_string());

    if compatibility_profile || policy.local_unix_sockets_allowed() {
        // Allow Unix-domain socket connections for tightly scoped brokered secret delivery
        // and compatibility-mode daemon IPC.
        rules.push("(allow network-outbound (local unix-socket))".to_string());
        rules.push("(allow network-inbound (local unix-socket))".to_string());
    }

    for path in policy.allow_read() {
        for abs in seatbelt_spellings(path) {
            let Some(s) = abs.to_str() else {
                return Err(SandboxError::InvalidConfig);
            };
            let s = escape_profile_string(s)?;
            rules.push(format!(
                "(allow file-read* file-map-executable (subpath \"{s}\"))"
            ));
            // Emit metadata-only (stat/lstat) access for every ancestor of this
            // read path.  Without this, runtimes that call realpathSync or
            // equivalent (Node.js, Python, Go) fail with EPERM when trying to
            // stat parent directories such as /Users that are not themselves in
            // the read list.  file-read-metadata does not grant access to file
            // contents or directory listings, only stat/lstat/getxattr on the
            // literal entry.
            let mut ancestor = abs.parent();
            while let Some(p) = ancestor {
                if p == std::path::Path::new("/") {
                    break; // literal "/" is already covered unconditionally above
                }
                let Some(ps) = p.to_str() else { break; };
                let ps = escape_profile_string(ps)?;
                rules.push(format!("(allow file-read-metadata (literal \"{ps}\"))"));
                ancestor = p.parent();
            }
        }
    }

    for path in policy.allow_write() {
        for abs in seatbelt_spellings(path) {
            let Some(s) = abs.to_str() else {
                return Err(SandboxError::InvalidConfig);
            };
            let s = escape_profile_string(s)?;
            rules.push(format!(
                "(allow file-write* file-map-executable (subpath \"{s}\"))"
            ));
            // Resolving a symlinked spelling such as `/tmp` stats the path
            // itself, so unlike a read grant this starts at `abs`.
            let mut entry = Some(abs.as_path());
            while let Some(p) = entry {
                if p == std::path::Path::new("/") {
                    break;
                }
                let Some(ps) = p.to_str() else { break; };
                let ps = escape_profile_string(ps)?;
                rules.push(format!("(allow file-read-metadata (literal \"{ps}\"))"));
                entry = p.parent();
            }
        }
    }

    if let Some(proxy_port) = policy.net_proxy_port() {
        // Proxy mode: restrict ALL outbound TCP to the loopback proxy port.
        // macOS Seatbelt `remote tcp` only accepts `localhost` or `*` as the
        // host component — IP literals are rejected at sandbox init time.
        rules.push(format!(
            "(allow network-outbound (remote tcp \"localhost:{proxy_port}\"))"
        ));
        push_net_allow_ports(&mut rules, policy)?;
    } else if !policy.net_allow().is_empty() {
        if policy.net_blocked() {
            push_net_allow_ports(&mut rules, policy)?;
        } else {
            rules.push("(allow network-outbound)".to_string());
            rules.push("(allow network-bind)".to_string());
            rules.push("(allow network-inbound)".to_string());
        }
        // Node-based CLIs (copilot, codex, cursor-agent) abort in V8 init
        // unless they can look up the rest of the Mach bootstrap and signal
        // child processes. A net_allow list means a networked CLI; these are
        // its runtime allowances.
        if !compatibility_profile {
            rules.push("(allow mach-lookup)".to_string());
            rules.push("(allow signal)".to_string());
            // V8 / Node abort in InitializeOncePerProcess without POSIX shm.
            rules.push("(allow ipc-posix-shm)".to_string());
            rules.push("(allow ipc-posix-sem)".to_string());
            // Codex and cursor-agent bind an in-process app-server on a
            // unix socket. File-write on ~/.codex or ~/.cursor is not enough
            // — Seatbelt gates connect/bind as network unix-socket.
            rules.push("(allow network-outbound (local unix-socket))".to_string());
            rules.push("(allow network-inbound (local unix-socket))".to_string());
        }
    } else if !policy.net_blocked() {
        rules.push("(allow network*)".to_string());
    }

    // Last, so no allowance above reaches it: a shadictl control socket can
    // widen a sandbox, this one's or another session's.
    rules.push(
        r##"(deny network-outbound (remote unix-socket (regex #"/shadi-ctl-[^/]*\.sock$")))"##
            .to_string(),
    );

    Ok(rules.join("\n"))
}

/// Directories the profile lets a program write beyond `policy.allow_write()`:
/// the per-user temp dirs always, and with the compatibility profile its
/// keychain, 1Password config, `~/.slim` and gh cache dirs. `build_profile`
/// emits its write rules from this list; besides these and the caller's
/// grants, only `/dev` is writable.
pub(crate) fn implicit_write_paths(policy: &SandboxPolicy) -> Vec<std::path::PathBuf> {
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    if policy.platform_profile() == PlatformSandboxProfile::Compatibility {
        for path in [
            "/private/var",
            "/Library/Keychains",
            "/private/var/db/Keychains",
            "/private/var/db/SystemKey",
        ] {
            paths.push(path.into());
        }
        if let Ok(home) = std::env::var("HOME") {
            for sub in ["Library/Keychains", "Library", ".config", ".slim", ".local", ".cache"] {
                paths.push(format!("{home}/{sub}").into());
            }
        }
    }
    paths.push("/var/folders".into());
    paths.push("/private/var/folders".into());
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        paths.push(tmpdir.trim_end_matches('/').into());
    }
    paths
}

/// Per-port rules for `net_allow` (see `SandboxPolicy::kernel_net_ports`).
/// Listed ports also allow bind and inbound so `--a2a-listen` can serve.
fn push_net_allow_ports(
    rules: &mut Vec<String>,
    policy: &SandboxPolicy,
) -> Result<(), SandboxError> {
    for allowed in policy
        .kernel_net_ports()
        .map_err(SandboxError::ApplyFailed)?
    {
        let port = allowed.port;
        if allowed.any_host {
            rules.push(format!(
                "(allow network-outbound (remote tcp \"*:{port}\"))"
            ));
        } else if allowed.loopback {
            rules.push(format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            ));
        }
        rules.push(format!("(allow network-bind (local tcp \"*:{port}\"))"));
        rules.push(format!("(allow network-inbound (local tcp \"*:{port}\"))"));
    }
    Ok(())
}

fn escape_profile_string(value: &str) -> Result<String, SandboxError> {
    if value.contains('\0') {
        return Err(SandboxError::InvalidConfig);
    }

    Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Resolve a path to absolute.  Seatbelt requires absolute paths for
/// `subpath` matchers; relative ones are silently ignored.
/// The result is also lexically normalized (`.` and `..` components removed)
/// because macOS Seatbelt does NOT normalize `subpath` arguments, so a
/// trailing `/./` or similar makes the rule silently ineffective.
fn resolve_path(path: &std::path::Path) -> std::path::PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    normalize_path(abs)
}

/// Lexically normalize a path by resolving `.` and `..` components without
/// hitting the filesystem (so it works for paths that don't exist yet).
fn normalize_path(path: std::path::PathBuf) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

fn swap_prefix(path: &std::path::Path, from: &str, to: &str) -> Option<std::path::PathBuf> {
    let raw = path.to_str()?;
    if raw == from {
        return Some(std::path::PathBuf::from(to));
    }
    raw.strip_prefix(from)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .map(|rest| std::path::PathBuf::from(format!("{to}{rest}")))
}

/// Let the sandboxed program read its own executable. macOS's Security
/// framework reads it when building a TLS policy: without this,
/// `SecPolicyCreateSSL` returns NULL for a program outside the granted paths
/// and HTTPS fails (security-framework panics on the NULL). Only that one
/// file is granted, and not when the policy denies it. The grant is best
/// effort: a path the profile can't express (not UTF-8) gets none, and the
/// program still launches.
fn with_program_readable(
    mut profile: String,
    program: Option<&std::path::Path>,
    policy: &SandboxPolicy,
) -> String {
    let Some(program) = program else {
        return profile;
    };
    // Match each deny as `build_profile` enforces it: through
    // `seatbelt_spellings`, which also makes a relative deny absolute.
    let spellings = seatbelt_spellings(program);
    let denied = policy
        .deny()
        .iter()
        .flat_map(|deny| seatbelt_spellings(deny))
        .any(|deny| spellings.iter().any(|p| p.starts_with(&deny)));
    if denied {
        return profile;
    }
    for spelling in spellings {
        let Some(s) = spelling.to_str().and_then(|s| escape_profile_string(s).ok()) else {
            continue;
        };
        profile.push_str(&format!("\n(allow file-read* (literal \"{s}\"))"));
        // The framework resolves the path, so it stats each parent too:
        // metadata only, as for --read. `build_profile` already covers `/`
        // and the directories in METADATA_READABLE_DIRS.
        let mut ancestor = spelling.parent();
        while let Some(dir) = ancestor {
            let Some(d) = dir.to_str() else { break };
            if d == "/" || METADATA_READABLE_DIRS.contains(&d) {
                break;
            }
            let Ok(d) = escape_profile_string(d) else { break };
            profile.push_str(&format!("\n(allow file-read-metadata (literal \"{d}\"))"));
            ancestor = dir.parent();
        }
    }
    profile
}

/// macOS's `_PATH_DEFPATH`: what `execvp` searches when `PATH` is unset.
const DEFAULT_EXEC_PATH: &str = "/usr/bin:/bin";

/// The executable `command` will run: a path as given (relative to its
/// working directory), or the first match on its `PATH`, with symlinks
/// resolved. `None` when it can't be found; the spawn then reports that.
fn resolve_program(command: &Command) -> Option<std::path::PathBuf> {
    resolve_program_inheriting(command, std::env::var_os("PATH"))
}

/// [`resolve_program`], with `inherited` as the parent's `PATH`, so tests
/// don't have to change the process's own.
///
/// A command with no `PATH` entry is taken to inherit the parent's. That is
/// wrong after `env_clear()`, which `get_envs()` doesn't show (exec then
/// searches the system default); no caller of `spawn_sandboxed` clears the
/// environment, and one that does should pass that in.
fn resolve_program_inheriting(
    command: &Command,
    inherited: Option<std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    // A relative path is joined to the command's working directory when it
    // sets one; otherwise it is left relative, and the OS resolves it against
    // the working directory the child inherits, as exec does.
    let in_command_dir = |path: std::path::PathBuf| match command.get_current_dir() {
        Some(cwd) if path.is_relative() => cwd.join(path),
        _ => path,
    };
    let program = std::path::Path::new(command.get_program());
    let candidate = if program.components().count() > 1 || program.is_absolute() {
        in_command_dir(program.to_path_buf())
    } else {
        // The command's PATH if it sets one; the system default when it
        // removes it (what execvp searches without a PATH); else the parent's.
        let path = match command.get_envs().find(|(key, _)| *key == "PATH") {
            Some((_, Some(value))) => value.to_os_string(),
            Some((_, None)) => std::ffi::OsString::from(DEFAULT_EXEC_PATH),
            None => inherited?,
        };
        // As exec looks it up: only files the process may execute.
        std::env::split_paths(&path)
            .map(|dir| in_command_dir(dir).join(program))
            .find(|p| is_executable_file(p))?
    };
    std::fs::canonicalize(candidate).ok()
}

/// A regular file the process may execute, as exec decides it: by the
/// effective user and the file's ACL, not just its mode bits (a `0601` file of
/// one's own isn't executable by its owner).
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string for the call's duration.
    unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), libc::X_OK, libc::AT_EACCESS) == 0 }
}

/// Lexical path plus the `/private` symlink alias, so `/tmp` and
/// `/private/tmp` (and the same pair for `/etc` and `/var`) both match.
fn seatbelt_spellings(path: &std::path::Path) -> Vec<std::path::PathBuf> {
    let lexical = resolve_path(path);
    let mut out = Vec::new();
    let mut push = |candidate: std::path::PathBuf| {
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    };
    push(lexical.clone());
    for (link, target) in MACOS_PRIVATE_ALIASES {
        if let Some(mapped) = swap_prefix(&lexical, link, target) {
            push(mapped);
        }
        if let Some(mapped) = swap_prefix(&lexical, target, link) {
            push(mapped);
        }
    }
    out
}

#[cfg(not(any(test, feature = "coverage")))]
fn apply_profile(profile: &CStr) -> Result<(), SandboxError> {
    let mut error_ptr: *mut libc::c_char = std::ptr::null_mut();
    let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error_ptr) };

    if rc != 0 {
        let message = unsafe {
            if error_ptr.is_null() {
                "sandbox_init failed".to_string()
            } else {
                let err = CStr::from_ptr(error_ptr).to_string_lossy().into_owned();
                sandbox_free_error(error_ptr);
                err
            }
        };
        return Err(SandboxError::ApplyFailed(message));
    }

    Ok(())
}

#[cfg(any(test, feature = "coverage"))]
fn apply_profile(_profile: &CStr) -> Result<(), SandboxError> {
    Ok(())
}

#[cfg(not(any(test, feature = "coverage")))]
#[link(name = "sandbox")]
extern "C" {
    fn sandbox_init(profile: *const libc::c_char, flags: u64, errorbuf: *mut *mut libc::c_char) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SandboxPolicy;
    use std::path::PathBuf;
    use std::sync::Mutex;

    static HOME_LOCK: Mutex<()> = Mutex::new(());

    fn tmp_root() -> String {
        std::env::var("SHADI_TMP_DIR").unwrap_or_else(|_| "./.tmp".to_string())
    }

    #[test]
    fn build_profile_includes_paths_and_network_rule() {
        let tmp_dir = tmp_root();
        let policy = SandboxPolicy::new()
            .allow_read_path(&tmp_dir)
            .allow_write_path(&tmp_dir)
            .block_network(false);

        let profile = build_profile(&policy).unwrap();
        let abs_tmp = resolve_path(std::path::Path::new(&tmp_dir));
        let abs_str = abs_tmp.to_str().unwrap();
        assert!(profile.contains(&format!(
            "(allow file-read* file-map-executable (subpath \"{}\"))",
            abs_str
        )));
        assert!(profile.contains(&format!(
            "(allow file-write* file-map-executable (subpath \"{}\"))",
            abs_str
        )));
        assert!(profile.contains("(allow network*)"));
    }

    #[test]
    fn build_profile_blocks_network_when_enabled() {
        let policy = SandboxPolicy::new().block_network(true);
        let profile = build_profile(&policy).unwrap();
        assert!(!profile.contains("(allow network*)"));
    }

    fn has_line(profile: &str, rule: &str) -> bool {
        profile.lines().any(|line| line.trim() == rule)
    }

    #[test]
    fn build_profile_opens_only_the_listed_ports_when_network_is_blocked() {
        let policy = SandboxPolicy::new()
            .use_minimal_platform_profile()
            .block_network(true)
            .allow_network_destination("1.1.1.1:80")
            .allow_network_destination("127.0.0.1:47357");

        let profile = build_profile(&policy).unwrap();

        assert!(has_line(
            &profile,
            r#"(allow network-outbound (remote tcp "*:80"))"#
        ));
        assert!(has_line(
            &profile,
            r#"(allow network-outbound (remote tcp "localhost:47357"))"#
        ));
        for port in [80, 47357] {
            assert!(has_line(
                &profile,
                &format!(r#"(allow network-bind (local tcp "*:{port}"))"#)
            ));
            assert!(has_line(
                &profile,
                &format!(r#"(allow network-inbound (local tcp "*:{port}"))"#)
            ));
        }
        for blanket in [
            "(allow network-outbound)",
            "(allow network-bind)",
            "(allow network-inbound)",
            "(allow network*)",
        ] {
            assert!(
                !has_line(&profile, blanket),
                "{blanket} would open every port"
            );
        }
        assert!(
            has_line(&profile, "(allow mach-lookup)"),
            "net_allow should lift mach-lookup so Node CLIs can start"
        );
        assert!(has_line(&profile, "(allow signal)"));
        assert!(has_line(&profile, "(allow ipc-posix-shm)"));
        assert!(
            has_line(&profile, "(allow network-outbound (local unix-socket))"),
            "net_allow should allow local unix sockets for CLI app-servers"
        );
    }

    #[test]
    fn build_profile_rejects_a_port_less_entry_when_network_is_blocked() {
        let policy = SandboxPolicy::new()
            .block_network(true)
            .allow_network_destination("1.1.1.1");

        let err = build_profile(&policy).unwrap_err().to_string();
        assert!(err.contains("--net-allow 1.1.1.1 has no port"), "{err}");
    }

    #[test]
    fn build_profile_proxy_mode_keeps_loopback_entries_direct() {
        let policy = SandboxPolicy::new()
            .block_network(true)
            .allow_network_destination("127.0.0.1:47357")
            .allow_network_destination("api.github.com:443")
            .allow_network_destination("github.com")
            .with_net_proxy_port(1080);

        let profile = build_profile(&policy).unwrap();

        assert!(has_line(
            &profile,
            r#"(allow network-outbound (remote tcp "localhost:1080"))"#
        ));
        assert!(has_line(
            &profile,
            r#"(allow network-outbound (remote tcp "localhost:47357"))"#
        ));
        assert!(
            !profile.contains(r#"(remote tcp "*:443")"#),
            "a remote entry must go through the proxy, not connect directly"
        );
    }

    #[test]
    fn build_profile_prefers_net_allow_over_blanket_network_access() {
        let policy = SandboxPolicy::new()
            .block_network(false)
            .allow_network_destination("1.1.1.1:80");

        let profile = build_profile(&policy).unwrap();

        assert!(profile.contains("(allow network-outbound)"));
        assert!(!profile.contains("(allow network*)"));
    }

    #[test]
    fn build_profile_includes_default_read_paths() {
        let policy = SandboxPolicy::new();
        let profile = build_profile(&policy).unwrap();
        assert!(profile.contains("/System"));
        assert!(profile.contains("/usr/lib"));
        assert!(profile.contains("/usr/bin"));
        assert!(profile.contains("/bin"));
        assert!(profile.contains("(allow file-read-metadata (literal \"/Users\"))"));
        assert!(
            profile.contains("(allow file-read* file-map-executable (subpath \"/etc\"))"),
            "compiled /etc default"
        );
        assert!(
            profile.contains("(allow file-read* file-map-executable (subpath \"/private/etc\"))"),
            "/etc must also emit the /private alias"
        );
        assert!(
            !profile.contains("(allow file-read* file-write* (subpath \"/tmp\"))"),
            "/tmp is opt-in, not a compiled write default"
        );
    }

    #[test]
    fn allow_tmp_emits_symlink_and_target() {
        let policy = SandboxPolicy::new()
            .allow_read_path("/tmp")
            .allow_write_path("/tmp");
        let profile = build_profile(&policy).unwrap();
        assert!(profile.contains("(allow file-read* file-map-executable (subpath \"/tmp\"))"));
        assert!(profile.contains("(allow file-read* file-map-executable (subpath \"/private/tmp\"))"));
        assert!(profile.contains("(allow file-write* file-map-executable (subpath \"/tmp\"))"));
        assert!(profile.contains("(allow file-write* file-map-executable (subpath \"/private/tmp\"))"));
    }

    #[test]
    fn write_tmp_resolves_the_symlink_without_reading_it() {
        let policy = SandboxPolicy::new().allow_write_path("/tmp");
        let profile = build_profile(&policy).unwrap();
        for spelling in ["/tmp", "/private/tmp"] {
            assert!(
                profile.contains(&format!("(allow file-read-metadata (literal \"{spelling}\"))")),
                "{profile}"
            );
            assert!(
                !profile.contains(&format!("(allow file-read* file-map-executable (subpath \"{spelling}\"))")),
                "{profile}"
            );
        }
    }

    #[test]
    fn deny_etc_is_emitted_before_the_compiled_allow() {
        let policy = SandboxPolicy::new().deny_path("/etc");
        let profile = build_profile(&policy).unwrap();
        let deny_etc = profile
            .find("(deny file-read* file-write* file-map-executable (subpath \"/etc\"))")
            .expect("deny /etc");
        let deny_private = profile
            .find("(deny file-read* file-write* file-map-executable (subpath \"/private/etc\"))")
            .expect("deny /private/etc");
        let allow_etc = profile
            .find("(allow file-read* file-map-executable (subpath \"/etc\"))")
            .expect("allow /etc still listed after deny");
        assert!(deny_etc < allow_etc);
        assert!(deny_private < allow_etc);
    }

    #[test]
    fn build_profile_includes_home_keychain_paths() {
        let _guard = HOME_LOCK.lock().expect("home lock");
        let original = std::env::var("HOME").ok();
        let tmp_dir = tmp_root();
        std::env::set_var("HOME", &tmp_dir);
        let policy = SandboxPolicy::new();
        let profile = build_profile(&policy).unwrap();
        assert!(profile.contains(&format!("{}/Library/Keychains", tmp_dir)));
        assert!(profile.contains(&format!("{}/Library", tmp_dir)));

        if let Some(value) = original {
            std::env::set_var("HOME", value);
        } else {
            std::env::remove_var("HOME");
        }
    }

    #[test]
    fn build_profile_skips_home_paths_when_unset() {
        let _guard = HOME_LOCK.lock().expect("home lock");
        let original = std::env::var("HOME").ok();
        let tmp_dir = tmp_root();
        let home_dir = format!("{}/shadi-home", tmp_dir);
        std::env::set_var("HOME", &home_dir);
        let policy = SandboxPolicy::new();
        let with_home = build_profile(&policy).unwrap();
        assert!(with_home.contains(&format!("{}/Library/Keychains", home_dir)));

        std::env::remove_var("HOME");
        let without_home = build_profile(&policy).unwrap();
        assert!(!without_home.contains(&format!("{}/Library/Keychains", home_dir)));

        if let Some(value) = original {
            std::env::set_var("HOME", value);
        }
    }

    #[test]
    fn build_profile_includes_keychain_system_paths() {
        let policy = SandboxPolicy::new();
        let profile = build_profile(&policy).unwrap();
        assert!(profile.contains("/Library/Keychains"));
        assert!(profile.contains("/private/var/db/Keychains"));
    }

    #[test]
    fn minimal_profile_skips_compatibility_allowances() {
        let _guard = HOME_LOCK.lock().expect("home lock");
        let original = std::env::var("HOME").ok();
        let tmp_dir = tmp_root();
        let home_dir = format!("{}/shadi-minimal-home", tmp_dir);
        std::env::set_var("HOME", &home_dir);

        let policy = SandboxPolicy::new().use_minimal_platform_profile();
        let profile = build_profile(&policy).unwrap();

        assert!(!profile.contains(&format!("{}/Library", home_dir)));
        assert!(!profile.contains(&format!("{}/.config", home_dir)));
        assert!(!profile.contains(&format!("{}/.cache", home_dir)));
        assert!(!profile.contains("/private/var/db/Keychains"));
        assert!(!profile.contains("(allow network-outbound (local unix-socket))"));

        if let Some(value) = original {
            std::env::set_var("HOME", value);
        } else {
            std::env::remove_var("HOME");
        }
    }

    #[test]
    fn minimal_profile_can_opt_into_local_unix_sockets() {
        let policy = SandboxPolicy::new()
            .use_minimal_platform_profile()
            .allow_local_unix_sockets();
        let profile = build_profile(&policy).unwrap();
        assert!(profile.contains("(allow network-outbound (local unix-socket))"));
        assert!(profile.contains("(allow network-inbound (local unix-socket))"));
    }

    #[test]
    fn no_profile_reaches_a_shadictl_control_socket() {
        for policy in [
            SandboxPolicy::new(),
            SandboxPolicy::new()
                .use_minimal_platform_profile()
                .allow_local_unix_sockets(),
            SandboxPolicy::new().allow_network_destination("example.com:443"),
        ] {
            let profile = build_profile(&policy).unwrap();
            let deny = profile
                .rfind(r#"(deny network-outbound (remote unix-socket (regex #"/shadi-ctl-"#)
                .expect("the control-socket deny");
            assert!(
                !profile[deny..].contains("(allow network"),
                "an allowance after the deny would override it"
            );
        }
    }

    #[test]
    fn build_profile_rejects_non_utf8_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        let path = PathBuf::from(bad);

        let policy = SandboxPolicy::new().allow_read_path(path);
        let err = build_profile(&policy).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidConfig));
    }

    #[test]
    fn build_profile_rejects_non_utf8_write_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        let path = PathBuf::from(bad);

        let policy = SandboxPolicy::new().allow_write_path(path);
        let err = build_profile(&policy).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidConfig));
    }

    #[test]
    fn apply_profile_noop_in_tests() {
        let profile = c"(version 1)";
        apply_profile(profile).expect("apply");
    }

    #[test]
    fn build_profile_escapes_tmpdir_literals() {
        let _guard = HOME_LOCK.lock().expect("home lock");
        // HOME_LOCK does not serialise the tests that merely call
        // tempfile::tempdir(), and those read TMPDIR too — so it has to name a
        // directory that exists, or one of them fails while this test holds it.
        let quoted = std::env::temp_dir().join("shadi-\"quoted\"");
        std::fs::create_dir_all(&quoted).expect("create quoted tmpdir");

        let original = std::env::var("TMPDIR").ok();
        std::env::set_var("TMPDIR", &quoted);

        let profile = build_profile(&SandboxPolicy::new()).unwrap();
        assert!(profile.contains("shadi-\\\"quoted\\\""));

        if let Some(value) = original {
            std::env::set_var("TMPDIR", value);
        } else {
            std::env::remove_var("TMPDIR");
        }
    }

    #[test]
    fn the_program_can_read_its_own_executable() {
        let policy = SandboxPolicy::default();
        let program = std::path::Path::new("/Users/someone/bin/agentbridge");
        let profile = with_program_readable(String::new(), Some(program), &policy);
        assert!(
            profile.contains("(allow file-read* (literal \"/Users/someone/bin/agentbridge\"))"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow file-read-metadata (literal \"/Users/someone/bin\"))"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow file-read-metadata (literal \"/Users/someone\"))"),
            "{profile}"
        );
        // build_profile already lets every program stat /Users.
        assert!(!profile.contains("(literal \"/Users\")"), "{profile}");
        assert!(!profile.contains("subpath"), "only the file: {profile}");
    }

    #[test]
    fn a_program_under_a_private_alias_is_readable_by_both_spellings() {
        let policy = SandboxPolicy::default();
        let program = std::path::Path::new("/tmp/build/agentbridge");
        let profile = with_program_readable(String::new(), Some(program), &policy);
        for literal in [
            "(allow file-read* (literal \"/tmp/build/agentbridge\"))",
            "(allow file-read* (literal \"/private/tmp/build/agentbridge\"))",
            "(allow file-read-metadata (literal \"/tmp/build\"))",
            "(allow file-read-metadata (literal \"/private/tmp/build\"))",
            "(allow file-read-metadata (literal \"/private/tmp\"))",
        ] {
            assert!(profile.contains(literal), "missing {literal}: {profile}");
        }
        assert!(!profile.contains("(literal \"/private\")"), "{profile}");
    }

    #[test]
    fn an_unresolved_program_adds_no_rules() {
        let profile = with_program_readable("(version 1)".to_string(), None, &SandboxPolicy::default());
        assert_eq!(profile, "(version 1)");
    }

    #[test]
    fn a_non_utf8_program_launches_without_the_grant() {
        use std::os::unix::ffi::OsStrExt;
        let program = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/Users/someone/bin/\xff"));
        let profile = with_program_readable(String::new(), Some(program), &SandboxPolicy::default());
        assert!(profile.is_empty(), "{profile}");
    }

    #[test]
    fn a_denied_program_stays_unreadable() {
        let policy = SandboxPolicy::default().deny_path("/Users/someone/bin");
        let program = std::path::Path::new("/Users/someone/bin/agentbridge");
        let profile = with_program_readable(String::new(), Some(program), &policy);
        assert!(profile.is_empty(), "{profile}");
    }

    #[test]
    fn a_program_denied_by_its_private_alias_stays_unreadable() {
        let policy = SandboxPolicy::default().deny_path("/private/tmp/build");
        let program = std::path::Path::new("/tmp/build/agentbridge");
        let profile = with_program_readable(String::new(), Some(program), &policy);
        assert!(profile.is_empty(), "{profile}");
    }

    #[test]
    fn a_program_under_a_relative_deny_stays_unreadable() {
        // build_profile resolves a relative deny against the working
        // directory; the grant must see the same path.
        let policy = SandboxPolicy::default().deny_path("bin");
        let program = std::env::current_dir().unwrap().join("bin/agentbridge");
        let profile = with_program_readable(String::new(), Some(&program), &policy);
        assert!(profile.is_empty(), "{profile}");
    }

    /// A temporary directory holding an executable `my-tool`, removed on drop.
    fn tool_dir() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let exe = write_tool(dir.path(), 0o755);
        (dir, std::fs::canonicalize(exe).unwrap())
    }

    fn write_tool(dir: &std::path::Path, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let exe = dir.join("my-tool");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(mode)).unwrap();
        exe
    }

    #[test]
    fn the_program_is_found_on_the_commands_path() {
        let (dir, exe) = tool_dir();
        let mut cmd = Command::new("my-tool");
        cmd.env("PATH", dir.path());
        assert_eq!(resolve_program(&cmd), Some(exe));
    }

    #[test]
    fn a_non_executable_match_earlier_on_path_is_skipped() {
        let (dir, exe) = tool_dir();
        let earlier = tempfile::tempdir().unwrap();
        std::fs::write(earlier.path().join("my-tool"), "not executable").unwrap();
        let mut cmd = Command::new("my-tool");
        cmd.env("PATH", std::env::join_paths([earlier.path(), dir.path()]).unwrap());
        assert_eq!(resolve_program(&cmd), Some(exe));
    }

    #[test]
    fn an_owner_only_match_without_the_owners_execute_bit_is_skipped() {
        // Others may execute a 0601 file, but not its owner, so exec skips it.
        let (dir, exe) = tool_dir();
        let owner_only = tempfile::tempdir().unwrap();
        write_tool(owner_only.path(), 0o601);
        let mut cmd = Command::new("my-tool");
        cmd.env("PATH", std::env::join_paths([owner_only.path(), dir.path()]).unwrap());
        assert_eq!(resolve_program(&cmd), Some(exe));
    }

    #[test]
    fn a_relative_program_is_taken_from_the_commands_working_directory() {
        let (dir, exe) = tool_dir();
        let mut cmd = Command::new("./my-tool");
        cmd.current_dir(dir.path());
        assert_eq!(resolve_program(&cmd), Some(exe));
    }

    #[test]
    fn a_relative_path_entry_is_taken_from_the_commands_working_directory() {
        let (dir, exe) = tool_dir();
        let mut cmd = Command::new("my-tool");
        cmd.current_dir(dir.path().parent().unwrap())
            .env("PATH", dir.path().file_name().unwrap());
        assert_eq!(resolve_program(&cmd), Some(exe));
    }

    #[test]
    fn an_absolute_program_does_not_need_a_working_directory() {
        let (_dir, exe) = tool_dir();
        assert_eq!(resolve_program(&Command::new(&exe)), Some(exe));
    }

    #[test]
    fn a_missing_program_resolves_to_nothing() {
        assert_eq!(resolve_program(&Command::new("no-such-tool-xyz")), None);
    }

    #[test]
    fn a_removed_path_searches_the_system_default() {
        // The parent's PATH is passed in rather than set: other tests spawn
        // programs from it in parallel.
        let (dir, exe) = tool_dir();
        let inherited = Some(std::env::join_paths([dir.path()]).unwrap());
        let mut cmd = Command::new("my-tool");
        assert_eq!(resolve_program_inheriting(&cmd, inherited.clone()), Some(exe));
        cmd.env_remove("PATH");
        assert_eq!(
            resolve_program_inheriting(&cmd, inherited.clone()),
            None,
            "my-tool is only on the inherited PATH"
        );
        let mut sh = Command::new("sh");
        sh.env_remove("PATH");
        assert_eq!(
            resolve_program_inheriting(&sh, inherited),
            Some(std::fs::canonicalize("/bin/sh").unwrap())
        );
    }

    // ── mach-lookup gating tests ───────────────────────────────────────────

    #[test]
    fn compatibility_profile_allows_blanket_mach_lookup() {
        let policy = SandboxPolicy::new(); // default is Compatibility
        let profile = build_profile(&policy).unwrap();
        // Compatibility mode should have the blanket allow.
        assert!(
            profile.contains("(allow mach-lookup)"),
            "compatibility profile should allow all mach-lookup"
        );
    }

    #[test]
    fn minimal_profile_restricts_mach_lookup_to_allowlist() {
        let policy = SandboxPolicy::new().use_minimal_platform_profile();
        let profile = build_profile(&policy).unwrap();

        // Should NOT have the blanket allow.
        //
        // We need to check for the exact bare form. The profile may contain
        // mach-lookup with (global-name ...) qualifiers, which is fine.
        let has_blanket = profile
            .lines()
            .any(|line| line.trim() == "(allow mach-lookup)");
        assert!(
            !has_blanket,
            "minimal profile should not have blanket mach-lookup"
        );

        // Should contain targeted allows for essential services.
        assert!(
            profile.contains("com.apple.dnssd.service"),
            "minimal profile should allow DNS service"
        );
        assert!(
            profile.contains("com.apple.SecurityServer"),
            "minimal profile should allow SecurityServer"
        );
        assert!(
            profile.contains("com.apple.trustd"),
            "minimal profile should allow trustd"
        );
        assert!(
            profile.contains("com.apple.cfprefsd.daemon"),
            "minimal profile should allow cfprefsd"
        );
    }

    #[test]
    fn essential_mach_services_is_non_empty() {
        assert!(
            !ESSENTIAL_MACH_SERVICES.is_empty(),
            "ESSENTIAL_MACH_SERVICES should have entries"
        );
    }

    #[test]
    fn minimal_profile_mach_rules_use_global_name_syntax() {
        let policy = SandboxPolicy::new().use_minimal_platform_profile();
        let profile = build_profile(&policy).unwrap();
        // Each service should be wrapped in (allow mach-lookup (global-name "..."))
        for svc in ESSENTIAL_MACH_SERVICES {
            let expected = format!("(allow mach-lookup (global-name \"{}\"))", svc);
            assert!(
                profile.contains(&expected),
                "missing mach-lookup rule for {}",
                svc
            );
        }
    }

    // ── process group cleanup tests ────────────────────────────────────────

    #[test]
    fn kill_uses_killpg_for_process_group() {
        // Verify that kill() works on a spawned child that may be in its
        // own process group. In test mode setsid isn't called, so killpg
        // may fail and fall back to single-process kill — either way the
        // child must be stopped.
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let mut wrapped = crate::SandboxedChild::from_std(child);
        wrapped.kill().expect("kill");
        let status = wrapped.wait().expect("wait");
        assert!(!status.success(), "killed process should not exit 0");
    }
}
