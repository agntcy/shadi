// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::io::BufRead;

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::{Mutex, OnceLock};

use base64::Engine;
use clap::{ArgAction, Parser, Subcommand};
#[cfg(not(test))]
use reqwest::blocking::Client;
#[cfg(not(test))]
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shadi_sandbox::{spawn_sandboxed, NetAllowlist, NetProxy, SandboxPolicy};
use agent_secrets::SecretStore;
use shadi_memory::{MemoryEntry, SqlCipherStore};
#[cfg(test)]
use sequoia_openpgp as openpgp;
use tracing::{field, info_span};

mod memory_command;
mod credential_command;
mod credential_issue;
mod identity_command;
mod cli_types;
mod dir_command;
mod introspection_command;
mod policy_helpers;
mod policy_watch;
mod resource_info;
mod sandbox_snapshot;
mod secrets_command;
mod slim_shell;
mod slim_a2a;
mod slim_controller;
mod snapshot_command;
mod trace_command;
mod trusted_secret_delivery;
mod shell_command;

use cli_types::*;
use credential_command::*;
use dir_command::*;
use introspection_command::*;
use identity_command::*;
use memory_command::*;
use policy_helpers::*;
use policy_watch::*;
use sandbox_snapshot::*;
use trace_command::*;
use trusted_secret_delivery::*;
use shell_command::*;

#[cfg(test)]
static TEST_SECRET_STORE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

#[cfg(test)]
static TEST_SECRET_STORE_PUT_FAILURES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

#[cfg(test)]
static TEST_SECRET_STORE_DELETE_FAILURES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

/// Keys whose `get` fails with the given store error, to reach the paths a
/// wrong keyring password or a missing keyring take.
#[cfg(test)]
type TestGetFailures = HashMap<String, fn() -> agent_secrets::SecretError>;

#[cfg(test)]
static TEST_SECRET_STORE_GET_FAILURES: OnceLock<Mutex<TestGetFailures>> = OnceLock::new();

#[cfg(test)]
static TEST_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[cfg(test)]
fn test_secret_store_map() -> &'static Mutex<HashMap<String, Vec<u8>>> {
    TEST_SECRET_STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
fn test_secret_store_put_failures() -> &'static Mutex<HashSet<String>> {
    TEST_SECRET_STORE_PUT_FAILURES.get_or_init(|| Mutex::new(HashSet::new()))
}

#[cfg(test)]
fn test_env_lock() -> &'static Mutex<()> {
    TEST_ENV_LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(test)]
fn lock_test_env() -> std::sync::MutexGuard<'static, ()> {
    test_env_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
struct TestSecretStore;

#[cfg(test)]
impl SecretStore for TestSecretStore {
    fn put(&self, key: &str, secret: &[u8]) -> agent_secrets::SecretResult<()> {
        if test_secret_store_put_failures()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?
            .contains(key)
        {
            return Err(agent_secrets::SecretError::StorageFailure);
        }

        let mut guard = test_secret_store_map()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?;
        guard.insert(key.to_string(), secret.to_vec());
        Ok(())
    }

    fn get(&self, key: &str) -> agent_secrets::SecretResult<agent_secrets::memory::SecretBytes> {
        if let Some(make_err) = test_secret_store_get_failures()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?
            .get(key)
        {
            return Err(make_err());
        }

        let guard = test_secret_store_map()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?;
        let value = guard
            .get(key)
            .ok_or(agent_secrets::SecretError::InvalidInput)?
            .clone();
        Ok(agent_secrets::memory::SecretBytes::new(value))
    }

    fn delete(&self, key: &str) -> agent_secrets::SecretResult<()> {
        if test_secret_store_delete_failures()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?
            .contains(key)
        {
            return Err(agent_secrets::SecretError::StorageFailure);
        }

        let mut guard = test_secret_store_map()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?;
        guard.remove(key);
        Ok(())
    }

    fn list_keys(&self) -> agent_secrets::SecretResult<Vec<String>> {
        let guard = test_secret_store_map()
            .lock()
            .map_err(|_| agent_secrets::SecretError::StorageFailure)?;
        Ok(guard.keys().cloned().collect())
    }
}

#[cfg(test)]
fn default_secret_store() -> Box<dyn SecretStore> {
    Box::new(TestSecretStore)
}

#[cfg(not(test))]
fn default_secret_store() -> Box<dyn SecretStore> {
    agent_secrets::default_store()
}

#[cfg(test)]
fn creating_secret_store() -> Box<dyn SecretStore> {
    Box::new(TestSecretStore)
}

#[cfg(not(test))]
fn creating_secret_store() -> Box<dyn SecretStore> {
    agent_secrets::creating_store()
}

#[cfg(test)]
fn test_store_put(key: &str, value: &[u8]) {
    let mut guard = test_secret_store_map().lock().expect("test store lock");
    guard.insert(key.to_string(), value.to_vec());
}

#[cfg(test)]
fn test_store_get(key: &str) -> Option<Vec<u8>> {
    let guard = test_secret_store_map().lock().expect("test store lock");
    guard.get(key).cloned()
}

#[cfg(test)]
fn test_secret_store_delete_failures() -> &'static Mutex<HashSet<String>> {
    TEST_SECRET_STORE_DELETE_FAILURES.get_or_init(|| Mutex::new(HashSet::new()))
}

#[cfg(test)]
fn test_secret_store_get_failures() -> &'static Mutex<TestGetFailures> {
    TEST_SECRET_STORE_GET_FAILURES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Make `get(key)` fail with the error `make_err` builds. Not cleared by
/// `test_store_clear_failures`, so a test needs a key of its own.
#[cfg(test)]
fn test_store_fail_get(key: &str, make_err: fn() -> agent_secrets::SecretError) {
    test_secret_store_get_failures()
        .lock()
        .expect("test store get failures lock")
        .insert(key.to_string(), make_err);
}

#[cfg(test)]
fn test_store_fail_delete(key: &str) {
    let mut guard = test_secret_store_delete_failures()
        .lock()
        .expect("test store delete failures lock");
    guard.insert(key.to_string());
}

#[cfg(test)]
fn test_store_fail_put(key: &str) {
    let mut guard = test_secret_store_put_failures()
        .lock()
        .expect("test store put failures lock");
    guard.insert(key.to_string());
}

#[cfg(test)]
fn test_store_clear_failures() {
    test_secret_store_delete_failures()
        .lock()
        .expect("test store delete failures lock")
        .clear();
    let mut guard = test_secret_store_put_failures()
        .lock()
        .expect("test store put failures lock");
    guard.clear();
}

#[cfg(test)]
pub(crate) fn scrub_test_secret_backend_env(command: &mut Command) {
    for key in [
        "SHADI_SECRET_BACKEND",
        "SHADI_OP_VAULT",
        "SHADI_OP_ACCOUNT",
        "SHADI_OP_BINARY",
        "OP_SERVICE_ACCOUNT_TOKEN",
    ] {
        command.env_remove(key);
    }
}

/// Wait out the ETXTBSY window after writing an executable.
///
/// Writing a file and then exec'ing it is racy in a threaded test binary: a
/// child forked by another test inherits the writable fd for the instant
/// before its own exec, and exec'ing the file inside that window is refused.
/// The code under test execs whatever path an env var names, so the
/// invocation cannot be routed through a shell — probe until the kernel
/// allows the exec instead.
#[cfg(all(test, unix))]
pub(crate) fn wait_until_executable(path: &std::path::Path) {
    for _ in 0..200 {
        let Err(err) = std::process::Command::new(path)
            .arg("--shadi-exec-probe")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        else {
            return;
        };
        // ETXTBSY, 26 on both Linux and macOS. Anything else is not the race
        // this waits out, so give up rather than spin.
        if err.raw_os_error() != Some(26) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn main() -> ExitCode {
    shadi_telemetry::init("shadi-core");
    let cli = Cli::parse();
    let code = run_cli(cli);
    // Export is batched, so queued spans need flushing before we exit.
    shadi_telemetry::shutdown();
    code
}

fn run_named_command(command: Commands) -> ExitCode {
    match command {
        Commands::Config(command) => run_config_command(command),
        Commands::Policy(command) => run_policy_command(command),
        Commands::Memory(command) => run_memory_command(command),
        Commands::Credential(command) => run_credential_command(command),
        Commands::Trace(command) => run_trace_command(command),
        Commands::DidFromGpg(command) => run_did_from_gpg_command(command),
        Commands::DidFromGitHub(command) => run_did_from_github_command(command),
        Commands::DidFromSsh(command) => run_did_from_ssh_command(command),
        Commands::StoreGet(command) => run_get_secret_command(command),
        Commands::StoreDelete(command) => run_delete_secret_command(command),
        Commands::DeriveAgentDid(command) => run_derive_agent_did_command(command),
        Commands::DeriveAgentIdentity(command) => run_derive_agent_identity_command(command),
        Commands::VerifyAgentIdentity(command) => run_verify_agent_identity_command(command),
        Commands::PutKey(command) => run_put_key_command(command),
        Commands::Slim(command) => run_slim_command(command),
        Commands::Shell(args) => run_shell_command(args, &[]),
        Commands::Dir(command) => run_dir_command(command),
    }
}

fn run_slim_command(command: SlimCli) -> ExitCode {
    // a2a-grpc / tonic-tls enable rustls `ring` beside SLIM's aws-lc-rs.
    // rustls then skips auto-install; mTLS connect hangs or fails before
    // a2a-echo-peer can write --ready-file (Windows CI).
    slim_config::tls::provider::initialize_crypto_provider();
    match command.command {
        SlimCommand::StartNode => match slim_shell::run_foreground_node() {
            Ok(()) => ExitCode::from(0),
            Err(err) => {
                eprintln!("{}", err);
                ExitCode::from(1)
            }
        },
        SlimCommand::A2AEchoPeer(args) => match slim_a2a::run_a2a_echo_peer(args) {
            Ok(()) => ExitCode::from(0),
            Err(err) => {
                eprintln!("{}", err);
                ExitCode::from(1)
            }
        },
        SlimCommand::A2ASend(args) => match slim_a2a::run_a2a_send(args) {
            Ok(()) => ExitCode::from(0),
            Err(err) => {
                eprintln!("{}", err);
                ExitCode::from(1)
            }
        },
        SlimCommand::A2ACollaborate(args) => match slim_a2a::run_a2a_collaborate(args) {
            Ok(()) => ExitCode::from(0),
            Err(err) => {
                eprintln!("{}", err);
                ExitCode::from(1)
            }
        },
        SlimCommand::Controller { command } => run_controller_command(command),
        SlimCommand::CreateGroup(args) => shell_command::run_slim_create_group_command(args),
    }
}

fn run_controller_command(command: ControllerCommand) -> ExitCode {
    let result = match command {
        ControllerCommand::Connect(args) => slim_controller::run_controller_connect(args),
        ControllerCommand::ListRoutes(args) => slim_controller::run_controller_list_routes(args),
        ControllerCommand::ListConnections(args) => {
            slim_controller::run_controller_list_connections(args)
        }
    };
    exit_code_for(result)
}

fn exit_code_for(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            eprintln!("{}", err);
            ExitCode::from(1)
        }
    }
}

fn run_cli(mut cli: Cli) -> ExitCode {
    if let Some(command) = cli.subcommand.take() {
        return run_named_command(command);
    }

    if !cli.run_command.is_empty() {
        let mut argv = Vec::with_capacity(cli.run_command.len() + 1);
        argv.push("shadi".to_string());
        argv.extend(cli.run_command.clone());
        if let Ok(parsed) = Cli::try_parse_from(argv) {
            if let Some(command) = parsed.subcommand {
                return run_named_command(command);
            }
        }
    }

    if cli.list_keychain {
        return match list_keychain(cli.list_prefix.as_deref()) {
            Ok(()) => ExitCode::from(0),
            Err(err) => {
                eprintln!("failed to list secrets: {}", err);
                ExitCode::from(2)
            }
        };
    }

    if cli.print_policy && cli.run_command.is_empty() {
        let file_policy = match cli.policy_file.as_ref() {
            Some(path) => match load_policy_file(path) {
                Ok(policy) => policy,
                Err(err) => {
                    eprintln!("failed to read policy {}: {}", path.display(), err);
                    return ExitCode::from(2);
                }
            },
            None => PolicyFile::default(),
        };

        let resolved = match resolve_policy(&cli, &file_policy) {
            Ok(resolved) => resolved,
            Err(err) => {
                eprintln!("{}", err);
                return ExitCode::from(2);
            }
        };

        return match format_policy(&resolved.policy, &resolved.blocked, &resolved.allow) {
            Ok(output) => {
                println!("{}", output);
                ExitCode::from(0)
            }
            Err(err) => {
                eprintln!("failed to print policy: {}", err);
                ExitCode::from(2)
            }
        };
    }

    if cli.run_command.is_empty() {
        eprintln!("missing command to run");
        return ExitCode::from(2);
    }
    let file_policy = match cli.policy_file.as_ref() {
        Some(path) => match load_policy_file(path) {
            Ok(policy) => policy,
            Err(err) => {
                eprintln!("failed to read policy {}: {}", path.display(), err);
                return ExitCode::from(2);
            }
        },
        None => PolicyFile::default(),
    };

    let resolved = match resolve_policy(&cli, &file_policy) {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("{}", err);
            return ExitCode::from(2);
        }
    };

    for warning in writable_read_warnings(&resolved.policy, &cli.read) {
        eprintln!("{warning}");
    }

    let cmd_name = cli.run_command.first().map(|cmd| cmd.as_str()).unwrap_or("");
    if is_command_blocked(cmd_name, &resolved.blocked, &resolved.allow) {
        eprintln!("blocked command: {}", cmd_name);
        return ExitCode::from(2);
    }

    if cli.print_policy {
        return match format_policy(&resolved.policy, &resolved.blocked, &resolved.allow) {
            Ok(output) => {
                println!("{}", output);
                ExitCode::from(0)
            }
            Err(err) => {
                eprintln!("failed to print policy: {}", err);
                ExitCode::from(2)
            }
        };
    }

    let cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("failed to determine current working directory: {}", err);
            return ExitCode::from(1);
        }
    };

    run_sandboxed_command(&cli, &resolved, &file_policy, &cwd)
}

#[cfg(test)]
mod main_tests;
