// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! Shell commands for introspecting secret injection configuration.

use std::path::Path;

use crate::cli_types::{PolicyFile, SecretAction};
use crate::policy_helpers::load_policy_file;

/// List available keychain keys, optionally filtered by prefix.
pub(crate) fn secrets_list(prefix: Option<&str>) {
    if let Err(err) = crate::list_keychain(prefix) {
        eprintln!("error listing keychain: {}", err);
    }
}

/// Show the current secret backend configuration.
pub(crate) fn secrets_backend() {
    for line in backend_lines() {
        println!("{line}");
    }
}

/// What `secrets backend` prints, following the store `polis_secrets` selects.
fn backend_lines() -> Vec<String> {
    let selected = polis_secrets::platform::selected_backend();
    let mut lines = vec![format!("Backend: {selected}")];

    if selected == "onepassword" {
        if let Ok(vault) = std::env::var("SHADI_OP_VAULT") {
            lines.push(format!("Vault:   {vault}"));
        }
        if let Ok(account) = std::env::var("SHADI_OP_ACCOUNT") {
            lines.push(format!("Account: {account}"));
        }
    } else {
        #[cfg(target_os = "macos")]
        lines.push("Type:    macOS Security Framework".to_string());
        #[cfg(target_os = "linux")]
        lines.extend(keyring_lines(&polis_secrets::platform::keyring_config()));
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        lines.push("Type:    noop (no native secret store on this platform)".to_string());
    }
    lines
}

/// What `secrets backend` says about the Linux keyring file: whether it is on,
/// and where its files are. Paths only, never the password.
#[cfg(target_os = "linux")]
fn keyring_lines(config: &polis_secrets::platform::KeyringConfig) -> Vec<String> {
    use polis_secrets::platform::KeyringConfig;
    match config {
        KeyringConfig::Configured {
            keyring,
            password_file,
        } => vec![
            "Type:    encrypted keyring file (SQLCipher)".to_string(),
            format!("Keyring: {}", keyring.display()),
            format!("Password file: {}", password_file.display()),
        ],
        KeyringConfig::NotConfigured => {
            vec!["Type:    not configured (SHADI_KEYRING_PASSWORD_FILE is unset)".to_string()]
        }
        KeyringConfig::Misconfigured => vec![
            "Type:    misconfigured (SHADI_KEYRING_PATH, SHADI_KEYRING_PASSWORD_FILE and HOME \
             must be absolute paths)"
                .to_string(),
        ],
    }
}

/// Show secret delivery rules from a policy file.
pub(crate) fn secrets_rules(policy_path: Option<&str>) {
    let policy = match policy_path {
        Some(path) => match load_policy_file(Path::new(path)) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("failed to load policy: {}", err);
                return;
            }
        },
        None => PolicyFile::default(),
    };

    let has_inject = !policy.process_inject_keychain.is_empty();
    let has_trusted = !policy.process_trusted_secret.is_empty();
    let has_policy = !policy.process_secret_policy.is_empty();

    if !has_inject && !has_trusted && !has_policy {
        println!("no secret delivery rules configured");
        return;
    }

    if has_inject {
        println!("Keychain injection (env var disclosure):");
        println!(
            "  {:<30} {:<25} {}",
            "PROGRAM", "KEY", "ENV"
        );
        for rule in &policy.process_inject_keychain {
            println!(
                "  {:<30} {:<25} {}",
                rule.program, rule.key, rule.env
            );
        }
        println!();
    }

    if has_trusted {
        println!("Trusted secret delivery (brokered, one-shot):");
        println!(
            "  {:<30} {:<20} {:<15} {}",
            "PROGRAM", "KEY", "NAME", "FD_ENV"
        );
        for rule in &policy.process_trusted_secret {
            println!(
                "  {:<30} {:<20} {:<15} {}",
                rule.program,
                rule.key,
                rule.name,
                rule.fd_env,
            );
            if let Some(ref sha) = rule.exec_sha256 {
                println!("    exec_sha256: {}", sha);
            }
        }
        println!();
    }

    if has_policy {
        println!("Process secret policy (declarative rules):");
        println!(
            "  {:<30} {:<20} {}",
            "PROGRAM", "SECRET", "ACTIONS"
        );
        for rule in &policy.process_secret_policy {
            let actions = rule
                .actions
                .iter()
                .map(format_action)
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  {:<30} {:<20} {}",
                rule.program, rule.secret, actions
            );
            if !rule.children.is_empty() {
                println!(
                    "    children: {}",
                    rule.children.join(", ")
                );
            }
            if !rule.child_sha256.is_empty() {
                for sha in &rule.child_sha256 {
                    println!("    child_sha256: {}", sha);
                }
            }
            if let Some(ref name) = rule.name {
                println!("    name: {}", name);
            }
            if let Some(ref fd_env) = rule.fd_env {
                println!("    fd_env: {}", fd_env);
            }
        }
        println!();
    }
}

fn format_action(action: &SecretAction) -> &'static str {
    match action {
        SecretAction::Disclose => "disclose",
        SecretAction::Use => "use",
        SecretAction::DelegateToChild => "delegate-to-child",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_backend_does_not_panic() {
        secrets_backend();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keyring_lines_say_whether_the_keyring_is_configured_and_where() {
        use polis_secrets::platform::KeyringConfig;

        let on = keyring_lines(&KeyringConfig::Configured {
            keyring: "/h/.shadi/keyring/polis_secrets.db".into(),
            password_file: "/run/secrets/pw".into(),
        })
        .join("\n");
        assert!(on.contains("encrypted keyring file"), "{on}");
        assert!(
            on.contains("/h/.shadi/keyring/polis_secrets.db"),
            "{on}"
        );
        assert!(on.contains("/run/secrets/pw"), "{on}");

        let off = keyring_lines(&KeyringConfig::NotConfigured).join("\n");
        assert!(off.contains("not configured"), "{off}");
        assert!(!off.contains("encrypted keyring file"), "{off}");

        let bad = keyring_lines(&KeyringConfig::Misconfigured).join("\n");
        assert!(bad.contains("misconfigured"), "{bad}");
    }

    #[test]
    fn secrets_rules_with_no_policy_shows_no_rules() {
        secrets_rules(None);
    }

    #[test]
    fn secrets_rules_with_missing_file_prints_error() {
        secrets_rules(Some("/tmp/shadi-nonexistent-policy.json"));
    }

    #[test]
    fn secrets_list_does_not_panic() {
        secrets_list(None);
    }

    #[test]
    fn secrets_list_with_prefix_does_not_panic() {
        secrets_list(Some("SHADI_TEST_"));
    }

    #[test]
    fn format_action_formats_all_variants() {
        assert_eq!(format_action(&SecretAction::Disclose), "disclose");
        assert_eq!(format_action(&SecretAction::Use), "use");
        assert_eq!(format_action(&SecretAction::DelegateToChild), "delegate-to-child");
    }

    #[test]
    fn secrets_rules_with_valid_empty_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.json");
        std::fs::write(&path, "{}").expect("write");
        secrets_rules(Some(&path.to_string_lossy()));
    }

    #[test]
    fn secrets_rules_with_inject_keychain_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.json");
        std::fs::write(
            &path,
            r#"{
                "process_inject_keychain": [
                    {"program": "python3", "key": "API_KEY", "env": "API_KEY"}
                ]
            }"#,
        )
        .expect("write");
        secrets_rules(Some(&path.to_string_lossy()));
    }

    #[test]
    fn secrets_rules_with_trusted_secret_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.json");
        std::fs::write(
            &path,
            r#"{
                "process_trusted_secret": [
                    {"program": "node", "key": "TOKEN", "name": "auth", "fd_env": "TOKEN_FD", "exec_sha256": "abc123"}
                ]
            }"#,
        )
        .expect("write");
        secrets_rules(Some(&path.to_string_lossy()));
    }

    #[test]
    fn secrets_backend_1password_variant() {
        let _guard = crate::lock_test_env();
        std::env::set_var("SHADI_SECRET_BACKEND", "onepassword");
        std::env::set_var("SHADI_OP_VAULT", "test-vault");
        std::env::set_var("SHADI_OP_ACCOUNT", "test-account");
        let lines = backend_lines();
        std::env::remove_var("SHADI_SECRET_BACKEND");
        std::env::remove_var("SHADI_OP_VAULT");
        std::env::remove_var("SHADI_OP_ACCOUNT");
        assert_eq!(lines[0], "Backend: onepassword");
        assert!(lines.iter().any(|l| l == "Vault:   test-vault"), "{lines:?}");
        assert!(lines.iter().any(|l| l == "Account: test-account"), "{lines:?}");
        assert!(!lines.join("\n").contains("unknown"), "{lines:?}");
    }

    #[test]
    fn secrets_backend_unset_platform_or_op_alias_is_platform() {
        let _guard = crate::lock_test_env();
        std::env::remove_var("SHADI_SECRET_BACKEND");
        assert_eq!(backend_lines()[0], "Backend: platform");
        for value in ["platform", "op"] {
            std::env::set_var("SHADI_SECRET_BACKEND", value);
            let lines = backend_lines();
            std::env::remove_var("SHADI_SECRET_BACKEND");
            assert_eq!(lines[0], "Backend: platform");
        }
    }

    #[test]
    fn secrets_rules_with_process_secret_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("policy.json");
        std::fs::write(
            &path,
            r#"{
                "process_secret_policy": [
                    {
                        "program": "agent",
                        "secret": "DB_PASS",
                        "actions": ["delegate-to-child"],
                        "children": ["/usr/bin/psql"],
                        "child_sha256": ["deadbeef"],
                        "name": "db",
                        "fd_env": "DB_FD"
                    }
                ]
            }"#,
        )
        .expect("write");
        secrets_rules(Some(&path.to_string_lossy()));
    }
}
