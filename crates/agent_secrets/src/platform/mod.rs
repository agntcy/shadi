// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{keyring_config, KeyringConfig};
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod noop;
#[cfg(feature = "onepassword")]
pub mod onepassword;

use crate::SecretStore;

pub fn default_store() -> Box<dyn SecretStore> {
    store(false)
}

/// Like `default_store`, but the Linux keyring file may be created.
pub fn creating_store() -> Box<dyn SecretStore> {
    store(true)
}

fn store(create: bool) -> Box<dyn SecretStore> {
    #[cfg(feature = "onepassword")]
    {
        if selected_backend() == "onepassword" {
            return Box::new(onepassword::OnePasswordStore::new(None, None));
        }
    }

    platform_store(create)
}

/// Which backend `default_store` picks, named the same on every OS:
/// `"onepassword"` when the `onepassword` feature is on and
/// `SHADI_SECRET_BACKEND` is `onepassword` (any ASCII case), otherwise
/// `"platform"`, the platform's own store (macOS keychain, Linux keyring file).
pub fn selected_backend() -> &'static str {
    #[cfg(feature = "onepassword")]
    {
        if let Ok(backend) = std::env::var("SHADI_SECRET_BACKEND") {
            if backend.eq_ignore_ascii_case("onepassword") {
                return "onepassword";
            }
        }
    }

    "platform"
}

#[cfg(target_os = "macos")]
fn platform_store(_create: bool) -> Box<dyn SecretStore> {
    Box::new(macos::MacosKeychainStore::new("agent_secrets"))
}

#[cfg(target_os = "linux")]
fn platform_store(create: bool) -> Box<dyn SecretStore> {
    Box::new(linux::KeyringFileStore::from_env(create))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform_store(_create: bool) -> Box<dyn SecretStore> {
    Box::new(noop::NoopSecretStore::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn selected_backend_defaults_to_platform() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::remove_var("SHADI_SECRET_BACKEND");
        assert_eq!(selected_backend(), "platform");
    }

    #[test]
    fn default_store_constructs_platform_backend() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::remove_var("SHADI_SECRET_BACKEND");
        let _store = default_store();
    }

    #[cfg(feature = "onepassword")]
    #[test]
    fn selected_backend_uses_onepassword_when_requested() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::set_var("SHADI_SECRET_BACKEND", "onepassword");
        assert_eq!(selected_backend(), "onepassword");
        std::env::remove_var("SHADI_SECRET_BACKEND");
    }

    #[cfg(feature = "onepassword")]
    #[test]
    fn default_store_constructs_onepassword_backend_when_requested() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::set_var("SHADI_SECRET_BACKEND", "onepassword");
        let _store = default_store();
        std::env::remove_var("SHADI_SECRET_BACKEND");
    }

    #[cfg(feature = "onepassword")]
    #[test]
    fn selected_backend_uses_platform_for_platform_and_other_values() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        for value in ["platform", "PLATFORM", "keychain"] {
            std::env::set_var("SHADI_SECRET_BACKEND", value);
            assert_eq!(selected_backend(), "platform");
        }
        std::env::remove_var("SHADI_SECRET_BACKEND");
    }

    #[cfg(feature = "onepassword")]
    #[test]
    fn selected_backend_does_not_treat_op_aliases_as_onepassword() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        for alias in ["op", "1password"] {
            std::env::set_var("SHADI_SECRET_BACKEND", alias);
            assert_eq!(selected_backend(), "platform");
        }
        std::env::remove_var("SHADI_SECRET_BACKEND");
    }
}
