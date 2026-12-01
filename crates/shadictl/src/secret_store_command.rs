use super::*;

pub(crate) fn run_delete_secret_command(parsed: DeleteSecretArgs) -> ExitCode {
    match run_delete_secret(parsed) {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            eprintln!("{}", err);
            ExitCode::from(2)
        }
    }
}

pub(crate) fn run_get_secret_command(parsed: GetSecretArgs) -> ExitCode {
    match run_get_secret(parsed) {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            eprintln!("{}", err);
            ExitCode::from(2)
        }
    }
}

pub(crate) fn run_get_secret(args: GetSecretArgs) -> Result<(), String> {
    let to_terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
    if let Some(refusal) = store_get_refusal(args.reveal, to_terminal, inside_a_sandbox) {
        return Err(refusal);
    }
    let store = open_default_store();
    let secret = store
        .get(&args.key)
        .map_err(|err| lookup_failure(format!("keychain lookup failed for {}", args.key), &err))?;
    let value = secret.expose(|bytes| bytes.to_vec());
    let value = secret_bytes_to_utf8(&value)?;
    println!("{}", value);
    Ok(())
}

/// Why `get-secret` will not print, if it will not. A confined agent must not
/// read raw secrets, so `confined` is only asked once the terminal check
/// passes, since it may probe the network.
pub(crate) fn store_get_refusal(
    reveal: bool,
    to_terminal: bool,
    confined: impl FnOnce() -> bool,
) -> Option<String> {
    if to_terminal && !reveal {
        return Some("refusing to print a secret to a terminal; pass --reveal to show it".into());
    }
    if confined() {
        return Some("get-secret is refused inside a SHADI sandbox".to_string());
    }
    None
}

/// Any sign of a sandbox counts: the environment flag, which an agent could
/// strip, or the kernel refusing a connection, which it cannot.
fn inside_a_sandbox() -> bool {
    std::env::var(shadi_sandbox::SANDBOX_ACTIVE_ENV).as_deref() == Ok("1")
        || shadi_sandbox::network_blocked_by_kernel()
}

/// Delete through the store so the keychain registry is updated.
///
/// Removing an item with Keychain Access or `security` leaves the registry
/// naming a key that no longer exists; there was no in-SHADI way to delete at
/// all, so every deletion went behind the store's back.
pub(crate) fn run_delete_secret(args: DeleteSecretArgs) -> Result<(), String> {
    let store = open_default_store();
    store
        .delete(&args.key)
        .map_err(|err| lookup_failure(format!("keychain delete failed for {}", args.key), &err))?;
    // The key name is not secret — --list-keychain prints every one of them —
    // but CodeQL treats an argument reaching stdout as cleartext logging, and
    // the caller just typed this key, so naming it back adds little.
    println!("Deleted secret");
    Ok(())
}

pub(crate) fn run_put_key_command(parsed: PutKeyArgs) -> ExitCode {
    match run_put_key(parsed) {
        Ok(()) => ExitCode::from(0),
        Err(err) => {
            eprintln!("{}", err);
            ExitCode::from(2)
        }
    }
}

pub(crate) fn run_put_key(args: PutKeyArgs) -> Result<(), String> {
    let payload = std::fs::read(&args.input)
        .map_err(|err| format!("failed to read {}: {}", args.input.display(), err))?;
    // Provisioning a key is what may create the keyring file on Linux, so a
    // human seed can be stored before polisctl's identity commands read it.
    let store = open_creating_store();
    store
        .put(&args.key, &payload)
        .map_err(|err| format!("failed to store secret {}: {}", args.key, err))?;
    println!("Stored OpenPGP key in secret: {}", args.key);
    Ok(())
}
