//! Port of `cli-core/key.ts` — loading and unlocking a Majik Key JSON backup.

use std::io::IsTerminal;

use majik_key::MajikKey;
use zeroize::Zeroizing;

use crate::cli_core::io::{err, read_json_bytes, resolve_cli_path, CliOutcome};

/// MajikKey handle imported by CLI commands for signing operations.
pub type LoadedMajikKey = MajikKey;

/// `MAJIK_KEY_PASSPHRASE`, else an echo-less TTY prompt.
pub fn prompt_for_passphrase(message: &str) -> CliOutcome<Zeroizing<String>> {
    if let Ok(passphrase) = std::env::var("MAJIK_KEY_PASSPHRASE") {
        return Ok(Zeroizing::new(passphrase));
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(err(
            "A passphrase is required, but stdin is not an interactive terminal. Set MAJIK_KEY_PASSPHRASE for non-interactive use.",
        ));
    }
    rpassword::prompt_password(message)
        .map(Zeroizing::new)
        .map_err(|e| err(format!("Operation cancelled: {e}")))
}

fn assert_supported_key_path(path: &str) -> CliOutcome<()> {
    let lower = path.to_lowercase();
    if lower.ends_with(".json") {
        return Ok(());
    }
    if lower.ends_with(".png") {
        return Err(err("PNG Majik Key backups are not supported by this CLI. Use a .json backup."));
    }
    Err(err(format!("Unsupported Majik Key file \"{path}\". Expected a .json backup.")))
}

/// Load a MajikKey backup through the CLI key-import workflow.
pub fn load_majik_key(key_path: &str) -> CliOutcome<LoadedMajikKey> {
    let resolved = resolve_cli_path(key_path);
    assert_supported_key_path(&resolved.to_string_lossy())?;
    let bytes = Zeroizing::new(read_json_bytes(&resolved)?);
    let text = Zeroizing::new(
        std::str::from_utf8(bytes.as_slice())
            .map_err(|error| err(format!("Majik Key backup must be valid UTF-8: {error}")))?
            .to_owned(),
    );
    MajikKey::from_json_str(text.as_str())
        .map_err(|e| err(format!("Failed to load Majik Key \"{}\": {e}", resolved.display())))
}

/// Load a key and ensure that it contains the signing material required by the command.
/// Load a key and ensure it contains every selected algorithm's signing key.
pub fn load_signing_key_for_algorithms(key_path: &str, algorithms: &[String]) -> CliOutcome<LoadedMajikKey> {
    if algorithms.is_empty() {
        return Err(err("At least one signature algorithm is required."));
    }
    let key_ids = algorithms
        .iter()
        .map(|algorithm| {
            majik_key::KeyId::parse(algorithm)
                .ok_or_else(|| err(format!("No Majik Key identifier is registered for {algorithm}")))
        })
        .collect::<CliOutcome<Vec<_>>>()?;
    let mut key = load_majik_key(key_path)?;
    if !key.has_keys(&key_ids) {
        return Err(err("The supplied Majik Key does not contain every selected algorithm's signing key."));
    }
    if !key.is_unlocked() {
        let passphrase = prompt_for_passphrase("Majik Key passphrase: ")?;
        key.unlock(&passphrase).map_err(|e| err(format!("Failed to unlock Majik Key: {e}")))?;
    }
    if !key.is_unlocked() {
        return Err(err("Majik Key remained locked after unlock."));
    }
    Ok(key)
}

/// Load a key and ensure that it contains the default Ed25519 + ML-DSA-87 signing profile.
pub fn load_signing_key(key_path: &str) -> CliOutcome<LoadedMajikKey> {
    load_signing_key_for_algorithms(key_path, &["classic:ed25519".to_string(), "pq:ml-dsa-87".to_string()])
}

/// Lock a loaded key after use so Majik Key can release or zeroize unlocked secret material.
pub fn lock_key(key: &mut LoadedMajikKey) {
    if key.is_unlocked() {
        key.lock();
    }
}
