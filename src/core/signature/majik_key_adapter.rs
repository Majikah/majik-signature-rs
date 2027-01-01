//! Borrowed adapter between Majik Key accounts and signature primitives.

use majik_key::{KeyId, KeyPurpose, KeyStatus, MajikKey, SecretBytes};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

type Result<T> = MajikSignatureResult<T>;

/// Reads signing key material from a Majik Key account without changing its
/// lock state or persisting detached private-key copies.
///
/// The account is borrowed for the adapter's lifetime. Public material can be
/// read while the account is locked; private material is returned in
/// `SecretBytes`, Majik Key's zeroizing secret buffer.
pub struct MajikKeySignatureAdapter<'a> {
    account: &'a MajikKey,
}

impl<'a> MajikKeySignatureAdapter<'a> {
    /// Create a read-only adapter over an existing Majik Key account.
    pub fn new(account: &'a MajikKey) -> Self {
        Self { account }
    }

    /// Return the public key bytes for an enabled signature algorithm.
    ///
    /// Non-signature keys, unsupported/reserved algorithms, and key IDs that
    /// are not present on this account are rejected.
    pub fn public_key(&self, id: KeyId) -> Result<Vec<u8>> {
        let pair = self.require_signature_keypair(id)?;
        pair.public()
            .map_err(|error| MajikSignatureError::key(format!("Unable to read public key for {id}: {error}")))
    }

    /// Return the private key bytes in Majik Key's zeroizing secret buffer.
    ///
    /// This operation fails while the account is locked. The account is never
    /// unlocked by this adapter, and no detached secret bytes are retained by
    /// the adapter after this method returns.
    pub fn private_key(&self, id: KeyId) -> Result<SecretBytes> {
        let pair = self.require_signature_keypair(id)?;
        pair.private().map_err(|error| {
            MajikSignatureError::key(format!("Unable to read private key for {id}: {error}"))
        })
    }

    fn require_signature_keypair(&self, id: KeyId) -> Result<majik_key::MajikKeypair<'a>> {
        if !MajikKey::supported_keys().contains(&id) {
            return Err(MajikSignatureError::key(format!(
                "Majik Key algorithm {id} is not currently supported for key access"
            )));
        }

        let pair = self.account.get_keypair(id).map_err(|error| {
            MajikSignatureError::key(format!("Majik Key account does not contain {id}: {error}"))
        })?;

        if pair.purpose() != KeyPurpose::Signature {
            return Err(MajikSignatureError::key(format!("Majik Key algorithm {id} is not a signature key")));
        }

        match pair.status() {
            KeyStatus::Stable | KeyStatus::Experimental => Ok(pair),
            KeyStatus::Reserved | KeyStatus::Unsupported => Err(MajikSignatureError::key(format!(
                "Majik Key algorithm {id} is not enabled for signature operations"
            ))),
        }
    }
}
