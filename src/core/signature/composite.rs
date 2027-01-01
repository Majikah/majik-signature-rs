//! RFC 10073 composite-signature framing shared by all supported profiles.

use majik_key::KeyId;
use sha2::{Digest, Sha512};

use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const ML_DSA_44_ED25519_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const ML_DSA_65_ED25519_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const ML_DSA_65_ECDSA_P256_LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

fn label_for(key_id: KeyId) -> Option<&'static [u8]> {
    match key_id {
        KeyId::CompositeMlDsa44Ed25519 => Some(ML_DSA_44_ED25519_LABEL),
        KeyId::CompositeMlDsa65Ed25519 => Some(ML_DSA_65_ED25519_LABEL),
        KeyId::CompositeMlDsa65EcdsaP256 => Some(ML_DSA_65_ECDSA_P256_LABEL),
        _ => None,
    }
}

/// Build the RFC 10073 message representative for a native composite KeyId.
///
/// The returned bytes are:
/// `Prefix || Label || len(application_context) || application_context || SHA-512(message)`.
/// The application context is limited to 255 bytes by RFC 10073. This is
/// distinct from the ML-DSA component context, which is the profile's fixed
/// composite label and is applied by the composite signer.
pub fn build_rfc10073_message_representative(
    key_id: KeyId,
    message: &[u8],
    application_context: &[u8],
) -> MajikSignatureResult<Vec<u8>> {
    if application_context.len() > u8::MAX as usize {
        return Err(MajikSignatureError::validation(
            "RFC 10073 application context cannot exceed 255 bytes",
            Some("context"),
        ));
    }
    let label = label_for(key_id).ok_or_else(|| {
        MajikSignatureError::validation(
            format!("Unsupported RFC 10073 composite key identifier: {key_id}"),
            Some("alg"),
        )
    })?;
    let digest = Sha512::digest(message);
    let capacity = PREFIX.len() + label.len() + 1 + application_context.len() + digest.len();
    let mut representative = Vec::with_capacity(capacity);
    representative.extend_from_slice(PREFIX);
    representative.extend_from_slice(label);
    representative.push(application_context.len() as u8);
    representative.extend_from_slice(application_context);
    representative.extend_from_slice(&digest);
    Ok(representative)
}
