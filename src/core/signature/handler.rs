//! Uniform signature primitive adapter, matching core/signature/handler.ts.

use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use zeroize::Zeroizing;

use crate::core::constants::{
    ED25519_PUBLIC_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SECRET_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

use super::algorithms::SignatureHandlerRegistry;

type R<T> = MajikSignatureResult<T>;

/// Stateless adapter that dispatches to a registered signature primitive.
pub struct MajikSignatureHandler;

impl MajikSignatureHandler {
    /// Sign canonical message bytes using the selected registered algorithm.
    pub fn sign(algorithm: &str, message: &[u8], private_key: &[u8]) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if private_key.len() != info.private_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "Private key for {algorithm} must contain exactly {} bytes",
                info.private_key_bytes
            )));
        }

        match algorithm {
            "classic:ed25519" => {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&private_key[..32]);
                let signing_key = SigningKey::from_bytes(&seed);
                Ok(signing_key.sign(message).to_bytes().to_vec())
            }
            "pq:ml-dsa-87" => {
                let mut secret = Zeroizing::new([0u8; ML_DSA_87_SECRET_KEY_LEN]);
                secret.copy_from_slice(private_key);
                let key = ml_dsa_87::PrivateKey::try_from_bytes(*secret).map_err(|error| {
                    MajikSignatureError::key(format!("Invalid ML-DSA-87 secret key: {error}"))
                })?;
                key.try_sign(message, &[])
                    .map(|signature| signature.to_vec())
                    .map_err(|error| {
                        MajikSignatureError::new(format!("ML-DSA-87 signing failed: {error}"))
                    })
            }
            _ => unreachable!("handler lookup is authoritative"),
        }
    }

    /// Verify canonical message bytes using the selected registered algorithm.
    pub fn verify(
        algorithm: &str,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> R<bool> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        if public_key.len() != info.public_key_bytes || signature.len() != info.signature_bytes {
            return Ok(false);
        }

        match algorithm {
            "classic:ed25519" => {
                let public: [u8; ED25519_PUBLIC_KEY_LEN] = public_key
                    .try_into()
                    .map_err(|_| MajikSignatureError::verification("Invalid Ed25519 public key length"))?;
                let verifying_key = VerifyingKey::from_bytes(&public)
                    .map_err(|_| MajikSignatureError::verification("Invalid Ed25519 public key"))?;
                let parsed = EdSignature::from_slice(signature)
                    .map_err(|_| MajikSignatureError::verification("Invalid Ed25519 signature encoding"))?;
                Ok(verifying_key.verify_strict(message, &parsed).is_ok())
            }
            "pq:ml-dsa-87" => {
                let public: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = public_key
                    .try_into()
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key length"))?;
                let key = ml_dsa_87::PublicKey::try_from_bytes(public)
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key"))?;
                let sig: [u8; ML_DSA_87_SIGNATURE_LEN] = signature
                    .try_into()
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 signature length"))?;
                Ok(key.verify(message, &sig, &[]))
            }
            _ => unreachable!("handler lookup is authoritative"),
        }
    }
}
