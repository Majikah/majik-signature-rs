//! Uniform signature primitive adapter, matching core/signature/handler.ts.

use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use falcon::round3::{
    falcon::{
        falcon_sig_padded_size, falcon_sign_dyn, falcon_tmpsize_signdyn, falcon_tmpsize_verify,
        falcon_verify, FALCON_SIG_PADDED,
    },
    rng::get_seed as falcon_get_seed,
    shake::{i_shake256_flip, i_shake256_init, i_shake256_inject, InnerShake256Context},
    FnDsaKeyPair as FalconRound3KeyPair,
};
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
use fips205::{
    slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f,
    slh_dsa_sha2_256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};
use zeroize::Zeroizing;

use crate::core::constants::{
    ED25519_PUBLIC_KEY_LEN, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SECRET_KEY_LEN, ML_DSA_44_SIGNATURE_LEN,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SECRET_KEY_LEN, ML_DSA_87_SIGNATURE_LEN, SLH_DSA_128F_PUBLIC_KEY_LEN,
    SLH_DSA_128F_SECRET_KEY_LEN, SLH_DSA_128F_SIGNATURE_LEN, SLH_DSA_128S_PUBLIC_KEY_LEN,
    SLH_DSA_128S_SECRET_KEY_LEN, SLH_DSA_128S_SIGNATURE_LEN, SLH_DSA_192F_PUBLIC_KEY_LEN,
    SLH_DSA_192F_SECRET_KEY_LEN, SLH_DSA_192F_SIGNATURE_LEN, SLH_DSA_192S_PUBLIC_KEY_LEN,
    SLH_DSA_192S_SECRET_KEY_LEN, SLH_DSA_192S_SIGNATURE_LEN, SLH_DSA_256F_PUBLIC_KEY_LEN,
    SLH_DSA_256F_SECRET_KEY_LEN, SLH_DSA_256F_SIGNATURE_LEN, SLH_DSA_256S_PUBLIC_KEY_LEN,
    SLH_DSA_256S_SECRET_KEY_LEN, SLH_DSA_256S_SIGNATURE_LEN,
};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

use super::algorithms::SignatureHandlerRegistry;

type R<T> = MajikSignatureResult<T>;

/// Sign with an ML-DSA implementation whose serialization is fixed by FIPS 204.
macro_rules! ml_dsa_sign {
    ($module:ident, $private_len:expr, $algorithm:expr, $message:expr, $private_key:expr, $context:expr) => {{
        let mut secret = Zeroizing::new([0u8; $private_len]);
        secret.copy_from_slice($private_key);
        let key = $module::PrivateKey::try_from_bytes(*secret).map_err(|error| {
            MajikSignatureError::key(format!("Invalid {} secret key: {error}", $algorithm))
        })?;
        key.try_sign($message, $context)
            .map(|signature| signature.to_vec())
            .map_err(|error| MajikSignatureError::new(format!("{} signing failed: {error}", $algorithm)))
    }};
}

/// Verify with an ML-DSA implementation whose serialization is fixed by FIPS 204.
macro_rules! ml_dsa_verify {
    (
        $module:ident,
        $public_len:expr,
        $signature_len:expr,
        $algorithm:expr,
        $message:expr,
        $signature:expr,
        $public_key:expr,
        $context:expr
    ) => {{
        let public: [u8; $public_len] = $public_key.try_into().map_err(|_| {
            MajikSignatureError::verification(format!("Invalid {} public key length", $algorithm))
        })?;
        let key = $module::PublicKey::try_from_bytes(public).map_err(|error| {
            MajikSignatureError::verification(format!("Invalid {} public key: {error}", $algorithm))
        })?;
        let parsed: [u8; $signature_len] = $signature.try_into().map_err(|_| {
            MajikSignatureError::verification(format!("Invalid {} signature length", $algorithm))
        })?;
        Ok(key.verify($message, &parsed, $context))
    }};
}

/// Sign with an FIPS 205 SLH-DSA parameter set using fresh hedging randomness.
macro_rules! slh_dsa_sign {
    ($module:ident, $private_len:expr, $algorithm:expr, $message:expr, $private_key:expr, $context:expr) => {{
        let mut secret = Zeroizing::new([0u8; $private_len]);
        secret.copy_from_slice($private_key);
        let key = $module::PrivateKey::try_from_bytes(*secret).map_err(|error| {
            MajikSignatureError::key(format!("Invalid {} secret key: {error}", $algorithm))
        })?;
        key.try_sign($message, $context, true)
            .map(|signature| signature.to_vec())
            .map_err(|error| MajikSignatureError::new(format!("{} signing failed: {error}", $algorithm)))
    }};
}

/// Verify with an FIPS 205 SLH-DSA parameter set.
macro_rules! slh_dsa_verify {
    (
        $module:ident,
        $public_len:expr,
        $signature_len:expr,
        $algorithm:expr,
        $message:expr,
        $signature:expr,
        $public_key:expr,
        $context:expr
    ) => {{
        let public: [u8; $public_len] = $public_key.try_into().map_err(|_| {
            MajikSignatureError::verification(format!("Invalid {} public key length", $algorithm))
        })?;
        let key = $module::PublicKey::try_from_bytes(public).map_err(|error| {
            MajikSignatureError::verification(format!("Invalid {} public key: {error}", $algorithm))
        })?;
        let parsed: [u8; $signature_len] = $signature.try_into().map_err(|_| {
            MajikSignatureError::verification(format!("Invalid {} signature length", $algorithm))
        })?;
        Ok(key.verify($message, &parsed, $context))
    }};
}

/// Validate an optional FIPS 204/205 signature context.
fn validate_signature_context(algorithm: &str, context: &[u8]) -> R<()> {
    if context.len() > 255 {
        return Err(MajikSignatureError::validation(
            "Signature context cannot exceed 255 bytes",
            Some("context"),
        ));
    }
    let supports_context = algorithm.starts_with("pq:ml-dsa-") || algorithm.starts_with("pq:slh-dsa-");
    if !context.is_empty() && !supports_context {
        return Err(MajikSignatureError::validation(
            "Signature contexts are supported only by ML-DSA and SLH-DSA",
            Some("context"),
        ));
    }
    Ok(())
}

/// Sign with the exact Falcon Round 3 padded encoding expected by Noble's padded variants.
fn sign_falcon_round3_padded(
    algorithm: &str,
    message: &[u8],
    private_key: &[u8],
    expected_logn: u32,
) -> R<Vec<u8>> {
    let keypair = FalconRound3KeyPair::from_private_key(private_key)
        .map_err(|error| MajikSignatureError::key(format!("Invalid {algorithm} private key: {error:?}")))?;
    if keypair.logn() != expected_logn {
        return Err(MajikSignatureError::key(format!(
            "Private key for {algorithm} has Falcon logn {}, expected {expected_logn}",
            keypair.logn()
        )));
    }

    let padded_len = falcon_sig_padded_size(expected_logn);
    let temporary_len = falcon_tmpsize_signdyn(expected_logn);
    if padded_len == 0 || temporary_len == 0 {
        return Err(MajikSignatureError::new(format!(
            "Invalid Falcon Round 3 parameter set for {algorithm}"
        )));
    }

    let mut entropy = Zeroizing::new([0u8; 48]);
    if !falcon_get_seed(&mut entropy[..]) {
        return Err(MajikSignatureError::new(
            "Falcon Round 3 signing requires secure operating-system entropy",
        ));
    }

    let mut rng = InnerShake256Context::new();
    i_shake256_init(&mut rng);
    i_shake256_inject(&mut rng, &entropy[..]);
    i_shake256_flip(&mut rng);

    let mut signature = vec![0u8; padded_len];
    let mut written = signature.len();
    let mut temporary = Zeroizing::new(vec![0u8; temporary_len]);
    let status = falcon_sign_dyn(
        &mut rng,
        &mut signature,
        &mut written,
        FALCON_SIG_PADDED,
        keypair.private_key(),
        message,
        temporary.as_mut_slice(),
    );
    if status != 0 {
        return Err(MajikSignatureError::new(format!(
            "Falcon Round 3 padded signing failed for {algorithm} (status {status})"
        )));
    }
    if written != padded_len {
        return Err(MajikSignatureError::new(format!(
            "Falcon Round 3 padded signer returned {written} bytes for {algorithm}; expected {padded_len}"
        )));
    }

    // The low-level Falcon API deliberately does not self-check its output.
    // Verify with the Round 3 verifier: the FN-DSA wrapper adds a domain header
    // that is not part of Noble's Falcon Round 3 nonce || message transcript.
    let mut verify_tmp = Zeroizing::new(vec![0u8; falcon_tmpsize_verify(expected_logn)]);
    let verify_status = falcon_verify(
        &signature,
        FALCON_SIG_PADDED,
        keypair.public_key(),
        message,
        verify_tmp.as_mut_slice(),
    );
    if verify_status != 0 {
        return Err(MajikSignatureError::new(format!(
            "Falcon Round 3 signing self-check failed for {algorithm} (status {verify_status})"
        )));
    }

    Ok(signature)
}

/// Stateless adapter that dispatches to a registered signature primitive.
pub struct MajikSignatureHandler;

impl MajikSignatureHandler {
    /// Sign canonical message bytes using the selected registered algorithm.
    pub fn sign(algorithm: &str, message: &[u8], private_key: &[u8]) -> R<Vec<u8>> {
        Self::sign_with_context(algorithm, message, private_key, &[])
    }

    /// Sign message bytes with an explicit FIPS 204/205 context string.
    ///
    /// Contexts are encoded as bytes and are never implicitly UTF-8 normalized.
    /// Existing callers use `Self::sign`, which supplies the empty context.
    pub fn sign_with_context(
        algorithm: &str,
        message: &[u8],
        private_key: &[u8],
        context: &[u8],
    ) -> R<Vec<u8>> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        validate_signature_context(algorithm, context)?;
        if private_key.len() != info.private_key_bytes {
            return Err(MajikSignatureError::key(format!(
                "Private key for {algorithm} must contain exactly {} bytes",
                info.private_key_bytes
            )));
        }

        match algorithm {
            "pq:falcon-512" => sign_falcon_round3_padded(algorithm, message, private_key, 9),
            "pq:falcon-1024" => sign_falcon_round3_padded(algorithm, message, private_key, 10),
            "classic:ed25519" => {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&private_key[..32]);
                let signing_key = SigningKey::from_bytes(&seed);
                Ok(signing_key.sign(message).to_bytes().to_vec())
            }
            "pq:ml-dsa-44" => {
                ml_dsa_sign!(
                    ml_dsa_44,
                    ML_DSA_44_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:ml-dsa-65" => {
                ml_dsa_sign!(
                    ml_dsa_65,
                    ML_DSA_65_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:ml-dsa-87" => {
                let mut secret = Zeroizing::new([0u8; ML_DSA_87_SECRET_KEY_LEN]);
                secret.copy_from_slice(private_key);
                let key = ml_dsa_87::PrivateKey::try_from_bytes(*secret).map_err(|error| {
                    MajikSignatureError::key(format!("Invalid ML-DSA-87 secret key: {error}"))
                })?;
                key.try_sign(message, context)
                    .map(|signature| signature.to_vec())
                    .map_err(|error| MajikSignatureError::new(format!("ML-DSA-87 signing failed: {error}")))
            }
            "pq:slh-dsa-sha2-128s" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_128s,
                    SLH_DSA_128S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-128f" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_128f,
                    SLH_DSA_128F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-192s" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_192s,
                    SLH_DSA_192S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-192f" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_192f,
                    SLH_DSA_192F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-256s" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_256s,
                    SLH_DSA_256S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-256f" => {
                slh_dsa_sign!(
                    slh_dsa_sha2_256f,
                    SLH_DSA_256F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-128s" => {
                slh_dsa_sign!(
                    slh_dsa_shake_128s,
                    SLH_DSA_128S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-128f" => {
                slh_dsa_sign!(
                    slh_dsa_shake_128f,
                    SLH_DSA_128F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-192s" => {
                slh_dsa_sign!(
                    slh_dsa_shake_192s,
                    SLH_DSA_192S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-192f" => {
                slh_dsa_sign!(
                    slh_dsa_shake_192f,
                    SLH_DSA_192F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-256s" => {
                slh_dsa_sign!(
                    slh_dsa_shake_256s,
                    SLH_DSA_256S_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            "pq:slh-dsa-shake-256f" => {
                slh_dsa_sign!(
                    slh_dsa_shake_256f,
                    SLH_DSA_256F_SECRET_KEY_LEN,
                    algorithm,
                    message,
                    private_key,
                    context
                )
            }
            _ => unreachable!("handler lookup is authoritative"),
        }
    }

    /// Verify canonical message bytes using the selected registered algorithm.
    pub fn verify(algorithm: &str, message: &[u8], signature: &[u8], public_key: &[u8]) -> R<bool> {
        Self::verify_with_context(algorithm, message, signature, public_key, &[])
    }

    /// Verify message bytes with an explicit FIPS 204/205 context string.
    ///
    /// Existing callers use `Self::verify`, which supplies the empty context.
    pub fn verify_with_context(
        algorithm: &str,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> R<bool> {
        let info = SignatureHandlerRegistry::require(algorithm)?;
        validate_signature_context(algorithm, context)?;
        if public_key.len() != info.public_key_bytes || signature.len() != info.signature_bytes {
            return Ok(false);
        }

        match algorithm {
            "pq:falcon-512" | "pq:falcon-1024" => {
                let expected_logn = if algorithm == "pq:falcon-512" { 9 } else { 10 };
                if public_key.first().map(|header| (header & 0x0f) as u32) != Some(expected_logn) {
                    return Ok(false);
                }
                let mut temporary = Zeroizing::new(vec![0u8; falcon_tmpsize_verify(expected_logn)]);
                Ok(falcon_verify(signature, FALCON_SIG_PADDED, public_key, message, temporary.as_mut_slice())
                    == 0)
            }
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
            "pq:ml-dsa-44" => ml_dsa_verify!(
                ml_dsa_44,
                ML_DSA_44_PUBLIC_KEY_LEN,
                ML_DSA_44_SIGNATURE_LEN,
                algorithm,
                message,
                signature,
                public_key,
                context
            ),
            "pq:ml-dsa-65" => ml_dsa_verify!(
                ml_dsa_65,
                ML_DSA_65_PUBLIC_KEY_LEN,
                ML_DSA_65_SIGNATURE_LEN,
                algorithm,
                message,
                signature,
                public_key,
                context
            ),
            "pq:ml-dsa-87" => {
                let public: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = public_key
                    .try_into()
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key length"))?;
                let key = ml_dsa_87::PublicKey::try_from_bytes(public)
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 public key"))?;
                let sig: [u8; ML_DSA_87_SIGNATURE_LEN] = signature
                    .try_into()
                    .map_err(|_| MajikSignatureError::verification("Invalid ML-DSA-87 signature length"))?;
                Ok(key.verify(message, &sig, context))
            }
            "pq:slh-dsa-sha2-128s" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_128s,
                    SLH_DSA_128S_PUBLIC_KEY_LEN,
                    SLH_DSA_128S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-128f" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_128f,
                    SLH_DSA_128F_PUBLIC_KEY_LEN,
                    SLH_DSA_128F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-192s" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_192s,
                    SLH_DSA_192S_PUBLIC_KEY_LEN,
                    SLH_DSA_192S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-192f" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_192f,
                    SLH_DSA_192F_PUBLIC_KEY_LEN,
                    SLH_DSA_192F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-256s" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_256s,
                    SLH_DSA_256S_PUBLIC_KEY_LEN,
                    SLH_DSA_256S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-sha2-256f" => {
                slh_dsa_verify!(
                    slh_dsa_sha2_256f,
                    SLH_DSA_256F_PUBLIC_KEY_LEN,
                    SLH_DSA_256F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-128s" => {
                slh_dsa_verify!(
                    slh_dsa_shake_128s,
                    SLH_DSA_128S_PUBLIC_KEY_LEN,
                    SLH_DSA_128S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-128f" => {
                slh_dsa_verify!(
                    slh_dsa_shake_128f,
                    SLH_DSA_128F_PUBLIC_KEY_LEN,
                    SLH_DSA_128F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-192s" => {
                slh_dsa_verify!(
                    slh_dsa_shake_192s,
                    SLH_DSA_192S_PUBLIC_KEY_LEN,
                    SLH_DSA_192S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-192f" => {
                slh_dsa_verify!(
                    slh_dsa_shake_192f,
                    SLH_DSA_192F_PUBLIC_KEY_LEN,
                    SLH_DSA_192F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-256s" => {
                slh_dsa_verify!(
                    slh_dsa_shake_256s,
                    SLH_DSA_256S_PUBLIC_KEY_LEN,
                    SLH_DSA_256S_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            "pq:slh-dsa-shake-256f" => {
                slh_dsa_verify!(
                    slh_dsa_shake_256f,
                    SLH_DSA_256F_PUBLIC_KEY_LEN,
                    SLH_DSA_256F_SIGNATURE_LEN,
                    algorithm,
                    message,
                    signature,
                    public_key,
                    context
                )
            }
            _ => unreachable!("handler lookup is authoritative"),
        }
    }
}
