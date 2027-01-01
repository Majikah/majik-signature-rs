//! Issuer-signed V3 signing-order attestation.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{MajikHash, MajikHashJSON};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::{
    EnvelopeVerificationV3, ExpectedSignerV3, SignOptionsV3, VerifyEnvelopeOptionsV3,
};

type R<T> = MajikSignatureResult<T>;

/// Domain separator for an issuer-signed V3 signing-order attestation.
pub const MAJIK_SIGNATURE_ORDER_V3_DOMAIN: &str = "majikah-signature-order-v3:";

/// Immutable V3 signing-order attestation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikSignatureOrderV3 {
    /// Logical version, fixed to 3.
    pub version: u8,
    /// Unique attestation identifier.
    pub id: String,
    /// Policy issuer's signer fingerprint.
    pub issuer_signer_id: String,
    /// Canonical issuer policy commitment.
    pub policy_hash: MajikHashJSON,
    /// Exact ordered signer identity sequence.
    pub ordered_signers: Vec<String>,
    /// Hashes of the immutable ordered signature records.
    pub ordered_record_hashes: Vec<MajikHashJSON>,
    /// Time at which this separate order attestation was created.
    pub created_at: String,
    /// Issuer's V3 signature over the exact sequence and issuer policy.
    pub signature: Box<crate::protocol::v3::types::MajikSignatureV3JSON>,
}

/// Result of verifying a V3 signing-order attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningOrderVerificationV3 {
    /// Overall order-attestation validity.
    pub valid: bool,
    /// Whether the order payload signature is cryptographically valid.
    pub cryptographically_valid: bool,
    /// Whether the signing order matches the exact envelope sequence.
    pub order_matches: bool,
    /// Whether the envelope itself passed content, trust and policy verification.
    pub envelope_verification: EnvelopeVerificationV3,
    /// Explanation for a failed result.
    pub reason: Option<String>,
}

/// Build the deterministic-CBOR payload signed by the issuer.
pub fn build_signing_order_payload_v3(
    issuer_signer_id: &str,
    policy_hash: &MajikHash,
    ordered_signers: &[String],
    ordered_record_hashes: &[MajikHash],
) -> R<Vec<u8>> {
    if ordered_signers.is_empty()
        || ordered_signers.len() != ordered_record_hashes.len()
        || ordered_signers.len() > 100_000
    {
        return Err(MajikSignatureError::validation(
            "V3 signing order must contain a bounded one-to-one signer/record sequence",
            Some("orderedSigners"),
        ));
    }
    let issuer = B64.decode(issuer_signer_id).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "V3 order issuer fingerprint must be canonical Base64 for 32 bytes",
            Some("issuerSignerId"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if issuer.len() != 32 || B64.encode(&issuer) != issuer_signer_id {
        return Err(MajikSignatureError::validation(
            "V3 order issuer fingerprint must be canonical Base64 for 32 bytes",
            Some("issuerSignerId"),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut signers = Vec::with_capacity(ordered_signers.len());
    for signer in ordered_signers {
        let bytes = B64.decode(signer).map_err(|error| {
            MajikSignatureError::validation_with_cause(
                "V3 ordered signer fingerprint must be canonical Base64",
                Some("orderedSigners"),
                MajikSignatureError::with_cause("Base64 decoding failed", error),
            )
        })?;
        if bytes.len() != 32 || B64.encode(&bytes) != *signer || !seen.insert(signer.clone()) {
            return Err(MajikSignatureError::validation(
                "V3 signing-order signer identities must be unique canonical fingerprints",
                Some("orderedSigners"),
            ));
        }
        signers.push(CborValue::Bytes(bytes));
    }
    let records = ordered_record_hashes
        .iter()
        .map(|hash| {
            let value = MajikHash::from_json(&hash.to_json())?.to_cbor();
            Ok(CborValue::Map(vec![
                ("alg".into(), CborValue::Text(value.alg)),
                ("hash".into(), CborValue::Bytes(value.hash)),
            ]))
        })
        .collect::<R<Vec<_>>>()?;
    let policy = policy_hash.to_cbor();
    let body = encode_deterministic_cbor(&CborValue::Map(vec![
        ("version".into(), CborValue::Integer(3)),
        ("issuerSignerId".into(), CborValue::Bytes(issuer)),
        (
            "policyHash".into(),
            CborValue::Map(vec![
                ("alg".into(), CborValue::Text(policy.alg)),
                ("hash".into(), CborValue::Bytes(policy.hash)),
            ]),
        ),
        ("orderedSigners".into(), CborValue::Array(signers)),
        ("orderedRecordHashes".into(), CborValue::Array(records)),
    ]))
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 signing-order payload", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_SIGNATURE_ORDER_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_SIGNATURE_ORDER_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

impl MajikSignatureOrderV3 {
    /// Create an issuer-signed attestation for the exact current envelope sequence.
    pub fn create(
        envelope: &MajikSignatureEnvelopeV3,
        ordered_signers: Vec<String>,
        issuer_key: &majik_key::MajikKey,
        options: &SignOptionsV3,
    ) -> R<Self> {
        if envelope.signature_count() == 0 || !envelope.verify_policy_integrity().valid {
            return Err(MajikSignatureError::verification(
                "Cannot attest an empty or policy-invalid V3 envelope",
            ));
        }
        if issuer_key.is_locked() {
            return Err(MajikSignatureError::key(
                "MajikKey is locked. Call unlock() before creating a V3 signing-order attestation.",
            ));
        }
        let issuer = issuer_key.fingerprint().to_string();
        let first = envelope
            .signatures()
            .first()
            .ok_or_else(|| MajikSignatureError::validation("V3 envelope is empty", Some("signatures")))?;
        if first.signer_id() != issuer {
            return Err(MajikSignatureError::verification(
                "Only the V3 policy issuer may create a signing-order attestation",
            ));
        }
        if ordered_signers.len() != envelope.signature_count()
            || ordered_signers
                .iter()
                .zip(envelope.signatures())
                .any(|(expected, record)| expected != record.signer_id())
        {
            return Err(MajikSignatureError::validation(
                "Attested signer order must exactly match the immutable envelope sequence",
                Some("orderedSigners"),
            ));
        }
        let policy_hash = first.policy_hash()?;
        if !options.policy_hash.equals(&policy_hash) {
            return Err(MajikSignatureError::validation(
                "Order attestation must commit to the issuer's envelope policy hash",
                Some("policyHash"),
            ));
        }
        let record_hashes = envelope
            .signatures()
            .iter()
            .map(MajikSignatureRecordV3::hash_for_chain)
            .collect::<R<Vec<_>>>()?;
        let payload =
            build_signing_order_payload_v3(&issuer, &policy_hash, &ordered_signers, &record_hashes)?;
        let signature = MajikSignatureRecordV3::sign(&payload, issuer_key, options)?;
        let id = uuid::Uuid::new_v4().to_string();
        Ok(Self {
            version: 3,
            id,
            issuer_signer_id: issuer,
            policy_hash: policy_hash.to_json(),
            ordered_signers,
            ordered_record_hashes: record_hashes.iter().map(MajikHash::to_json).collect(),
            created_at: signature.to_json().timestamp,
            signature: Box::new(signature.to_json()),
        })
    }

    /// Verify the attestation and require caller-trusted content verification for every participant.
    pub fn verify(
        &self,
        envelope: &MajikSignatureEnvelopeV3,
        expected_issuer: &ExpectedSignerV3,
        mut options: VerifyEnvelopeOptionsV3,
    ) -> R<SigningOrderVerificationV3> {
        if self.version != 3 || self.id.is_empty() || self.id.len() > 256 {
            return Err(MajikSignatureError::validation(
                "Malformed V3 signing-order attestation",
                Some("order"),
            ));
        }
        let policy = MajikHash::from_json(&self.policy_hash)?;
        let record_hashes = envelope
            .signatures()
            .iter()
            .map(MajikSignatureRecordV3::hash_for_chain)
            .collect::<R<Vec<_>>>()?;
        let actual_signers =
            envelope.signatures().iter().map(|record| record.signer_id().to_string()).collect::<Vec<_>>();
        let actual_hashes = record_hashes.iter().map(MajikHash::to_json).collect::<Vec<_>>();
        let order_matches = self.issuer_signer_id == envelope.policy().issuer_signer_id
            && self.ordered_signers == actual_signers
            && self.ordered_record_hashes == actual_hashes
            && envelope.verify_policy_integrity().valid
            && envelope.has_authenticated_signing_order();
        let payload = build_signing_order_payload_v3(
            &self.issuer_signer_id,
            &policy,
            &self.ordered_signers,
            &self.ordered_record_hashes.iter().map(MajikHash::from_json).collect::<R<Vec<_>>>()?,
        )?;
        let signature = MajikSignatureRecordV3::from_json((*self.signature).clone())?;
        let crypto = signature.verify(&payload, expected_issuer, options.now)?;
        options.require_trusted_signers = Some(true);
        options.allow_embedded_signers = false;
        let envelope_verification = envelope.verify(&options)?;
        let valid = crypto.valid
            && order_matches
            && envelope_verification.valid
            && envelope_verification.content_verified;
        let reason = if !crypto.valid {
            crypto.reason
        } else if !order_matches {
            Some("Signing-order attestation does not match the exact ordered V3 signature records".into())
        } else if !envelope_verification.valid {
            envelope_verification.reason.clone()
        } else if !envelope_verification.content_verified {
            Some("Original content is required to authenticate V3 signing order".into())
        } else {
            None
        };
        Ok(SigningOrderVerificationV3 {
            valid,
            cryptographically_valid: crypto.valid,
            order_matches,
            envelope_verification,
            reason,
        })
    }
}
