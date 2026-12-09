//! V2 multi-signature envelope runtime.
//!
//! This is the Rust counterpart of TypeScript `protocol/v2/envelope.ts`.
//! The first Rust increment provides strict V2 JSON parsing, signature-set
//! consistency, immutable signature append, and trusted-key verification.
//!
//! V2 policy, seal, revision-chain, anchor verification, MJKSIG-CBOR V2
//! conversion, and migration of complete V1 envelopes are intentionally not
//! implied by this subset. Those operations must be ported with their exact
//! canonical preimages before an envelope is considered fully verified.

use std::collections::{HashMap, HashSet};

use jiff::Timestamp;

use crate::core::constants::{MAX_ENVELOPE_BYTES, MAX_SIGNATURES_PER_ENVELOPE};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{ExpectedSignerV2, MultiSigEnvelopeV2JSON, VerificationResultV2};

type R<T> = MajikSignatureResult<T>;

/// Strictly parsed V2 envelope with owned signature records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureEnvelopeV2 {
    json: MultiSigEnvelopeV2JSON,
    records: Vec<MajikSignatureRecordV2>,
}

impl MajikSignatureEnvelopeV2 {
    /// Construct an empty V2 envelope with no signature or policy metadata.
    pub fn empty() -> Self {
        Self {
            json: MultiSigEnvelopeV2JSON {
                version: 2,
                alg: Vec::new(),
                policy: None,
                signatures: Vec::new(),
                seal: None,
                chain_anchors: None,
                file_versions: None,
            },
            records: Vec::new(),
        }
    }

    /// Parse a typed V2 JSON envelope and validate every signature record.
    ///
    /// The top-level algorithm list must exactly equal the sorted union of the
    /// algorithms declared by all signer records. This prevents a caller from
    /// hiding, adding, or reordering an algorithm at the envelope boundary.
    pub fn from_json(input: MultiSigEnvelopeV2JSON) -> R<Self> {
        if input.version != 2 {
            return Err(MajikSignatureError::validation("V2 envelope version must be 2", Some("version")));
        }

        let serialized = serde_json::to_vec(&input).map_err(|error| {
            MajikSignatureError::serialization_with_cause(
                "Failed to serialize V2 envelope for size validation",
                error,
            )
        })?;
        if serialized.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization("V2 envelope exceeds the maximum supported size"));
        }
        if input.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V2 envelope signature count exceeds the configured limit",
                Some("signatures"),
            ));
        }

        let mut signer_ids = HashSet::with_capacity(input.signatures.len());
        let mut algorithms = HashSet::new();
        let mut records = Vec::with_capacity(input.signatures.len());

        for (index, signature_json) in input.signatures.iter().cloned().enumerate() {
            let record = MajikSignatureRecordV2::from_json(signature_json).map_err(|error| {
                MajikSignatureError::validation(
                    format!("V2 envelope signature at index {index} is invalid: {error}"),
                    Some("signatures"),
                )
            })?;

            if !signer_ids.insert(record.signer_id().to_string()) {
                return Err(MajikSignatureError::validation(
                    "V2 envelope contains duplicate signer identities",
                    Some("signatures"),
                ));
            }

            algorithms.extend(record.algorithms());
            records.push(record);
        }

        let mut derived_algorithms: Vec<String> = algorithms.into_iter().collect();
        derived_algorithms.sort();

        if input.alg != derived_algorithms {
            return Err(MajikSignatureError::validation(
                "V2 envelope alg must equal the sorted union of signer algorithms",
                Some("alg"),
            ));
        }

        Ok(Self { json: input, records })
    }

    /// Parse a JSON string while enforcing a byte limit before deserialization.
    pub fn from_json_str(input: &str) -> R<Self> {
        if input.len() > MAX_ENVELOPE_BYTES {
            return Err(MajikSignatureError::serialization(
                "V2 envelope JSON exceeds the maximum supported size",
            ));
        }
        let value: MultiSigEnvelopeV2JSON = serde_json::from_str(input).map_err(|error| {
            MajikSignatureError::serialization_with_cause("V2 envelope payload is not valid JSON", error)
        })?;
        Self::from_json(value)
    }

    /// Return a detached JSON snapshot of the envelope.
    pub fn to_json(&self) -> MultiSigEnvelopeV2JSON {
        self.json.clone()
    }

    /// Return the validated signature records in envelope order.
    pub fn signatures(&self) -> &[MajikSignatureRecordV2] {
        &self.records
    }

    /// Return the sorted union of algorithms used by the contained records.
    pub fn algorithms(&self) -> &[String] {
        &self.json.alg
    }

    /// Whether the envelope currently contains a seal record.
    ///
    /// This is a structural indicator only; it does not verify the seal.
    pub fn is_sealed(&self) -> bool {
        self.json.seal.is_some()
    }

    /// Append a signature immutably, rejecting sealed or policy-managed envelopes.
    ///
    /// Policy-aware signing must use the full V2 policy implementation. This
    /// base API refuses to append to policy-bearing envelopes rather than
    /// bypassing signer or algorithm authorization.
    pub fn with_signature(&self, signature: &MajikSignatureRecordV2) -> R<Self> {
        if self.is_sealed() {
            return Err(MajikSignatureError::validation(
                "Cannot append a signature to a sealed V2 envelope",
                Some("seal"),
            ));
        }
        if self.json.policy.is_some() {
            return Err(MajikSignatureError::validation(
                "Policy-bearing V2 envelopes require policy-aware signing",
                Some("policy"),
            ));
        }
        if self.records.len() >= MAX_SIGNATURES_PER_ENVELOPE {
            return Err(MajikSignatureError::validation(
                "V2 envelope signature count exceeds the configured limit",
                Some("signatures"),
            ));
        }
        if self.records.iter().any(|entry| entry.signer_id() == signature.signer_id()) {
            return Err(MajikSignatureError::validation(
                "V2 envelope already contains a signature from this signer",
                Some("signatures"),
            ));
        }

        let mut next = self.json.clone();
        next.signatures.push(signature.to_json());
        let mut algorithms = self.json.alg.clone();
        algorithms.extend(signature.algorithms());
        algorithms.sort();
        algorithms.dedup();
        next.alg = algorithms;
        Self::from_json(next)
    }

    /// Verify each signature against an independently supplied trusted signer map.
    ///
    /// This verifies signer records only. It does not verify an envelope policy,
    /// seal, chain anchor, or revision chain; callers must not treat this result
    /// as a substitute for those separate checks.
    pub fn verify_signatures(
        &self,
        content: &[u8],
        trusted_signers: &HashMap<String, ExpectedSignerV2>,
        now: Option<Timestamp>,
    ) -> R<Vec<VerificationResultV2>> {
        if self.records.is_empty() {
            return Err(MajikSignatureError::validation(
                "Cannot verify an envelope without signatures",
                Some("signatures"),
            ));
        }

        let mut results = Vec::with_capacity(self.records.len());
        for record in &self.records {
            let trusted = trusted_signers.get(record.signer_id()).ok_or_else(|| {
                MajikSignatureError::validation(
                    format!("No trusted public keys were supplied for signer {}", record.signer_id()),
                    Some("expectedSigner"),
                )
            })?;
            if trusted.signer_id != record.signer_id() {
                return Err(MajikSignatureError::validation(
                    "Trusted signer map key does not match the trusted signer identity",
                    Some("expectedSigner"),
                ));
            }
            results.push(record.verify(content, trusted, now)?);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_empty_v2_envelope_with_empty_algorithm_union() {
        let envelope = MajikSignatureEnvelopeV2::empty();
        let json = envelope.to_json();
        assert_eq!(json.version, 2);
        assert!(json.alg.is_empty());
        assert!(json.signatures.is_empty());
        assert!(!envelope.is_sealed());
    }

    #[test]
    fn rejects_envelope_algorithm_union_mismatch() {
        let mut json = MajikSignatureEnvelopeV2::empty().to_json();
        json.alg.push("classic:ed25519".into());
        let error = MajikSignatureEnvelopeV2::from_json(json).unwrap_err();
        assert!(error.to_string().contains("sorted union"));
    }
}
