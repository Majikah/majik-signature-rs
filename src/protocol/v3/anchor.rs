//! Chain-neutral requests and caller-supplied evidence verification for V3 sealed envelopes.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{MajikHash, MajikHashJSON};
use crate::core::time::to_iso_string;
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::types::ExpectedSignerV3;

type R<T> = MajikSignatureResult<T>;

/// Chain-neutral domain separator for a request bound to one authenticated V3 seal snapshot.
pub const MAJIK_CHAIN_ANCHOR_REQUEST_V3_DOMAIN: &str = "majikah-chain-anchor-request-v3:";

/// Request to prove that one exact sealed V3 envelope snapshot is anchored externally.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainAnchorRequestV3 {
    /// Request schema version, fixed to 3.
    pub version: u8,
    /// Unique caller-generated request identifier.
    pub request_id: String,
    /// Caller-defined target chain identifier.
    pub chain_id: String,
    /// Caller-defined network identifier.
    pub network_id: String,
    /// Exact authenticated envelope snapshot hash from the V3 seal.
    pub snapshot_hash: MajikHashJSON,
    /// Caller-generated 32-byte nonce in canonical Base64.
    pub nonce: String,
    /// Request creation timestamp.
    pub requested_at: String,
}

/// Provider-returned evidence for a chain anchor request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainAnchorEvidenceV3 {
    /// Request identifier echoed by the provider.
    pub request_id: String,
    /// Chain identifier on which inclusion is claimed.
    pub chain_id: String,
    /// Network identifier on which inclusion is claimed.
    pub network_id: String,
    /// Exact snapshot hash included by the provider.
    pub snapshot_hash: MajikHashJSON,
    /// Provider-defined transaction or anchor identifier.
    pub transaction_id: String,
    /// Block hash or provider-specific finalized checkpoint hash.
    pub block_hash: String,
    /// Claimed confirmation depth.
    pub confirmations: u64,
    /// Provider's finality assertion.
    pub finalized: bool,
    /// Optional opaque inclusion proof bytes, Base64 encoded.
    pub inclusion_proof: Option<String>,
}

/// Result returned by a caller-supplied chain evidence verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEvidenceResultV3 {
    /// Whether the evidence verifier cryptographically accepted the proof.
    pub valid: bool,
    /// Whether the provider established inclusion.
    pub included: bool,
    /// Verified confirmation depth.
    pub confirmations: u64,
    /// Whether finality was established under provider rules.
    pub finalized: bool,
    /// Provider-defined safe diagnostic.
    pub reason: Option<String>,
}

/// Caller-owned verifier for evidence obtained from a chain or external anchoring system.
///
/// Implementations may consult their own RPC, indexer, archive or proof service.
/// The SDK does not perform implicit network calls or submit transactions.
pub trait ChainEvidenceVerifier: Send + Sync + std::fmt::Debug {
    /// Verify inclusion/finality evidence for the exact requested sealed snapshot.
    fn verify_evidence(
        &self,
        request: &ChainAnchorRequestV3,
        evidence: &ChainAnchorEvidenceV3,
    ) -> R<ChainEvidenceResultV3>;
}

/// Overall chain-anchor verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAnchorVerificationV3 {
    /// Overall request, evidence, chain/network and confirmation-policy result.
    pub valid: bool,
    /// Whether the caller's evidence verifier accepted the proof.
    pub evidence_valid: bool,
    /// Whether the external verifier established inclusion.
    pub included: bool,
    /// Whether the configured minimum confirmation depth was reached.
    pub confirmations_satisfied: bool,
    /// Whether provider finality was established.
    pub finalized: bool,
    /// Verified confirmation depth.
    pub confirmations: u64,
    /// Explanation for failure.
    pub reason: Option<String>,
}

/// Build the canonical domain-separated preimage for one V3 chain-anchor request.
pub fn build_chain_anchor_request_payload_v3(request: &ChainAnchorRequestV3) -> R<Vec<u8>> {
    validate_request(request)?;
    let snapshot = MajikHash::from_json(&request.snapshot_hash)?.to_cbor();
    let nonce = B64.decode(&request.nonce).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "Chain-anchor nonce must be canonical Base64",
            Some("nonce"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    let body = encode_deterministic_cbor(&CborValue::Map(vec![
        ("version".into(), CborValue::Integer(3)),
        ("requestId".into(), CborValue::Text(request.request_id.clone())),
        ("chainId".into(), CborValue::Text(request.chain_id.clone())),
        ("networkId".into(), CborValue::Text(request.network_id.clone())),
        (
            "snapshotHash".into(),
            CborValue::Map(vec![
                ("alg".into(), CborValue::Text(snapshot.alg)),
                ("hash".into(), CborValue::Bytes(snapshot.hash)),
            ]),
        ),
        ("nonce".into(), CborValue::Bytes(nonce)),
        ("requestedAt".into(), CborValue::Text(request.requested_at.clone())),
    ]))
    .map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 chain-anchor request", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_CHAIN_ANCHOR_REQUEST_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_CHAIN_ANCHOR_REQUEST_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Build a nonce-bound request for the exact snapshot hash carried by a V3 envelope seal.
pub fn create_chain_anchor_request_v3(
    envelope: &MajikSignatureEnvelopeV3,
    chain_id: String,
    network_id: String,
) -> R<ChainAnchorRequestV3> {
    if !envelope.is_sealed() {
        return Err(MajikSignatureError::verification(
            "A V3 chain-anchor request requires an authenticated envelope seal",
        ));
    }
    bounded_id(&chain_id, "chainId")?;
    bounded_id(&network_id, "networkId")?;
    let seal =
        envelope.seal().ok_or_else(|| MajikSignatureError::verification("V3 envelope seal is missing"))?;
    let seal_result = envelope.verify_seal(None);
    if !seal_result.cryptographically_valid {
        return Err(MajikSignatureError::verification(
            "V3 chain-anchor requests require a cryptographically valid seal snapshot",
        ));
    }
    let snapshot_hash = MajikHash::from_json(&seal.snapshot_hash)?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| {
        MajikSignatureError::with_cause("Unable to generate V3 chain-anchor nonce", error)
    })?;
    let request = ChainAnchorRequestV3 {
        version: 3,
        request_id: uuid::Uuid::new_v4().to_string(),
        chain_id,
        network_id,
        snapshot_hash: snapshot_hash.to_json(),
        nonce: B64.encode(nonce),
        requested_at: to_iso_string(jiff::Timestamp::now()),
    };
    build_chain_anchor_request_payload_v3(&request)?;
    Ok(request)
}

/// Verify that evidence proves inclusion of the exact sealed envelope snapshot requested.
pub fn verify_chain_anchor_evidence_v3(
    request: &ChainAnchorRequestV3,
    evidence: &ChainAnchorEvidenceV3,
    minimum_confirmations: u64,
    expected_chain_id: &str,
    expected_network_id: &str,
    verifier: &dyn ChainEvidenceVerifier,
) -> R<ChainAnchorVerificationV3> {
    build_chain_anchor_request_payload_v3(request)?;
    if evidence.request_id != request.request_id
        || evidence.chain_id != request.chain_id
        || evidence.network_id != request.network_id
        || evidence.chain_id != expected_chain_id
        || evidence.network_id != expected_network_id
        || !MajikHash::from_json(&evidence.snapshot_hash)?
            .equals(&MajikHash::from_json(&request.snapshot_hash)?)
    {
        return Ok(ChainAnchorVerificationV3 {
            valid: false,
            evidence_valid: false,
            included: false,
            confirmations_satisfied: false,
            finalized: false,
            confirmations: 0,
            reason: Some(
                "Chain-anchor evidence does not match the exact request, chain, network or snapshot hash"
                    .into(),
            ),
        });
    }
    bounded_id(&evidence.transaction_id, "transactionId")?;
    bounded_id(&evidence.block_hash, "blockHash")?;
    if let Some(proof) = &evidence.inclusion_proof {
        let bytes = B64.decode(proof).map_err(|error| {
            MajikSignatureError::validation_with_cause(
                "Chain-anchor inclusionProof must be canonical Base64",
                Some("inclusionProof"),
                MajikSignatureError::with_cause("Base64 decoding failed", error),
            )
        })?;
        if B64.encode(&bytes) != *proof || bytes.len() > 4 * 1024 * 1024 {
            return Err(MajikSignatureError::validation(
                "Chain-anchor inclusionProof must be canonical and bounded",
                Some("inclusionProof"),
            ));
        }
    }
    let provider = verifier.verify_evidence(request, evidence)?;
    let confirmations_satisfied = provider.confirmations >= minimum_confirmations;
    let valid = provider.valid && provider.included && confirmations_satisfied && provider.finalized;
    let reason = if !provider.valid {
        provider.reason.clone().or_else(|| Some("External chain evidence verifier rejected the proof".into()))
    } else if !provider.included {
        Some("External evidence does not prove snapshot inclusion".into())
    } else if !confirmations_satisfied {
        Some("External anchor has insufficient confirmation depth".into())
    } else if !provider.finalized {
        Some("External anchor has not reached provider-established finality".into())
    } else {
        None
    };
    Ok(ChainAnchorVerificationV3 {
        valid,
        evidence_valid: provider.valid,
        included: provider.included,
        confirmations_satisfied,
        finalized: provider.finalized,
        confirmations: provider.confirmations,
        reason,
    })
}

fn bounded_id(value: &str, field: &str) -> R<()> {
    if value.is_empty() || value.len() > 256 || value.trim() != value || value.bytes().any(|byte| byte == 0) {
        return Err(MajikSignatureError::validation(
            format!("Chain-anchor {field} must be a bounded identifier"),
            Some(field),
        ));
    }
    Ok(())
}
fn validate_request(request: &ChainAnchorRequestV3) -> R<()> {
    if request.version != 3 {
        return Err(MajikSignatureError::validation(
            "Chain-anchor request version must be 3",
            Some("version"),
        ));
    }
    bounded_id(&request.request_id, "requestId")?;
    bounded_id(&request.chain_id, "chainId")?;
    bounded_id(&request.network_id, "networkId")?;
    // Parsing enforces the registered digest length, so a valid MajikHash cannot be empty.
    MajikHash::from_json(&request.snapshot_hash)?;
    let nonce = B64.decode(&request.nonce).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "Chain-anchor nonce must be canonical Base64 for 32 bytes",
            Some("nonce"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if nonce.len() != 32 || B64.encode(&nonce) != request.nonce {
        return Err(MajikSignatureError::validation(
            "Chain-anchor nonce must be canonical Base64 for 32 bytes",
            Some("nonce"),
        ));
    }
    if request.requested_at.is_empty() || request.requested_at.len() > 64 {
        return Err(MajikSignatureError::validation(
            "Chain-anchor requestedAt must be bounded",
            Some("requestedAt"),
        ));
    }
    Ok(())
}

/// Ensure a caller-owned sealer descriptor identifies the participant who authenticated the seal.
pub fn expected_sealer_participant_v3(
    envelope: &MajikSignatureEnvelopeV3,
    expected: &ExpectedSignerV3,
) -> R<bool> {
    let Some(seal) = envelope.seal() else { return Ok(false) };
    let Some(record) = envelope.signatures().iter().find(|record| record.signer_id() == seal.sealed_by)
    else {
        return Ok(false);
    };
    let json = record.to_json();
    let mut keys = json.keys;
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    let mut expected_keys = expected.keys.clone();
    expected_keys.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(expected.signer_id == seal.sealed_by && keys == expected_keys)
}
