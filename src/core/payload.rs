//! Canonical signing-payload construction for legacy V1 and current V2 records.
//!
//! The V1 `PayloadFields` builder below preserves the legacy
//! `MAJIK_SIGNATURE_DOMAIN` and compact JSON layout
//! `{v,id,ts,ct,hash[,alh][,vu][,vch][,sch]}`. V2 uses the distinct
//! `build_signing_payload_v2` implementation and its algorithm/key-bound payload.
//! Field order and omission rules are protocol-critical and MUST NOT change.

use serde::Serialize;

use crate::core::constants::{
    MAJIK_SIGNATURE_ATTESTATION_DOMAIN, MAJIK_SIGNATURE_ATTESTATION_V2_DOMAIN, MAJIK_SIGNATURE_DOMAIN,
    MAJIK_SIGNATURE_VERSION, MAJIK_TSA_DOMAIN, MAJIK_TSA_V2_DOMAIN,
};
use crate::protocol::v1::types::{MajikSignatureJSON, MajikTsaPayload};

/// Inputs used to construct the legacy V1 canonical, domain-separated per-signer payload
/// (TypeScript `PayloadFields`).
///
/// Field order and omission semantics are protocol-critical: the V1 Ed25519
/// and ML-DSA-87 signatures cover the exact bytes returned by this builder.
#[derive(Debug, Clone, Default)]
pub struct PayloadFields<'a> {
    /// Signer fingerprint (serialized as `id`).
    pub signer_id: &'a str,
    /// ISO 8601 creation time (serialized as `ts`).
    pub timestamp: &'a str,
    /// Base64 SHA-256 of the content (serialized as `hash`).
    pub content_hash: &'a str,
    /// Advisory content type (serialized as `ct`; explicit `null` when absent).
    pub content_type: Option<&'a str>,
    /// Serialized as `alh` only when `Some`.
    pub allowlist_hash: Option<&'a str>,
    /// Serialized as `vu` only when `Some`.
    pub valid_until: Option<&'a str>,
    /// Serialized as `vch` only when `Some`.
    pub version_chain_hash: Option<&'a str>,
    /// Serialized as `sch` only when `Some`.
    pub session_context_hash: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalMeta<'a> {
    v: u8,
    id: &'a str,
    ts: &'a str,
    ct: Option<&'a str>,
    hash: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    alh: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vu: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vch: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sch: Option<&'a str>,
}

/// Build the legacy V1 canonical payload signed by both Ed25519 and ML-DSA-87.
pub fn build_signing_payload(fields: &PayloadFields<'_>) -> Vec<u8> {
    let meta = CanonicalMeta {
        v: MAJIK_SIGNATURE_VERSION,
        id: fields.signer_id,
        ts: fields.timestamp,
        ct: fields.content_type,
        hash: fields.content_hash,
        alh: fields.allowlist_hash,
        vu: fields.valid_until,
        vch: fields.version_chain_hash,
        sch: fields.session_context_hash,
    };
    // Serializing plain strings/ints to JSON cannot fail.
    let body = serde_json::to_vec(&meta).expect("canonical payload serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_SIGNATURE_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_SIGNATURE_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}

/// Build the canonical unsigned per-signer record used by signature-scoped TSA digests.
/// The TSA property is deliberately excluded to avoid a circular commitment.
pub fn build_signature_attestation_bytes(signature: &MajikSignatureJSON) -> Vec<u8> {
    #[derive(Serialize)]
    struct AttestationMeta<'a> {
        v: u8,
        id: &'a str,
        edpk: &'a str,
        mlpk: &'a str,
        hash: &'a str,
        ct: Option<&'a str>,
        ts: &'a str,
        ed: &'a str,
        ml: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        alh: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        vu: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        vch: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sch: Option<&'a str>,
    }

    let meta = AttestationMeta {
        v: signature.version,
        id: &signature.signer_id,
        edpk: &signature.signer_ed_public_key,
        mlpk: &signature.signer_ml_dsa_public_key,
        hash: &signature.content_hash,
        ct: signature.content_type.as_deref(),
        ts: &signature.timestamp,
        ed: &signature.ed_signature,
        ml: &signature.ml_dsa_signature,
        alh: signature.allowlist_hash.as_deref(),
        vu: signature.valid_until.as_deref(),
        vch: signature.version_chain_hash.as_deref(),
        sch: signature.session_context_hash.as_deref(),
    };
    let body = serde_json::to_vec(&meta).expect("signature attestation serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_SIGNATURE_ATTESTATION_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_SIGNATURE_ATTESTATION_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}

/// Build the canonical byte payload signed by a Trusted Timestamp Authority:
/// `MAJIK_TSA_DOMAIN` ‖ JSON of `{digest, nonce, timestamp, tsa}`.
pub fn build_tsa_canonical_bytes(payload: &MajikTsaPayload) -> Vec<u8> {
    let body = serde_json::to_vec(payload).expect("TSA payload serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_TSA_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_TSA_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}

/// V2 domain separator. It is distinct from the frozen V1 prefix.
pub const MAJIK_SIGNATURE_V2_DOMAIN: &str = "majik-signature-v2:";

/// Inputs used to build the canonical V2 per-signer signing payload.
#[derive(Debug, Clone)]
pub struct PayloadFieldsV2<'a> {
    pub signer_id: &'a str,
    pub algorithms: &'a [String],
    pub keys: &'a [crate::protocol::v2::types::SignerKeyEntry],
    pub timestamp: &'a str,
    pub content_type: Option<&'a str>,
    pub content_hash: &'a crate::core::hash::MajikHashJSON,
    pub allowlist_hash: Option<&'a crate::core::hash::MajikHashJSON>,
    pub policy_hash: Option<&'a crate::core::hash::MajikHashJSON>,
    pub valid_until: Option<&'a str>,
    pub version_chain_hash: Option<&'a crate::core::hash::MajikHashJSON>,
    pub session_context_hash: Option<&'a crate::core::hash::MajikHashJSON>,
}

#[derive(Serialize)]
struct CanonicalMetaV2<'a> {
    v: u8,
    id: &'a str,
    alg: &'a [String],
    keys: &'a [crate::protocol::v2::types::SignerKeyEntry],
    ts: &'a str,
    ct: Option<&'a str>,
    hash: &'a crate::core::hash::MajikHashJSON,
    #[serde(skip_serializing_if = "Option::is_none")]
    alh: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ph: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vu: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vch: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sch: Option<&'a crate::core::hash::MajikHashJSON>,
}

/// Build canonical V2 payload bytes with TypeScript-equivalent field order and optional omission.
pub fn build_signing_payload_v2(fields: &PayloadFieldsV2<'_>) -> Vec<u8> {
    let mut algorithms = fields.algorithms.to_vec();
    algorithms.sort();
    let mut keys = fields.keys.to_vec();
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    let meta = CanonicalMetaV2 {
        v: 2,
        id: fields.signer_id,
        alg: &algorithms,
        keys: &keys,
        ts: fields.timestamp,
        ct: fields.content_type,
        hash: fields.content_hash,
        alh: fields.allowlist_hash,
        ph: fields.policy_hash,
        vu: fields.valid_until,
        vch: fields.version_chain_hash,
        sch: fields.session_context_hash,
    };
    let body = serde_json::to_vec(&meta).expect("canonical V2 payload serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_SIGNATURE_V2_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_SIGNATURE_V2_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}

/// Canonical V2 signature-attestation metadata. The field order is wire-critical
/// and mirrors TypeScript `buildSignatureAttestationBytesV2`.
#[derive(Serialize)]
struct CanonicalSignatureAttestationV2<'a> {
    v: u8,
    #[serde(rename = "payloadVersion")]
    payload_version: u8,
    id: &'a str,
    keys: &'a [crate::protocol::v2::types::SignerKeyEntry],
    hash: &'a crate::core::hash::MajikHashJSON,
    ct: Option<&'a str>,
    ts: &'a str,
    signatures: &'a [crate::protocol::v2::types::SignatureEntry],
    #[serde(skip_serializing_if = "Option::is_none")]
    alh: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ph: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vu: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vch: Option<&'a crate::core::hash::MajikHashJSON>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sch: Option<&'a crate::core::hash::MajikHashJSON>,
}

/// Build the canonical V2 unsigned-signature attestation bytes used by
/// signature-scope TSA requests. Any attached TSA token is deliberately omitted.
pub fn build_signature_attestation_bytes_v2(
    signature: &crate::protocol::v2::types::MajikSignatureV2JSON,
) -> Vec<u8> {
    let mut keys = signature.keys.clone();
    keys.sort_by(|left, right| left.id.cmp(&right.id));
    let mut signatures = signature.signatures.clone();
    signatures.sort_by(|left, right| left.alg.cmp(&right.alg));
    let meta = CanonicalSignatureAttestationV2 {
        v: 2,
        payload_version: signature.payload_version,
        id: &signature.signer_id,
        keys: &keys,
        hash: &signature.content_hash,
        ct: signature.content_type.as_deref(),
        ts: &signature.timestamp,
        signatures: &signatures,
        alh: signature.allowlist_hash.as_ref(),
        ph: signature.policy_hash.as_ref(),
        vu: signature.valid_until.as_deref(),
        vch: signature.version_chain_hash.as_ref(),
        sch: signature.session_context_hash.as_ref(),
    };
    let body = serde_json::to_vec(&meta).expect("V2 signature attestation serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_SIGNATURE_ATTESTATION_V2_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_SIGNATURE_ATTESTATION_V2_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}

#[derive(Serialize)]
struct CanonicalTsaDigestV2<'a> {
    alg: &'a str,
    hash: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a crate::protocol::v1::types::TsaDigestScope>,
}

#[derive(Serialize)]
struct CanonicalTsaPayloadV2<'a> {
    digest: CanonicalTsaDigestV2<'a>,
    nonce: &'a str,
    timestamp: &'a str,
    tsa: &'a crate::protocol::v2::types::TsaIdentityV2,
}

/// Build the canonical V2 TSA payload bytes. JSON member order and the domain
/// prefix are an interoperability contract with the TypeScript implementation.
pub fn build_tsa_canonical_bytes_v2(payload: &crate::protocol::v2::types::MajikTsaPayloadV2) -> Vec<u8> {
    let meta = CanonicalTsaPayloadV2 {
        digest: CanonicalTsaDigestV2 {
            alg: &payload.digest.hash.alg,
            hash: &payload.digest.hash.hash,
            scope: payload.digest.scope.as_ref(),
        },
        nonce: &payload.nonce,
        timestamp: &payload.timestamp,
        tsa: &payload.tsa,
    };
    let body = serde_json::to_vec(&meta).expect("V2 TSA payload serialization is infallible");
    let mut out = Vec::with_capacity(MAJIK_TSA_V2_DOMAIN.len() + body.len());
    out.extend_from_slice(MAJIK_TSA_V2_DOMAIN.as_bytes());
    out.extend_from_slice(&body);
    out
}
