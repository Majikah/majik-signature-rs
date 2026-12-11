//! Strongly typed in-memory models for the shared CBOR wire adapter.
//!
//! This mirrors `core/cbor/types.ts`. Byte fields are owned `Vec<u8>` values
//! representing CBOR byte strings (not JSON integer arrays). The encoder in
//! `cbor.rs` / `cbor_wire.rs` remains responsible for emitting native CBOR
//! byte strings and validating protocol-specific lengths.
//!
//! These models describe the current V1 CBOR schema. They do not change the
//! signed payload, signature algorithms, or canonical verification rules.

/// CBOR-native representation of a V1 signature record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureCbor {
    /// Signature record version; currently 1.
    pub version: u8,
    /// Raw 32-byte Majik Key fingerprint.
    pub signer_id: Vec<u8>,
    /// Raw Ed25519 public key (32 bytes).
    pub signer_ed_public_key: Vec<u8>,
    /// Raw ML-DSA-87 public key (2,592 bytes).
    pub signer_ml_dsa_public_key: Vec<u8>,
    /// Raw SHA-256 content digest (32 bytes).
    pub content_hash: Vec<u8>,
    /// Advisory content type.
    pub content_type: Option<String>,
    /// ISO 8601 signing timestamp.
    pub timestamp: String,
    /// Raw Ed25519 signature (64 bytes).
    pub ed_signature: Vec<u8>,
    /// Raw ML-DSA-87 signature (4,627 bytes).
    pub ml_dsa_signature: Vec<u8>,
    /// Optional raw SHA-256 allowlist commitment (32 bytes).
    pub allowlist_hash: Option<Vec<u8>>,
    /// Optional ISO 8601 expiration time.
    pub valid_until: Option<String>,
    /// Optional raw SHA-256 revision-chain commitment (32 bytes).
    pub version_chain_hash: Option<Vec<u8>>,
    /// Optional raw SHA-256 SignRoom session-context commitment (32 bytes).
    pub session_context_hash: Option<Vec<u8>>,
    /// Optional CBOR-native trusted timestamp record.
    pub tsa: Option<Box<MajikTimestampCbor>>,
}

/// Compact CBOR signature representation without embedded public keys.
///
/// Public keys must be resolved through a trusted source during verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikSignatureCompactCbor {
    /// Compact record version; currently 1.
    pub v: u8,
    /// Raw 32-byte signer fingerprint.
    pub signer_id: Vec<u8>,
    /// Raw SHA-256 content digest (32 bytes).
    pub content_hash: Vec<u8>,
    /// Advisory content type.
    pub content_type: Option<String>,
    /// ISO 8601 signing timestamp.
    pub timestamp: String,
    /// Raw Ed25519 signature (64 bytes).
    pub ed_signature: Vec<u8>,
    /// Raw ML-DSA-87 signature (4,627 bytes).
    pub ml_dsa_signature: Vec<u8>,
    /// Optional raw SHA-256 allowlist commitment (32 bytes).
    pub allowlist_hash: Option<Vec<u8>>,
    /// Optional ISO 8601 expiration time.
    pub valid_until: Option<String>,
    /// Optional raw SHA-256 revision-chain commitment (32 bytes).
    pub version_chain_hash: Option<Vec<u8>>,
    /// Optional raw SHA-256 SignRoom session-context commitment (32 bytes).
    pub session_context_hash: Option<Vec<u8>>,
}

/// CBOR wire representation of one expected signer in an allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedSignerCbor {
    /// Raw 32-byte signer fingerprint.
    pub signer_id: Vec<u8>,
    /// Raw Ed25519 public key (32 bytes).
    pub ed_public_key: Vec<u8>,
    /// Raw ML-DSA-87 public key (2,592 bytes).
    pub ml_dsa_public_key: Vec<u8>,
}

/// Digest scopes supported by the V1 trusted-timestamp wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsaDigestScopeCbor {
    /// Timestamp commits to the content digest.
    Content,
    /// Timestamp commits to the unsigned signer record.
    Signature,
}

/// CBOR-native digest descriptor used by V1 TSA records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaDigestCbor {
    /// The V1 TSA digest algorithm; currently SHA-256.
    pub algorithm: String,
    /// Raw digest bytes (32 bytes for SHA-256).
    pub value: Vec<u8>,
    /// Optional scope; omitted for legacy content-scope timestamps.
    pub scope: Option<TsaDigestScopeCbor>,
}

/// TSA identity bound into a timestamp payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaSignerCbor {
    /// Stable TSA service identifier.
    pub id: String,
    /// Raw 32-byte fingerprint of the TSA signing key.
    pub signer_fingerprint: Vec<u8>,
}

/// CBOR wire representation of a TSA-signed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikTsaPayloadCbor {
    /// Digest descriptor attested to by the TSA.
    pub digest: TsaDigestCbor,
    /// Raw server-generated nonce (32 bytes in the current implementation).
    pub nonce: Vec<u8>,
    /// ISO 8601 server-authoritative timestamp.
    pub timestamp: String,
    /// Timestamp-authority identity included in the payload.
    pub tsa: TsaSignerCbor,
}

/// CBOR wire representation of a complete trusted-timestamp record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikTimestampCbor {
    /// Timestamp record version; currently 1.
    pub version: u8,
    /// Unique issuance identifier (UUID).
    pub id: String,
    /// TSA payload authenticated by the nested signature.
    pub payload: MajikTsaPayloadCbor,
    /// Hybrid signature over the TSA payload.
    pub signature: Box<MajikSignatureCbor>,
}

/// CBOR wire representation of one revision-chain entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVersionCbor {
    /// Sequential, 1-indexed revision number.
    pub version: u64,
    /// ISO 8601 revision timestamp.
    pub timestamp: String,
    /// Raw SHA-256 digest of the revision's content (32 bytes).
    pub content_hash: Vec<u8>,
    /// Optional raw SHA-256 digest of the previous entry (32 bytes).
    pub previous_version_hash: Option<Vec<u8>>,
    /// Optional raw 32-byte fingerprint of the creator.
    pub created_by: Option<Vec<u8>>,
    /// Optional human-readable revision note.
    pub message: Option<String>,
}

/// CBOR-native multi-signature envelope representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiSigEnvelopeCbor {
    /// Top-level envelope schema version; currently 1.
    pub version: u8,
    /// Optional allowlist of permitted signers.
    pub allowlist: Option<Vec<ExpectedSignerCbor>>,
    /// Optional raw 32-byte fingerprint of the allowlist issuer.
    pub allowlist_signer_id: Option<Vec<u8>>,
    /// Per-signer CBOR signature records.
    pub signatures: Vec<MajikSignatureCbor>,
    /// Optional raw SHA3-512 seal digest (64 bytes).
    pub seal_hash: Option<Vec<u8>>,
    /// Optional ISO 8601 timestamp recorded when the envelope was sealed.
    pub seal_timestamp: Option<String>,
    /// Optional raw 32-byte sealer fingerprint.
    pub sealed_by: Option<Vec<u8>>,
    /// Optional chain-anchor records.
    pub chain_anchors: Option<Vec<MajikChainAnchorCbor>>,
    /// Optional CBOR-native revision history.
    pub file_versions: Option<Vec<FileVersionCbor>>,
}

/// Name used by the TypeScript type alias for the serialized envelope model.
pub type MajikSignatureEnvelopeCbor = MultiSigEnvelopeCbor;

/// One file entry in a CBOR-native batch manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapEntryCbor {
    /// Relative POSIX-normalized file path.
    pub path: String,
    /// Raw SHA-256 content digest (32 bytes).
    pub content_hash: Vec<u8>,
    /// Optional content size in bytes.
    pub size: Option<u64>,
    /// Optional descriptive MIME type.
    pub mime_type: Option<String>,
    /// CBOR-native detached signature envelope.
    pub envelope: MajikSignatureEnvelopeCbor,
}

/// CBOR-native representation of a version-1 .mjksmap manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjksMapCbor {
    /// Manifest schema version; currently 1.
    pub version: u8,
    /// ISO 8601 manifest creation timestamp.
    pub created_at: String,
    /// Detached signature entries.
    pub entries: Vec<MjksMapEntryCbor>,
}

/// CBOR-native chain-anchor digest descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikChainAnchorDigestCbor {
    /// Digest algorithm identifier; currently `SHA3-512`.
    pub algorithm: String,
    /// Raw 64-byte SHA3-512 seal digest.
    pub value: Vec<u8>,
}

/// CBOR-native chain-anchor payload; the digest uses the same structured
/// `{ algorithm, value }` shape as TypeScript `MajikChainAnchorPayloadCBOR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikChainAnchorPayloadCbor {
    /// Blockchain or ledger name used for the external commitment.
    pub chain: String,
    /// Network identifier on which the transaction was confirmed.
    pub network: String,
    /// Structured digest committed to by the chain transaction.
    pub digest: MajikChainAnchorDigestCbor,
}

/// CBOR-native chain-anchor metadata stored inside a MJKSMAP/MJKSIG envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikChainAnchorCbor {
    /// Anchor record version; currently 1.
    pub version: u8,
    /// Application-level identifier for this anchor.
    pub id: String,
    /// Chain, network, and digest committed to by the anchor transaction.
    pub payload: MajikChainAnchorPayloadCbor,
    /// Exact memo string written on-chain.
    pub memo: String,
    /// Base58 transaction signature, kept as text.
    pub tx_signature: String,
    /// Null until the chain confirms the transaction.
    pub slot: Option<u64>,
    /// Unix seconds; null until confirmed.
    pub block_time: Option<u64>,
    /// ISO 8601 confirmation time; null until confirmed.
    pub confirmed_at: Option<String>,
    /// Current confirmation state recorded for the anchor.
    pub status: crate::anchor::types::MajikChainAnchorStatus,
}
