//! Version-neutral structural contracts for versioned signature records and envelopes.

/// Logical signature protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolVersion {
    /// Historical fixed-profile record protocol.
    V1,
    /// Historical algorithm-agile record/envelope protocol.
    V2,
    /// Deterministic-CBOR issuer-policy and authenticated-chain protocol.
    V3,
}

impl ProtocolVersion {
    /// Return the logical wire version.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }
}

/// Capability advertised by one protocol implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtocolCapability {
    /// Create and verify standalone signature records.
    SignatureRecords,
    /// Multi-signer envelope model and verification.
    MultiSignatureEnvelope,
    /// Issuer-authenticated participant and algorithm policy.
    IssuerPolicy,
    /// Deterministic-CBOR logical wire representation.
    DeterministicCbor,
    /// Sequential immutable-record predecessor chaining.
    AuthenticatedSigningOrder,
    /// Authenticated envelope snapshot seals.
    AuthenticatedSeals,
    /// Caller-configured signer identity and key lifecycle.
    CallerTrust,
    /// Request-bound timestamp authority evidence.
    TrustedTimestamps,
    /// Authenticated multi-file manifest.
    AuthenticatedManifest,
    /// Buffered and streaming multi-file operations.
    BatchOperations,
    /// Session/challenge-bound participant context.
    SessionContext,
    /// Immutable file revision chains.
    RevisionChains,
    /// External chain-anchor evidence verification.
    ChainAnchors,
}

/// Static descriptor for a protocol implementation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolImplementationDescriptor {
    /// Logical protocol version.
    pub version: ProtocolVersion,
    /// Stable implementation name.
    pub name: String,
    /// Advertised capabilities. This is descriptive, not a security assertion.
    pub capabilities: Vec<ProtocolCapability>,
    /// Whether the implementation is permitted for new signatures by the host.
    pub can_sign: bool,
    /// Whether the implementation can verify historical records.
    pub can_verify: bool,
}

/// Minimal structural contract shared by versioned signature-record implementations.
pub trait VersionedSignatureRecordContract {
    /// Logical protocol version represented by this record.
    fn protocol_version(&self) -> ProtocolVersion;
    /// Signer identity/fingerprint.
    fn signer_id(&self) -> &str;
    /// Canonical algorithm identifiers carried by this record.
    fn algorithms(&self) -> Vec<String>;
}

/// Minimal structural contract shared by versioned envelope implementations.
///
/// Protocol-specific validation, trust and mutation semantics remain in the
/// concrete version module; this trait does not make those semantics interchangeable.
pub trait VersionedEnvelopeContract {
    /// Logical protocol version represented by this envelope.
    fn protocol_version(&self) -> ProtocolVersion;
    /// Number of immutable signature records represented by the envelope.
    fn signature_count(&self) -> usize;
    /// Sorted union of algorithms used by records in the envelope.
    fn algorithms(&self) -> Vec<String>;
}
