//! Version-3 protocol surface. V3 remains isolated from legacy V1/V2 routes.

pub mod anchor;
pub mod batch;
pub mod embed;
pub mod envelope;
pub mod handler;
pub mod migration;
pub mod mjksmap;
pub mod order;
pub mod policy;
pub mod revisions;
pub mod session;
pub mod signature;
pub mod tsa;
pub mod types;

pub use embed::{
    EnvelopeInputV3, FileVerificationV3, MajikSignatureEmbedV3, SignFileDetachedV3Result, SignFileV3Options,
    SignFileV3Result, VerifyFileV3Options,
};
pub use envelope::{
    build_envelope_seal_payload_v3, build_envelope_snapshot_payload_v3, MajikSignatureEnvelopeV3,
    MAJIK_ENVELOPE_SEAL_V3_DOMAIN, MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN, V3_ENVELOPE_SEAL_CONTENT_TYPE,
};
pub use handler::{CoSignV3Options, CreateEnvelopeV3Options, MajikSignatureV3};
pub use migration::{
    preserve_legacy_artifact_for_v3, verify_legacy_artifact_evidence_v3, LegacyArtifactEncodingV3,
    LegacyArtifactEvidenceV3, LegacyMigrationVerificationV3, LegacySourceVersionV3,
    PreserveLegacyArtifactOptionsV3, MAJIK_LEGACY_PRESERVATION_V3_DOMAIN,
};
pub use order::{
    build_signing_order_payload_v3, MajikSignatureOrderV3, SigningOrderVerificationV3,
    MAJIK_SIGNATURE_ORDER_V3_DOMAIN,
};
pub use policy::{
    assert_signer_authorized_v3, build_envelope_policy_payload_v3, canonicalize_envelope_policy_v3,
    evaluate_policy_requirements_v3, hash_envelope_policy_v3, PolicyEvaluationOptionsV3,
    MAJIK_ENVELOPE_POLICY_V3_DOMAIN,
};
pub use revisions::{
    build_revision_descriptor_payload_v3, RevisionChainV3, RevisionDescriptorV3, MAJIK_REVISION_V3_DOMAIN,
};
pub use signature::MajikSignatureRecordV3;
pub use types::*;

pub use tsa::{
    build_signature_attestation_payload_v3, build_timestamp_policy_payload_v3, build_tsa_canonical_bytes_v3,
    MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN, MAJIK_TSA_POLICY_V3_DOMAIN, MAJIK_TSA_V3_DOMAIN,
};

pub use mjksmap::{
    build_mjksmap_root_payload_v3, normalize_mjksmap_path_v3, CreateMjksMapV3Options, MjksMapEntryV3,
    MjksMapEntryVerificationV3, MjksMapFileV3, MjksMapResolveResultV3, MjksMapResolveStatusV3, MjksMapV3,
    MjksMapV3JSON, MjksMapVerificationV3, MAJIK_MJKSMAP_V3_DOMAIN, MJKSMAP_V3_CONTENT_TYPE,
    MJKSMAP_V3_ROOT_HASH_ALGORITHM,
};

pub use anchor::{
    build_chain_anchor_request_payload_v3, create_chain_anchor_request_v3, expected_sealer_participant_v3,
    verify_chain_anchor_evidence_v3, ChainAnchorEvidenceV3, ChainAnchorRequestV3, ChainAnchorVerificationV3,
    ChainEvidenceResultV3, MAJIK_CHAIN_ANCHOR_REQUEST_V3_DOMAIN,
};

pub use batch::{
    create_mjksmap_batch_v3, read_mjksmap_streaming_inputs_v3, verify_mjksmap_batch_v3,
    MjksMapBatchEntryVerificationV3, MjksMapBatchInputV3, MjksMapBatchLimitsV3, MjksMapBatchVerificationV3,
    MjksMapStreamingInputV3,
};

pub use session::{
    build_signroom_context_payload_v3, hash_signroom_context_v3, SignRoomParticipantContextV3,
    SignRoomSessionV3, MAJIK_SIGNROOM_SESSION_V3_DOMAIN,
};
