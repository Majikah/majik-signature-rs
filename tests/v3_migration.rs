use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v3::migration::{
    preserve_legacy_artifact_for_v3, verify_legacy_artifact_evidence_v3, LegacyArtifactEncodingV3,
    LegacySourceVersionV3, PreserveLegacyArtifactOptionsV3,
};

#[test]
fn legacy_v1_and_v2_artifacts_are_preserved_without_reissuing_signatures() {
    let bytes = br#"{"version":1,"signerId":"legacy-record"}"#;
    for source_version in [LegacySourceVersionV3::V1, LegacySourceVersionV3::V2] {
        let evidence = preserve_legacy_artifact_for_v3(
            bytes,
            &PreserveLegacyArtifactOptionsV3 {
                source_version,
                source_encoding: LegacyArtifactEncodingV3::Json,
                imported_at: Some("2027-01-02T00:00:00.000Z".into()),
            },
        )
        .unwrap();
        assert_eq!(evidence.source_version, source_version);
        assert_eq!(evidence.source_bytes, majik_signature::core::hash::bytes_to_base64(bytes));
        assert!(evidence.requires_legacy_verification);
        assert!(!evidence.legacy_signatures_reissued);
        let result = verify_legacy_artifact_evidence_v3(&evidence).unwrap();
        assert!(result.valid);
        assert_eq!(result.source_version, source_version);
    }
}

#[test]
fn legacy_evidence_detects_changed_bytes_and_rejects_unsupported_hash_algorithms() {
    let mut evidence = preserve_legacy_artifact_for_v3(
        b"unchanged source bytes",
        &PreserveLegacyArtifactOptionsV3 {
            source_version: LegacySourceVersionV3::V2,
            source_encoding: LegacyArtifactEncodingV3::Mjksig,
            imported_at: Some("2027-01-02T00:00:00.000Z".into()),
        },
    )
    .unwrap();
    evidence.source_bytes = majik_signature::core::hash::bytes_to_base64(b"changed source bytes");
    let result = verify_legacy_artifact_evidence_v3(&evidence).unwrap();
    assert!(!result.valid);
    assert!(result.reason.is_some());

    evidence.source_hash = MajikHash::digest(b"changed source bytes", HashAlgorithmId::Sha3_256).to_json();
    assert!(verify_legacy_artifact_evidence_v3(&evidence).is_err());
}

#[test]
fn legacy_evidence_rejects_malformed_metadata_and_empty_sources() {
    let options = PreserveLegacyArtifactOptionsV3 {
        source_version: LegacySourceVersionV3::V1,
        source_encoding: LegacyArtifactEncodingV3::Cbor,
        imported_at: Some("2027-01-02T00:00:00Z".into()),
    };
    assert!(preserve_legacy_artifact_for_v3(b"source", &options).is_err());
    assert!(preserve_legacy_artifact_for_v3(
        b"",
        &PreserveLegacyArtifactOptionsV3 {
            imported_at: Some("2027-01-02T00:00:00.000Z".into()),
            ..options.clone()
        }
    )
    .is_err());

    let mut evidence = preserve_legacy_artifact_for_v3(
        b"source",
        &PreserveLegacyArtifactOptionsV3 { imported_at: Some("2027-01-02T00:00:00.000Z".into()), ..options },
    )
    .unwrap();
    evidence.requires_legacy_verification = false;
    assert!(verify_legacy_artifact_evidence_v3(&evidence).is_err());
}
