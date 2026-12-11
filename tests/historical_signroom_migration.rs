//! Historical SignRoom V1 detached PDF fixture: verify as V1, migrate without
//! resigning, and verify the resulting V2 envelope with payloadVersion 1.

use majik_signature::protocol::v1::envelope::MajikSignatureEnvelope as V1Envelope;
use majik_signature::protocol::v1::signature::MajikSignature as V1Signature;
use majik_signature::protocol::v2::{EnvelopeInputV2, MajikSignatureEmbedV2, VerifyFileV2Options};
use majik_signature::utils::migrate_envelope_v1_to_v2;
use majik_signature::VerifyFileOptions;

const PDF: &[u8] = include_bytes!("fixtures/sign-room/Signed_SignRoomFile_Test.pdf");
const SIDECAR: &[u8] = include_bytes!("fixtures/sign-room/Signed_SignRoomFile_Test.mjksig");
const PDF_MIME: &str = "application/pdf";

#[test]
fn historical_signroom_detached_pdf_verifies_and_migrates_without_resigning() {
    // The sidecar uses a current MJKSIG container around a logical V1 envelope.
    let legacy = V1Envelope::from_mjksig(SIDECAR).expect("historical SignRoom V1 sidecar");
    assert_eq!(legacy.version(), 1);
    assert!(!legacy.signatures().is_empty());

    // Reproduce the pinned TypeScript test: independently check every V1
    // signer with that fixture record's extracted public-key bundle.
    for entry in legacy.signatures() {
        let record = V1Signature::from_json(entry).expect("V1 signer record");
        let public_keys = record.extract_public_keys().expect("V1 public keys");
        let options = VerifyFileOptions {
            mime_type: Some(PDF_MIME.into()),
            expected_signer_id: Some(record.signer_id().into()),
            ..VerifyFileOptions::default()
        };
        let results = V1Signature::verify_file_detached(PDF, legacy.clone(), &public_keys, Some(&options))
            .expect("verify historical V1 detached signer");
        let signer_result = results
            .iter()
            .find(|result| result.signer_id.as_deref() == Some(record.signer_id()))
            .expect("verification result for expected V1 signer");
        assert!(
            signer_result.valid,
            "historical V1 signer {} must verify: {:?}",
            record.signer_id(),
            signer_result.reason
        );
    }

    // The migration must preserve the original per-algorithm signatures and
    // label every imported V1 payload with payloadVersion 1.
    let migrated = migrate_envelope_v1_to_v2(&legacy.to_json()).expect("migrate historical V1 envelope");
    assert_eq!(migrated.to_json().version, 2);
    assert_eq!(migrated.signatures().len(), legacy.signatures().len());

    for entry in legacy.signatures() {
        let original = V1Signature::from_json(entry).expect("original V1 record");
        let original_json = original.to_json();
        let converted = migrated
            .signatures()
            .iter()
            .find(|record| record.signer_id() == original.signer_id())
            .expect("migrated record for each V1 signer")
            .to_json();

        assert_eq!(converted.payload_version, 1, "legacy payload discriminator");
        assert_eq!(converted.signer_id, original_json.signer_id);
        assert_eq!(converted.timestamp, original_json.timestamp);

        let migrated_ed = converted
            .signatures
            .iter()
            .find(|signature| signature.alg == "classic:ed25519")
            .expect("migrated Ed25519 signature");
        let migrated_ml_dsa = converted
            .signatures
            .iter()
            .find(|signature| signature.alg == "pq:ml-dsa-87")
            .expect("migrated ML-DSA-87 signature");
        assert_eq!(migrated_ed.signature, original_json.ed_signature);
        assert_eq!(migrated_ml_dsa.signature, original_json.ml_dsa_signature);
    }

    // Verify the entire detached PDF through the V2 file facade. No original
    // V1 signature is regenerated during migration.
    let envelope_input = EnvelopeInputV2::Envelope(Box::new(migrated.clone()));
    let options = VerifyFileV2Options {
        mime_type: Some(PDF_MIME.into()),
        allow_embedded_signers: true,
        ..VerifyFileV2Options::default()
    };
    let verification = MajikSignatureEmbedV2::verify_file_detached(PDF, &envelope_input, Some(&options))
        .expect("verify migrated SignRoom V2 detached PDF");
    assert!(verification.valid, "migrated detached PDF must verify: {:?}", verification.reason);
    assert_eq!(verification.results.len(), migrated.signatures().len());
    assert!(
        verification.results.iter().all(|result| result.verification.valid),
        "every migrated signer must verify: {:?}",
        verification.results
    );
    assert!(verification.policy_integrity.valid);
    assert!(verification.version_chain_integrity.valid);
}
