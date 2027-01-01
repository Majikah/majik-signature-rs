use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::protocol::v3::types::ExpectedSignerV3;
use majik_signature::{HashAlgorithmId, MajikHash, MajikSignatureRecordV3, SignOptionsV3};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MajikSignatureV3RecordTestPassphrase123!";

fn account() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("V3 record tests"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519, KeyId::MlDsa65], ..Default::default() },
    )
    .unwrap()
}

fn options() -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into(), "pq:ml-dsa-65".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-01T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash: MajikHash::digest(b"policy", HashAlgorithmId::Sha256),
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    }
}

fn expected(account: &MajikKey) -> ExpectedSignerV3 {
    let algorithms: Vec<String> = vec!["classic:ed25519".to_string(), "pq:ml-dsa-65".to_string()];
    let keys = algorithms
        .iter()
        .map(|id| {
            let key_id = KeyId::parse(id).unwrap();
            let bytes = account.get_public_key(key_id).unwrap();
            majik_signature::SignerKeyEntryV3 {
                id: id.clone(),
                public_key: majik_signature::bytes_to_base64(&bytes),
            }
        })
        .collect();
    ExpectedSignerV3 { signer_id: account.fingerprint().to_string(), keys }
}

#[test]
fn v3_record_signs_and_verifies_content_with_caller_owned_signer() {
    let account = account();
    let content = b"Majik Signature V3 record";
    let record = MajikSignatureRecordV3::sign(content, &account, &options()).unwrap();
    assert_eq!(record.version(), 3);
    assert_eq!(record.payload_version(), 3);
    assert_eq!(record.algorithms(), vec!["classic:ed25519", "pq:ml-dsa-65"]);
    let result = record.verify(content, &expected(&account), None).unwrap();
    assert!(result.valid, "{:?}", result.reason);
}

#[test]
fn v3_record_fails_closed_for_mismatched_signer_or_tampered_content() {
    let account = account();
    let content = b"original content";
    let record = MajikSignatureRecordV3::sign(content, &account, &options()).unwrap();
    let mut wrong = expected(&account);
    wrong.signer_id = majik_signature::bytes_to_base64(&[0x99; 32]);
    assert!(!record.verify(content, &wrong, None).unwrap().valid);
    assert!(!record.verify(b"tampered content", &expected(&account), None).unwrap().valid);
}

#[test]
fn v3_compact_rehydration_requires_the_matching_expected_signer() {
    let account = account();
    let record = MajikSignatureRecordV3::sign(b"compact test", &account, &options()).unwrap();
    let compact = record.to_compact();
    assert_eq!(compact.v, 3);
    assert!(MajikSignatureRecordV3::from_compact(compact.clone(), &expected(&account)).is_ok());
    let mut wrong = expected(&account);
    wrong.signer_id = majik_signature::bytes_to_base64(&[0x66; 32]);
    assert!(MajikSignatureRecordV3::from_compact(compact, &wrong).is_err());
}

#[test]
fn v3_record_rejects_missing_policy_commitment_and_unsorted_key_sets() {
    let account = account();
    let mut json = MajikSignatureRecordV3::sign(b"validate", &account, &options()).unwrap().to_json();
    json.policy_hash = MajikHash::digest(b"different", HashAlgorithmId::Sha256).to_json();
    // A changed policy digest invalidates the signatures even though the record
    // remains structurally valid.
    let parsed = MajikSignatureRecordV3::from_json(json).unwrap();
    assert!(!parsed.verify_commitment(&expected(&account), None).unwrap().valid);

    let mut invalid = parsed.to_json();
    invalid.keys.reverse();
    assert!(MajikSignatureRecordV3::from_json(invalid).is_err());
}

#[test]
fn v3_record_round_trips_deterministic_cbor_with_native_binary_fields() {
    let account = account();
    let content = b"Majik Signature V3 CBOR record";
    let record = MajikSignatureRecordV3::sign(content, &account, &options()).unwrap();
    let bytes = record.to_cbor_bytes().unwrap();
    let parsed = MajikSignatureRecordV3::from_cbor_bytes(&bytes).unwrap();

    assert_eq!(parsed.to_json(), record.to_json());
    assert!(parsed.verify(content, &expected(&account), None).unwrap().valid);
    assert_eq!(parsed.to_cbor_bytes().unwrap(), bytes);
}

#[test]
fn v3_record_cbor_rejects_unknown_fields_and_invalid_versions() {
    use majik_signature::core::cbor::deterministic::{
        decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as Value,
    };

    let account = account();
    let record = MajikSignatureRecordV3::sign(b"CBOR strictness", &account, &options()).unwrap();
    let mut model = decode_deterministic_cbor(&record.to_cbor_bytes().unwrap()).unwrap();
    let Value::Map(fields) = &mut model else {
        panic!("record must encode as a map");
    };
    fields.push(("unexpected".into(), Value::Bool(true)));
    let unknown = encode_deterministic_cbor(&model).unwrap();
    assert!(MajikSignatureRecordV3::from_cbor_bytes(&unknown).is_err());

    let bad_version =
        Value::Map(vec![("version".into(), Value::Integer(2)), ("payloadVersion".into(), Value::Integer(3))]);
    let bytes = encode_deterministic_cbor(&bad_version).unwrap();
    assert!(MajikSignatureRecordV3::from_cbor_bytes(&bytes).is_err());
}

#[test]
fn v3_record_signing_obeys_algorithm_lifecycle_policy() {
    use majik_signature::core::algorithm_policy::{
        SignatureAlgorithmLifecycleStatus, SignatureAlgorithmPolicyProvider, SignatureAlgorithmPolicyRequest,
        SignatureAlgorithmPolicyResolution,
    };
    use majik_signature::core::errors::MajikSignatureResult;

    #[derive(Debug)]
    struct VerifyOnly;
    impl SignatureAlgorithmPolicyProvider for VerifyOnly {
        fn resolve_algorithm(
            &self,
            request: &SignatureAlgorithmPolicyRequest,
        ) -> MajikSignatureResult<Option<SignatureAlgorithmPolicyResolution>> {
            Ok(Some(SignatureAlgorithmPolicyResolution {
                algorithm: request.algorithm.clone(),
                status: SignatureAlgorithmLifecycleStatus::VerifyOnly,
                source_id: Some("retirement-policy".into()),
                reason: Some("Verification-only retirement state".into()),
            }))
        }
    }

    let account = account();
    assert!(MajikSignatureRecordV3::sign_with_algorithm_policy(
        b"new signature must be denied",
        &account,
        &options(),
        Some(&VerifyOnly),
    )
    .is_err());

    let existing = MajikSignatureRecordV3::sign(b"historical signature", &account, &options()).unwrap();
    assert!(existing.verify(b"historical signature", &expected(&account), None).unwrap().valid);
}
