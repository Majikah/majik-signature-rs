use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::bytes_to_base64;
use majik_signature::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use majik_signature::protocol::v3::embed::{MajikSignatureEmbedV3, SignFileV3Options};
use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, ExpectedSignerV3,
    HashAlgorithmId, MajikHash, MajikSignatureRecordV3, SealOptionsV3, SignOptionsV3, SignerKeyEntryV3,
};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MajikSignatureV3WirePassphrase123!";

fn account() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("V3 envelope wire tests"),
        &MajikKeyCreateOptions { keys: vec![KeyId::Ed25519], ..Default::default() },
    )
    .unwrap()
}

fn expected(account: &MajikKey) -> ExpectedSignerV3 {
    ExpectedSignerV3 {
        signer_id: account.fingerprint().to_string(),
        keys: vec![SignerKeyEntryV3 {
            id: "classic:ed25519".into(),
            public_key: bytes_to_base64(&account.get_public_key(KeyId::Ed25519).unwrap()),
        }],
    }
}

fn sign_options(policy_hash: MajikHash) -> SignOptionsV3 {
    SignOptionsV3 {
        algorithms: Some(vec!["classic:ed25519".into()]),
        hash_algorithm: Some(HashAlgorithmId::Sha256),
        content_type: Some("application/octet-stream".into()),
        timestamp: Some("2027-01-02T00:00:00.000Z".into()),
        valid_until: None,
        policy_hash,
        version_chain_hash: None,
        session_context_hash: None,
        previous_signature_hash: None,
    }
}

fn signed_envelope() -> (MajikSignatureEnvelopeV3, MajikKey) {
    let issuer = account();
    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: issuer.fingerprint().to_string(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: vec![expected(&issuer)] },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 1 }),
    };
    let empty = MajikSignatureEnvelopeV3::empty(policy).unwrap();
    let policy_hash = empty.create_policy_hash(HashAlgorithmId::Sha256).unwrap();
    let content = b"V3 envelope wire payload";
    let record = MajikSignatureRecordV3::sign(content, &issuer, &sign_options(policy_hash)).unwrap();
    (empty.with_signature(&record).unwrap(), issuer)
}

#[test]
fn v3_envelope_json_cbor_and_mjksig_round_trip_preserve_logical_version() {
    let (envelope, issuer) = signed_envelope();
    let cbor = envelope.to_cbor_bytes().unwrap();
    let from_cbor = MajikSignatureEnvelopeV3::from_cbor_bytes(&cbor).unwrap();
    assert_eq!(from_cbor.to_json(), envelope.to_json());
    assert_eq!(from_cbor.version(), 3);
    assert!(from_cbor.verify_policy_integrity().valid);

    let mjksig = envelope.to_mjksig_bytes().unwrap();
    assert_eq!(&mjksig[..6], b"MJKSIG");
    assert_eq!(mjksig[6], 0x02);
    assert_eq!(mjksig[7], 0);
    let declared = u32::from_be_bytes(mjksig[8..12].try_into().unwrap()) as usize;
    assert_eq!(declared, mjksig.len() - 12);

    let restored = MajikSignatureEnvelopeV3::from_mjksig_bytes(&mjksig).unwrap();
    assert_eq!(restored.to_json(), envelope.to_json());
    assert!(!restored.verify_seal(None).valid);
    assert_eq!(restored.signatures()[0].signer_id(), issuer.fingerprint().to_string());
}

#[test]
fn sealed_v3_envelope_survives_cbor_and_mjksig_round_trip() {
    let (envelope, issuer) = signed_envelope();
    let sealed = envelope
        .with_seal(
            &issuer,
            &SealOptionsV3 {
                timestamp: Some("2027-01-02T00:00:00.000Z".into()),
                hash_algorithm: Some(HashAlgorithmId::Sha3_512),
                ..Default::default()
            },
        )
        .unwrap();

    let cbor = sealed.to_cbor_bytes().unwrap();
    let parsed = MajikSignatureEnvelopeV3::from_cbor_bytes(&cbor).unwrap();
    assert_eq!(parsed.to_json(), sealed.to_json());
    assert!(parsed.verify_seal(Some(&expected(&issuer))).valid);

    let mjksig = parsed.to_mjksig_bytes().unwrap();
    let restored = MajikSignatureEnvelopeV3::from_mjksig_bytes(&mjksig).unwrap();
    assert!(restored.verify_seal(Some(&expected(&issuer))).valid);
}

#[test]
fn v3_embedded_envelope_round_trips_with_the_default_hybrid_profile() {
    let issuer = MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("V3 embedded wire tests"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap();
    let signed = MajikSignatureEmbedV3::sign_file(
        b"V3 embedded envelope payload",
        &issuer,
        Some(&SignFileV3Options {
            timestamp: Some("2027-01-02T00:00:00.000Z".into()),
            mime_type: Some("text/plain".into()),
            ..Default::default()
        }),
    )
    .unwrap();
    let (envelope, _, _) =
        MajikSignatureEmbedV3::extract_envelope(&signed.blob, Some("text/plain"), false)
            .unwrap_or_else(|error| panic!("V3 embedded envelope failed to parse: {error:?}"));
    assert_eq!(envelope.unwrap().to_json(), signed.envelope);
}

#[test]
fn v3_envelope_cbor_and_mjksig_reject_unknown_fields_and_bad_framing() {
    use majik_signature::core::cbor::deterministic::{
        decode_deterministic_cbor, encode_deterministic_cbor, DeterministicCborValue as Value,
    };

    let (envelope, _) = signed_envelope();
    let mut model = decode_deterministic_cbor(&envelope.to_cbor_bytes().unwrap()).unwrap();
    let Value::Map(fields) = &mut model else {
        panic!("envelope must encode as a map");
    };
    fields.push(("unknown".into(), Value::Bool(true)));
    let unknown = encode_deterministic_cbor(&model).unwrap();
    assert!(MajikSignatureEnvelopeV3::from_cbor_bytes(&unknown).is_err());

    let valid = envelope.to_mjksig_bytes().unwrap();
    let mut bad_version = valid.clone();
    bad_version[6] = 1;
    assert!(MajikSignatureEnvelopeV3::from_mjksig_bytes(&bad_version).is_err());

    let mut bad_reserved = valid.clone();
    bad_reserved[7] = 1;
    assert!(MajikSignatureEnvelopeV3::from_mjksig_bytes(&bad_reserved).is_err());

    let mut bad_length = valid.clone();
    bad_length[11] ^= 1;
    assert!(MajikSignatureEnvelopeV3::from_mjksig_bytes(&bad_length).is_err());

    assert!(MajikSignatureEnvelopeV3::from_mjksig_bytes(&valid[..valid.len() - 1]).is_err());
    let mut trailing = valid;
    trailing.push(0);
    assert!(MajikSignatureEnvelopeV3::from_mjksig_bytes(&trailing).is_err());
}
