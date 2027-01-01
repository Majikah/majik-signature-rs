use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use majik_signature::{
    MajikSignatureError, SignatureHandlerRegistry, SignatureValidator, DEFAULT_SIGNATURE_ALGORITHMS,
};

const ED25519: &str = "classic:ed25519";
const ML_DSA_87: &str = "pq:ml-dsa-87";

#[test]
fn registry_exposes_only_supported_signature_algorithms_and_default_profile() {
    assert_eq!(DEFAULT_SIGNATURE_ALGORITHMS, [ED25519, ML_DSA_87]);

    let entries = SignatureHandlerRegistry::list();
    assert_eq!(entries.len(), 21);
    assert!(entries.windows(2).all(|pair| pair[0].id < pair[1].id));
    assert_eq!(SignatureHandlerRegistry::get("pq:falcon-512").unwrap().signature_bytes, 666);
    assert_eq!(SignatureHandlerRegistry::get("pq:falcon-1024").unwrap().signature_bytes, 1280);
    assert!(SignatureHandlerRegistry::get("pq:ml-kem-768").is_none());
    assert!(SignatureHandlerRegistry::get("hash:sha-256").is_none());
}

#[test]
fn registry_resolution_is_nonempty_unique_and_canonical() {
    let registered =
        SignatureHandlerRegistry::list().iter().map(|entry| entry.id.to_string()).collect::<Vec<_>>();

    let mut expected = registered.clone();
    expected.sort();
    assert_eq!(SignatureHandlerRegistry::resolve(&registered).unwrap(), expected);

    let reversed = registered.iter().rev().cloned().collect::<Vec<_>>();
    assert_eq!(SignatureHandlerRegistry::resolve(&reversed).unwrap(), expected);
    assert_eq!(
        SignatureHandlerRegistry::resolve(&[ML_DSA_87.to_string()]).unwrap(),
        vec![ML_DSA_87.to_string()]
    );

    assert!(SignatureHandlerRegistry::resolve(&[]).is_err());

    let duplicate =
        SignatureHandlerRegistry::resolve(&[ED25519.to_string(), ED25519.to_string()]).unwrap_err();
    assert!(duplicate.to_string().to_lowercase().contains("unique"));

    let unknown = SignatureHandlerRegistry::resolve(&["pq:future-signature".to_string()]).unwrap_err();
    assert!(unknown.to_string().contains("No SignatureHandler"));

    assert_eq!(
        SignatureHandlerRegistry::resolve(&["pq:falcon-512".to_string()]).unwrap(),
        vec!["pq:falcon-512".to_string()]
    );
    assert_eq!(
        SignatureHandlerRegistry::resolve(&["pq:falcon-1024".to_string()]).unwrap(),
        vec!["pq:falcon-1024".to_string()]
    );

    let non_signature = SignatureHandlerRegistry::resolve(&["hash:sha-256".to_string()]).unwrap_err();
    assert!(non_signature.to_string().contains("No SignatureHandler"));
}

#[test]
fn registry_rejects_invalid_identifiers_and_selections_over_the_limit() {
    let empty = SignatureHandlerRegistry::resolve(&[String::new()]).unwrap_err();
    assert!(empty.to_string().to_lowercase().contains("unique bounded strings"));

    let too_long = format!("pq:{}", "x".repeat(62));
    assert_eq!(too_long.len(), 65);
    assert!(SignatureHandlerRegistry::resolve(&[too_long]).is_err());

    let all_supported =
        SignatureHandlerRegistry::list().iter().map(|entry| entry.id.to_string()).collect::<Vec<_>>();
    assert_eq!(all_supported.len(), 21);
    assert_eq!(SignatureHandlerRegistry::resolve(&all_supported).unwrap().len(), 21);

    let too_many = vec![ED25519.to_string(); 33];
    let error = SignatureHandlerRegistry::resolve(&too_many).unwrap_err();
    assert!(error.to_string().contains("At most 32"));
}

#[test]
fn validator_checks_registered_algorithm_sizes_and_canonical_base64() {
    let cases = [
        (ED25519, 32, 64, 64),
        ("pq:composite-ml-dsa-44-ed25519", 1_344, 64, 2_484),
        ("pq:composite-ml-dsa-65-ecdsa-p256", 2_017, 64, 3_381),
        ("pq:composite-ml-dsa-65-ed25519", 1_984, 64, 3_373),
        ("pq:ml-dsa-44", 1_312, 2_560, 2_420),
        ("pq:ml-dsa-65", 1_952, 4_032, 3_309),
        ("pq:falcon-512", 897, 1_281, 666),
        ("pq:falcon-1024", 1_793, 2_305, 1_280),
        (ML_DSA_87, 2_592, 4_896, 4_627),
        ("pq:slh-dsa-sha2-128s", 32, 64, 7_856),
        ("pq:slh-dsa-sha2-128f", 32, 64, 17_088),
        ("pq:slh-dsa-sha2-192s", 48, 96, 16_224),
        ("pq:slh-dsa-sha2-192f", 48, 96, 35_664),
        ("pq:slh-dsa-sha2-256s", 64, 128, 29_792),
        ("pq:slh-dsa-sha2-256f", 64, 128, 49_856),
        ("pq:slh-dsa-shake-128s", 32, 64, 7_856),
        ("pq:slh-dsa-shake-128f", 32, 64, 17_088),
        ("pq:slh-dsa-shake-192s", 48, 96, 16_224),
        ("pq:slh-dsa-shake-192f", 48, 96, 35_664),
        ("pq:slh-dsa-shake-256s", 64, 128, 29_792),
        ("pq:slh-dsa-shake-256f", 64, 128, 49_856),
    ];

    for (algorithm, public_len, private_len, signature_len) in cases {
        let info = SignatureHandlerRegistry::require(algorithm).unwrap();
        assert_eq!(info.public_key_bytes, public_len, "{algorithm} public key");
        assert_eq!(info.private_key_bytes, private_len, "{algorithm} private key");
        assert_eq!(info.signature_bytes, signature_len, "{algorithm} signature");
        if algorithm == "pq:composite-ml-dsa-65-ecdsa-p256" {
            assert_eq!(info.signature_min_bytes, 3_317);
        } else {
            assert_eq!(info.signature_min_bytes, signature_len);
        }

        let public = vec![0_u8; public_len];
        let private = vec![0_u8; private_len];
        let signature = vec![0_u8; signature_len];

        let decoded_public =
            SignatureValidator::validate_public_key(algorithm, &B64.encode(&public), "publicKey").unwrap();
        assert_eq!(decoded_public, public);
        assert_eq!(
            SignatureValidator::validate_public_key_bytes(algorithm, &public, "publicKey").unwrap(),
            public
        );

        SignatureValidator::validate_private_key(algorithm, &private, "privateKey").unwrap();
        let decoded_private =
            SignatureValidator::validate_private_key_base64(algorithm, &B64.encode(&private), "privateKey")
                .unwrap();
        assert_eq!(&*decoded_private, &private);
        let decoded_private_bytes =
            SignatureValidator::validate_private_key_bytes(algorithm, &private, "privateKey").unwrap();
        assert_eq!(&*decoded_private_bytes, &private);

        let decoded_signature =
            SignatureValidator::validate_signature(algorithm, &B64.encode(&signature), "signature").unwrap();
        assert_eq!(decoded_signature, signature);
        assert_eq!(
            SignatureValidator::validate_signature_bytes(algorithm, &signature, "signature").unwrap(),
            signature
        );
    }
}

#[test]
fn validator_rejects_wrong_lengths_and_malformed_or_noncanonical_base64() {
    let short_public = B64.encode([0_u8; 31]);
    let error = SignatureValidator::validate_public_key(ED25519, &short_public, "publicKey").unwrap_err();
    assert_eq!(error.name(), "MajikSignatureKeyError");
    assert!(error.to_string().contains("32 bytes"));

    let raw_key_error =
        SignatureValidator::validate_public_key_bytes(ED25519, &[0_u8; 31], "publicKey").unwrap_err();
    assert_eq!(raw_key_error.name(), "MajikSignatureKeyError");

    let malformed = format!("!{}", "A".repeat(42) + "=");
    let error = SignatureValidator::validate_public_key(ED25519, &malformed, "publicKey").unwrap_err();
    assert_eq!(error.name(), "MajikSignatureValidationError");
    assert_eq!(error.field(), Some("publicKey"));

    let noncanonical = B64.encode([0_u8; 32]) + "=";
    assert!(SignatureValidator::validate_public_key(ED25519, &noncanonical, "publicKey").is_err());

    let private_error =
        SignatureValidator::validate_private_key(ED25519, &[0_u8; 63], "privateKey").unwrap_err();
    assert_eq!(private_error.name(), "MajikSignatureKeyError");
    let raw_private_error =
        SignatureValidator::validate_private_key_bytes(ED25519, &[0_u8; 63], "privateKey").unwrap_err();
    assert_eq!(raw_private_error.name(), "MajikSignatureKeyError");

    let encoded_private_error =
        SignatureValidator::validate_private_key_base64(ED25519, &B64.encode([0_u8; 63]), "privateKey")
            .unwrap_err();
    assert_eq!(encoded_private_error.name(), "MajikSignatureKeyError");

    let signature_error =
        SignatureValidator::validate_signature(ED25519, &B64.encode([0_u8; 63]), "signature").unwrap_err();
    assert_eq!(signature_error.name(), "MajikSignatureValidationError");

    let raw_signature_error =
        SignatureValidator::validate_signature_bytes(ED25519, &[0_u8; 63], "signature").unwrap_err();
    assert_eq!(raw_signature_error.name(), "MajikSignatureValidationError");

    let unsupported =
        SignatureValidator::validate_signature("pq:fn-dsa-512", &B64.encode([0_u8; 64]), "signature")
            .unwrap_err();
    assert!(matches!(unsupported, MajikSignatureError::Validation { .. }));
}

#[test]
fn validator_performs_real_ed25519_verification() {
    // RFC 8032, Ed25519 test vector 1: empty message.
    let public_key = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let signature = hex::decode(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ))
    .unwrap();

    let signature_b64 = B64.encode(&signature);
    let public_key_b64 = B64.encode(&public_key);
    assert!(SignatureValidator::verify(ED25519, b"", &signature_b64, &public_key_b64).unwrap());
    assert!(SignatureValidator::verify_bytes(ED25519, b"", &signature, &public_key).unwrap());

    assert!(
        !SignatureValidator::verify(ED25519, b"tampered message", &signature_b64, &public_key_b64).unwrap()
    );
    assert!(!SignatureValidator::verify_bytes(ED25519, b"tampered message", &signature, &public_key).unwrap());

    let mut tampered_signature = signature;
    tampered_signature[0] ^= 0x01;
    assert!(
        !SignatureValidator::verify(ED25519, b"", &B64.encode(&tampered_signature), &public_key_b64).unwrap()
    );
    assert!(!SignatureValidator::verify_bytes(ED25519, b"", &tampered_signature, &public_key).unwrap());
}

#[test]
fn validator_returns_owned_copies_of_raw_byte_inputs() {
    let mut public_key = vec![0x11; 32];
    let mut private_key = vec![0x22; 64];
    let mut signature = vec![0x33; 64];

    let validated_public =
        SignatureValidator::validate_public_key_bytes(ED25519, &public_key, "publicKey").unwrap();
    let validated_private =
        SignatureValidator::validate_private_key_bytes(ED25519, &private_key, "privateKey").unwrap();
    let validated_signature =
        SignatureValidator::validate_signature_bytes(ED25519, &signature, "signature").unwrap();

    public_key.fill(0x44);
    private_key.fill(0x55);
    signature.fill(0x66);

    assert_eq!(validated_public, vec![0x11; 32]);
    assert_eq!(&*validated_private, &vec![0x22; 64]);
    assert_eq!(validated_signature, vec![0x33; 64]);
}
