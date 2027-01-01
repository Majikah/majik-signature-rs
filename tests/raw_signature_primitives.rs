use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::MajikSignature;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MajikSignatureRawPrimitiveTestPassphrase123!";
const MESSAGE: &[u8] = b"Majik Signature registered raw-byte primitive test.";

fn key_with_composite() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Majik Signature raw primitive test"),
        &MajikKeyCreateOptions {
            keys: vec![KeyId::CompositeMlDsa44Ed25519],
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn raw_bytes_sign_and_verify_cover_default_and_composite_profiles() {
    let key = key_with_composite();

    for algorithm in ["classic:ed25519", "pq:ml-dsa-87"] {
        let signature = MajikSignature::sign_bytes(MESSAGE, &key, algorithm).unwrap();
        let public_key = MajikSignature::public_key_from_majik_key(&key, algorithm).unwrap();

        assert!(
            MajikSignature::verify_bytes(MESSAGE, &signature, &public_key, algorithm).unwrap(),
            "{algorithm} must verify its own raw signature",
        );

        let mut tampered = MESSAGE.to_vec();
        tampered[0] ^= 0x01;
        assert!(
            !MajikSignature::verify_bytes(&tampered, &signature, &public_key, algorithm).unwrap(),
            "{algorithm} must reject altered message bytes",
        );
    }

    let algorithm = "pq:composite-ml-dsa-44-ed25519";
    let context = b"raw-primitive-context";
    let signature =
        MajikSignature::sign_bytes_with_context(MESSAGE, &key, algorithm, context).unwrap();
    let public_key = MajikSignature::public_key_from_majik_key(&key, algorithm).unwrap();

    assert!(
        MajikSignature::verify_bytes_with_context(
            MESSAGE,
            &signature,
            &public_key,
            algorithm,
            context,
        )
        .unwrap(),
    );
    assert!(
        !MajikSignature::verify_bytes_with_context(
            MESSAGE,
            &signature,
            &public_key,
            algorithm,
            b"wrong-context",
        )
        .unwrap(),
        "composite verification must bind the application context",
    );
}

#[test]
fn raw_byte_verification_uses_caller_public_keys_while_locked_accounts_cannot_sign() {
    let key = key_with_composite();
    let signature = MajikSignature::sign_bytes(MESSAGE, &key, "classic:ed25519").unwrap();
    let serialized = key.to_json();
    let locked = MajikKey::from_json(&serialized).unwrap();

    assert!(locked.is_locked());
    assert!(MajikSignature::sign_bytes(MESSAGE, &locked, "classic:ed25519").is_err());

    let public_key = MajikSignature::public_key_from_majik_key(&locked, "classic:ed25519").unwrap();
    assert!(
        MajikSignature::verify_bytes(MESSAGE, &signature, &public_key, "classic:ed25519").unwrap()
    );
    assert!(locked.is_locked());
}

#[test]
fn raw_byte_api_rejects_algorithms_without_a_registered_rust_handler() {
    let key = key_with_composite();
    assert!(MajikSignature::sign_bytes(MESSAGE, &key, "classic:ed448").is_err());
    assert!(MajikSignature::public_key_from_majik_key(&key, "classic:rsa-2048").is_err());
}
