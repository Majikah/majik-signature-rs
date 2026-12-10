//! Direct tests for the Falcon Round 3 padded signature adapter.
use falcon::round3::{
    falcon::{falcon_tmpsize_verify, falcon_verify, FALCON_SIG_PADDED},
    FnDsaKeyPair,
};
use majik_signature::{MajikSignatureHandler, SignatureHandlerRegistry, SignatureValidator};

const MESSAGE: &[u8] = b"Majik Signature Falcon Round 3 padded wire-format parity";
const DETERMINISTIC_SEED: &[u8] = b"majik-signature-falcon-round3-regression-seed";

fn assert_round3_case(algorithm: &str, logn: u32, signature_len: usize, header: u8) {
    let keypair = FnDsaKeyPair::generate_deterministic(DETERMINISTIC_SEED, logn).unwrap();
    let public_key = keypair.public_key().to_vec();
    let private_key = keypair.private_key().to_vec();

    let info = SignatureHandlerRegistry::require(algorithm).unwrap();
    assert_eq!(info.public_key_bytes, public_key.len());
    assert_eq!(info.private_key_bytes, private_key.len());
    assert_eq!(info.signature_bytes, signature_len);

    let signature = MajikSignatureHandler::sign(algorithm, MESSAGE, &private_key).unwrap();
    assert_eq!(signature.len(), signature_len);
    assert_eq!(signature[0], header, "Falcon Round 3 must use the 0x30 padded format");

    assert!(SignatureValidator::verify_bytes(algorithm, MESSAGE, &signature, &public_key).unwrap());
    let mut verify_tmp = vec![0u8; falcon_tmpsize_verify(logn)];
    assert_eq!(
        falcon_verify(&signature, FALCON_SIG_PADDED, &public_key, MESSAGE, &mut verify_tmp),
        0
    );
    assert!(!MajikSignatureHandler::verify(algorithm, b"tampered content", &signature, &public_key).unwrap());

    let mut corrupted = signature;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    assert!(!MajikSignatureHandler::verify(algorithm, MESSAGE, &corrupted, &public_key).unwrap());

    let mut wrong_parameter_key = private_key;
    wrong_parameter_key[0] = 0;
    assert!(MajikSignatureHandler::sign(algorithm, MESSAGE, &wrong_parameter_key).is_err());
}

#[test]
fn falcon_512_uses_noble_compatible_padded_round3_encoding() {
    assert_round3_case("pq:falcon-512", 9, 666, 0x39);
}

#[test]
fn falcon_1024_uses_noble_compatible_padded_round3_encoding() {
    assert_round3_case("pq:falcon-1024", 10, 1280, 0x3a);
}

#[test]
fn falcon_parameter_set_ids_reject_the_other_public_key_size() {
    let keypair = FnDsaKeyPair::generate_deterministic(DETERMINISTIC_SEED, 10).unwrap();
    assert!(
        !MajikSignatureHandler::verify("pq:falcon-512", MESSAGE, &[0u8; 666], keypair.public_key()).unwrap()
    );
}
