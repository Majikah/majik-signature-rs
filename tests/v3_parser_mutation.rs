use std::panic::{catch_unwind, AssertUnwindSafe};

use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::{
    CreateEnvelopeV3Options, MajikSignature, MajikSignatureRecordV3,
};

const PASSPHRASE: &str = "MajikSignatureParserMutationTestPassphrase123!";
const CONTENT: &[u8] = b"Bounded V3 parser mutation input.";

fn signed_record_cbor() -> Vec<u8> {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default()).unwrap();
    let key = MajikKey::create(
        &mnemonic,
        PASSPHRASE,
        Some("V3 parser mutation test"),
        &MajikKeyCreateOptions::default(),
    )
    .unwrap();
    let envelope =
        MajikSignature::create_issuer_envelope(CONTENT, &key, &CreateEnvelopeV3Options::default())
            .unwrap();
    envelope.signatures().first().unwrap().to_cbor_bytes().unwrap()
}

#[test]
fn v3_record_parser_does_not_panic_on_bounded_byte_mutations_or_truncations() {
    let original = signed_record_cbor();

    // Flip one bit at bounded intervals so the test exercises header, map,
    // byte-string, and nested record regions without an unbounded fuzz loop.
    for offset in (0..original.len()).step_by(7) {
        let mut mutated = original.clone();
        mutated[offset] ^= 0x01;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = MajikSignatureRecordV3::from_cbor_bytes(&mutated);
        }));
        assert!(result.is_ok(), "record parser panicked after mutating byte {offset}");
    }

    // Exercise representative truncation boundaries, including the empty and
    // near-complete input cases.
    for end in (0..original.len()).step_by(13) {
        let truncated = &original[..end];
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = MajikSignatureRecordV3::from_cbor_bytes(truncated);
        }));
        assert!(result.is_ok(), "record parser panicked on {end}-byte truncation");
    }

    let mut trailing = original;
    trailing.extend_from_slice(&[0x00, 0x01, 0xff]);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = MajikSignatureRecordV3::from_cbor_bytes(&trailing);
    }));
    assert!(result.is_ok(), "record parser panicked on trailing bytes");
}
