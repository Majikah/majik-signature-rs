use majik_key::KeyId;
use majik_signature::build_rfc10073_message_representative;

const MESSAGE: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

#[test]
fn rfc10073_representatives_match_golden_values_for_all_composite_profiles() {
    let cases = [
        (
            KeyId::CompositeMlDsa44Ed25519,
            concat!(
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
                "434f4d505349472d4d4c44534134342d456432353531392d534841353132",
                "00",
                "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f",
                "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
            ),
        ),
        (
            KeyId::CompositeMlDsa65Ed25519,
            concat!(
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
                "434f4d505349472d4d4c44534136352d456432353531392d534841353132",
                "00",
                "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f",
                "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
            ),
        ),
        (
            KeyId::CompositeMlDsa65EcdsaP256,
            concat!(
                "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
                "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
                "00",
                "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f",
                "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
            ),
        ),
    ];

    for (key_id, expected_hex) in cases {
        let expected = hex::decode(expected_hex).unwrap();
        let actual = build_rfc10073_message_representative(key_id, &MESSAGE, &[]).unwrap();
        assert_eq!(actual, expected, "representative for {key_id}");
    }
}

#[test]
fn rfc10073_representative_encodes_the_application_context_length_and_bytes() {
    let context = hex::decode("0813061205162623").unwrap();
    let expected = hex::decode(concat!(
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
        "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
        "08",
        "0813061205162623",
        "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f",
        "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
    ))
    .unwrap();

    assert_eq!(
        build_rfc10073_message_representative(KeyId::CompositeMlDsa65EcdsaP256, &MESSAGE, &context,).unwrap(),
        expected,
    );
}

#[test]
fn rfc10073_representative_rejects_non_composite_ids_and_oversized_contexts() {
    assert!(build_rfc10073_message_representative(KeyId::Ed25519, &MESSAGE, &[]).is_err());
    assert!(
        build_rfc10073_message_representative(KeyId::CompositeMlDsa65Ed25519, &MESSAGE, &[0; 256],).is_err()
    );
}
