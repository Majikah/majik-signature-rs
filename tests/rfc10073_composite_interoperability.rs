use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use majik_key::KeyId;
use majik_signature::MajikSignatureHandler;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    m: String,
    ctx: String,
    tests: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    tc_id: String,
    pk: String,
    s: String,
    s_with_context: String,
}

fn decode(value: &str) -> Vec<u8> {
    B64.decode(value).expect("fixture data must be valid base64")
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("fixtures/rfc10073-appendix-e.json"))
        .expect("RFC 10073 fixture must deserialize")
}

fn algorithm(tc_id: &str) -> &'static str {
    match tc_id {
        "id-MLDSA44-Ed25519-SHA512" => "pq:composite-ml-dsa-44-ed25519",
        "id-MLDSA65-Ed25519-SHA512" => "pq:composite-ml-dsa-65-ed25519",
        "id-MLDSA65-ECDSA-P256-SHA512" => "pq:composite-ml-dsa-65-ecdsa-p256",
        _ => panic!("unexpected RFC 10073 vector identifier: {tc_id}"),
    }
}

#[test]
fn independently_generated_rfc10073_appendix_e_vectors_verify_for_all_profiles() {
    let fixture = fixture();
    let message = decode(&fixture.m);
    let context = decode(&fixture.ctx);

    assert_eq!(fixture.tests.len(), 3);
    for vector in fixture.tests {
        let algorithm = algorithm(&vector.tc_id);
        let public_key = decode(&vector.pk);
        let signature = decode(&vector.s);
        let signature_with_context = decode(&vector.s_with_context);

        assert!(
            MajikSignatureHandler::verify(algorithm, &message, &signature, &public_key).unwrap(),
            "empty-context signature failed for {}",
            vector.tc_id
        );
        assert!(
            MajikSignatureHandler::verify_with_context(
                algorithm,
                &message,
                &signature_with_context,
                &public_key,
                &context,
            )
            .unwrap(),
            "non-empty-context signature failed for {}",
            vector.tc_id
        );
        assert!(
            !MajikSignatureHandler::verify_with_context(
                algorithm,
                &message,
                &signature_with_context,
                &public_key,
                &[],
            )
            .unwrap(),
            "signature must remain bound to the provided context for {}",
            vector.tc_id
        );
    }
}

#[test]
fn each_rfc10073_profile_has_the_expected_native_composite_identifier() {
    assert_eq!(KeyId::CompositeMlDsa44Ed25519.as_str(), "pq:composite-ml-dsa-44-ed25519");
    assert_eq!(KeyId::CompositeMlDsa65Ed25519.as_str(), "pq:composite-ml-dsa-65-ed25519");
    assert_eq!(KeyId::CompositeMlDsa65EcdsaP256.as_str(), "pq:composite-ml-dsa-65-ecdsa-p256");
}
