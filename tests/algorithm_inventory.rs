use std::collections::BTreeSet;

use majik_key::{KeyId, MajikKey};
use majik_signature::SignatureHandlerRegistry;

const REGISTERED: [&str; 21] = [
    "classic:ed25519",
    "pq:composite-ml-dsa-44-ed25519",
    "pq:composite-ml-dsa-65-ed25519",
    "pq:composite-ml-dsa-65-ecdsa-p256",
    "pq:falcon-1024",
    "pq:falcon-512",
    "pq:ml-dsa-44",
    "pq:ml-dsa-65",
    "pq:ml-dsa-87",
    "pq:slh-dsa-sha2-128f",
    "pq:slh-dsa-sha2-128s",
    "pq:slh-dsa-sha2-192f",
    "pq:slh-dsa-sha2-192s",
    "pq:slh-dsa-sha2-256f",
    "pq:slh-dsa-sha2-256s",
    "pq:slh-dsa-shake-128f",
    "pq:slh-dsa-shake-128s",
    "pq:slh-dsa-shake-192f",
    "pq:slh-dsa-shake-192s",
    "pq:slh-dsa-shake-256f",
    "pq:slh-dsa-shake-256s",
];

const KEY_SUPPORTED_BUT_SIGNATURE_UNAVAILABLE: [&str; 11] = [
    "classic:ed448",
    "classic:ecdsa-p256",
    "classic:ecdsa-p384",
    "classic:ecdsa-p521",
    "classic:ecdsa-secp256k1",
    "classic:ecdsa-brainpool-p256r1",
    "classic:ecdsa-brainpool-p384r1",
    "classic:ecdsa-brainpool-p512r1",
    "classic:rsa-2048",
    "classic:rsa-3072",
    "classic:rsa-4096",
];

#[test]
fn registered_rust_signature_inventory_matches_the_declared_support_baseline() {
    let actual = SignatureHandlerRegistry::list()
        .iter()
        .map(|algorithm| algorithm.id)
        .collect::<BTreeSet<_>>();
    let expected = REGISTERED.into_iter().collect::<BTreeSet<_>>();

    assert_eq!(actual.len(), 21, "Rust 3.0.1 registry size changed; update the compatibility matrix");
    assert_eq!(actual, expected, "Rust registry and documented algorithm inventory differ");

    for id in REGISTERED {
        assert!(
            SignatureHandlerRegistry::get(id).is_some(),
            "documented Rust algorithm {id} must have a registered handler",
        );
        assert!(
            KeyId::parse(id).is_some(),
            "registered signature algorithm {id} must have a Majik Key identifier",
        );
    }
}

#[test]
fn majik_key_classical_ids_without_rust_handlers_are_explicitly_unavailable() {
    let available_key_ids = MajikKey::supported_keys();

    for id in KEY_SUPPORTED_BUT_SIGNATURE_UNAVAILABLE {
        let key_id = KeyId::parse(id).unwrap_or_else(|| panic!("Majik Key must parse {id}"));
        assert!(
            available_key_ids.contains(&key_id),
            "Majik Key 1.6.0 must expose {id}",
        );
        assert!(
            SignatureHandlerRegistry::get(id).is_none(),
            "{id} must remain unavailable until a Rust sign/verify handler is implemented",
        );
        assert!(
            SignatureHandlerRegistry::require(id).is_err(),
            "{id} must fail closed rather than being silently substituted",
        );
    }
}
