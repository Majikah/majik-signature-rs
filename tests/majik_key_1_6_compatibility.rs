//! Compatibility and custody contract for the Majik Key 1.6.0 public API.

use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use majik_signature::MajikKeySignatureAdapter;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MajikSignatureAdapterTestPassphrase123!";

fn account_with(keys: &[KeyId]) -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Majik Signature adapter test"),
        &MajikKeyCreateOptions { keys: keys.to_vec(), ..Default::default() },
    )
    .unwrap()
}

#[test]
fn majik_key_160_exposes_the_complete_classical_signature_inventory() {
    let supported = MajikKey::supported_keys();

    let required = [
        KeyId::Ed448,
        KeyId::EcdsaP256,
        KeyId::EcdsaP384,
        KeyId::EcdsaP521,
        KeyId::EcdsaSecp256k1,
        KeyId::EcdsaBrainpoolP256r1,
        KeyId::EcdsaBrainpoolP384r1,
        KeyId::EcdsaBrainpoolP512r1,
        KeyId::Rsa2048,
        KeyId::Rsa3072,
        KeyId::Rsa4096,
    ];

    for id in required {
        assert!(
            supported.contains(&id),
            "Majik Key 1.6.0 must expose {} as an enabled key algorithm",
            id.as_str()
        );
    }
}

#[test]
fn majik_key_160_exposes_native_rfc_10073_composite_key_ids() {
    let supported = MajikKey::supported_keys();

    let composites =
        [KeyId::CompositeMlDsa44Ed25519, KeyId::CompositeMlDsa65Ed25519, KeyId::CompositeMlDsa65EcdsaP256];

    for id in composites {
        assert!(supported.contains(&id), "Majik Key 1.6.0 must expose native composite key {}", id.as_str());
        assert_eq!(
            KeyId::parse(id.as_str()),
            Some(id),
            "the composite identifier must round-trip through the public parser"
        );
    }
}

#[test]
fn native_composite_key_ids_are_distinct_from_mjkc_independent_key_bundles() {
    assert_eq!(KeyId::CompositeMlDsa44Ed25519.as_str(), "pq:composite-ml-dsa-44-ed25519");
    assert_eq!(KeyId::CompositeMlDsa65Ed25519.as_str(), "pq:composite-ml-dsa-65-ed25519");
    assert_eq!(KeyId::CompositeMlDsa65EcdsaP256.as_str(), "pq:composite-ml-dsa-65-ecdsa-p256");
}

#[test]
fn adapter_borrows_account_and_returns_public_and_zeroizing_private_material() {
    let account = account_with(&[KeyId::CompositeMlDsa44Ed25519]);
    assert!(account.is_unlocked());

    let adapter = MajikKeySignatureAdapter::new(&account);
    let public = adapter.public_key(KeyId::CompositeMlDsa44Ed25519).unwrap();
    let private = adapter.private_key(KeyId::CompositeMlDsa44Ed25519).unwrap();

    assert!(!public.is_empty());
    assert!(!private.is_empty());
    assert!(account.is_unlocked());
}

#[test]
fn adapter_allows_public_keys_while_locked_but_rejects_private_material() {
    let account = account_with(&[KeyId::CompositeMlDsa44Ed25519]);
    let serialized = account.to_json();
    let locked = MajikKey::from_json(&serialized).unwrap();
    assert!(locked.is_locked());

    let adapter = MajikKeySignatureAdapter::new(&locked);
    assert!(!adapter.public_key(KeyId::CompositeMlDsa44Ed25519).unwrap().is_empty());
    assert!(adapter.private_key(KeyId::CompositeMlDsa44Ed25519).is_err());
    assert!(locked.is_locked());
}

#[test]
fn adapter_rejects_missing_unsupported_and_non_signature_key_ids_without_mutating_account() {
    let account = account_with(&[KeyId::CompositeMlDsa44Ed25519]);
    let adapter = MajikKeySignatureAdapter::new(&account);

    assert!(adapter.public_key(KeyId::EcdsaP256).is_err());
    assert!(adapter.private_key(KeyId::EcdsaP256).is_err());
    assert!(adapter.public_key(KeyId::Lms).is_err());
    assert!(adapter.public_key(KeyId::X25519).is_err());
    assert!(account.is_unlocked());
}
