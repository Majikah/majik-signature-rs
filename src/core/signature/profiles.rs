//! Immutable, recommended signing algorithm combinations.
//!
//! These presets compose permanent Majik Key algorithm identifiers. They do not
//! alter key derivation, registry status, or the verification policy.

/// Hybrid Standard (system default): Ed25519 + ML-DSA-87.
pub const SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS: [&str; 2] =
    ["classic:ed25519", "pq:ml-dsa-87"];

/// Hybrid Light: Ed25519 + ML-DSA-44.
pub const SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS: [&str; 2] =
    ["classic:ed25519", "pq:ml-dsa-44"];

/// PQ Hybrid Compact: ML-DSA-87 + SLH-DSA-SHA2-128S.
pub const SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS: [&str; 2] =
    ["pq:ml-dsa-87", "pq:slh-dsa-sha2-128s"];

/// Maximum PQ: ML-DSA-87 + SLH-DSA-SHAKE-256S.
pub const SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS: [&str; 2] =
    ["pq:ml-dsa-87", "pq:slh-dsa-shake-256s"];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::signature::{SignatureHandlerRegistry, DEFAULT_SIGNATURE_ALGORITHMS};

    fn assert_profile_resolves(profile: &[&str]) {
        let ids = profile.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        let resolved = SignatureHandlerRegistry::resolve(&ids)
            .expect("every built-in profile must resolve through the signature registry");
        assert_eq!(resolved.len(), profile.len());
    }

    #[test]
    fn every_preset_resolves_through_the_signature_registry() {
        assert_profile_resolves(&SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS);
        assert_profile_resolves(&SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS);
        assert_profile_resolves(&SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS);
        assert_profile_resolves(&SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS);
    }

    #[test]
    fn existing_default_is_the_hybrid_standard_preset() {
        assert_eq!(
            DEFAULT_SIGNATURE_ALGORITHMS,
            SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS
        );
    }
}
