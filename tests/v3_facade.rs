use majik_signature::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3, MajikSignature,
    ProtocolVersion,
};

#[test]
fn root_facade_selects_v3_and_exposes_explicit_historical_compatibility_modules() {
    assert_eq!(MajikSignature::default_protocol_version(), ProtocolVersion::V3);
    let registry = MajikSignature::implementation_registry();
    assert!(registry.get(ProtocolVersion::V1).is_ok());
    assert!(registry.get(ProtocolVersion::V2).is_ok());
    assert!(registry.get(ProtocolVersion::V3).is_ok());

    let policy = EnvelopePolicyV3 {
        version: 3,
        issuer_signer_id: "ERERERERERERERERERERERERERERERERERERERERERE=".into(),
        issuer_algorithms: vec!["classic:ed25519".into()],
        signers: EnvelopeSignerRuleV3::Open,
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: None,
        quorum: Some(EnvelopeQuorumV3 { minimum_signers: 1 }),
    };
    assert_eq!(MajikSignature::create_envelope(policy).unwrap().version(), 3);
}
