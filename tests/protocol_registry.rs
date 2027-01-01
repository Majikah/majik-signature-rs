use std::sync::Arc;

use majik_signature::core::implementations::{
    ProtocolCapability, ProtocolImplementation, ProtocolImplementationDescriptor,
    ProtocolImplementationRegistry, ProtocolVersion,
};

#[derive(Debug)]
struct Stub(ProtocolImplementationDescriptor);
impl ProtocolImplementation for Stub {
    fn descriptor(&self) -> &ProtocolImplementationDescriptor {
        &self.0
    }
}

#[test]
fn built_in_registry_exposes_exact_protocol_versions_and_capabilities() {
    let registry = ProtocolImplementationRegistry::with_builtin_descriptors();
    assert_eq!(registry.versions(), vec![ProtocolVersion::V1, ProtocolVersion::V2, ProtocolVersion::V3]);
    assert!(registry
        .descriptor(ProtocolVersion::V1)
        .unwrap()
        .capabilities
        .contains(&ProtocolCapability::SignatureRecords));
    assert!(!registry
        .descriptor(ProtocolVersion::V1)
        .unwrap()
        .capabilities
        .contains(&ProtocolCapability::AuthenticatedSeals));
    assert!(registry
        .descriptor(ProtocolVersion::V3)
        .unwrap()
        .capabilities
        .contains(&ProtocolCapability::AuthenticatedSeals));
}

#[test]
fn registry_never_overwrites_or_falls_back_between_protocol_versions() {
    let mut registry = ProtocolImplementationRegistry::new();
    let descriptor = ProtocolImplementationDescriptor {
        version: ProtocolVersion::V3,
        name: "test-v3".into(),
        capabilities: vec![ProtocolCapability::SignatureRecords],
        can_sign: true,
        can_verify: true,
    };
    registry.register(Arc::new(Stub(descriptor.clone()))).unwrap();
    assert!(registry.register(Arc::new(Stub(descriptor))).is_err());
    assert!(registry.get(ProtocolVersion::V1).is_err());
    assert_eq!(registry.get(ProtocolVersion::V3).unwrap().descriptor().name, "test-v3");
}
