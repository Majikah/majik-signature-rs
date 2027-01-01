//! Typed registry for explicit protocol-version selection.

use std::collections::BTreeMap;

use super::contracts::{ProtocolCapability, ProtocolImplementationDescriptor, ProtocolVersion};

/// Executable protocol implementation registered by the host or crate.
pub trait ProtocolImplementation: Send + Sync + std::fmt::Debug {
    /// Return the immutable descriptor for this implementation.
    fn descriptor(&self) -> &ProtocolImplementationDescriptor;
}

/// Errors raised by explicit protocol registration and lookup.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolRegistryError {
    /// An implementation for this version is already registered.
    #[error("protocol version {0:?} is already registered")]
    DuplicateVersion(ProtocolVersion),
    /// No implementation was registered for the requested logical version.
    #[error("no protocol implementation is registered for {0:?}")]
    UnsupportedVersion(ProtocolVersion),
}

/// Registry of implementations keyed by their logical protocol version.
///
/// The registry never guesses, auto-downgrades, or retries another version
/// when a version-specific parser or verifier fails.
#[derive(Default)]
pub struct ProtocolImplementationRegistry {
    implementations: BTreeMap<ProtocolVersion, std::sync::Arc<dyn ProtocolImplementation>>,
}

impl std::fmt::Debug for ProtocolImplementationRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtocolImplementationRegistry")
            .field("registered_versions", &self.implementations.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ProtocolImplementationRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an implementation without replacing an existing version.
    pub fn register(
        &mut self,
        implementation: std::sync::Arc<dyn ProtocolImplementation>,
    ) -> Result<(), ProtocolRegistryError> {
        let descriptor = implementation.descriptor();
        if self.implementations.contains_key(&descriptor.version) {
            return Err(ProtocolRegistryError::DuplicateVersion(descriptor.version));
        }
        self.implementations.insert(descriptor.version, implementation);
        Ok(())
    }

    /// Resolve exactly the requested logical protocol version.
    pub fn get(
        &self,
        version: ProtocolVersion,
    ) -> Result<&dyn ProtocolImplementation, ProtocolRegistryError> {
        self.implementations
            .get(&version)
            .map(std::sync::Arc::as_ref)
            .ok_or(ProtocolRegistryError::UnsupportedVersion(version))
    }

    /// Return the immutable descriptor for an exact logical protocol version.
    pub fn descriptor(
        &self,
        version: ProtocolVersion,
    ) -> Result<&ProtocolImplementationDescriptor, ProtocolRegistryError> {
        Ok(self.get(version)?.descriptor())
    }

    /// Return the registered logical versions in ascending order.
    pub fn versions(&self) -> Vec<ProtocolVersion> {
        self.implementations.keys().copied().collect()
    }

    /// Build a registry of the protocol surfaces currently shipped in this crate.
    pub fn with_builtin_descriptors() -> Self {
        let mut registry = Self::new();
        let builtins = [
            ProtocolImplementationDescriptor {
                version: ProtocolVersion::V1,
                name: "majik-signature-v1".into(),
                capabilities: vec![ProtocolCapability::SignatureRecords],
                can_sign: true,
                can_verify: true,
            },
            ProtocolImplementationDescriptor {
                version: ProtocolVersion::V2,
                name: "majik-signature-v2".into(),
                capabilities: vec![
                    ProtocolCapability::SignatureRecords,
                    ProtocolCapability::MultiSignatureEnvelope,
                ],
                can_sign: true,
                can_verify: true,
            },
        ];
        for descriptor in builtins {
            registry
                .register(std::sync::Arc::new(DescriptorOnlyImplementation { descriptor }))
                .expect("built-in versions are unique");
        }
        registry
            .register(std::sync::Arc::new(crate::protocol::v3::handler::MajikSignatureV3))
            .expect("the V3 implementation is registered exactly once");
        registry
    }
}

#[derive(Debug)]
struct DescriptorOnlyImplementation {
    descriptor: ProtocolImplementationDescriptor,
}
impl ProtocolImplementation for DescriptorOnlyImplementation {
    fn descriptor(&self) -> &ProtocolImplementationDescriptor {
        &self.descriptor
    }
}
