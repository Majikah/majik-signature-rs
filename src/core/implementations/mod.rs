//! Shared structural contracts and a typed protocol-version implementation registry.

mod contracts;
mod registry;

pub use contracts::{
    ProtocolCapability, ProtocolImplementationDescriptor, ProtocolVersion, VersionedEnvelopeContract,
    VersionedSignatureRecordContract,
};
pub use registry::{ProtocolImplementation, ProtocolImplementationRegistry, ProtocolRegistryError};
