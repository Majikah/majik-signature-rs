use std::str::FromStr;

use majik_signature::cli::protocol::{resolve_cli_protocol, CliProtocolSelectionSource, CliProtocolSelector};
use majik_signature::core::implementations::{ProtocolImplementationRegistry, ProtocolVersion};

#[test]
fn new_single_file_operations_default_to_v3() {
    let selector = CliProtocolSelector::default();
    assert_eq!(selector.resolve(), (ProtocolVersion::V3, CliProtocolSelectionSource::DefaultV3));
}
#[test]
fn historical_protocols_require_explicit_selectors() {
    let registry = ProtocolImplementationRegistry::with_builtin_descriptors();
    assert_eq!(
        resolve_cli_protocol(CliProtocolSelector::from_str("v1").unwrap(), &registry).unwrap(),
        (ProtocolVersion::V1, CliProtocolSelectionSource::Explicit)
    );
    assert_eq!(
        resolve_cli_protocol(CliProtocolSelector::from_str("2").unwrap(), &registry).unwrap(),
        (ProtocolVersion::V2, CliProtocolSelectionSource::Explicit)
    );
    assert_eq!(
        resolve_cli_protocol(CliProtocolSelector::from_str("V3").unwrap(), &registry).unwrap(),
        (ProtocolVersion::V3, CliProtocolSelectionSource::Explicit)
    );
    assert!(CliProtocolSelector::from_str("latest").is_err());
}
