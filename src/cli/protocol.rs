//! Shared strict CLI protocol selection.

use std::str::FromStr;

use crate::core::implementations::ProtocolVersion;

/// Protocol selector used by CLI signing/verification commands.
///
/// New single-file operations default to V3. V1 and V2 are only selected
/// when the caller explicitly requests that historical protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CliProtocolSelector {
    version: Option<ProtocolVersion>,
}

/// Error returned for unknown or unsupported CLI protocol selectors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CliProtocolError {
    /// The requested protocol string is not one of v1, v2 or v3.
    #[error("unsupported protocol selector; expected v1, v2 or v3")]
    UnsupportedProtocol,
}

/// Origin of the selected CLI protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliProtocolSelectionSource {
    /// The user explicitly selected a protocol version.
    Explicit,
    /// The CLI selected V3 as the default for new single-file operations.
    DefaultV3,
}

impl CliProtocolSelector {
    /// Create a selector from an explicit logical protocol version.
    pub const fn explicit(version: ProtocolVersion) -> Self {
        Self { version: Some(version) }
    }

    /// Select the protocol version for a new operation, defaulting to V3.
    pub const fn resolve(self) -> (ProtocolVersion, CliProtocolSelectionSource) {
        match self.version {
            Some(version) => (version, CliProtocolSelectionSource::Explicit),
            None => (ProtocolVersion::V3, CliProtocolSelectionSource::DefaultV3),
        }
    }

    /// Return the explicit version if one was supplied.
    pub const fn explicit_version(self) -> Option<ProtocolVersion> {
        self.version
    }
}

impl FromStr for CliProtocolSelector {
    type Err = CliProtocolError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let version = match value.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" => ProtocolVersion::V1,
            "v2" | "2" => ProtocolVersion::V2,
            "v3" | "3" => ProtocolVersion::V3,
            _ => return Err(CliProtocolError::UnsupportedProtocol),
        };
        Ok(Self::explicit(version))
    }
}

/// Resolve CLI protocol selectors through the exact versioned implementation registry.
///
/// No fallback or downgrade is attempted if the selected version is unavailable.
pub fn resolve_cli_protocol(
    selector: CliProtocolSelector,
    registry: &crate::core::implementations::ProtocolImplementationRegistry,
) -> Result<(ProtocolVersion, CliProtocolSelectionSource), CliProtocolError> {
    let (version, source) = selector.resolve();
    registry.get(version).map_err(|_| CliProtocolError::UnsupportedProtocol)?;
    Ok((version, source))
}
