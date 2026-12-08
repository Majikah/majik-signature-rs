//! Shared contract for immutable, versioned signature envelopes.

use crate::protocol::protocol_handler::ProtocolVersion;

/// Common envelope capabilities without conflating V1 and V2 wire schemas.
pub trait EnvelopeHandler {
    /// Per-signer record stored by this envelope version.
    type Signature;

    /// Logical envelope protocol version.
    const VERSION: ProtocolVersion;

    /// Algorithms permitted by this envelope's protocol policy.
    const ALLOWED_SIGNING_ALGORITHMS: &'static [&'static str];

    /// Immutable signer records carried by the envelope.
    fn signatures(&self) -> &[Self::Signature];

    /// Algorithms currently allowed for signing under this envelope.
    fn allowed_signing_algorithms(&self) -> &'static [&'static str] {
        Self::ALLOWED_SIGNING_ALGORITHMS
    }
}
