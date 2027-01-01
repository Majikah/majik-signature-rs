//! Strict V3 embedded-envelope transport codec.
use crate::core::constants::MAX_ENVELOPE_BYTES;
use crate::core::embed::embedded_envelope_codec::EMBEDDED_CBOR_PREFIX;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
type R<T> = MajikSignatureResult<T>;

/// Serialize one already validated V3 envelope into the shared embedded CBOR text format.
pub fn serialize_embedded_envelope_v3(envelope: &MajikSignatureEnvelopeV3) -> R<String> {
    let payload = envelope.to_cbor_bytes()?;
    if payload.is_empty() || payload.len() > MAX_ENVELOPE_BYTES {
        return Err(MajikSignatureError::serialization("V3 embedded envelope is empty or oversized"));
    }
    Ok(format!("{EMBEDDED_CBOR_PREFIX}{}", B64.encode(payload)))
}

/// Parse only an explicitly tagged V3 deterministic-CBOR envelope.
pub fn parse_embedded_envelope_v3(input: &str) -> R<MajikSignatureEnvelopeV3> {
    let encoded = input.strip_prefix(EMBEDDED_CBOR_PREFIX).ok_or_else(|| {
        MajikSignatureError::serialization("Embedded payload is not an explicitly tagged V3 CBOR envelope")
    })?;
    let maximum = MAX_ENVELOPE_BYTES.div_ceil(3).saturating_mul(4);
    if encoded.is_empty() || encoded.len() > maximum || encoded.len() % 4 != 0 {
        return Err(MajikSignatureError::serialization("Malformed V3 embedded envelope Base64"));
    }
    let bytes = B64.decode(encoded).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to decode V3 embedded envelope Base64", error)
    })?;
    if B64.encode(&bytes) != encoded || bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(MajikSignatureError::serialization(
            "V3 embedded envelope Base64 is non-canonical or oversized",
        ));
    }
    MajikSignatureEnvelopeV3::from_cbor_bytes(&bytes).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Malformed or unsupported V3 embedded envelope", error)
    })
}
