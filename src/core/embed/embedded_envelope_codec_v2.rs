//! Strict embedded-envelope transport for versioned CBOR envelopes.
//!
//! Mirrors TypeScript `core/embed/embedded-envelope-codec-v2.ts` at the
//! transport boundary. It handles legacy unprefixed JSON and the canonical
//! `MJKSIG:CBOR:2:` Base64 prefix, validates single-item CBOR, and identifies
//! the logical envelope version.
//!
//! Typed V2 envelope CBOR conversion is kept in the protocol layer and is not
//! claimed complete by this transport module.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use ciborium::value::Value as CborValue;

use crate::core::embed::embedded_envelope_codec::EMBEDDED_CBOR_PREFIX;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

type R<T> = MajikSignatureResult<T>;

/// Parsed embedded-envelope payload. Values remain untrusted until validated
/// by the matching versioned envelope parser and, later, cryptographically verified.
#[derive(Debug, Clone, PartialEq)]
pub enum EmbeddedEnvelopePayloadV2 {
    /// Legacy or current JSON envelope payload, distinguished by its version field.
    Json { logical_version: u8, value: serde_json::Value },
    /// CBOR envelope payload, distinguished by the version field in the CBOR map.
    Cbor { logical_version: u8, bytes: Vec<u8>, value: CborValue },
}

/// Serialize already encoded V2 envelope CBOR bytes into the embedded text format.
///
/// The input must be exactly one CBOR map declaring logical version 2. This
/// function does not create or canonicalize the V2 envelope wire representation.
pub fn serialize_embedded_cbor_payload_v2(payload: &[u8]) -> R<String> {
    if payload.is_empty() {
        return Err(MajikSignatureError::serialization("Cannot embed an empty V2 CBOR envelope payload"));
    }
    let value = crate::core::cbor::decode_cbor(payload).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Failed to decode embedded V2 CBOR envelope", error)
    })?;
    let version = cbor_logical_version(&value)?;
    if version != 2 {
        return Err(MajikSignatureError::validation(
            "V2 embedded CBOR payload must declare logical version 2",
            Some("version"),
        ));
    }
    Ok(format!("{EMBEDDED_CBOR_PREFIX}{}", B64.encode(payload)))
}

/// Parse legacy JSON or a prefixed CBOR embedded-envelope payload.
///
/// Invalid prefixed Base64/CBOR is always rejected and is never retried as JSON.
pub fn parse_embedded_envelope_payload_v2(payload: &str) -> R<EmbeddedEnvelopePayloadV2> {
    let Some(encoded) = payload.strip_prefix(EMBEDDED_CBOR_PREFIX) else {
        let value: serde_json::Value = serde_json::from_str(payload).map_err(|error| {
            MajikSignatureError::serialization_with_cause("Embedded envelope is not valid JSON", error)
        })?;
        let logical_version = value
            .as_object()
            .and_then(|object| object.get("version"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u8::try_from(value).ok())
            .filter(|version| *version == 1 || *version == 2)
            .ok_or_else(|| {
                MajikSignatureError::validation(
                    "Embedded JSON envelope must declare logical version 1 or 2",
                    Some("version"),
                )
            })?;
        return Ok(EmbeddedEnvelopePayloadV2::Json { logical_version, value });
    };

    if encoded.is_empty() || encoded.len() % 4 != 0 {
        return Err(MajikSignatureError::serialization(
            "Malformed embedded CBOR envelope: invalid Base64 payload",
        ));
    }
    let bytes = B64.decode(encoded).map_err(|error| {
        MajikSignatureError::serialization_with_cause(
            "Malformed embedded CBOR envelope: failed to decode Base64",
            error,
        )
    })?;
    if B64.encode(&bytes) != encoded {
        return Err(MajikSignatureError::serialization(
            "Malformed embedded CBOR envelope: non-canonical Base64 encoding",
        ));
    }

    let value = crate::core::cbor::decode_cbor(&bytes).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Failed to decode embedded CBOR envelope", error)
    })?;
    let logical_version = cbor_logical_version(&value)?;
    if logical_version != 1 && logical_version != 2 {
        return Err(MajikSignatureError::validation(
            "Embedded CBOR envelope must declare logical version 1 or 2",
            Some("version"),
        ));
    }

    Ok(EmbeddedEnvelopePayloadV2::Cbor { logical_version, bytes, value })
}

fn cbor_logical_version(value: &CborValue) -> R<u8> {
    let CborValue::Map(entries) = value else {
        return Err(MajikSignatureError::validation(
            "Embedded CBOR envelope must be a map",
            Some("envelope"),
        ));
    };
    let version = entries
        .iter()
        .find_map(|(key, value)| match key {
            CborValue::Text(key) if key == "version" => match value {
                CborValue::Integer(number) => u64::try_from(*number).ok(),
                _ => None,
            },
            _ => None,
        })
        .and_then(|value| u8::try_from(value).ok())
        .ok_or_else(|| {
            MajikSignatureError::validation(
                "Embedded CBOR envelope is missing a valid version",
                Some("version"),
            )
        })?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Integer;

    fn envelope_value(version: u8) -> CborValue {
        CborValue::Map(vec![(CborValue::Text("version".into()), CborValue::Integer(Integer::from(version)))])
    }

    #[test]
    fn round_trips_v2_cbor_transport() {
        let bytes = crate::core::cbor::encode_cbor(&envelope_value(2)).unwrap();
        let embedded = serialize_embedded_cbor_payload_v2(&bytes).unwrap();
        assert!(embedded.starts_with(EMBEDDED_CBOR_PREFIX));
        match parse_embedded_envelope_payload_v2(&embedded).unwrap() {
            EmbeddedEnvelopePayloadV2::Cbor { logical_version, bytes: parsed, .. } => {
                assert_eq!(logical_version, 2);
                assert_eq!(parsed, bytes);
            }
            _ => panic!("expected CBOR payload"),
        }
    }

    #[test]
    fn parses_legacy_json_and_rejects_invalid_prefixed_payloads() {
        let parsed = parse_embedded_envelope_payload_v2(r#"{"version":1,"signatures":[]}"#).unwrap();
        assert!(matches!(parsed, EmbeddedEnvelopePayloadV2::Json { logical_version: 1, .. }));
        assert!(parse_embedded_envelope_payload_v2(&format!("{EMBEDDED_CBOR_PREFIX}!!!!")).is_err());
        assert!(parse_embedded_envelope_payload_v2(&format!("{EMBEDDED_CBOR_PREFIX}AB==")).is_err());
    }

    #[test]
    fn serializer_refuses_v1_logical_payloads() {
        let bytes = crate::core::cbor::encode_cbor(&envelope_value(1)).unwrap();
        assert!(serialize_embedded_cbor_payload_v2(&bytes).is_err());
    }
}
