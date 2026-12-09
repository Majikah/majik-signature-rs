//! Port of `core/cbor/cbor.ts` — standard CBOR bytes ⇄ [`ciborium::value::Value`].
//!
//! Ordinary CBOR maps / byte strings only (no record extensions). Application-level
//! validation belongs to [`crate::core::cbor::wire`].

use std::io::{self, Write};

use ciborium::value::Value;

/// Structural/schema error raised while encoding or decoding CBOR (TS `TypeError`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
/// Structural or schema failure raised during CBOR encoding or decoding.
pub struct CborError(pub String);

impl CborError {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

struct BoundedVecWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self { bytes: Vec::new(), limit }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.bytes.len());
        if input.len() > remaining {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CBOR output limit exceeded"));
        }
        self.bytes.try_reserve(input.len()).map_err(|error| {
            io::Error::new(io::ErrorKind::Other, format!("CBOR output allocation failed: {error}"))
        })?;
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encode a value as CBOR bytes without allowing the output Vec to exceed the
/// configured wire-size budget during serialization.
pub fn encode_cbor(value: &Value) -> Result<Vec<u8>, CborError> {
    let limit = crate::core::constants::MAX_CBOR_INPUT_BYTES;
    let mut writer = BoundedVecWriter::new(limit);
    ciborium::ser::into_writer(value, &mut writer).map_err(|error| {
        if error.to_string().contains("CBOR output limit exceeded") {
            CborError::new(format!("CBOR output exceeds the maximum supported size of {limit} bytes"))
        } else {
            CborError::new(format!("CBOR encoding failed: {error}"))
        }
    })?;
    Ok(writer.into_inner())
}

/// Decode exactly one CBOR data item.
///
/// Rejects empty input, a top-level break code, truncated/malformed items and any
/// trailing bytes after the first item.
pub fn decode_cbor(input: &[u8]) -> Result<Value, CborError> {
    if input.len() > crate::core::constants::MAX_CBOR_INPUT_BYTES {
        return Err(CborError::new(format!(
            "CBOR input exceeds the maximum supported size of {} bytes",
            crate::core::constants::MAX_CBOR_INPUT_BYTES
        )));
    }
    if input.is_empty() {
        return Err(CborError::new("CBOR input must not be empty"));
    }
    // 0xff (break) cannot be a standalone top-level item.
    if input[0] == 0xff {
        return Err(CborError::new("Malformed CBOR: break code cannot appear at the top level"));
    }
    let mut rest: &[u8] = input;
    let value: Value =
        ciborium::de::from_reader(&mut rest).map_err(|e| CborError::new(format!("Malformed CBOR: {e}")))?;
    if !rest.is_empty() {
        return Err(CborError::new("Malformed CBOR: unexpected trailing data after the top-level item"));
    }
    Ok(value)
}
