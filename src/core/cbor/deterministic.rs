//! Restrictive RFC 8949 deterministic-CBOR profile reserved for logical V3 data.
//!
//! This module is deliberately separate from the historical V1/V2 CBOR codec.
//! Only null, booleans, safe signed integers, byte strings, UTF-8 text, dense
//! arrays, and maps with unique text keys are accepted. The decoder rejects
//! non-shortest encodings and verifies canonical form by re-encoding the value.

use std::collections::HashSet;

use super::CborError;

const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 100_000;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_BYTES: usize = crate::core::constants::MAX_CBOR_INPUT_BYTES;

/// Values accepted by the V3 deterministic-CBOR profile.
///
/// Map keys are represented as text and are sorted by their encoded CBOR
/// representation during encoding. Keeping a vector preserves easy
/// construction while duplicate detection remains explicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeterministicCborValue {
    /// CBOR null.
    Null,
    /// CBOR boolean.
    Bool(bool),
    /// A signed integer within the interoperable safe-integer range.
    Integer(i64),
    /// Native CBOR byte string.
    Bytes(Vec<u8>),
    /// UTF-8 text string.
    Text(String),
    /// Dense CBOR array.
    Array(Vec<DeterministicCborValue>),
    /// Plain map with unique UTF-8 text keys.
    Map(Vec<(String, DeterministicCborValue)>),
}

/// Encode a restricted value using the V3 RFC 8949 deterministic profile.
///
/// Map keys are sorted by encoded length and then bytewise. The output is
/// bounded by the same maximum CBOR byte budget as the transport codec.
pub fn encode_deterministic_cbor(value: &DeterministicCborValue) -> Result<Vec<u8>, CborError> {
    let mut output = Vec::new();
    let mut nodes = 0;
    encode_value(value, 0, &mut nodes, &mut output)?;
    Ok(output)
}

/// Decode one complete V3 deterministic-CBOR value.
///
/// The decoder rejects floats, tags, indefinite-length items, non-shortest
/// heads, duplicate/non-text map keys, trailing data, excessive nesting, and
/// excessive container counts. A final deterministic re-encode comparison
/// ensures that accepted input is byte-for-byte canonical.
pub fn decode_deterministic_cbor(input: &[u8]) -> Result<DeterministicCborValue, CborError> {
    if input.is_empty() {
        return Err(CborError::new("V3 deterministic CBOR input must not be empty"));
    }
    if input.len() > MAX_BYTES {
        return Err(CborError::new(format!(
            "V3 deterministic CBOR input exceeds the maximum supported size of {MAX_BYTES} bytes"
        )));
    }

    let mut decoder = Decoder { input, offset: 0, nodes: 0 };
    let value = decoder.read_value(0)?;
    if decoder.offset != input.len() {
        return Err(CborError::new("V3 deterministic CBOR contains trailing bytes"));
    }

    let canonical = encode_deterministic_cbor(&value)?;
    if canonical != input {
        return Err(CborError::new("V3 CBOR item is valid but not encoded in deterministic canonical form"));
    }
    Ok(value)
}

fn push_bounded(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CborError> {
    let new_len = output
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| CborError::new("V3 deterministic CBOR output length overflow"))?;
    if new_len > MAX_BYTES {
        return Err(CborError::new(format!(
            "V3 deterministic CBOR output exceeds the maximum supported size of {MAX_BYTES} bytes"
        )));
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn encode_head(major: u8, value: u64, output: &mut Vec<u8>) -> Result<(), CborError> {
    let prefix = major << 5;
    if value < 24 {
        push_bounded(output, &[prefix | value as u8])
    } else if value <= u8::MAX as u64 {
        push_bounded(output, &[prefix | 24, value as u8])
    } else if value <= u16::MAX as u64 {
        let mut bytes = [0; 3];
        bytes[0] = prefix | 25;
        bytes[1..].copy_from_slice(&(value as u16).to_be_bytes());
        push_bounded(output, &bytes)
    } else if value <= u32::MAX as u64 {
        let mut bytes = [0; 5];
        bytes[0] = prefix | 26;
        bytes[1..].copy_from_slice(&(value as u32).to_be_bytes());
        push_bounded(output, &bytes)
    } else {
        let mut bytes = [0; 9];
        bytes[0] = prefix | 27;
        bytes[1..].copy_from_slice(&value.to_be_bytes());
        push_bounded(output, &bytes)
    }
}

fn count_node(nodes: &mut usize) -> Result<(), CborError> {
    *nodes =
        nodes.checked_add(1).ok_or_else(|| CborError::new("V3 deterministic CBOR item count overflow"))?;
    if *nodes > MAX_NODES {
        return Err(CborError::new(format!(
            "V3 deterministic CBOR item-count limit of {MAX_NODES} exceeded"
        )));
    }
    Ok(())
}

fn encode_text_key(key: &str, nodes: &mut usize) -> Result<Vec<u8>, CborError> {
    count_node(nodes)?;
    let mut encoded = Vec::with_capacity(key.len().saturating_add(9));
    encode_head(3, key.len() as u64, &mut encoded)?;
    push_bounded(&mut encoded, key.as_bytes())?;
    Ok(encoded)
}

fn encode_value(
    value: &DeterministicCborValue,
    depth: usize,
    nodes: &mut usize,
    output: &mut Vec<u8>,
) -> Result<(), CborError> {
    count_node(nodes)?;
    if depth > MAX_DEPTH {
        return Err(CborError::new(format!("V3 deterministic CBOR nesting exceeds {MAX_DEPTH} levels")));
    }

    match value {
        DeterministicCborValue::Null => push_bounded(output, &[0xf6]),
        DeterministicCborValue::Bool(false) => push_bounded(output, &[0xf4]),
        DeterministicCborValue::Bool(true) => push_bounded(output, &[0xf5]),
        DeterministicCborValue::Integer(value) if *value >= 0 && *value <= MAX_SAFE_INTEGER => {
            encode_head(0, *value as u64, output)
        }
        DeterministicCborValue::Integer(value) if *value < 0 && *value >= -MAX_SAFE_INTEGER => {
            encode_head(1, value.unsigned_abs() - 1, output)
        }
        DeterministicCborValue::Integer(_) => {
            Err(CborError::new("V3 deterministic CBOR integer exceeds the interoperable safe-integer range"))
        }
        DeterministicCborValue::Bytes(bytes) => {
            encode_head(2, bytes.len() as u64, output)?;
            push_bounded(output, bytes)
        }
        DeterministicCborValue::Text(text) => {
            encode_head(3, text.len() as u64, output)?;
            push_bounded(output, text.as_bytes())
        }
        DeterministicCborValue::Array(items) => {
            if items.len() > MAX_NODES.saturating_sub(*nodes) {
                return Err(CborError::new(format!(
                    "V3 deterministic CBOR item-count limit of {MAX_NODES} exceeded"
                )));
            }
            encode_head(4, items.len() as u64, output)?;
            for item in items {
                encode_value(item, depth + 1, nodes, output)?;
            }
            Ok(())
        }
        DeterministicCborValue::Map(entries) => {
            if entries.len().saturating_mul(2) > MAX_NODES.saturating_sub(*nodes) {
                return Err(CborError::new(format!(
                    "V3 deterministic CBOR item-count limit of {MAX_NODES} exceeded"
                )));
            }
            let mut encoded_entries = Vec::with_capacity(entries.len());
            let mut seen = HashSet::with_capacity(entries.len());
            for (key, value) in entries {
                if !seen.insert(key.as_str()) {
                    return Err(CborError::new(format!(
                        "V3 deterministic CBOR map contains duplicate key: {key}"
                    )));
                }
                encoded_entries.push((encode_text_key(key, nodes)?, value));
            }
            encoded_entries
                .sort_by(|left, right| left.0.len().cmp(&right.0.len()).then_with(|| left.0.cmp(&right.0)));
            encode_head(5, encoded_entries.len() as u64, output)?;
            for (encoded_key, value) in encoded_entries {
                push_bounded(output, &encoded_key)?;
                encode_value(value, depth + 1, nodes, output)?;
            }
            Ok(())
        }
    }
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    nodes: usize,
}

impl Decoder<'_> {
    fn read_byte(&mut self) -> Result<u8, CborError> {
        let byte = self
            .input
            .get(self.offset)
            .copied()
            .ok_or_else(|| CborError::new("V3 deterministic CBOR input is truncated"))?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, length: usize) -> Result<&[u8], CborError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| CborError::new("V3 deterministic CBOR length overflow"))?;
        let bytes = self
            .input
            .get(self.offset..end)
            .ok_or_else(|| CborError::new("V3 deterministic CBOR item is truncated"))?;
        self.offset = end;
        Ok(bytes)
    }

    fn read_argument(&mut self, additional: u8) -> Result<u64, CborError> {
        match additional {
            value @ 0..=23 => Ok(value as u64),
            24 => {
                let value = self.read_byte()? as u64;
                if value < 24 {
                    return Err(CborError::new(
                        "V3 deterministic CBOR uses a non-shortest integer/length encoding",
                    ));
                }
                Ok(value)
            }
            25 => {
                let bytes: [u8; 2] = self.read_exact(2)?.try_into().expect("fixed length");
                let value = u16::from_be_bytes(bytes) as u64;
                if value <= u8::MAX as u64 {
                    return Err(CborError::new(
                        "V3 deterministic CBOR uses a non-shortest integer/length encoding",
                    ));
                }
                Ok(value)
            }
            26 => {
                let bytes: [u8; 4] = self.read_exact(4)?.try_into().expect("fixed length");
                let value = u32::from_be_bytes(bytes) as u64;
                if value <= u16::MAX as u64 {
                    return Err(CborError::new(
                        "V3 deterministic CBOR uses a non-shortest integer/length encoding",
                    ));
                }
                Ok(value)
            }
            27 => {
                let bytes: [u8; 8] = self.read_exact(8)?.try_into().expect("fixed length");
                let value = u64::from_be_bytes(bytes);
                if value <= u32::MAX as u64 {
                    return Err(CborError::new(
                        "V3 deterministic CBOR uses a non-shortest integer/length encoding",
                    ));
                }
                Ok(value)
            }
            31 => Err(CborError::new("V3 deterministic CBOR does not allow indefinite-length items")),
            _ => {
                Err(CborError::new("V3 deterministic CBOR contains a reserved additional-information value"))
            }
        }
    }

    fn read_length(&mut self, additional: u8) -> Result<usize, CborError> {
        let length = self.read_argument(additional)?;
        usize::try_from(length)
            .map_err(|_| CborError::new("V3 deterministic CBOR item length exceeds the platform limit"))
    }

    fn read_value(&mut self, depth: usize) -> Result<DeterministicCborValue, CborError> {
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or_else(|| CborError::new("V3 deterministic CBOR item count overflow"))?;
        if self.nodes > MAX_NODES {
            return Err(CborError::new(format!(
                "V3 deterministic CBOR item-count limit of {MAX_NODES} exceeded"
            )));
        }
        if depth > MAX_DEPTH {
            return Err(CborError::new(format!("V3 deterministic CBOR nesting exceeds {MAX_DEPTH} levels")));
        }

        let initial = self.read_byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        match major {
            0 => {
                let value = self.read_argument(additional)?;
                let value = i64::try_from(value).map_err(|_| {
                    CborError::new("V3 deterministic CBOR integer exceeds the safe signed range")
                })?;
                if value > MAX_SAFE_INTEGER {
                    return Err(CborError::new(
                        "V3 deterministic CBOR integer exceeds the interoperable safe-integer range",
                    ));
                }
                Ok(DeterministicCborValue::Integer(value))
            }
            1 => {
                let value = self.read_argument(additional)?;
                if value >= MAX_SAFE_INTEGER as u64 {
                    return Err(CborError::new(
                        "V3 deterministic CBOR integer exceeds the interoperable safe-integer range",
                    ));
                }
                let value = i64::try_from(value).map_err(|_| {
                    CborError::new("V3 deterministic CBOR integer exceeds the safe signed range")
                })?;
                Ok(DeterministicCborValue::Integer(-1 - value))
            }
            2 => {
                let length = self.read_length(additional)?;
                let bytes = self.read_exact(length)?.to_vec();
                Ok(DeterministicCborValue::Bytes(bytes))
            }
            3 => {
                let length = self.read_length(additional)?;
                let bytes = self.read_exact(length)?;
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| CborError::new("V3 deterministic CBOR text contains malformed UTF-8"))?;
                Ok(DeterministicCborValue::Text(text.to_owned()))
            }
            4 => {
                let length = self.read_length(additional)?;
                if length > MAX_NODES.saturating_sub(self.nodes)
                    || length > self.input.len().saturating_sub(self.offset)
                {
                    return Err(CborError::new(
                        "V3 deterministic CBOR array exceeds the remaining item-count or input budget",
                    ));
                }
                let mut items = Vec::with_capacity(length);
                for _ in 0..length {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(DeterministicCborValue::Array(items))
            }
            5 => {
                let length = self.read_length(additional)?;
                if length.saturating_mul(2) > MAX_NODES.saturating_sub(self.nodes)
                    || length.saturating_mul(2) > self.input.len().saturating_sub(self.offset)
                {
                    return Err(CborError::new(
                        "V3 deterministic CBOR map exceeds the remaining item-count or input budget",
                    ));
                }
                let mut entries = Vec::with_capacity(length);
                let mut seen = HashSet::with_capacity(length);
                for _ in 0..length {
                    let key = match self.read_value(depth + 1)? {
                        DeterministicCborValue::Text(key) => key,
                        _ => {
                            return Err(CborError::new(
                                "V3 deterministic CBOR map keys must be UTF-8 text strings",
                            ))
                        }
                    };
                    if !seen.insert(key.clone()) {
                        return Err(CborError::new(format!(
                            "V3 deterministic CBOR map contains duplicate key: {key}"
                        )));
                    }
                    let value = self.read_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(DeterministicCborValue::Map(entries))
            }
            6 => Err(CborError::new("V3 deterministic CBOR does not allow semantic tags")),
            7 => match additional {
                20 => Ok(DeterministicCborValue::Bool(false)),
                21 => Ok(DeterministicCborValue::Bool(true)),
                22 => Ok(DeterministicCborValue::Null),
                23 => Err(CborError::new("V3 deterministic CBOR does not allow undefined")),
                24 => Err(CborError::new("V3 deterministic CBOR does not allow unassigned simple values")),
                25..=27 => Err(CborError::new("V3 deterministic CBOR does not allow floating-point values")),
                31 => Err(CborError::new(
                    "V3 deterministic CBOR break code is invalid outside an indefinite item",
                )),
                _ => Err(CborError::new("V3 deterministic CBOR does not allow this simple value")),
            },
            _ => unreachable!("CBOR major type is three bits"),
        }
    }
}
