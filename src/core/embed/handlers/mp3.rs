//! Port of `core/embed/handlers/mp3.ts` — ID3v2 `TXXX` frame.

use crate::core::embed::constants::ID3_TXXX_DESCRIPTION;
use crate::core::embed::types::FormatHandler;
use crate::core::embed::utils::{concat_bytes, index_of, slice, text_decode};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

struct Frame<'a> {
    id: String,
    data: &'a [u8],
    raw: &'a [u8],
}

#[derive(Debug, Clone, Copy, Default)]
/// Format handler for signature metadata embedded in MP3 ID3 tags.
pub struct Mp3Handler;

fn is_id3(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0x49 && bytes[1] == 0x44 && bytes[2] == 0x33
}

impl Mp3Handler {
    fn read_syncsafe_int(bytes: &[u8], offset: usize) -> usize {
        (((bytes[offset] & 0x7f) as usize) << 21)
            | (((bytes[offset + 1] & 0x7f) as usize) << 14)
            | (((bytes[offset + 2] & 0x7f) as usize) << 7)
            | ((bytes[offset + 3] & 0x7f) as usize)
    }

    fn write_syncsafe_int(value: usize) -> [u8; 4] {
        [
            ((value >> 21) & 0x7f) as u8,
            ((value >> 14) & 0x7f) as u8,
            ((value >> 7) & 0x7f) as u8,
            (value & 0x7f) as u8,
        ]
    }

    fn parse_id3v2_frames(bytes: &[u8]) -> Option<Vec<Frame<'_>>> {
        if bytes.len() < 10 || !is_id3(bytes) {
            return None;
        }

        let major_version = bytes[3];
        let tag_size = Self::read_syncsafe_int(bytes, 6);
        let tag_end = 10usize.checked_add(tag_size)?;
        if tag_end > bytes.len() {
            return None;
        }

        let mut offset = 10usize;
        let mut frames = Vec::new();
        while offset < tag_end {
            let remaining = tag_end - offset;
            if remaining < 10 {
                return if bytes[offset..tag_end].iter().all(|byte| *byte == 0) {
                    Some(frames)
                } else {
                    None
                };
            }

            if bytes[offset] == 0 {
                return if bytes[offset..tag_end].iter().all(|byte| *byte == 0) {
                    Some(frames)
                } else {
                    None
                };
            }

            let id = text_decode(&bytes[offset..offset + 4]);
            let frame_size = if major_version == 4 {
                Self::read_syncsafe_int(bytes, offset + 4)
            } else {
                let value = u32::from_be_bytes([
                    bytes[offset + 4],
                    bytes[offset + 5],
                    bytes[offset + 6],
                    bytes[offset + 7],
                ]);
                if value >= 0x8000_0000 {
                    return None;
                }
                value as usize
            };
            let data_start = offset.checked_add(10)?;
            let frame_end = data_start.checked_add(frame_size)?;
            if frame_end > tag_end {
                return None;
            }

            frames.push(Frame {
                id,
                data: &bytes[data_start..frame_end],
                raw: &bytes[offset..frame_end],
            });
            offset = frame_end;
        }
        Some(frames)
    }

    fn build_txxx_frame(description: &str, value: &str) -> Vec<u8> {
        let frame_data = concat_bytes(&[&[0x03], description.as_bytes(), &[0x00], value.as_bytes()]);
        let n = frame_data.len() as u32;
        concat_bytes(&[b"TXXX", &n.to_be_bytes(), &[0x00, 0x00], &frame_data])
    }

    fn read_txxx_frame(data: &[u8]) -> Option<(String, String)> {
        let null_idx = index_of(data, 0x00, 1)?;
        Some((text_decode(slice(data, 1, null_idx)), text_decode(slice(data, null_idx + 1, data.len()))))
    }

    fn build_header_from_frames(frames_data: &[u8]) -> Vec<u8> {
        concat_bytes(&[
            b"ID3",
            &[0x03, 0x00],
            &[0x00],
            &Self::write_syncsafe_int(frames_data.len()),
            frames_data,
        ])
    }

    fn inject_frame(bytes: &[u8], frame: &[u8]) -> MajikSignatureResult<Vec<u8>> {
        let existing = Self::parse_id3v2_frames(bytes).ok_or_else(|| {
            MajikSignatureError::validation("Malformed MP3 ID3v2 tag", Some("input"))
        })?;
        let tag_size = Self::read_syncsafe_int(bytes, 6);
        let tag_end = 10 + tag_size;
        let audio = slice(bytes, tag_end, bytes.len());
        let mut parts: Vec<&[u8]> = existing.iter().map(|value| value.raw).collect();
        parts.push(frame);
        let frames_data = concat_bytes(&parts);
        Ok(concat_bytes(&[&Self::build_header_from_frames(&frames_data), audio]))
    }
}

impl FormatHandler for Mp3Handler {
    fn name(&self) -> &str {
        "MP3"
    }
    fn supported_mime_types(&self) -> &[&'static str] {
        &["audio/mpeg", "audio/mp3"]
    }
    fn can_handle(&self, bytes: &[u8], mime_type: Option<&str>) -> bool {
        if matches!(mime_type, Some("audio/mpeg") | Some("audio/mp3")) {
            return true;
        }
        if is_id3(bytes) {
            return true;
        }
        bytes.len() >= 2 && bytes[0] == 0xff && (bytes[1] & 0xe0) == 0xe0
    }

    fn embed(&self, bytes: &[u8], signature_json: &str) -> MajikSignatureResult<Vec<u8>> {
        let clean = self.strip(bytes)?;
        let frame = Self::build_txxx_frame(ID3_TXXX_DESCRIPTION, signature_json);
        if clean.len() >= 10 && is_id3(&clean) {
            Self::inject_frame(&clean, &frame)
        } else {
            Ok(concat_bytes(&[&Self::build_header_from_frames(&frame), &clean]))
        }
    }

    fn extract(&self, bytes: &[u8]) -> MajikSignatureResult<Option<String>> {
        if !self.can_handle(bytes, None) || bytes.len() < 10 || !is_id3(bytes) {
            return Ok(None);
        }
        let Some(frames) = Self::parse_id3v2_frames(bytes) else {
            return Ok(None);
        };
        for frame in frames {
            if frame.id == "TXXX" {
                if let Some((desc, value)) = Self::read_txxx_frame(frame.data) {
                    if desc == ID3_TXXX_DESCRIPTION {
                        return Ok(Some(value));
                    }
                }
            }
        }
        Ok(None)
    }

    fn strip(&self, bytes: &[u8]) -> MajikSignatureResult<Vec<u8>> {
        if !self.can_handle(bytes, None) || bytes.len() < 10 || !is_id3(bytes) {
            return Ok(bytes.to_vec());
        }
        let Some(frames) = Self::parse_id3v2_frames(bytes) else {
            return Ok(bytes.to_vec());
        };
        let tag_size = Self::read_syncsafe_int(bytes, 6);
        let audio = slice(bytes, 10 + tag_size, bytes.len());
        let kept: Vec<&Frame<'_>> = frames
            .iter()
            .filter(|f| {
                if f.id != "TXXX" {
                    return true;
                }
                match Self::read_txxx_frame(f.data) {
                    Some((desc, _)) => desc != ID3_TXXX_DESCRIPTION,
                    None => true,
                }
            })
            .collect();
        if kept.is_empty() {
            return Ok(audio.to_vec());
        }
        let raws: Vec<&[u8]> = kept.iter().map(|f| f.raw).collect();
        let frames_data = concat_bytes(&raws);
        Ok(concat_bytes(&[&Self::build_header_from_frames(&frames_data), audio]))
    }
}
