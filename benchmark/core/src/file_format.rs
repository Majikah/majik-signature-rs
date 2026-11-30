use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct FileFormatInfo {
    pub format: Option<String>,
    pub detected_by: String,
}

pub fn resolve_file_format(path: &Path, configured: Option<&str>) -> io::Result<FileFormatInfo> {
    if let Some(value) = configured.map(str::trim).filter(|value| !value.is_empty()) {
        return Ok(FileFormatInfo {
            format: Some(normalize_format(value)),
            detected_by: "configured".to_string(),
        });
    }

    let file = File::open(path)?;
    let mut header = Vec::with_capacity(64 * 1024);
    file.take(64 * 1024).read_to_end(&mut header)?;

    if let Some(format) = detect_content_format(&header) {
        return Ok(FileFormatInfo {
            format: Some(format.to_string()),
            detected_by: "content_signature".to_string(),
        });
    }

    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_format);

    Ok(FileFormatInfo {
        detected_by: if extension.is_some() {
            "file_extension".to_string()
        } else {
            "unknown".to_string()
        },
        format: extension,
    })
}

fn normalize_format(value: &str) -> String {
    value.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn detect_content_format(header: &[u8]) -> Option<&'static str> {
    if header.starts_with(b"%PDF-") {
        return Some("pdf");
    }
    if header.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("png");
    }
    if header.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("jpeg");
    }
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return Some("gif");
    }
    if header.starts_with(b"fLaC") {
        return Some("flac");
    }
    if header.starts_with(b"ID3") {
        return Some("mp3");
    }
    if header.starts_with(b"RIFF") && header.get(8..12).is_some_and(|bytes| bytes == &b"WAVE"[..]) {
        return Some("wav");
    }
    if header.starts_with(b"RIFF") && header.get(8..12).is_some_and(|bytes| bytes == &b"WEBP"[..]) {
        return Some("webp");
    }
    if header.starts_with(b"BM") {
        return Some("bmp");
    }
    if header.starts_with(b"II*\0") || header.starts_with(b"MM\0*") {
        return Some("tiff");
    }
    if header.starts_with(b"\x1a\x45\xdf\xa3") {
        return Some("mkv");
    }
    if header.len() >= 8 && header.get(4..8).is_some_and(|bytes| bytes == &b"ftyp"[..]) {
        return Some("mp4");
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return Some("zip");
    }
    if header.starts_with(b"\x1f\x8b") {
        return Some("gzip");
    }
    if header.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some("7z");
    }
    if header.starts_with(b"Rar!\x1a\x07") {
        return Some("rar");
    }
    if header.len() >= 262 && header.get(257..262).is_some_and(|bytes| bytes == &b"ustar"[..]) {
        return Some("tar");
    }
    if header.starts_with(b"SQLite format 3\0") {
        return Some("sqlite");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_file(extension: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("majik-benchmark-format-{unique}.{extension}"))
    }

    #[test]
    fn detects_common_formats_from_headers() {
        assert_eq!(detect_content_format(b"%PDF-1.7"), Some("pdf"));
        assert_eq!(detect_content_format(b"\x89PNG\r\n\x1a\nrest"), Some("png"));
        assert_eq!(detect_content_format(b"\xff\xd8\xffrest"), Some("jpeg"));
        assert_eq!(detect_content_format(b"....ftypisom"), Some("mp4"));
        assert_eq!(detect_content_format(b"fLaCrest"), Some("flac"));
    }

    #[test]
    fn falls_back_to_extension_for_unknown_content() {
        let path = temporary_file("custom");
        fs::write(&path, b"unknown binary payload").expect("write fixture");
        let result = resolve_file_format(&path, None).expect("resolve format");
        assert_eq!(result.format.as_deref(), Some("custom"));
        assert_eq!(result.detected_by, "file_extension");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn content_signature_precedes_extension() {
        let path = temporary_file("bin");
        fs::write(&path, b"%PDF-1.7").expect("write fixture");
        let result = resolve_file_format(&path, None).expect("resolve format");
        assert_eq!(result.format.as_deref(), Some("pdf"));
        assert_eq!(result.detected_by, "content_signature");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn explicit_format_precedes_content_and_extension() {
        let result = resolve_file_format(Path::new("sample.bin"), Some(".MP4"))
            .expect("explicit values do not require file access");
        assert_eq!(result.format.as_deref(), Some("mp4"));
        assert_eq!(result.detected_by, "configured");
    }
}
