//! Rust-only helper: deterministic ZIP I/O for the Office handler.
//!
//! TS builds Office/ODF containers with `fflate.zipSync(files, { level: 0 })` and a pinned
//! `mtime`. The Office canonical-form check compares `embed(strip(bytes))` with the file
//! byte-for-byte, so the Rust port must emit the *same bytes* as fflate. The `zip` crate adds
//! its own extra fields / header layout, so *writing* is done here by hand (stored entries
//! only, exactly fflate's layout); the `zip` crate is used only for *reading*.
//!
//! Layout notes (all copied from fflate 0.8):
//! - local header: version-needed 20, flags 0 (bit 11 / `0x0800` set only for non-ASCII
//!   names), method 0, DOS time/date, CRC-32, sizes, name length, extra length 0;
//! - central header: version-made-by `20, 0`, otherwise the same, then comment length 0,
//!   disk 0, internal attrs 0, external attrs 0, local-header offset;
//! - end record: entry counts, central directory size/offset, comment length 0;
//! - entries keep their given order. A duplicate name replaces the data in place.
//!
//! The DOS timestamp is written in **UTC** (fflate uses the local zone, which makes its own
//! output machine-dependent unless the machine runs in UTC).

use std::collections::HashSet;
use std::io::{Cursor, Read};

use crate::core::embed::constants::CANONICAL_MTIME;
use crate::core::embed::utils::crc32;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};

/// Upper bound for the total uncompressed size of an archive we are willing to process.
pub const MAX_UNZIPPED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum compressed ZIP input/output size accepted by the bounded helpers.
pub const MAX_ZIP_INPUT_BYTES: u64 = 576 * 1024 * 1024;
/// Maximum number of ZIP directory entries accepted by archive helpers.
pub const MAX_ZIP_ENTRIES: usize = 10_000;

/// An ordered `name → bytes` map (a JS object with string keys, in insertion order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
/// In-memory representation of a ZIP archive's file entries, preserving entry order and bytes.
pub struct ZipEntries {
    entries: Vec<(String, Vec<u8>)>,
}

impl ZipEntries {
    /// Create an empty ZIP-entry collection.
    pub fn new() -> Self {
        Self::default()
    }
    /// `files[name] = data` — replaces in place if the name exists, else appends.
    pub fn set(&mut self, name: String, data: Vec<u8>) {
        match self.entries.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = data,
            None => self.entries.push((name, data)),
        }
    }
    /// `delete files[name]`.
    pub fn remove(&mut self, name: &str) {
        self.entries.retain(|(n, _)| n != name);
    }
    /// Return the uncompressed bytes for a named entry, if present.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.entries.iter().find(|(n, _)| n == name).map(|(_, d)| d.as_slice())
    }
    /// Check whether a named ZIP entry exists.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
    /// Iterate over archive entries in their stored order.
    pub fn iter(&self) -> impl Iterator<Item = &(String, Vec<u8>)> {
        self.entries.iter()
    }
    /// Return the number of entries in the collection.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Return whether the collection contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn zip_err(e: impl std::fmt::Display) -> MajikSignatureError {
    MajikSignatureError::new(format!("Invalid ZIP archive: {e}"))
}

/// Decode an entry name the way fflate does: UTF-8 when valid, else Latin-1.
fn decode_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => raw.iter().map(|&b| b as char).collect(),
    }
}

fn validate_zip_input_len(len: usize) -> MajikSignatureResult<()> {
    let len = u64::try_from(len)
        .map_err(|_| MajikSignatureError::new("ZIP input size exceeds the supported range"))?;
    if len > MAX_ZIP_INPUT_BYTES {
        return Err(MajikSignatureError::new("ZIP input exceeds the configured compressed-size limit"));
    }
    Ok(())
}

fn checked_total_size(current: u64, added: u64, limit: u64) -> MajikSignatureResult<u64> {
    let total = current
        .checked_add(added)
        .ok_or_else(|| MajikSignatureError::new("ZIP uncompressed size overflow"))?;
    if total > limit {
        return Err(MajikSignatureError::new("Archive expansion exceeds the configured limit"));
    }
    Ok(total)
}

fn read_declared_entry<Rd: Read>(reader: &mut Rd, declared_size: u64) -> MajikSignatureResult<Vec<u8>> {
    if declared_size > MAX_UNZIPPED_BYTES {
        return Err(MajikSignatureError::new("ZIP entry exceeds the uncompressed-size limit"));
    }
    let capacity = usize::try_from(declared_size)
        .map_err(|_| MajikSignatureError::new("ZIP entry size exceeds platform address space"))?;
    let mut data = Vec::new();
    data.try_reserve_exact(capacity)
        .map_err(|error| MajikSignatureError::new(format!("Unable to reserve ZIP entry memory: {error}")))?;

    // Read at most one byte beyond the declared size so a lying size cannot
    // make decompression allocate beyond the trusted preflight amount.
    let read_limit =
        declared_size.checked_add(1).ok_or_else(|| MajikSignatureError::new("ZIP entry length overflow"))?;
    let mut limited = reader.take(read_limit);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let count = limited.read(&mut chunk).map_err(zip_err)?;
        if count == 0 {
            break;
        }
        let next = data
            .len()
            .checked_add(count)
            .ok_or_else(|| MajikSignatureError::new("ZIP entry length overflow"))?;
        if next > capacity {
            return Err(MajikSignatureError::new("ZIP entry expands beyond its declared size"));
        }
        data.try_reserve(count)
            .map_err(|error| MajikSignatureError::new(format!("Unable to grow ZIP entry buffer: {error}")))?;
        data.extend_from_slice(&chunk[..count]);
    }
    if data.len() != capacity {
        return Err(MajikSignatureError::new("ZIP entry is shorter than its declared size"));
    }
    Ok(data)
}

/// Entry names, in central-directory order, without decompressing anything.
fn zip_u16(bytes: &[u8], offset: usize) -> MajikSignatureResult<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| MajikSignatureError::new("ZIP header offset overflow"))?;
    let value = bytes
        .get(offset..end)
        .ok_or_else(|| MajikSignatureError::new("ZIP header is truncated"))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn zip_u32(bytes: &[u8], offset: usize) -> MajikSignatureResult<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| MajikSignatureError::new("ZIP header offset overflow"))?;
    let value = bytes
        .get(offset..end)
        .ok_or_else(|| MajikSignatureError::new("ZIP header is truncated"))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn zip_range(bytes: &[u8], offset: usize, length: usize) -> MajikSignatureResult<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| MajikSignatureError::new("ZIP record range overflow"))?;
    bytes.get(offset..end).ok_or_else(|| MajikSignatureError::new("ZIP record is truncated"))
}

/// Cross-check ZIP32 central-directory records against local file headers before
/// entry names are exposed or compressed data is inflated.
///
/// ZIP64 is intentionally rejected: configured input and expansion limits are
/// below ZIP32 limits, and accepting unparsed ZIP64 descriptors would make the
/// structural checks incomplete.
fn validate_zip_structure(bytes: &[u8]) -> MajikSignatureResult<()> {
    if bytes.len() < 22 {
        return Err(MajikSignatureError::new("ZIP end-of-central-directory record is missing"));
    }

    let first_candidate = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let last_candidate = bytes.len() - 22;
    let mut eocd_offset = None;
    for offset in (first_candidate..=last_candidate).rev() {
        if zip_range(bytes, offset, 4).ok() == Some(&b"PK\x05\x06"[..]) {
            let comment_len = zip_u16(bytes, offset + 20)? as usize;
            if offset.checked_add(22).and_then(|end| end.checked_add(comment_len)) == Some(bytes.len()) {
                eocd_offset = Some(offset);
                break;
            }
        }
    }
    let eocd = eocd_offset.ok_or_else(|| {
        MajikSignatureError::new("ZIP end-of-central-directory record is malformed or has trailing bytes")
    })?;

    let disk_number = zip_u16(bytes, eocd + 4)?;
    let central_disk = zip_u16(bytes, eocd + 6)?;
    let entries_on_disk = zip_u16(bytes, eocd + 8)?;
    let entry_count = zip_u16(bytes, eocd + 10)?;
    let central_size = zip_u32(bytes, eocd + 12)?;
    let central_offset = zip_u32(bytes, eocd + 16)?;

    if disk_number != 0 || central_disk != 0 || entries_on_disk != entry_count {
        return Err(MajikSignatureError::new("Multi-disk ZIP archives are not supported"));
    }
    if entry_count == u16::MAX || central_size == u32::MAX || central_offset == u32::MAX {
        return Err(MajikSignatureError::new("ZIP64 archives are not supported"));
    }
    if entry_count as usize > MAX_ZIP_ENTRIES {
        return Err(MajikSignatureError::new("Archive contains too many ZIP entries"));
    }

    let central_start = central_offset as usize;
    let central_end = central_start
        .checked_add(central_size as usize)
        .ok_or_else(|| MajikSignatureError::new("ZIP central-directory range overflow"))?;
    if central_end != eocd {
        return Err(MajikSignatureError::new(
            "ZIP central directory does not end immediately before the end record",
        ));
    }

    let mut seen_names = HashSet::new();
    seen_names.try_reserve(entry_count as usize).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP name index: {error}"))
    })?;
    let mut local_ranges: Vec<(usize, usize)> = Vec::new();
    local_ranges.try_reserve_exact(entry_count as usize).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP local-record ranges: {error}"))
    })?;

    let mut cursor = central_start;
    for _ in 0..entry_count {
        if zip_range(bytes, cursor, 4)? != b"PK\x01\x02" {
            return Err(MajikSignatureError::new("ZIP central-directory entry signature is invalid"));
        }
        let flags = zip_u16(bytes, cursor + 8)?;
        let method = zip_u16(bytes, cursor + 10)?;
        let crc = zip_u32(bytes, cursor + 16)?;
        let compressed_size = zip_u32(bytes, cursor + 20)?;
        let uncompressed_size = zip_u32(bytes, cursor + 24)?;
        let name_len = zip_u16(bytes, cursor + 28)? as usize;
        let extra_len = zip_u16(bytes, cursor + 30)? as usize;
        let comment_len = zip_u16(bytes, cursor + 32)? as usize;
        let disk_start = zip_u16(bytes, cursor + 34)?;
        let local_offset = zip_u32(bytes, cursor + 42)?;

        if disk_start != 0 {
            return Err(MajikSignatureError::new("ZIP entries spanning multiple disks are not supported"));
        }
        if compressed_size == u32::MAX
            || uncompressed_size == u32::MAX
            || local_offset == u32::MAX
        {
            return Err(MajikSignatureError::new("ZIP64 entries are not supported"));
        }
        if name_len == 0 {
            return Err(MajikSignatureError::new("ZIP entry name cannot be empty"));
        }

        let name_offset = cursor
            .checked_add(46)
            .ok_or_else(|| MajikSignatureError::new("ZIP central-directory offset overflow"))?;
        let name = zip_range(bytes, name_offset, name_len)?;
        if !seen_names.insert(name.to_vec()) {
            return Err(MajikSignatureError::new(format!(
                "ZIP archive contains duplicate entry name: {}",
                decode_name(name)
            )));
        }

        let next_central = name_offset
            .checked_add(name_len)
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(comment_len))
            .ok_or_else(|| MajikSignatureError::new("ZIP central-directory record overflow"))?;
        if next_central > central_end {
            return Err(MajikSignatureError::new("ZIP central-directory record exceeds its declared range"));
        }

        let local = local_offset as usize;
        if local >= central_start || zip_range(bytes, local, 4)? != b"PK\x03\x04" {
            return Err(MajikSignatureError::new("ZIP local-file header offset or signature is invalid"));
        }
        let local_flags = zip_u16(bytes, local + 6)?;
        let local_method = zip_u16(bytes, local + 8)?;
        let local_crc = zip_u32(bytes, local + 14)?;
        let local_compressed_size = zip_u32(bytes, local + 18)?;
        let local_uncompressed_size = zip_u32(bytes, local + 22)?;
        let local_name_len = zip_u16(bytes, local + 26)? as usize;
        let local_extra_len = zip_u16(bytes, local + 28)? as usize;
        let local_name_offset = local
            .checked_add(30)
            .ok_or_else(|| MajikSignatureError::new("ZIP local-header offset overflow"))?;
        let local_name = zip_range(bytes, local_name_offset, local_name_len)?;

        if local_name != name {
            return Err(MajikSignatureError::new(
                "ZIP local-file name does not match its central-directory name",
            ));
        }
        if local_flags != flags || local_method != method {
            return Err(MajikSignatureError::new(
                "ZIP local-file flags or compression method do not match the central directory",
            ));
        }

        let has_data_descriptor = flags & 0x0008 != 0;
        if !has_data_descriptor
            && (local_crc != crc
                || local_compressed_size != compressed_size
                || local_uncompressed_size != uncompressed_size)
        {
            return Err(MajikSignatureError::new(
                "ZIP local-file CRC or sizes do not match the central directory",
            ));
        }
        if has_data_descriptor
            && ((local_crc != 0 && local_crc != crc)
                || (local_compressed_size != 0 && local_compressed_size != compressed_size)
                || (local_uncompressed_size != 0 && local_uncompressed_size != uncompressed_size))
        {
            return Err(MajikSignatureError::new(
                "ZIP local-file descriptor placeholders do not match central sizes",
            ));
        }

        let data_start = local_name_offset
            .checked_add(local_name_len)
            .and_then(|value| value.checked_add(local_extra_len))
            .ok_or_else(|| MajikSignatureError::new("ZIP local-file data offset overflow"))?;
        let data_end = data_start
            .checked_add(compressed_size as usize)
            .ok_or_else(|| MajikSignatureError::new("ZIP compressed-data range overflow"))?;
        if data_end > central_start {
            return Err(MajikSignatureError::new("ZIP compressed data overlaps the central directory"));
        }

        let record_end = if has_data_descriptor {
            let mut descriptor = data_end;
            if zip_range(bytes, descriptor, 4).ok() == Some(&0x0807_4b50u32.to_le_bytes()[..]) {
                descriptor = descriptor
                    .checked_add(4)
                    .ok_or_else(|| MajikSignatureError::new("ZIP descriptor offset overflow"))?;
            }
            let descriptor_crc = zip_u32(bytes, descriptor)?;
            let descriptor_compressed = zip_u32(bytes, descriptor + 4)?;
            let descriptor_uncompressed = zip_u32(bytes, descriptor + 8)?;
            if descriptor_crc != crc
                || descriptor_compressed != compressed_size
                || descriptor_uncompressed != uncompressed_size
            {
                return Err(MajikSignatureError::new("ZIP data descriptor does not match central sizes"));
            }
            descriptor
                .checked_add(12)
                .ok_or_else(|| MajikSignatureError::new("ZIP descriptor range overflow"))?
        } else {
            data_end
        };
        if record_end > central_start {
            return Err(MajikSignatureError::new("ZIP local record overlaps the central directory"));
        }
        local_ranges.push((local, record_end));
        cursor = next_central;
    }

    if cursor != central_end {
        return Err(MajikSignatureError::new("ZIP central-directory size does not match its entries"));
    }
    local_ranges.sort_unstable_by_key(|range| range.0);
    for pair in local_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(MajikSignatureError::new("ZIP local-file records overlap or reuse a local-header offset"));
        }
    }
    Ok(())
}

pub fn list_names(bytes: &[u8]) -> MajikSignatureResult<Vec<String>> {
    validate_zip_input_len(bytes.len())?;
    validate_zip_structure(bytes)?;
    let archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(zip_err)?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(MajikSignatureError::new("Archive contains too many ZIP entries"));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(archive.len())
        .map_err(|error| MajikSignatureError::new(format!("Unable to reserve ZIP entry names: {error}")))?;
    let mut seen = HashSet::new();
    seen.try_reserve(archive.len()).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP entry-name index: {error}"))
    })?;
    let mut archive = archive;
    for i in 0..archive.len() {
        let file = archive.by_index_raw(i).map_err(zip_err)?;
        let name = decode_name(file.name_raw());
        if !seen.insert(name.clone()) {
            return Err(MajikSignatureError::new(format!(
                "ZIP archive contains duplicate entry name: {name}"
            )));
        }
        out.push(name);
    }
    Ok(out)
}

/// Read selected entries in archive order. Both selected total size and each
/// actual decompression are bounded, even if ZIP metadata is inconsistent.
pub fn unzip_filtered(
    bytes: &[u8],
    mut want: impl FnMut(&str, u64) -> bool,
) -> MajikSignatureResult<ZipEntries> {
    validate_zip_input_len(bytes.len())?;
    validate_zip_structure(bytes)?;
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(zip_err)?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(MajikSignatureError::new("Archive contains too many ZIP entries"));
    }
    let mut out = ZipEntries::new();
    out.entries.try_reserve(archive.len()).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP entry collection: {error}"))
    })?;
    let mut seen = HashSet::new();
    seen.try_reserve(archive.len()).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP entry-name index: {error}"))
    })?;
    let mut selected_total = 0u64;

    for i in 0..archive.len() {
        let (name, size) = {
            let file = archive.by_index_raw(i).map_err(zip_err)?;
            (decode_name(file.name_raw()), file.size())
        };
        if !seen.insert(name.clone()) {
            return Err(MajikSignatureError::new(format!(
                "ZIP archive contains duplicate entry name: {name}"
            )));
        }
        if !want(&name, size) {
            continue;
        }
        selected_total = checked_total_size(selected_total, size, MAX_UNZIPPED_BYTES)?;
        let mut file = archive.by_index(i).map_err(zip_err)?;
        let data = read_declared_entry(&mut file, size)?;
        out.set(name, data);
    }
    Ok(out)
}

/// Read every entry, refusing archives whose declared total exceeds the limit.
pub fn unzip_bounded(bytes: &[u8]) -> MajikSignatureResult<ZipEntries> {
    validate_zip_input_len(bytes.len())?;
    validate_zip_structure(bytes)?;
    let mut total = 0u64;
    // Validate count and aggregate expansion before inflating the first entry.
    {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(zip_err)?;
        if archive.len() > MAX_ZIP_ENTRIES {
            return Err(MajikSignatureError::new("Archive contains too many ZIP entries"));
        }
        let mut seen = HashSet::new();
        seen.try_reserve(archive.len()).map_err(|error| {
            MajikSignatureError::new(format!("Unable to reserve ZIP entry-name index: {error}"))
        })?;
        for i in 0..archive.len() {
            let file = archive.by_index_raw(i).map_err(zip_err)?;
            let name = decode_name(file.name_raw());
            if !seen.insert(name.clone()) {
                return Err(MajikSignatureError::new(format!(
                    "ZIP archive contains duplicate entry name: {name}"
                )));
            }
            total = checked_total_size(total, file.size(), MAX_UNZIPPED_BYTES)?;
        }
    }
    unzip_filtered(bytes, |_, _| true)
}

fn dos_time_date() -> (u16, u16) {
    let (year, month, day, hour, minute, second) = CANONICAL_MTIME;
    let time = ((hour as u16) << 11) | ((minute as u16) << 5) | ((second as u16) >> 1);
    let date = ((year - 1980) << 9) | ((month as u16) << 5) | day as u16;
    (time, date)
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// `fflate.zipSync(toZippable(files), { level: 0 })` with the canonical mtime.
pub fn zip_stored(files: &ZipEntries) -> MajikSignatureResult<Vec<u8>> {
    if files.len() > MAX_ZIP_ENTRIES || files.len() > u16::MAX as usize {
        return Err(MajikSignatureError::new("ZIP archive contains too many entries"));
    }
    let mut total_uncompressed = 0u64;
    let mut local_capacity = 0u64;
    let mut central_capacity = 0u64;
    for (name, data) in files.iter() {
        let name_len = u64::try_from(name.len())
            .map_err(|_| MajikSignatureError::new("ZIP entry name length overflow"))?;
        if name_len > u16::MAX as u64 {
            return Err(MajikSignatureError::new("ZIP entry name too long"));
        }
        let data_len =
            u64::try_from(data.len()).map_err(|_| MajikSignatureError::new("ZIP entry size overflow"))?;
        total_uncompressed = checked_total_size(total_uncompressed, data_len, MAX_UNZIPPED_BYTES)?;
        let local_entry = 30u64
            .checked_add(name_len)
            .and_then(|n| n.checked_add(data_len))
            .ok_or_else(|| MajikSignatureError::new("ZIP local directory size overflow"))?;
        let central_entry = 46u64
            .checked_add(name_len)
            .ok_or_else(|| MajikSignatureError::new("ZIP central directory size overflow"))?;
        local_capacity = local_capacity
            .checked_add(local_entry)
            .ok_or_else(|| MajikSignatureError::new("ZIP local directory size overflow"))?;
        central_capacity = central_capacity
            .checked_add(central_entry)
            .ok_or_else(|| MajikSignatureError::new("ZIP central directory size overflow"))?;
    }
    let total_archive_size = local_capacity
        .checked_add(central_capacity)
        .and_then(|n| n.checked_add(22))
        .ok_or_else(|| MajikSignatureError::new("ZIP archive size overflow"))?;
    if local_capacity > u32::MAX as u64
        || central_capacity > u32::MAX as u64
        || total_archive_size > u32::MAX as u64
    {
        return Err(MajikSignatureError::new("ZIP archive exceeds the supported ZIP32 size"));
    }
    if total_archive_size > MAX_ZIP_INPUT_BYTES {
        return Err(MajikSignatureError::new("ZIP output exceeds the configured compressed-size limit"));
    }
    let local_capacity = usize::try_from(local_capacity)
        .map_err(|_| MajikSignatureError::new("ZIP local directory exceeds platform address space"))?;
    let central_capacity = usize::try_from(central_capacity)
        .map_err(|_| MajikSignatureError::new("ZIP central directory exceeds platform address space"))?;
    let (dos_time, dos_date) = dos_time_date();
    let mut local = Vec::new();
    local.try_reserve_exact(local_capacity).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP local directory: {error}"))
    })?;
    let mut central = Vec::new();
    central.try_reserve_exact(central_capacity).map_err(|error| {
        MajikSignatureError::new(format!("Unable to reserve ZIP central directory: {error}"))
    })?;

    for (name, data) in files.iter() {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| MajikSignatureError::new("ZIP entry name too long"))?;
        let offset = u32::try_from(local.len())
            .map_err(|_| MajikSignatureError::new("ZIP local directory offset overflow"))?;
        let len = u32::try_from(data.len())
            .map_err(|_| MajikSignatureError::new("ZIP entry length exceeds ZIP32"))?;
        // fflate: `u = utf8Len != utf16Len`
        let utf16_len = name.encode_utf16().count();
        let flags_hi: u8 = if name_bytes.len() != utf16_len { 8 } else { 0 };
        let crc = crc32(data);

        // local file header
        u32le(&mut local, 0x0403_4b50);
        u16le(&mut local, 20); // version needed
        local.push(0); // flags (low byte)
        local.push(flags_hi); // flags (high byte)
        u16le(&mut local, 0); // method: stored
        u16le(&mut local, dos_time);
        u16le(&mut local, dos_date);
        u32le(&mut local, crc);
        u32le(&mut local, len); // compressed size
        u32le(&mut local, len); // uncompressed size
        u16le(&mut local, name_len);
        u16le(&mut local, 0); // extra length
        local.extend_from_slice(name_bytes);
        local.extend_from_slice(data);

        // central directory header
        u32le(&mut central, 0x0201_4b50);
        central.push(20); // version made by
        central.push(0); // host OS (fflate leaves `os` undefined → 0)
        u16le(&mut central, 20); // version needed
        central.push(0);
        central.push(flags_hi);
        u16le(&mut central, 0);
        u16le(&mut central, dos_time);
        u16le(&mut central, dos_date);
        u32le(&mut central, crc);
        u32le(&mut central, len);
        u32le(&mut central, len);
        u16le(&mut central, name_len);
        u16le(&mut central, 0); // extra length
        u16le(&mut central, 0); // comment length
        u16le(&mut central, 0); // disk number start
        u16le(&mut central, 0); // internal attrs
        u32le(&mut central, 0); // external attrs
        u32le(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }

    let mut out = local;
    let cd_offset = u32::try_from(out.len())
        .map_err(|_| MajikSignatureError::new("ZIP central directory offset overflow"))?;
    let cd_size = u32::try_from(central.len())
        .map_err(|_| MajikSignatureError::new("ZIP central directory size overflow"))?;
    out.try_reserve_exact(
        central_capacity
            .checked_add(22)
            .ok_or_else(|| MajikSignatureError::new("ZIP output capacity overflow"))?,
    )
    .map_err(|error| MajikSignatureError::new(format!("Unable to reserve ZIP output: {error}")))?;
    out.extend_from_slice(&central);
    // end of central directory
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0); // disk
    u16le(&mut out, 0); // disk with CD
    let entry_count =
        u16::try_from(files.len()).map_err(|_| MajikSignatureError::new("ZIP entry count exceeds ZIP32"))?;
    u16le(&mut out, entry_count);
    u16le(&mut out, entry_count);
    u32le(&mut out, cd_size);
    u32le(&mut out, cd_offset);
    u16le(&mut out, 0); // comment length
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_stored() {
        let mut e = ZipEntries::new();
        e.set("a.txt".into(), b"hello".to_vec());
        e.set("dir/".into(), Vec::new());
        e.set("dir/b.bin".into(), vec![1, 2, 3]);
        let z = zip_stored(&e).unwrap();
        let back = unzip_bounded(&z).unwrap();
        assert_eq!(back, e);
        // Deterministic.
        assert_eq!(z, zip_stored(&back).unwrap());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn zip_expansion_accounting_rejects_limit_and_integer_overflow() {
        assert_eq!(checked_total_size(7, 3, 10).unwrap(), 10);
        assert!(checked_total_size(8, 3, 10).is_err());
        assert!(checked_total_size(u64::MAX, 1, u64::MAX).is_err());
    }

    #[test]
    fn entry_reader_rejects_declared_size_mismatches() {
        let mut exact = Cursor::new(vec![1, 2, 3]);
        assert_eq!(read_declared_entry(&mut exact, 3).unwrap(), vec![1, 2, 3]);

        let mut inflated = Cursor::new(vec![1, 2, 3]);
        assert!(read_declared_entry(&mut inflated, 2).unwrap_err().to_string().contains("beyond"));

        let mut truncated = Cursor::new(vec![1, 2]);
        assert!(read_declared_entry(&mut truncated, 3).unwrap_err().to_string().contains("shorter"));
    }

    #[test]
    fn writer_rejects_excessive_entry_count_before_allocating_archive() {
        let entries = (0..=MAX_ZIP_ENTRIES).map(|index| (format!("entry-{index}.bin"), Vec::new())).collect();
        let archive = ZipEntries { entries };
        assert!(zip_stored(&archive).unwrap_err().to_string().contains("too many entries"));
    }
}

#[cfg(test)]
mod input_budget_tests {
    use super::*;

    #[test]
    fn compressed_input_size_is_checked_before_archive_parsing() {
        assert!(validate_zip_input_len(0).is_ok());
        assert!(validate_zip_input_len(MAX_ZIP_INPUT_BYTES as usize).is_ok());
        assert!(validate_zip_input_len(MAX_ZIP_INPUT_BYTES as usize + 1).is_err());
    }
}

#[cfg(test)]
mod adversarial_directory_tests {
    use super::*;

    fn read_u16(bytes: &[u8], offset: usize) -> usize {
        u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize
    }

    fn read_u32(bytes: &[u8], offset: usize) -> usize {
        u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize
    }

    fn two_entry_archive() -> Vec<u8> {
        let mut entries = ZipEntries::new();
        entries.set("a.txt".into(), b"one".to_vec());
        entries.set("b.txt".into(), b"two".to_vec());
        zip_stored(&entries).unwrap()
    }

    fn entry_name_offsets(bytes: &[u8], wanted_name: &[u8]) -> (usize, usize, usize) {
        let eocd = bytes.len() - 22;
        let central = read_u32(bytes, eocd + 16);
        let entry_count = read_u16(bytes, eocd + 10);
        let mut cursor = central;
        for _ in 0..entry_count {
            assert_eq!(&bytes[cursor..cursor + 4], b"PK\\x01\\x02");
            let name_len = read_u16(bytes, cursor + 28);
            let extra_len = read_u16(bytes, cursor + 30);
            let comment_len = read_u16(bytes, cursor + 32);
            let name_offset = cursor + 46;
            if &bytes[name_offset..name_offset + name_len] == wanted_name {
                let local = read_u32(bytes, cursor + 42);
                return (local + 30, name_offset, name_len);
            }
            cursor += 46 + name_len + extra_len + comment_len;
        }
        panic!("ZIP fixture entry not found");
    }

    #[test]
    fn rejects_duplicate_names_even_when_local_and_central_headers_agree() {
        let mut bytes = two_entry_archive();
        let (first_local_name, first_central_name, name_len) = entry_name_offsets(&bytes, b"a.txt");
        let (second_local_name, second_central_name, second_name_len) =
            entry_name_offsets(&bytes, b"b.txt");
        assert_eq!(name_len, second_name_len);
        let first_name = bytes[first_local_name..first_local_name + name_len].to_vec();
        bytes[second_local_name..second_local_name + name_len].copy_from_slice(&first_name);
        bytes[second_central_name..second_central_name + name_len].copy_from_slice(&first_name);
        assert_eq!(&bytes[first_central_name..first_central_name + name_len], &first_name);

        let error = unzip_bounded(&bytes).unwrap_err().to_string();
        assert!(error.contains("duplicate entry name"), "{error}");
        assert!(list_names(&bytes).unwrap_err().to_string().contains("duplicate entry name"));
    }

    #[test]
    fn rejects_local_and_central_directory_name_disagreement() {
        let mut bytes = two_entry_archive();
        let (local_name, central_name, name_len) = entry_name_offsets(&bytes, b"b.txt");
        bytes[local_name] ^= 0x20;
        assert_ne!(&bytes[local_name..local_name + name_len], &bytes[central_name..central_name + name_len]);
        let error = unzip_bounded(&bytes).unwrap_err().to_string();
        assert!(error.contains("local-file name does not match"), "{error}");
    }

    #[test]
    fn rejects_central_entries_that_reuse_another_entry_local_offset() {
        let mut bytes = two_entry_archive();
        let (_, second_central_name, _) = entry_name_offsets(&bytes, b"b.txt");
        let second_central = second_central_name - 46;
        bytes[second_central + 42..second_central + 46].copy_from_slice(&0u32.to_le_bytes());
        assert!(unzip_bounded(&bytes).is_err());
    }
}
