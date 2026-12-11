//! Port of `cli-core/io.ts` — filesystem helpers.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::cli_core::types::FolderFile;

/// Type-erased error returned by CLI filesystem and operation helpers.
pub type CliError = Box<dyn std::error::Error + Send + Sync>;
/// Standard result type for reusable CLI operations.
pub type CliOutcome<T> = Result<T, CliError>;

pub const MAX_CLI_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CLI_BATCH_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_CLI_JSON_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_CLI_FILES: usize = 10_000;
pub const MAX_CLI_DIRECTORY_ENTRIES: usize = 100_000;
pub const MAX_CLI_DIRECTORY_DEPTH: usize = 128;

/// Open a read-only file without following a final-component symlink.
///
/// Unix uses O_NOFOLLOW and O_NONBLOCK in one open operation, closing the
/// symlink time-of-check/time-of-use gap for the final path component. Windows
/// opens the reparse point itself and rejects reparse-point handles before
/// reading; SECURITY_IDENTIFICATION avoids granting a named-pipe server an
/// impersonation token with the caller's full security context.
#[cfg(unix)]
fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    Ok(File::from(fd))
}

#[cfg(windows)]
fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)?;

    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "refusing to read a Windows reparse point"));
    }

    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    // Keep unsupported targets functional; the pre-open symlink metadata
    // check in read_path_limited remains active on these platforms.
    File::open(path)
}

/// Read no more than max_bytes, reserving output capacity fallibly.
fn read_limited<R: Read>(reader: R, max_bytes: u64, label: &str) -> CliOutcome<Vec<u8>> {
    let probe_limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| err(format!("The configured read limit for {label} is invalid.")))?;
    let mut reader = reader.take(probe_limit);
    let mut output = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let current =
            u64::try_from(output.len()).map_err(|_| err("Input size exceeds the supported range."))?;
        let next = current
            .checked_add(count as u64)
            .ok_or_else(|| err(format!("Input size overflow while reading {label}.")))?;
        if next > max_bytes {
            return Err(err(format!("Input {label} exceeds the configured limit of {max_bytes} bytes.")));
        }
        output
            .try_reserve(count)
            .map_err(|error| err(format!("Unable to reserve memory while reading {label}: {error}")))?;
        output.extend_from_slice(&chunk[..count]);
    }
    Ok(output)
}

/// Open and read a regular non-symlink path while enforcing a strict byte ceiling.
///
/// The final path component is opened with platform no-follow semantics. For
/// adversarially writable directories, ancestor components can still be changed
/// concurrently; use descriptor-relative directory traversal for full containment.
fn read_path_limited(path: &Path, max_bytes: u64) -> CliOutcome<Vec<u8>> {
    let display = path.display().to_string();
    let link_metadata = fs::symlink_metadata(path).map_err(|error| err(format!("{display}: {error}")))?;
    if link_metadata.file_type().is_symlink() {
        return Err(err(format!("Refusing to read symlink input: \"{display}\".")));
    }
    if !link_metadata.is_file() {
        return Err(err(format!("Expected a regular file: \"{display}\".")));
    }
    if link_metadata.len() > max_bytes {
        return Err(err(format!("Input \"{display}\" exceeds the configured limit of {max_bytes} bytes.")));
    }
    let file = open_readonly_nofollow(path).map_err(|error| err(format!("{display}: {error}")))?;
    let opened_metadata = file.metadata()?;
    if !opened_metadata.is_file() || opened_metadata.len() > max_bytes {
        return Err(err(format!(
            "Input \"{display}\" changed or exceeds the configured limit of {max_bytes} bytes."
        )));
    }
    read_limited(file, max_bytes, &display)
}

/// Convert a human-readable CLI failure message into the boxed error type.
pub fn err(msg: impl Into<String>) -> CliError {
    msg.into().into()
}

/// Infer a MIME type from a path extension, using a generic fallback for unknown types.
pub fn mime_type_for_path(path: &Path) -> String {
    let ext = path.extension().and_then(|e| e.to_str()).map(|e| format!(".{}", e.to_lowercase()));
    let m = match ext.as_deref() {
        Some(".txt") => "text/plain",
        Some(".md") => "text/markdown",
        Some(".csv") => "text/csv",
        Some(".json") => "application/json",
        Some(".xml") => "application/xml",
        Some(".html") | Some(".htm") => "text/html",
        Some(".pdf") => "application/pdf",
        Some(".png") => "image/png",
        Some(".jpg") | Some(".jpeg") => "image/jpeg",
        Some(".webp") => "image/webp",
        Some(".gif") => "image/gif",
        Some(".mp3") => "audio/mpeg",
        Some(".wav") => "audio/wav",
        Some(".flac") => "audio/flac",
        Some(".mp4") => "video/mp4",
        Some(".mkv") => "video/x-matroska",
        Some(".docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some(".xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some(".pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Some(".zip") => "application/zip",
        Some(".exe") => "application/vnd.microsoft.portable-executable",
        Some(".msi") => "application/x-msi",
        Some(".msix") => "application/msix",
        Some(".deb") => "application/vnd.debian.binary-package",
        Some(".mjksig") => "application/vnd.majikah.mjksig",
        Some(".mjksmap") => "application/vnd.majikah.mjksmap",
        _ => "application/octet-stream",
    };
    m.to_string()
}

/// Check whether a path has a known Majik Signature artifact extension.
pub fn is_majik_artifact(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()).as_deref(),
        Some("mjksig") | Some("mjksmap")
    )
}

/// Convert a target path into a root-relative forward-slash path for manifest entries.
pub fn relative_posix(root: &Path, target: &Path) -> String {
    let rel = target.strip_prefix(root).unwrap_or(target);
    rel.to_string_lossy().replace('\\', "/").trim_start_matches('/').trim().to_string()
}

/// Resolve a CLI-provided path against the current working directory.
pub fn resolve_cli_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    }
}

/// Read a bounded file into memory. Use reader-based APIs for larger content.
pub fn read_bytes(path: &Path) -> CliOutcome<Vec<u8>> {
    read_path_limited(path, MAX_CLI_FILE_BYTES)
}

/// Read a bounded JSON/key file using the smaller metadata-input budget.
pub fn read_json_bytes(path: &Path) -> CliOutcome<Vec<u8>> {
    read_path_limited(path, MAX_CLI_JSON_BYTES)
}

/// Read a bounded UTF-8 JSON file and deserialize it into the requested type.
pub fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> CliOutcome<T> {
    let bytes = read_path_limited(path, MAX_CLI_JSON_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|e| err(format!("Invalid JSON in \"{}\": {e}", path.display())))
}

/// Write through a same-directory temporary file.
///
/// No-overwrite uses atomic persist_noclobber rather than a check-then-write
/// sequence. Explicit overwrite stages and syncs the complete file first.
fn write_reader(path: &Path, mut reader: impl Read, overwrite: bool) -> CliOutcome<()> {
    let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| err(format!("Unable to stage output \"{}\": {error}", path.display())))?;
    std::io::copy(&mut reader, staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    if overwrite {
        staged.persist(path).map_err(|error| {
            err(format!("Unable to replace output \"{}\": {}", path.display(), error.error))
        })?;
    } else {
        staged.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                err(format!("Output already exists: \"{}\". Use --overwrite to replace it.", path.display()))
            } else {
                err(format!("Unable to create output \"{}\": {}", path.display(), error.error))
            }
        })?;
    }
    Ok(())
}

/// Write bytes through a same-directory temporary file and atomically persist
/// the complete, synced result according to the overwrite policy.
pub fn write_bytes(path: &Path, bytes: &[u8], overwrite: bool) -> CliOutcome<()> {
    write_reader(path, bytes, overwrite)
}

#[derive(Default)]
struct FolderReadBudget {
    files: usize,
    directory_entries: usize,
    total_bytes: u64,
}

fn walk(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut Vec<FolderFile>,
    budget: &mut FolderReadBudget,
) -> CliOutcome<()> {
    if depth > MAX_CLI_DIRECTORY_DEPTH {
        return Err(err(format!(
            "Folder nesting exceeds the CLI limit of {MAX_CLI_DIRECTORY_DEPTH} directories."
        )));
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(current)? {
        budget.directory_entries =
            budget.directory_entries.checked_add(1).ok_or_else(|| err("Folder entry count overflowed."))?;
        if budget.directory_entries > MAX_CLI_DIRECTORY_ENTRIES {
            return Err(err(format!(
                "Folder contains more than the CLI limit of {MAX_CLI_DIRECTORY_ENTRIES} directory entries."
            )));
        }
        entries.try_reserve(1).map_err(|error| err(format!("Unable to enumerate folder safely: {error}")))?;
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk(root, &path, depth + 1, out, budget)?;
            continue;
        }
        if !file_type.is_file() || is_majik_artifact(&path) {
            continue;
        }
        if budget.files >= MAX_CLI_FILES {
            return Err(err(format!("Folder contains more than the CLI limit of {MAX_CLI_FILES} files.")));
        }
        let remaining = MAX_CLI_BATCH_BYTES.saturating_sub(budget.total_bytes);
        let bytes = read_path_limited(&path, MAX_CLI_FILE_BYTES.min(remaining))?;
        let size = u64::try_from(bytes.len()).map_err(|_| err("File size exceeds the supported range."))?;
        budget.total_bytes =
            budget.total_bytes.checked_add(size).ok_or_else(|| err("Folder byte count overflowed."))?;
        if budget.total_bytes > MAX_CLI_BATCH_BYTES {
            return Err(err(format!(
                "Folder batch exceeds the CLI limit of {MAX_CLI_BATCH_BYTES} total bytes."
            )));
        }
        out.try_reserve(1)
            .map_err(|error| err(format!("Unable to reserve folder result memory: {error}")))?;
        budget.files += 1;
        out.push(FolderFile {
            relative_path: relative_posix(root, &path),
            size,
            mime_type: mime_type_for_path(&path),
            bytes,
            absolute_path: path,
        });
    }
    Ok(())
}

/// Read a bounded, sorted folder batch. Symlinks and existing Majik artifacts
/// are skipped; file count, traversal depth, and aggregate bytes are limited.
pub fn read_folder_files(root_path: &Path) -> CliOutcome<Vec<FolderFile>> {
    let root = fs::canonicalize(root_path)?;
    if !root.is_dir() {
        return Err(err(format!("Expected a directory: \"{}\".", root.display())));
    }
    let mut out = Vec::new();
    let mut budget = FolderReadBudget::default();
    walk(&root, &root, 0, &mut out, &mut budget)?;
    out.sort_by_key(|file| file.relative_path.to_lowercase());
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Filesystem path classification used by CLI input validation.
pub enum PathKind {
    File,
    Directory,
}

impl PathKind {
    /// Return the stable human-readable name for this path kind.
    pub fn name(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }
}

/// Inspect a path and return its supported file/directory kind or a filesystem error.
pub fn get_path_kind(path: &Path) -> CliOutcome<PathKind> {
    let md = fs::metadata(path).map_err(|_| err(format!("Path does not exist: \"{}\"", path.display())))?;
    if md.is_dir() {
        Ok(PathKind::Directory)
    } else if md.is_file() {
        Ok(PathKind::File)
    } else {
        Err(err(format!("Unsupported filesystem object: \"{}\"", path.display())))
    }
}

/// Derive the default detached-signature output path for an input file.
pub fn output_path_for_detached_file(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".mjksig");
    PathBuf::from(s)
}

/// Derive the default MJKSMAP output path for a directory batch.
pub fn output_path_for_map(input_dir: &Path) -> PathBuf {
    input_dir.join("signatures.mjksmap")
}

/// Derive the default map output path when a bundle/archive path is also supplied.
pub fn output_path_for_map_bundle(input_dir: &Path, map_path: &Path) -> PathBuf {
    let dir_name = input_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let map_name = map_path.file_stem().and_then(|n| n.to_str()).unwrap_or("map");
    let base = if dir_name.is_empty() { map_name } else { dir_name };
    map_path.parent().unwrap_or(Path::new(".")).join(format!("{base}.mjksbundle.zip"))
}

/// Return the crate version embedded at compile time.
pub fn package_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Return the file count and aggregate byte length for a discovered batch.
pub fn summarize_files(files: &[FolderFile]) -> (usize, u64) {
    (files.len(), files.iter().map(|f| f.size).sum())
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn bounded_reader_accepts_exact_limit_and_rejects_one_byte_over() {
        assert_eq!(read_limited(&b"1234"[..], 4, "fixture").unwrap(), b"1234");
        let error = read_limited(&b"12345"[..], 4, "fixture").unwrap_err();
        assert!(error.to_string().contains("exceeds the configured limit"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_nofollow_open_rejects_a_final_component_symlink() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let link = directory.path().join("linked.txt");
        fs::write(&target, b"trusted target").unwrap();
        symlink(&target, &link).unwrap();

        assert!(open_readonly_nofollow(&link).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_symlink_nofollow_open_rejects_a_final_component_reparse_point() {
        use std::os::windows::fs::symlink_file;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let link = directory.path().join("linked.txt");
        fs::write(&target, b"trusted target").unwrap();
        symlink_file(&target, &link).unwrap();

        assert!(open_readonly_nofollow(&link).is_err());
    }

    #[test]
    fn json_key_reader_enforces_the_smaller_metadata_input_budget() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oversized-key.json");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_CLI_JSON_BYTES + 1).unwrap();

        let error = read_json_bytes(&path).unwrap_err();
        assert!(error.to_string().contains("exceeds the configured limit"));
    }

    #[test]
    fn staged_output_obeys_overwrite_policy() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("artifact.mjksig");
        write_bytes(&path, b"first", false).unwrap();
        let error = write_bytes(&path, b"attacker", false).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        write_bytes(&path, b"replacement", true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
    }

    #[test]
    fn failed_atomic_replace_preserves_an_existing_directory_destination() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("existing-output");
        fs::create_dir(&destination).unwrap();
        let sentinel = destination.join("sentinel.txt");
        fs::write(&sentinel, b"original destination contents").unwrap();

        let error = write_bytes(&destination, b"replacement bytes", true).unwrap_err();
        assert!(error.to_string().contains("Unable to replace output"));
        assert!(destination.is_dir());
        assert_eq!(fs::read(&sentinel).unwrap(), b"original destination contents");
    }

    #[test]
    fn concurrent_no_overwrite_writers_have_exactly_one_winner() {
        let directory = tempfile::tempdir().unwrap();
        let path = Arc::new(directory.path().join("race.bin"));
        let workers = (0..12).map(|index| {
            let path = Arc::clone(&path);
            thread::spawn(move || write_bytes(&path, &[index as u8; 128], false).is_ok())
        });
        let wins = workers.into_iter().map(|worker| worker.join().unwrap()).filter(|won| *won).count();
        assert_eq!(wins, 1);
        assert_eq!(fs::metadata(&*path).unwrap().len(), 128);
    }

    struct BlockingAfterFirstChunk {
        ready_path: PathBuf,
        first_read: bool,
    }

    impl Read for BlockingAfterFirstChunk {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.first_read {
                self.first_read = false;
                let chunk = b"partially staged output";
                let count = chunk.len().min(output.len());
                output[..count].copy_from_slice(&chunk[..count]);
                return Ok(count);
            }

            // Reaching this second read means std::io::copy has already written
            // the first chunk to the temporary file. Signal the parent process,
            // then block until it terminates this child.
            fs::write(&self.ready_path, b"staged")?;
            loop {
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }

    #[test]
    fn interrupted_writer_child_process() {
        let (Ok(destination), Ok(ready_path)) = (
            std::env::var("MAJIK_SIGNATURE_INTERRUPTED_WRITE_DESTINATION"),
            std::env::var("MAJIK_SIGNATURE_INTERRUPTED_WRITE_READY"),
        ) else {
            return;
        };

        let reader = BlockingAfterFirstChunk { ready_path: PathBuf::from(ready_path), first_read: true };
        write_reader(Path::new(&destination), reader, true).unwrap();
    }

    #[test]
    fn abrupt_process_termination_during_staging_preserves_existing_destination() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("atomic-output.bin");
        let ready_path = directory.path().join("writer-staged-first-chunk");
        fs::write(&destination, b"original destination").unwrap();

        // Discover the exact test-harness filter rather than depending on the
        // crate's generated test-binary name or module prefix.
        let executable = std::env::current_exe().unwrap();
        let listing = Command::new(&executable).arg("--list").output().unwrap();
        assert!(listing.status.success(), "unable to inspect test harness: {listing:?}");
        let listing = String::from_utf8(listing.stdout).unwrap();
        let child_test = listing
            .lines()
            .find_map(|line| {
                let (name, kind) = line.split_once(": ")?;
                (kind == "test" && name.ends_with("interrupted_writer_child_process"))
                    .then_some(name.to_string())
            })
            .expect("interruption helper test must be registered");

        let mut child = Command::new(executable)
            .arg("--exact")
            .arg(child_test)
            .arg("--nocapture")
            .env("MAJIK_SIGNATURE_INTERRUPTED_WRITE_DESTINATION", &destination)
            .env("MAJIK_SIGNATURE_INTERRUPTED_WRITE_READY", &ready_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn output-writer child");

        let deadline = Instant::now() + Duration::from_secs(15);
        while !ready_path.exists() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("writer child exited before staging data: {status}");
            }
            assert!(Instant::now() < deadline, "writer child did not reach the staged-write boundary");
            thread::sleep(Duration::from_millis(10));
        }

        // A partial write is now present in the same-directory temporary file,
        // while the published destination must remain byte-for-byte unchanged.
        assert_eq!(fs::read(&destination).unwrap(), b"original destination");
        child.kill().expect("terminate writer child at the staging boundary");
        let status = child.wait().expect("reap writer child");
        assert!(!status.success(), "writer child should have been terminated");
        assert_eq!(fs::read(&destination).unwrap(), b"original destination");
    }

    #[cfg(unix)]
    #[test]
    fn overwrite_replaces_a_symlink_entry_without_following_its_target() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let destination = directory.path().join("linked-output.txt");
        fs::write(&target, b"target must remain unchanged").unwrap();
        symlink(&target, &destination).unwrap();

        write_bytes(&destination, b"replacement bytes", true).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"target must remain unchanged");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement bytes");
        assert!(!fs::symlink_metadata(&destination).unwrap().file_type().is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn no_clobber_refuses_a_symlink_destination_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let destination = directory.path().join("linked-output.txt");
        fs::write(&target, b"target must remain unchanged").unwrap();
        symlink(&target, &destination).unwrap();

        let error = write_bytes(&destination, b"attacker bytes", false).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert!(fs::symlink_metadata(&destination).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"target must remain unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn file_reader_refuses_symlink_inputs() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let link = directory.path().join("link.txt");
        fs::write(&target, b"secret").unwrap();
        symlink(&target, &link).unwrap();
        assert!(read_bytes(&link).unwrap_err().to_string().contains("symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn folder_reader_skips_symlinked_files_and_directories() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        fs::write(root.path().join("regular.txt"), b"inside root").unwrap();
        let external_file = external.path().join("outside.txt");
        fs::write(&external_file, b"outside root").unwrap();

        symlink(&external_file, root.path().join("linked-file.txt")).unwrap();
        symlink(external.path(), root.path().join("linked-directory")).unwrap();

        let files = read_folder_files(root.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, "regular.txt");
        assert_eq!(files[0].bytes, b"inside root");
    }
    #[cfg(windows)]
    #[test]
    fn windows_symlink_file_input_is_rejected_without_reading_target() {
        use std::os::windows::fs::symlink_file;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let link = directory.path().join("linked-input.txt");
        fs::write(&target, b"do not follow reparse-point input").unwrap();
        symlink_file(&target, &link).expect("create Windows file symlink");

        let error = read_bytes(&link).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
        assert_eq!(fs::read(&target).unwrap(), b"do not follow reparse-point input");
    }

    #[cfg(windows)]
    #[test]
    fn windows_folder_reader_skips_symlinked_files_and_directories() {
        use std::os::windows::fs::{symlink_dir, symlink_file};

        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        fs::write(root.path().join("regular.txt"), b"inside root").unwrap();
        let external_file = external.path().join("outside.txt");
        fs::write(&external_file, b"outside root").unwrap();

        symlink_file(&external_file, root.path().join("linked-file.txt"))
            .expect("create Windows file symlink");
        symlink_dir(external.path(), root.path().join("linked-directory"))
            .expect("create Windows directory symlink");

        let files = read_folder_files(root.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, "regular.txt");
        assert_eq!(files[0].bytes, b"inside root");
    }

    #[cfg(windows)]
    #[test]
    fn windows_symlink_destination_is_not_followed_by_overwrite_or_no_clobber() {
        use std::os::windows::fs::symlink_file;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.txt");
        let destination = directory.path().join("linked-output.txt");
        fs::write(&target, b"target must remain unchanged").unwrap();
        symlink_file(&target, &destination).expect("create Windows output symlink");

        let no_clobber_error = write_bytes(&destination, b"attacker bytes", false).unwrap_err();
        assert!(no_clobber_error.to_string().contains("already exists"), "{no_clobber_error}");
        assert!(fs::symlink_metadata(&destination).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"target must remain unchanged");

        // Windows rename behavior differs by filesystem. Either replacing the
        // link itself or rejecting the operation is safe; following the link
        // and changing its target is never acceptable.
        let overwrite = write_bytes(&destination, b"replacement bytes", true);
        assert_eq!(fs::read(&target).unwrap(), b"target must remain unchanged");
        match overwrite {
            Ok(()) => {
                assert!(!fs::symlink_metadata(&destination).unwrap().file_type().is_symlink());
                assert_eq!(fs::read(&destination).unwrap(), b"replacement bytes");
            }
            Err(_) => {
                assert!(fs::symlink_metadata(&destination).unwrap().file_type().is_symlink());
                assert_eq!(fs::read(&destination).unwrap(), b"target must remain unchanged");
            }
        }
    }
}
