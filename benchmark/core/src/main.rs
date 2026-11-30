mod metrics;
mod models;
mod operations;

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

use chrono::Utc;
use clap::Parser;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::MajikSignature;

use metrics::{collect_machine_info, RESOURCE_SAMPLING_INTERVAL_MS};
use models::{BenchmarkReport, InputInfo, RunConfiguration};
use operations::{measure_hash, measure_read, measure_sign, measure_verify};

const DEFAULT_CHUNK_SIZES: &str = "65536,262144,1048576,4194304,16777216,67108864";
const BENCHMARK_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "majik-signature-benchmark",
    about = "Run opt-in, real-file streaming benchmarks against the Majik Signature Rust core."
)]
struct Cli {
    /// Repeat for each source: --input LABEL=ABSOLUTE_FILE_PATH
    #[arg(long = "input", value_name = "LABEL=PATH", required = true)]
    inputs: Vec<String>,

    /// Comma-separated chunk sizes in bytes (64 KiB through 64 MiB).
    #[arg(long, default_value = DEFAULT_CHUNK_SIZES)]
    chunk_sizes: String,

    /// Number of measured repetitions for every input, chunk size, and operation.
    #[arg(long, default_value_t = 1)]
    repeat: u32,

    /// Comma-separated operations: read,hash,sign,verify.
    #[arg(long, default_value = "read,hash,sign,verify")]
    operations: String,

    /// Destination for the machine-readable JSON report.
    #[arg(long, default_value = "benchmark/results/latest.json")]
    output: PathBuf,
}

#[derive(Debug)]
struct InputSource {
    label: String,
    path: PathBuf,
    size_bytes: u64,
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn parse_sources(values: &[String]) -> Result<Vec<InputSource>, Box<dyn Error>> {
    let mut sources = Vec::with_capacity(values.len());
    let mut labels = HashSet::new();

    for value in values {
        let (label, raw_path) = value
            .split_once('=')
            .ok_or_else(|| invalid_input(format!("Invalid input '{value}'. Expected LABEL=PATH.")))?;
        let label = label.trim();
        let raw_path = raw_path.trim();

        if label.is_empty() || raw_path.is_empty() {
            return Err(invalid_input(format!("Input '{value}' has an empty label or path.")).into());
        }
        if !labels.insert(label.to_string()) {
            return Err(invalid_input(format!("Duplicate input label '{label}'.")).into());
        }

        let path = PathBuf::from(raw_path);
        if !path.is_file() {
            return Err(invalid_input(format!("Input file does not exist or is not a file: {}", path.display())).into());
        }
        let metadata = fs::metadata(&path)?;
        let canonical_path = path.canonicalize()?;

        sources.push(InputSource {
            label: label.to_string(),
            path: canonical_path,
            size_bytes: metadata.len(),
        });
    }

    if sources.is_empty() {
        return Err(invalid_input("At least one --input LABEL=PATH is required.").into());
    }

    Ok(sources)
}

fn parse_chunk_sizes(raw: &str) -> Result<Vec<usize>, Box<dyn Error>> {
    let mut values = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|value| !value.is_empty()) {
        let value = token.parse::<usize>().map_err(|_| {
            invalid_input(format!("Invalid chunk size '{token}'. Supply byte counts, e.g. 1048576."))
        })?;
        if !(64 * 1024..=64 * 1024 * 1024).contains(&value) {
            return Err(invalid_input(format!(
                "Chunk size {value} is outside the supported 65536–67108864 byte range."
            )).into());
        }
        if !values.contains(&value) {
            values.push(value);
        }
    }

    if values.is_empty() {
        return Err(invalid_input("At least one chunk size is required.").into());
    }
    Ok(values)
}

fn parse_operations(raw: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let allowed = ["read", "hash", "sign", "verify"];
    let mut operations = Vec::new();

    for value in raw.split(',').map(str::trim).filter(|value| !value.is_empty()) {
        if !allowed.contains(&value) {
            return Err(invalid_input(format!(
                "Unknown operation '{value}'. Allowed operations: read,hash,sign,verify."
            )).into());
        }
        if !operations.iter().any(|item| item == value) {
            operations.push(value.to_string());
        }
    }

    if operations.is_empty() {
        return Err(invalid_input("At least one operation is required.").into());
    }
    if operations.iter().any(|item| item == "verify")
        && !operations.iter().any(|item| item == "sign")
    {
        return Err(invalid_input("The verify operation requires sign in the same run to create its test signature.").into());
    }

    Ok(operations)
}

fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    if cli.repeat == 0 {
        return Err(invalid_input("--repeat must be at least 1.").into());
    }

    let sources = parse_sources(&cli.inputs)?;
    let chunk_sizes = parse_chunk_sizes(&cli.chunk_sizes)?;
    let operations = parse_operations(&cli.operations)?;
    let operation_set: HashSet<String> = operations.iter().cloned().collect();

    eprintln!("Preparing an ephemeral in-memory benchmark signing key...");
    let key_started = Instant::now();
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
    let key = MajikKey::create(
        &mnemonic,
        "Majik Signature performance benchmark only",
        Some("performance-benchmark"),
        &MajikKeyCreateOptions::default(),
    )?;
    let public_keys = MajikSignature::public_keys_from_majik_key(&key)?;
    let key_setup_duration_ms = key_started.elapsed().as_secs_f64() * 1000.0;

    let inputs: Vec<InputInfo> = sources
        .iter()
        .map(|source| InputInfo {
            label: source.label.clone(),
            file_name: source.path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            source_path: source.path.to_string_lossy().into_owned(),
            file_size_bytes: source.size_bytes,
        })
        .collect();

    let mut results = Vec::new();
    for source in &sources {
        eprintln!(
            "Input {}: {} bytes ({})",
            source.label,
            source.size_bytes,
            source.path.display()
        );

        for chunk_size in &chunk_sizes {
            for repeat_index in 1..=cli.repeat {
                eprintln!(
                    "  chunk={} bytes | repetition {}/{}",
                    chunk_size, repeat_index, cli.repeat
                );

                if operation_set.contains("read") {
                    results.push(measure_read(
                        &source.label, &source.path, source.size_bytes, *chunk_size, repeat_index,
                    )?);
                }

                if operation_set.contains("hash") {
                    results.push(measure_hash(
                        &source.label, &source.path, source.size_bytes, *chunk_size, repeat_index,
                    )?);
                }

                let mut signature = None;
                if operation_set.contains("sign") {
                    let (result, created_signature) = measure_sign(
                        &source.label, &source.path, source.size_bytes, *chunk_size, repeat_index, &key,
                    )?;
                    results.push(result);
                    signature = Some(created_signature);
                }

                if operation_set.contains("verify") {
                    let signature = signature.as_ref().ok_or_else(|| {
                        invalid_input("Verification requested but no signature was generated.")
                    })?;
                    results.push(measure_verify(
                        &source.label,
                        &source.path,
                        source.size_bytes,
                        *chunk_size,
                        repeat_index,
                        signature,
                        &public_keys,
                    )?);
                }
            }
        }
    }

    let report = BenchmarkReport {
        schema_version: 1,
        benchmark_name: "Majik Signature Core Performance Lab".to_string(),
        benchmark_version: BENCHMARK_VERSION.to_string(),
        generated_at_utc: Utc::now().to_rfc3339(),
        git_commit: std::env::var("GITHUB_SHA").ok(),
        machine: collect_machine_info(),
        configuration: RunConfiguration {
            operations: operations.clone(),
            chunk_sizes_bytes: chunk_sizes.clone(),
            repeats: cli.repeat,
            resource_sampling_interval_ms: RESOURCE_SAMPLING_INTERVAL_MS,
            api_scope: "MajikSignature raw reader-based core APIs".to_string(),
        },
        key_setup_duration_ms,
        inputs,
        results,
        notes: vec![
            "The ephemeral benchmark key is generated once before measured operations. Key generation and derivation are reported separately and excluded from per-operation timings.".to_string(),
            "The read operation measures sequential File::read calls. Hash measures file reading plus incremental SHA-256. Sign and verify each include reader hashing plus the corresponding hybrid cryptographic operation.".to_string(),
            "Progress-callback latency for hash, sign, and verify is callback-to-callback elapsed time; it is not an isolated measurement of storage latency or SHA-256 CPU time.".to_string(),
            "The operating system controls filesystem caching. The runner does not flush caches or claim cold-cache measurements; operation order is read, hash, sign, verify.".to_string(),
            "This core runner does not measure format-aware embedded-container rewriting, output-file writes, Tauri IPC, WebView work, antivirus scanning, or desktop application overhead.".to_string(),
            "Resource metrics are process-level samples taken every 200 ms. Very short operations may have few samples; the initial resident-set measurement is retained as the baseline.".to_string(),
        ],
    };

    if let Some(parent) = cli.output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&cli.output, serde_json::to_vec_pretty(&report)?)?;
    eprintln!("JSON results written to {}", cli.output.display());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Benchmark failed: {error}");
        std::process::exit(1);
    }
}
