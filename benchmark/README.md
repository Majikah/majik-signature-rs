# Majik Signature Core Performance Lab

An opt-in, real-file benchmark harness for the Rust core crate. It measures raw reader operations across configurable chunk sizes, captures per-process resource samples, records the host hardware/software profile, and generates a structured JSON dataset plus a detailed Markdown report with Mermaid charts.

The framework is intentionally separate from the published library's production source and existing tests:

```text
benchmark/
├── _sources.ts
├── README.md
├── .gitignore
├── core/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── file_format.rs
│       ├── metrics.rs
│       ├── models.rs
│       ├── operations.rs
│       └── system_profile.rs
├── scripts/
│   ├── run_benchmarks.py
│   ├── validate_sources.py
│   ├── generate_report.py
│   └── test_benchmark_tools.py
└── results/
    ├── .gitignore
    └── .gitkeep
```

## 1. Configure real input files

Edit benchmark/_sources.ts. Add one object per file:

```ts
export const BENCHMARK_FILES = [
  {
    source: "D:/Benchmark Files/video-10gb.mp4",
    name: "10 GB sample video",
    format: "mp4", // Optional.
  },
  {
    source: "D:/Benchmark Files/archive-25gb.bin",
    name: "Large archive",
    // No format supplied: inspect content, then fall back to extension.
  },
] as const;
```

Each object supports:

| Property | Required | Purpose |
|---|---|---|
| source | Yes | Absolute or repository-relative path to a real file |
| name | Yes | Unique display name used in console output, JSON and Markdown |
| format | No | Explicit format override, e.g. mp4, pdf, zip |

The list is fully data-driven. Add as many files as needed; there are no fixed size slots or size-based constants. The runner records each file's actual size from filesystem metadata. The display name is not treated as proof of file size.

Use forward slashes in Windows paths to avoid escape issues. The Python scripts parse the flat object literals in BENCHMARK_FILES directly; Node.js and a TypeScript runtime are not required. Keep properties as ordinary quoted string values. Do not add nested objects or computed values to the source entries.

## 2. Format detection

The optional format property is resolved using this precedence:

1. Explicit configuration: if format is present, it is used as the metadata label.
2. Content signature: otherwise the Rust runner reads at most the first 64 KiB before the timed operations and recognizes supported file signatures.
3. File extension: if the content header is not recognized, it uses the filename extension.
4. Unknown: if neither content nor extension provides a label, the format is recorded as null and detection method unknown.

The current content-signature detector recognizes common formats including PDF, PNG, JPEG, GIF, FLAC, MP3 (ID3), WAV, WebP, BMP, TIFF, Matroska/MKV, MP4/ISO-BMFF, ZIP, GZIP, 7z, RAR, TAR and SQLite.

Format identification is informational metadata only. It does not parse, validate, decompress, or use format-specific embedded-signing handlers. For example, a DOCX file may be identified as a ZIP container from its header; an extension fallback can label it DOCX if content recognition does not distinguish it. This benchmark's core operations still hash/sign/verify the raw file bytes through the reader APIs.

## 3. Validate source configuration

From the repository root:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --list
py -3 benchmark/scripts/validate_sources.py
```

Or with python3:

```bash
python3 benchmark/scripts/run_benchmarks.py --list
python3 benchmark/scripts/validate_sources.py
```

Blank configuration (BENCHMARK_FILES = []) is valid while preparing the project. Use --require-at-least-one to make validation fail until at least one file is configured.

## 4. Run the benchmark

```powershell
py -3 benchmark/scripts/run_benchmarks.py
```

Default settings:

- Four operations: read, hash, sign, verify.
- Six chunk sizes: 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB and 64 MiB.
- One measured repetition for each input/operation/chunk configuration.
- Every object in BENCHMARK_FILES is included.

### Narrow the workload

```powershell
# Compare a selected set of chunk sizes.
py -3 benchmark/scripts/run_benchmarks.py --chunk-sizes 262144,1048576,4194304,16777216

# Run three measured repetitions.
py -3 benchmark/scripts/run_benchmarks.py --repeat 3

# Exclude raw read and verify operations for a focused run.
py -3 benchmark/scripts/run_benchmarks.py --operations hash,sign

# Print the exact Cargo invocation without starting the benchmark.
py -3 benchmark/scripts/run_benchmarks.py --dry-run
```

Verification requires a signature generated during the same input/chunk/repetition cycle, so verify must be paired with sign.

### Workload and disk considerations

The default configuration reads each file once per operation and chunk size. A 25 GB file across six chunk sizes and four operations causes approximately 600 GB of cumulative input reads for one repetition (25 GB × 6 × 4). A 50 GB file causes approximately 1.2 TB. Add repetitions and the workload increases proportionally.

Use --operations, --chunk-sizes and --repeat to control this. The runner reads selected input files and does not create full-size copies or modify source files.

## 5. Automatic system profile

Every benchmark execution captures a system profile once before timed operations and embeds it in the JSON report and Markdown summary.

The profile includes:

| Category | Captured information |
|---|---|
| Host/OS | Hostname, OS name/version, kernel version and architecture |
| CPU | CPU brand/model, vendor ID, physical core count, logical thread count and reported frequency where available |
| RAM | Installed, available, used and free memory at capture time |
| Swap | Total, used and free swap |
| GPU | Detected GPU name/model, vendor, driver version and dedicated/shared memory fields when the platform provides them |
| Toolchain | Rust compiler version when rustc is available |

### GPU discovery

GPU collection uses whichever platform tooling is available:

- NVIDIA: nvidia-smi provides model, driver and total/free/used dedicated memory.
- Windows: PowerShell/CIM Win32_VideoController provides display adapter names, vendor/driver information and adapter RAM where reported. The Windows AdapterRAM field is limited to 32 bits; values at the cap are treated as unavailable rather than reported as a misleading VRAM size.
- Linux: lspci -vmm identifies VGA, 3D and display controllers. This usually provides model/vendor but not VRAM or driver version.
- macOS: system_profiler -json SPDisplaysDataType provides display model/vendor and available VRAM/shared-memory details.

Unavailable values are serialized as null; missing GPU detection is not interpreted as proof that the machine has no GPU. The JSON includes gpu_detection_notes and each GPU record's detection_source so the report explains how the information was obtained. GPU memory availability is driver/platform-dependent and should be treated as reported hardware metadata, not an allocation guarantee.

The system snapshot is recorded before the benchmark begins; it is not a continuous system-wide hardware monitor. Each operation separately records process RSS and process CPU samples at 200 ms intervals.

Optionally describe the test storage device before execution:

```powershell
$env:MAJIK_BENCHMARK_STORAGE = "NVMe SSD - model/interface/connection"
py -3 benchmark/scripts/run_benchmarks.py
```

## 6. Core benchmark scope

The standalone Rust runner calls the public raw reader APIs:

| Operation | What is measured |
|---|---|
| read | Sequential file reads using a reusable buffer sized to the selected chunk |
| hash | File reading plus incremental SHA-256 through hash_reader |
| sign | Reader hashing plus hybrid Ed25519 + ML-DSA-87 signing through sign_reader_with_options |
| verify | Reader hashing plus hybrid signature verification through verify_reader_with_options |

One ephemeral Majik Key is generated in memory before the measured operations. Key generation/setup duration is reported separately and excluded from per-operation timings. The mnemonic and private key are not written to disk or included in the report.

Scope boundary: this core runner does not measure format-aware embedded-container rewriting, archive extraction, output-file writes, Tauri IPC, WebView work, desktop file staging, antivirus scanning, Trusted Timestamp requests, or the full desktop application. Those need their own native/plugin and desktop integration benchmark suites.

Sign and verify each include a full file-hashing pass. Their durations are not pure cryptographic-only timings. The independent hash run is a comparison baseline, not a precise subtractive decomposition.

## 7. Metrics captured

### Timing and throughput

Each operation record contains:

- Wall-clock duration in milliseconds.
- Actual bytes processed.
- Throughput in bytes/second and MiB/second.
- Number of observed reads/progress callbacks.
- P50, P95 and maximum read/chunk interval where samples are available.
- Operation success and verification validity.
- Serialized signature metadata size for signing.
- Input name, actual file name, source path, actual byte size, effective format and format detection method.

For raw reads, latency is the duration of each File::read call. For hash/sign/verify, chunk intervals are measured between progress callbacks after the current chunk has been processed. These callback intervals include the read and hash work performed between callbacks; they are not an isolated read-versus-hash breakdown.

### Per-operation process resources

The runner samples the benchmark process every 200 ms and records:

- Initial, peak and average resident set size (RSS).
- Average and peak process CPU percentage.
- Sample count and sampling interval.

The initial RSS is included in the average. Very short operations may complete before multiple samples are captured, so inspect the sample count alongside peak/average metrics.

### Filesystem cache

The runner does not flush the operating-system filesystem cache. It executes operations in this order: read, hash, sign, verify. Later operations may benefit from pages cached during earlier reads. Do not interpret the default sequence as a cold-cache test.

## 8. Results and generated reports

A completed run produces two files:

```text
benchmark/results/
├── latest.json
└── latest.md
```

Both are generated from the same execution and ignored by Git by default. The JSON is the canonical structured dataset and contains:

- Schema/runner version, timestamp and optional Git commit.
- The full automatic system/hardware profile.
- Run configuration and key setup timing.
- Actual input names, source paths, sizes, formats and detection methods.
- A result record for each actual input, operation, chunk size and repetition.
- Timing, throughput, latency, process resource and integrity information.
- Measurement-boundary notes.

The Markdown is adaptive to the inputs and measurements actually present. It creates sections only for input/operation combinations found in the JSON; tables and Mermaid charts use the chunk sizes and recorded values for that group. It also includes the input inventory, detected formats, machine/CPU/RAM/GPU profile, measurement caveats and reproducibility metadata.

The report aggregates duration/throughput with medians across repetitions and uses the maximum observed per-operation peak RSS for the chunk-size summary.

### Custom output name

```powershell
py -3 benchmark/scripts/run_benchmarks.py --output benchmark/results/workstation-run-01.json
```

The Markdown report is written next to the JSON file with the same base name. Regenerate the report without rerunning the benchmark:

```powershell
py -3 benchmark/scripts/generate_report.py --input benchmark/results/latest.json --output benchmark/results/latest.md
```

Generated JSON includes absolute source paths. Inspect it before sharing because it may disclose local directory or username details.

## 9. Tooling tests and compilation

The Python tooling uses only the standard library:

```powershell
py -3 -m unittest discover -s benchmark/scripts -p "test_*.py"
cargo check --manifest-path benchmark/core/Cargo.toml --release
```

The Rust package is an isolated Cargo workspace under benchmark/core, depending on the root crate by path. Benchmark-only dependencies do not become dependencies of the published core library.

The CI workflow runs the Python tooling tests, Clippy and a release-mode compile check for this benchmark executable. The 10–50 GB workloads are intentionally not part of CI because they require local files and can cause substantial disk I/O.

## 10. Reproducible comparisons

For meaningful before/after comparisons:

1. Use the same physical source files and confirm their actual byte sizes.
2. Use the same machine, power profile, storage device and connection.
3. Keep chunk sizes, operations and repetition count identical.
4. Keep unrelated CPU and disk workloads to a minimum.
5. Use multiple repetitions and compare medians and run-to-run variation.
6. Preserve the raw JSON and record the Git commit for every run.
7. Confirm that all verification operations pass before treating the performance result as valid.

Do not compare measurements from different machines, file formats, filesystem cache conditions or benchmark scopes as if they were equivalent.

## 11. Follow-up coverage

This core lab establishes the library baseline. Follow-up benchmark modules should cover the native Tauri plugin and full desktop application, including input staging, output writes, progress event overhead, cancellation, file scanning and format-aware embedded operations. A successful raw reader benchmark does not prove that every desktop workflow or every embedded format supports the same maximum file size.

No performance result or capability claim is included until the framework has been executed against configured real files.
