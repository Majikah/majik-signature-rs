# Majik Signature Core Performance Lab

The Performance Lab is an opt-in, real-file benchmark harness for the Rust core crate. It measures reader-based APIs with repeatable chunk-size configurations, captures process resource samples, and produces a complete JSON dataset plus a human-readable Markdown report with Mermaid charts.

It intentionally lives outside the production library source and existing test tree:

```text
benchmark/
├── _sources.ts
├── README.md
├── .gitignore
├── core/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── metrics.rs
│       ├── models.rs
│       └── operations.rs
├── scripts/
│   ├── run_benchmarks.py
│   ├── validate_sources.py
│   ├── generate_report.py
│   └── test_benchmark_tools.py
└── results/
    ├── .gitignore
    └── .gitkeep
```

## Scope

This first version benchmarks the public raw-content reader APIs in the Rust core:

| Operation | What is measured |
|---|---|
| read | Sequential file reads using a single reusable buffer sized to the selected chunk size |
| hash | File reading plus incremental SHA-256 through hash_reader |
| sign | File reading, incremental SHA-256, and hybrid Ed25519 + ML-DSA-87 signature generation through sign_reader_with_options |
| verify | File reading, incremental SHA-256, and signature verification through verify_reader_with_options |

The runner generates one ephemeral Majik Key in memory before the measured operations. Key generation and derivation time are reported separately and are excluded from read/hash/sign/verify durations. The private key and mnemonic are not written to disk or included in the report.

**Important boundary:** these are raw reader API measurements. They do not benchmark format-aware embedded-container rewrites, archive extraction, output-file writing, Tauri IPC, WebView work, desktop file staging, antivirus scanning, Trusted Timestamp requests, or the complete Majik Signature desktop experience. Those belong in a separate desktop/native integration benchmark.

Sign and verify durations each include a full input hashing pass. Their measured durations are not pure cryptographic-only timings. The independent hash operation is a comparison baseline, not a value that can be subtracted to claim exact cryptographic duration.

## 1. Configure real test files

Edit benchmark/_sources.ts and replace the empty string for each file you intend to test.

Use absolute paths. Forward slashes are supported on Windows and avoid TypeScript escaping problems.

```ts
export const BENCHMARK_FILE_10GB = "D:/Benchmark Files/video-10gb.mp4";
export const BENCHMARK_FILE_25GB = "D:/Benchmark Files/video-25gb.mp4";
export const BENCHMARK_FILE_50GB = "D:/Benchmark Files/video-50gb.mp4";
```

Available named inputs:

| Constant | Suggested target |
|---|---:|
| BENCHMARK_FILE_100MB | 100 MB |
| BENCHMARK_FILE_500MB | 500 MB |
| BENCHMARK_FILE_1GB | 1 GB |
| BENCHMARK_FILE_5GB | 5 GB |
| BENCHMARK_FILE_10GB | 10 GB |
| BENCHMARK_FILE_25GB | 25 GB |
| BENCHMARK_FILE_50GB | 50 GB |

The names are labels only. The runner records the actual file size from filesystem metadata and uses the exact byte count for throughput calculations. It does not generate, pad, or modify source files.

The Python scripts intentionally parse only the plain, double-quoted BENCHMARK_FILE_* constants. Keep each value as a simple string literal. The exported BENCHMARK_SOURCES array is available to future TypeScript tooling; the current Python runner reads the named constants directly.

## 2. Validate the configuration

From the repository root:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --list
py -3 benchmark/scripts/validate_sources.py
```

On systems where Python is invoked as python:

```bash
python3 benchmark/scripts/run_benchmarks.py --list
python3 benchmark/scripts/validate_sources.py
```

Blank paths are allowed while preparing the configuration. Validation checks every path that has been configured. Add --require-at-least-one to make an empty configuration return a non-zero exit code.

## 3. Run the benchmark

The default run uses every configured source, six chunk sizes, one repetition, and all four operations:

```powershell
py -3 benchmark/scripts/run_benchmarks.py
```

Default chunk sizes:

| Chunk size | Bytes |
|---:|---:|
| 64 KiB | 65,536 |
| 256 KiB | 262,144 |
| 1 MiB | 1,048,576 |
| 4 MiB | 4,194,304 |
| 16 MiB | 16,777,216 |
| 64 MiB | 67,108,864 |

The supported chunk-size range is 64 KiB through 64 MiB, matching the core streaming configuration bounds.

### Narrow a run

Run only the 10 GB and 25 GB source constants by configuring only those paths and leaving the others blank. To compare selected chunk sizes:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --chunk-sizes 262144,1048576,4194304,16777216
```

Run three measured repetitions:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --repeat 3
```

Run a reduced operation set:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --operations read,hash,sign
```

Verification requires a signature created during the same benchmark configuration, so verify must be paired with sign.

Inspect the exact planned command without starting the benchmark:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --dry-run
```

### Workload size and disk considerations

The default configuration reads each selected file once for each of the four operations and for every chunk size. For example, a 25 GB file with six chunk sizes results in approximately 600 GB of input reads for one repetition (25 GB × 4 operations × 6 chunk sizes), before additional repetitions or operating-system effects.

A 50 GB source under the same settings results in approximately 1.2 TB of input reads per repetition. Use --operations, --chunk-sizes, and --repeat to control the workload. Ensure the storage device has adequate free capacity and health; the runner itself does not create large output copies.

## 4. Outputs

By default, a completed run creates:

- benchmark/results/latest.json — complete structured dataset, including every repetition and operation.
- benchmark/results/latest.md — generated technical report with summary tables and Mermaid charts.

Both files are ignored by Git. The JSON contains the absolute source paths used by the runner, so inspect it before sharing. The results folder is deliberately reserved for local generated results and should not receive private source files.

You can choose another JSON output path:

```powershell
py -3 benchmark/scripts/run_benchmarks.py --output benchmark/results/experiment-2026-12-01.json
```

The Markdown report is written next to the JSON file using the same base name. Generate it again without rerunning the benchmark:

```powershell
py -3 benchmark/scripts/generate_report.py --input benchmark/results/latest.json --output benchmark/results/latest.md
```

## 5. Metrics captured

### Timing and throughput

Each operation records:

- Wall-clock duration in milliseconds.
- Actual bytes processed.
- Bytes per second and MiB per second.
- Number of observed reads/progress callbacks.
- P50, P95, and maximum chunk/read latency where samples are available.
- Operation success and verification validity.
- Serialized signature metadata size for signing.

The read operation measures individual File::read call durations. For hash/sign/verify, chunk intervals are measured between progress callbacks after the current chunk has been processed. These callback intervals include the read and hash work performed between callbacks; they are not a separate read-versus-hash timing breakdown.

### Process resources

The runner samples the benchmark process every 200 ms and records:

- Initial resident set size (RSS).
- Peak sampled RSS.
- Average sampled RSS.
- Average and peak process CPU percentage.
- Number of resource samples and sampling interval.

The initial RSS is included in the average. The periodic sampler adds low but non-zero measurement overhead. Very short operations may finish before multiple samples have been captured; always inspect the sample count alongside peak and average resource values.

Machine metadata includes hostname when available, operating system, architecture, CPU model, logical CPU count, and installed memory. Set MAJIK_BENCHMARK_STORAGE before execution to record the storage device/model/interface manually, for example:

```powershell
$env:MAJIK_BENCHMARK_STORAGE = "NVMe SSD - model/interface/connection"
py -3 benchmark/scripts/run_benchmarks.py
```

### Filesystem cache conditions

The runner does not flush the operating-system filesystem cache. It executes operations in this order: read, hash, sign, verify. Later passes may therefore run with warmer cached pages than earlier passes. The report explicitly records this limitation; do not interpret the default run as a cold-cache test.

## 6. JSON data model

The JSON file is the canonical source of truth. It includes:

- Schema and benchmark runner versions.
- UTC generation time and optional GitHub Actions commit SHA.
- Machine and run configuration.
- Key setup duration outside the measured operations.
- Input labels, file names, actual sizes, and local paths.
- One result record per input, operation, chunk size, and repetition.
- Timing, throughput, chunk latency, process resource samples, integrity status, and signature metadata size.
- Measurement notes and known boundaries.

The current schema version is 1. Keep raw JSON when comparing commits; Markdown tables aggregate repetitions using the median while peak RSS uses the maximum observed peak across the repetitions for that chunk size.

## 7. Markdown report and charts

The report generator creates a section for each input/operation combination. Each section includes:

- A chunk-size comparison table.
- Median duration and throughput.
- Peak RSS and P95 chunk latency.
- Best measured throughput configuration.
- Mermaid bar charts for throughput and peak process RSS.

Charts are rendered from the JSON results at report-generation time. No chart values are hardcoded. When a chunk-size or operation result is missing, the report includes only the available values.

## 8. Run the tooling tests

The Python scripts use only the Python standard library.

```powershell
py -3 -m unittest discover -s benchmark/scripts -p "test_*.py"
cargo check --manifest-path benchmark/core/Cargo.toml --release
```

The tests validate source-constant parsing and report aggregation. The Cargo check compiles the separate benchmark executable without changing the root crate's published dependencies or normal test suite.

## 9. Reproducible comparisons

For useful before/after comparisons:

1. Use the same physical source files and record their actual sizes.
2. Use the same machine, power profile, storage device, and storage connection.
3. Keep chunk sizes, operation selection, and repetition count identical.
4. Keep the machine free of unrelated heavy I/O and CPU workloads.
5. Run more than one repetition for performance decisions; compare medians and inspect dispersion.
6. Preserve each JSON report and note the Git commit associated with the run.
7. Verify that all verification operations report valid signatures before using the performance result.

Do not compare measurements from different cache conditions, machines, file formats, or benchmark scopes as if they were equivalent.

## 10. Planned follow-up coverage

This core lab establishes the library baseline. Separate follow-up work should benchmark the native Tauri plugin and desktop application paths, including filesystem staging/output, progress event overhead, cancellation, file scanning, and format-aware embedded operations. A core reader benchmark is not evidence that every desktop workflow or every file format can process the same maximum file size.

No benchmark result or performance claim is included in this initial framework PR until the runner is executed against real, configured input files.
