#!/usr/bin/env python3
"""Generate an adaptive Markdown report and Mermaid charts from benchmark JSON."""

from __future__ import annotations

import argparse
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

MIB = 1024 * 1024
FENCE = chr(96) * 3


def format_bytes(value: int | float | None) -> str:
    if value is None:
        return "n/a"
    size = float(value)
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    for unit in units:
        if abs(size) < 1024 or unit == units[-1]:
            return f"{size:,.2f} {unit}"
        size /= 1024
    return f"{size:,.2f} TiB"


def format_duration(milliseconds: float | None) -> str:
    if milliseconds is None:
        return "n/a"
    seconds = milliseconds / 1000
    if seconds < 60:
        return f"{seconds:,.3f} s"
    minutes, remainder = divmod(seconds, 60)
    if minutes < 60:
        return f"{int(minutes)}m {remainder:05.2f}s"
    hours, remaining_minutes = divmod(minutes, 60)
    return f"{int(hours)}h {int(remaining_minutes)}m {remainder:04.1f}s"


def format_chunk(value: int) -> str:
    return format_bytes(value).replace(".00", "")


def markdown_cell(value: Any) -> str:
    return str(value if value is not None else "n/a").replace("|", r"\|").replace("\n", " ")


def humanize_detection(value: str | None) -> str:
    labels = {
        "configured": "Explicit configuration",
        "content_signature": "Content signature",
        "file_extension": "File extension fallback",
        "unknown": "Unknown",
    }
    return labels.get(value or "unknown", value or "Unknown")


def median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def aggregate_results(results: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for result in results:
        grouped[(result["input_name"], result["operation"])].append(result)
    return grouped


def aggregate_chunks(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        buckets[int(row["chunk_size_bytes"])].append(row)

    aggregated = []
    for chunk_size, samples in sorted(buckets.items()):
        throughputs = [float(item["throughput_mib_per_second"]) for item in samples]
        durations = [float(item["duration_ms"]) for item in samples]
        peak_memory = [int(item["resources"]["peak_rss_bytes"]) for item in samples]
        p95_latencies = [
            float(item["chunk_latency_ms"]["p95"])
            for item in samples
            if item.get("chunk_latency_ms", {}).get("p95") is not None
        ]
        successful = all(bool(item["operation_success"]) for item in samples)
        verified = [
            bool(item["verification_valid"])
            for item in samples
            if item.get("verification_valid") is not None
        ]
        aggregated.append(
            {
                "chunk_size_bytes": chunk_size,
                "throughput_mib_per_second": median(throughputs),
                "duration_ms": median(durations),
                "peak_rss_bytes": max(peak_memory) if peak_memory else None,
                "p95_chunk_latency_ms": median(p95_latencies),
                "successful": successful,
                "verified": all(verified) if verified else None,
                "sample_count": len(samples),
            }
        )
    return aggregated


def mermaid_chart(title: str, labels: list[str], values: list[float], axis_label: str) -> str:
    if not labels or not values:
        return ""
    safe_title = title.replace('"', "'").replace("\n", " ")
    axis_max = max(1, math.ceil(max(values) * 1.12))
    x_values = ", ".join(json.dumps(label) for label in labels)
    y_values = ", ".join(f"{value:.3f}" for value in values)
    return (
        f"{FENCE}mermaid\n"
        "xychart-beta\n"
        f'    title "{safe_title}"\n'
        f"    x-axis [{x_values}]\n"
        f'    y-axis "{axis_label}" 0 --> {axis_max}\n'
        f"    bar [{y_values}]\n"
        f"{FENCE}"
    )


def markdown_report(data: dict[str, Any], json_path: Path) -> str:
    machine = data.get("machine", {})
    configuration = data.get("configuration", {})
    results = data.get("results", [])
    inputs = data.get("inputs", [])
    grouped = aggregate_results(results)
    input_by_name = {item.get("name"): item for item in inputs}

    operations = configuration.get("operations", [])
    chunk_sizes = configuration.get("chunk_sizes_bytes", [])
    repeat_count = configuration.get("repeats", 1)
    total_bytes = sum(int(item.get("bytes_processed", 0)) for item in results)
    successful = sum(1 for item in results if item.get("operation_success"))
    failed = len(results) - successful

    lines = [
        "# Majik Signature Core Performance Report",
        "",
        f"> Generated: {data.get('generated_at_utc', 'unknown')}  ",
        f"> Benchmark runner: {data.get('benchmark_version', 'unknown')}  ",
        f"> Raw machine-readable data: {json_path.name}",
        "",
        "## Executive summary",
        "",
        f"- **Configured input files:** {len(inputs)}",
        f"- **Measured operation records:** {len(results)}",
        f"- **Operations requested:** {', '.join(operations) if operations else 'not specified'}",
        f"- **Chunk sizes tested:** {', '.join(format_chunk(int(value)) for value in chunk_sizes) if chunk_sizes else 'not specified'}",
        f"- **Repetitions per configuration:** {repeat_count}",
        f"- **Successful records:** {successful}",
        f"- **Failed records:** {failed}",
        f"- **Total bytes processed across all operation records:** {format_bytes(total_bytes)}",
        f"- **Ephemeral key setup (outside measured operations):** {format_duration(data.get('key_setup_duration_ms'))}",
        "",
        "This report is generated exclusively from the recorded JSON dataset. Names, formats, file sizes, charts, and comparison sections are derived from the actual configured files and completed measurements.",
        "",
        "## Test machine",
        "",
        "| Attribute | Recorded value |",
        "|---|---|",
        f"| Host | {markdown_cell(machine.get('host_name'))} |",
        f"| Operating system | {markdown_cell(machine.get('operating_system'))} |",
        f"| Architecture | {markdown_cell(machine.get('architecture'))} |",
        f"| CPU | {markdown_cell(machine.get('cpu_model'))} |",
        f"| Logical CPUs | {markdown_cell(machine.get('logical_cpu_count'))} |",
        f"| Installed memory | {format_bytes(machine.get('total_memory_bytes'))} |",
        f"| Storage description | {markdown_cell(machine.get('storage_description') or 'not supplied')} |",
        "",
        "## Actual input files",
        "",
        "| Configured name | Actual file | Detected format | Detection method | Actual size |",
        "|---|---|---|---|---:|",
    ]

    for item in inputs:
        format_value = item.get("format") or "unknown"
        lines.append(
            f"| {markdown_cell(item.get('name'))} "
            f"| {markdown_cell(item.get('file_name'))} "
            f"| {markdown_cell(format_value)} "
            f"| {humanize_detection(item.get('format_detection'))} "
            f"| {format_bytes(item.get('file_size_bytes'))} |"
        )

    quote = chr(96)
    lines.extend(["", "### Source paths", ""])
    for item in inputs:
        lines.append(
            f"- **{markdown_cell(item.get('name'))}:** "
            f"{quote}{item.get('source', 'n/a')}{quote}"
        )

    lines.extend(
        [
            "",
            "The configured name is a display label only. The actual file name, byte size, and effective format are detected and recorded by the Rust runner. An explicitly configured format takes precedence; otherwise the runner probes the file header and then falls back to the extension.",
            "",
            "## Throughput and resource comparison",
            "",
            "Throughput is calculated from actual bytes processed divided by operation wall-clock duration. The read stage is a sequential file-read baseline; hash includes file reading and incremental SHA-256; sign and verify each include reader hashing plus the corresponding hybrid cryptographic operation.",
            "",
        ]
    )

    if not inputs:
        lines.extend(["No input files were recorded in this benchmark dataset.", ""])
    elif not results:
        lines.extend(["No benchmark operation results were recorded for the configured inputs.", ""])
    else:
        for (input_name, operation), rows in sorted(grouped.items()):
            summary = aggregate_chunks(rows)
            input_info = input_by_name.get(input_name, {})
            display_name = input_info.get("name", input_name)
            format_value = input_info.get("format") or "unknown"
            lines.extend(
                [
                    f"### {display_name} — {operation}",
                    "",
                    f"- **File:** {markdown_cell(input_info.get('file_name'))}",
                    f"- **Actual size:** {format_bytes(input_info.get('file_size_bytes'))}",
                    f"- **Format:** {markdown_cell(format_value)} ({humanize_detection(input_info.get('format_detection'))})",
                    "",
                    "| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |",
                    "|---:|---:|---:|---:|---:|---|---:|",
                ]
            )

            for item in summary:
                if item["verified"] is not None:
                    status = "VERIFIED" if item["verified"] else "INVALID"
                else:
                    status = "PASS" if item["successful"] else "FAILED"
                lines.append(
                    f"| {format_chunk(item['chunk_size_bytes'])} "
                    f"| {format_duration(item['duration_ms'])} "
                    f"| {item['throughput_mib_per_second']:,.2f} MiB/s "
                    f"| {format_bytes(item['peak_rss_bytes'])} "
                    f"| {format_duration(item['p95_chunk_latency_ms'])} "
                    f"| {status} "
                    f"| {item['sample_count']} |"
                )

            valid_throughputs = [
                item for item in summary if item["throughput_mib_per_second"] is not None
            ]
            if valid_throughputs:
                best = max(valid_throughputs, key=lambda item: item["throughput_mib_per_second"])
                lines.extend(
                    [
                        "",
                        f"**Highest measured throughput:** {format_chunk(best['chunk_size_bytes'])} at "
                        f"{best['throughput_mib_per_second']:,.2f} MiB/s "
                        f"({format_duration(best['duration_ms'])} median duration).",
                        "",
                    ]
                )

            labels = [format_chunk(item["chunk_size_bytes"]) for item in summary]
            throughput_values = [
                float(item["throughput_mib_per_second"] or 0.0) for item in summary
            ]
            lines.extend(
                [
                    "**Throughput by chunk size**",
                    "",
                    mermaid_chart(f"{display_name} — {operation} throughput", labels, throughput_values, "MiB/s"),
                    "",
                ]
            )

            memory_values = [
                float(item["peak_rss_bytes"] or 0) / MIB for item in summary
            ]
            lines.extend(
                [
                    "**Peak process resident memory by chunk size**",
                    "",
                    mermaid_chart(f"{display_name} — {operation} peak RSS", labels, memory_values, "MiB"),
                    "",
                ]
            )

    lines.extend(
        [
            "## Metric definitions and interpretation",
            "",
            "| Metric | Definition |",
            "|---|---|",
            "| Duration | Wall-clock time around the measured operation; resource-sampler startup is excluded. |",
            "| Throughput | Actual bytes processed divided by operation duration. Reported in MiB/s and preserved as bytes/s in JSON. |",
            "| P50/P95 chunk latency | Percentiles of callback-to-callback elapsed intervals for reader hashing/signing/verification; for raw reads, elapsed time of individual read calls. |",
            "| Peak RSS | Highest process resident-set measurement sampled during the operation. |",
            "| Average RSS | Mean of the initial process measurement and subsequent sampled resident-set values. |",
            "| Process CPU | Process CPU percentage reported by the operating-system metrics library; samples are taken every 200 ms. |",
            "",
            "## Measurement boundaries and caveats",
            "",
        ]
    )

    for note in data.get("notes", []):
        lines.append(f"- {note}")

    lines.extend(
        [
            "- Format detection is a metadata probe performed before timed benchmark operations. It reads up to 64 KiB from the beginning of each file and does not alter the source.",
            "- Filesystem cache state is OS-managed and is not forcibly cleared. The operation order can make later passes warmer than earlier passes.",
            "- The core reader benchmark measures raw-content APIs. It does not establish performance for format-specific embedded-container rewriting, archive processing, file output writing, desktop file staging, Tauri IPC, WebView work, or Magika/YARA scanning.",
            "- A sign or verify duration is not a pure cryptographic-only duration because it includes a full reader hashing pass. The independent hash run is a comparison baseline, not a precise subtractive decomposition.",
            "- Memory sampling is interval-based. Very short operations may complete between samples, so sample count and sampling interval should be considered when interpreting peak values.",
            "",
            "## Reproducibility",
            "",
            f"- Benchmark schema version: {data.get('schema_version', 'unknown')}",
            f"- Git commit (when supplied by the execution environment): {data.get('git_commit') or 'not recorded'}",
            f"- API scope: {configuration.get('api_scope', 'not recorded')}",
            f"- Resource sampling interval: {configuration.get('resource_sampling_interval_ms', 'n/a')} ms",
            "",
            "Re-run the same input files, chunk sizes, repetition count, and machine/storage configuration when comparing code revisions. Keep the generated JSON alongside the Markdown report for full per-run analysis.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a Markdown report from benchmark JSON.")
    parser.add_argument("--input", required=True, help="Path to the benchmark result JSON.")
    parser.add_argument("--output", required=True, help="Path for the generated Markdown report.")
    args = parser.parse_args()

    input_path = Path(args.input).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()
    data = json.loads(input_path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 2:
        raise SystemExit(f"Unsupported benchmark schema version: {data.get('schema_version')!r}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markdown_report(data, input_path), encoding="utf-8")
    print(f"Markdown report written to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
