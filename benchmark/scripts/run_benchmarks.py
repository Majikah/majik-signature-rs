#!/usr/bin/env python3
"""Run the opt-in Rust core benchmark against the files configured in _sources.ts."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_FILE = REPO_ROOT / "benchmark" / "_sources.ts"
CORE_MANIFEST = REPO_ROOT / "benchmark" / "core" / "Cargo.toml"
DEFAULT_JSON = REPO_ROOT / "benchmark" / "results" / "latest.json"
DEFAULT_CHUNKS = "65536,262144,1048576,4194304,16777216,67108864"
SOURCE_PATTERN = re.compile(
    r'export\s+const\s+(BENCHMARK_FILE_[A-Z0-9_]+)\s*=\s*"([^"]*)"\s*;'
)


def parse_source_constants(source_text: str) -> list[dict[str, str]]:
    """Read only the plain string constants; no TypeScript runtime is required."""
    sources: list[dict[str, str]] = []
    for match in SOURCE_PATTERN.finditer(source_text):
        constant, raw_path = match.groups()
        suffix = constant.removeprefix("BENCHMARK_FILE_")
        sources.append({"constant": constant, "label": suffix, "path": raw_path.strip()})
    return sources


def load_sources(source_file: Path = SOURCE_FILE) -> list[dict[str, str]]:
    if not source_file.is_file():
        raise FileNotFoundError(f"Benchmark source file not found: {source_file}")
    return parse_source_constants(source_file.read_text(encoding="utf-8"))


def resolve_source_path(raw_path: str) -> Path:
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


def show_sources(sources: list[dict[str, str]]) -> None:
    print("Configured benchmark sources")
    for source in sources:
        value = source["path"] or "(not configured)"
        print(f"  {source['constant']:<28} {value}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the Majik Signature core performance benchmark on configured real files."
    )
    parser.add_argument("--list", action="store_true", help="List named file sources and exit.")
    parser.add_argument(
        "--chunk-sizes",
        default=DEFAULT_CHUNKS,
        help=f"Comma-separated chunk sizes in bytes (default: {DEFAULT_CHUNKS}).",
    )
    parser.add_argument("--repeat", type=int, default=1, help="Measured repetitions per input/chunk size.")
    parser.add_argument(
        "--operations",
        default="read,hash,sign,verify",
        help="Comma-separated operations: read,hash,sign,verify (default: all).",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_JSON),
        help="Destination JSON file (default: benchmark/results/latest.json).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print the Cargo command without running it.")
    parser.add_argument("--no-report", action="store_true", help="Do not generate the Markdown report.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        sources = load_sources()
    except (OSError, UnicodeError) as error:
        print(f"Unable to load benchmark sources: {error}", file=sys.stderr)
        return 2

    if args.list:
        show_sources(sources)
        return 0

    configured = [source for source in sources if source["path"]]
    if not configured:
        print(
            "No benchmark files are configured. Edit benchmark/_sources.ts and set at least one "
            "BENCHMARK_FILE_* constant to an absolute file path.",
            file=sys.stderr,
        )
        show_sources(sources)
        return 2

    if args.repeat < 1:
        print("--repeat must be at least 1.", file=sys.stderr)
        return 2

    inputs: list[tuple[str, Path]] = []
    missing: list[tuple[str, Path]] = []
    for source in configured:
        path = resolve_source_path(source["path"])
        if not path.is_file():
            missing.append((source["constant"], path))
        else:
            inputs.append((source["label"], path))

    if missing:
        print("Configured benchmark paths that do not exist:", file=sys.stderr)
        for constant, path in missing:
            print(f"  {constant}: {path}", file=sys.stderr)
        return 2

    output_json = Path(args.output).expanduser()
    if not output_json.is_absolute():
        output_json = REPO_ROOT / output_json
    output_json = output_json.resolve()
    output_markdown = output_json.with_suffix(".md")
    output_json.parent.mkdir(parents=True, exist_ok=True)

    command: list[str] = [
        "cargo",
        "run",
        "--manifest-path",
        str(CORE_MANIFEST),
        "--release",
        "--",
    ]
    for label, path in inputs:
        command.extend(["--input", f"{label}={path}"])
    command.extend(
        [
            "--chunk-sizes",
            args.chunk_sizes,
            "--repeat",
            str(args.repeat),
            "--operations",
            args.operations,
            "--output",
            str(output_json),
        ]
    )

    print("Benchmark plan")
    print(f"  Inputs:       {len(inputs)}")
    print(f"  Chunk sizes:  {args.chunk_sizes}")
    print(f"  Repetitions:  {args.repeat}")
    print(f"  Operations:   {args.operations}")
    print(f"  JSON:         {output_json}")
    print(f"  Markdown:     {output_markdown}")
    print()
    print("Cargo command:")
    print(shlex.join(command))

    if args.dry_run:
        return 0

    try:
        subprocess.run(command, cwd=REPO_ROOT, check=True)
        if not args.no_report:
            report_command = [
                sys.executable,
                str(REPO_ROOT / "benchmark" / "scripts" / "generate_report.py"),
                "--input",
                str(output_json),
                "--output",
                str(output_markdown),
            ]
            subprocess.run(report_command, cwd=REPO_ROOT, check=True)
    except FileNotFoundError as error:
        print(f"Required executable not found: {error}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        return error.returncode or 1

    print()
    print(f"Benchmark data: {output_json}")
    if not args.no_report:
        print(f"Summary report: {output_markdown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
