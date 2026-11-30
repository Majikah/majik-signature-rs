#!/usr/bin/env python3
"""Run the opt-in Rust core benchmark against the files configured in _sources.ts."""

from __future__ import annotations

import argparse
import json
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
ARRAY_PATTERN = re.compile(
    r"export\s+const\s+BENCHMARK_FILES\s*=\s*\[(.*?)\]\s*(?:as\s+const)?\s*;",
    re.DOTALL,
)
OBJECT_PATTERN = re.compile(r"\{([^{}]*)\}", re.DOTALL)
PROPERTY_PATTERN = {
    "source": re.compile(r'\bsource\s*:\s*("(?:\\.|[^"\\])*")', re.DOTALL),
    "name": re.compile(r'\bname\s*:\s*("(?:\\.|[^"\\])*")', re.DOTALL),
    "format": re.compile(r'\bformat\s*:\s*("(?:\\.|[^"\\])*")', re.DOTALL),
}


def _read_string_property(body: str, property_name: str, *, required: bool) -> str | None:
    match = PROPERTY_PATTERN[property_name].search(body)
    if not match:
        if required:
            raise ValueError(f"Every BENCHMARK_FILES entry must define a quoted '{property_name}' string.")
        return None
    value = json.loads(match.group(1))
    if not isinstance(value, str):
        raise ValueError(f"'{property_name}' must be a string.")
    return value.strip()


def strip_typescript_comments(source_text: str) -> str:
    """Remove TypeScript comments without touching comment-like text in strings."""
    output: list[str] = []
    index = 0
    quote: str | None = None
    escaped = False

    while index < len(source_text):
        char = source_text[index]
        next_char = source_text[index + 1] if index + 1 < len(source_text) else ""

        if quote is not None:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue

        if char == '"' or char == "'" or char == chr(96):
            quote = char
            output.append(char)
            index += 1
            continue

        if char == "/" and next_char == "/":
            index += 2
            while index < len(source_text) and source_text[index] not in "\r\n":
                index += 1
            continue

        if char == "/" and next_char == "*":
            index += 2
            while index < len(source_text):
                if source_text[index] == "*" and index + 1 < len(source_text) and source_text[index + 1] == "/":
                    index += 2
                    break
                if source_text[index] in "\r\n":
                    output.append(source_text[index])
                index += 1
            continue

        output.append(char)
        index += 1

    return "".join(output)

def parse_benchmark_files(source_text: str) -> list[dict[str, str | None]]:
    """Parse flat BENCHMARK_FILES object literals using JSON-compatible strings."""
    array_match = ARRAY_PATTERN.search(strip_typescript_comments(source_text))
    if not array_match:
        raise ValueError("Could not find export const BENCHMARK_FILES = [ ... ] as const in _sources.ts.")

    files: list[dict[str, str | None]] = []
    for index, object_match in enumerate(OBJECT_PATTERN.finditer(array_match.group(1)), start=1):
        body = object_match.group(1)
        source = _read_string_property(body, "source", required=True)
        name = _read_string_property(body, "name", required=True)
        file_format = _read_string_property(body, "format", required=False)

        if not source:
            raise ValueError(f"BENCHMARK_FILES entry {index} has an empty source path.")
        if not name:
            raise ValueError(f"BENCHMARK_FILES entry {index} has an empty name.")
        files.append({"source": source, "name": name, "format": file_format or None})

    names = [str(item["name"]) for item in files]
    duplicate_names = sorted({name for name in names if names.count(name) > 1})
    if duplicate_names:
        raise ValueError(f"Benchmark file names must be unique. Duplicates: {', '.join(duplicate_names)}")

    return files


def load_sources(source_file: Path = SOURCE_FILE) -> list[dict[str, str | None]]:
    if not source_file.is_file():
        raise FileNotFoundError(f"Benchmark source file not found: {source_file}")
    return parse_benchmark_files(source_file.read_text(encoding="utf-8"))


def resolve_source_path(raw_path: str) -> Path:
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


def show_sources(sources: list[dict[str, str | None]]) -> None:
    print("Configured benchmark files")
    if not sources:
        print("  (none configured)")
        return
    for source in sources:
        print(f"  {source['name']}")
        print(f"    source: {source['source']}")
        print(f"    format: {source['format'] or 'auto-detect'}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the Majik Signature core performance benchmark on configured real files."
    )
    parser.add_argument("--list", action="store_true", help="List configured files and exit.")
    parser.add_argument("--chunk-sizes", default=DEFAULT_CHUNKS,
                        help=f"Comma-separated chunk sizes in bytes (default: {DEFAULT_CHUNKS}).")
    parser.add_argument("--repeat", type=int, default=1, help="Measured repetitions per input/chunk size.")
    parser.add_argument("--operations", default="read,hash,sign,verify",
                        help="Comma-separated operations: read,hash,sign,verify (default: all).")
    parser.add_argument("--output", default=str(DEFAULT_JSON),
                        help="Destination JSON file (default: benchmark/results/latest.json).")
    parser.add_argument("--dry-run", action="store_true", help="Print the Cargo command without running it.")
    parser.add_argument("--no-report", action="store_true", help="Do not generate the Markdown report.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        sources = load_sources()
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Unable to load benchmark sources: {error}", file=sys.stderr)
        return 2

    if args.list:
        show_sources(sources)
        return 0
    if not sources:
        print("No benchmark files are configured. Add objects to BENCHMARK_FILES in benchmark/_sources.ts.",
              file=sys.stderr)
        show_sources(sources)
        return 2
    if args.repeat < 1:
        print("--repeat must be at least 1.", file=sys.stderr)
        return 2

    resolved: list[tuple[dict[str, str | None], Path]] = []
    missing: list[tuple[str, Path]] = []
    for source in sources:
        path = resolve_source_path(str(source["source"]))
        if not path.is_file():
            missing.append((str(source["name"]), path))
        else:
            resolved.append((source, path))

    if missing:
        print("Configured benchmark paths that do not exist:", file=sys.stderr)
        for name, path in missing:
            print(f"  {name}: {path}", file=sys.stderr)
        return 2

    output_json = Path(args.output).expanduser()
    if not output_json.is_absolute():
        output_json = REPO_ROOT / output_json
    output_json = output_json.resolve()
    output_markdown = output_json.with_suffix(".md")
    output_json.parent.mkdir(parents=True, exist_ok=True)

    command: list[str] = ["cargo", "run", "--manifest-path", str(CORE_MANIFEST), "--release", "--"]
    for source, path in resolved:
        command.extend(["--input", f"{source['name']}={path}"])
        if source["format"]:
            command.extend(["--format", f"{source['name']}={source['format']}"])
    command.extend([
        "--chunk-sizes", args.chunk_sizes,
        "--repeat", str(args.repeat),
        "--operations", args.operations,
        "--output", str(output_json),
    ])

    print("Benchmark plan")
    print(f"  Inputs:       {len(resolved)}")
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
                "--input", str(output_json),
                "--output", str(output_markdown),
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
