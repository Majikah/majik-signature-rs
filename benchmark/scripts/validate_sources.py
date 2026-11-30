#!/usr/bin/env python3
"""Validate configured benchmark source paths without starting any benchmark."""

from __future__ import annotations

import argparse
import sys

from run_benchmarks import load_sources, resolve_source_path, show_sources


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate paths configured in benchmark/_sources.ts.")
    parser.add_argument(
        "--require-at-least-one",
        action="store_true",
        help="Return an error when no file paths have been configured.",
    )
    args = parser.parse_args()

    try:
        sources = load_sources()
    except (OSError, UnicodeError) as error:
        print(f"Unable to load benchmark sources: {error}", file=sys.stderr)
        return 2

    show_sources(sources)
    configured = [source for source in sources if source["path"]]
    invalid = []
    for source in configured:
        path = resolve_source_path(source["path"])
        if not path.is_file():
            invalid.append((source["constant"], path))

    if invalid:
        print("\nInvalid source paths:", file=sys.stderr)
        for constant, path in invalid:
            print(f"  {constant}: {path}", file=sys.stderr)
        return 1

    if not configured:
        print("\nNo paths configured yet.")
        return 1 if args.require_at_least_one else 0

    print(f"\nValidated {len(configured)} configured file source(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
