#!/usr/bin/env python3
"""Validate configured benchmark file sources without starting any benchmark."""

from __future__ import annotations

import argparse
import sys

from run_benchmarks import load_sources, resolve_source_path, show_sources


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate paths configured in benchmark/_sources.ts.")
    parser.add_argument(
        "--require-at-least-one",
        action="store_true",
        help="Return an error when no benchmark file objects have been configured.",
    )
    args = parser.parse_args()

    try:
        sources = load_sources()
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Unable to load benchmark sources: {error}", file=sys.stderr)
        return 2

    show_sources(sources)
    if not sources:
        print("\nNo files configured yet.")
        return 1 if args.require_at_least_one else 0

    invalid = []
    for source in sources:
        path = resolve_source_path(str(source["source"]))
        if not path.is_file():
            invalid.append((str(source["name"]), path))

    if invalid:
        print("\nInvalid source paths:", file=sys.stderr)
        for name, path in invalid:
            print(f"  {name}: {path}", file=sys.stderr)
        return 1

    print(f"\nValidated {len(sources)} configured file source(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
