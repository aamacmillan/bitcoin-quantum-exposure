"""Classify Bitcoin outputs supplied as addresses, descriptors, or spend history."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bqe.classify_core import classify_records, parse_input, result_document, to_markdown
from bqe.jsonio import dumps, write
from bqe.secrets import SecretRefusal, assert_no_secrets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classify Bitcoin output exposure from a local file.")
    parser.add_argument("input", help="Path to a JSON or line-oriented file, or - for stdin.")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    parser.add_argument("--stdout", choices=("both", "json", "markdown"), default="both")
    args = parser.parse_args(argv)
    try:
        text = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        assert_no_secrets(text)
        kind, records = parse_input(text)
        document = result_document(kind, classify_records(records))
    except SecretRefusal as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except RecursionError:
        print("classify.py: input is nested too deeply to parse", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"classify.py: {exc}", file=sys.stderr)
        return 1
    markdown = to_markdown(document)
    encoded = dumps(document)
    if args.json_out:
        write(args.json_out, encoded)
    if args.md_out:
        write(args.md_out, markdown)
    if args.stdout == "json":
        sys.stdout.write(encoded)
    elif args.stdout == "markdown":
        sys.stdout.write(markdown)
    else:
        sys.stdout.write(markdown)
        if not markdown.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.write("---JSON---\n")
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
