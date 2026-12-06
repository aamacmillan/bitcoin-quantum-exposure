"""Heuristic scan of a local tree for patterns that reveal Bitcoin public keys."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bqe.jsonio import dumps, write
from bqe.scan_core import scan_path, to_markdown
from bqe.secrets import SecretRefusal


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a local tree for public-key exposure patterns.")
    parser.add_argument("root", help="File or directory to scan. No network access.")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    parser.add_argument("--stdout", choices=("both", "json", "markdown"), default="both")
    args = parser.parse_args(argv)
    try:
        document = scan_path(Path(args.root))
    except SecretRefusal as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"scan_code.py: {exc}", file=sys.stderr)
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
