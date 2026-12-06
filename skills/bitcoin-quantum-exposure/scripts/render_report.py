"""Write QUANTUM_EXPOSURE.md from scan and classify JSON files."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bqe.jsonio import write
from bqe.report_core import load_json, render


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render QUANTUM_EXPOSURE.md from local JSON.")
    parser.add_argument("--scan", type=Path)
    parser.add_argument("--classify", type=Path, dest="classified")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", default=".")
    args = parser.parse_args(argv)
    if args.scan is None and args.classified is None:
        print("render_report.py: provide --scan or --classify", file=sys.stderr)
        return 1
    try:
        scan = load_json(args.scan) if args.scan else None
        classified = load_json(args.classified) if args.classified else None
        text = render(scan, classified, args.target)
    except (OSError, ValueError) as exc:
        print(f"render_report.py: {exc}", file=sys.stderr)
        return 1
    write(args.out, text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
