"""Fail if project text contains an em dash, an en dash, or a not/but construction."""

from __future__ import annotations

import sys
from pathlib import Path

from bqe.stylecheck import check_tree


def main(argv: list[str] | None = None) -> int:
    # __file__ parents: scripts, skill directory, skills, repository root.
    root = Path(argv[0]) if argv else Path(__file__).resolve().parents[3]
    problems = check_tree(root)
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1
    print(f"ok {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
