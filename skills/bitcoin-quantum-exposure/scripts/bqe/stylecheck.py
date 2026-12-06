"""Reject em dashes, en dashes, and contrastive not/but phrasing in project text."""

from __future__ import annotations

import re
from pathlib import Path

DASHES = ("\u2013", "\u2014", "\u2015")
NOT_BUT = re.compile(r"\bnot\b(?:\s+\S+){0,14}\s+but\b", re.IGNORECASE)
SKIP_DIRS = {".git", ".pytest_cache", ".venv", "venv", "__pycache__", "htmlcov", "node_modules"}
TEXT_SUFFIXES = {
    ".py",
    ".md",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".txt",
    ".ini",
    "",
}
# Legal texts are reproduced as published. The prose rule applies to our writing.
LICENSE_NAMES = {"LICENSE", "NOTICE.md"}


def check_tree(root: Path) -> list[str]:
    problems: list[str] = []
    for path in _files(root):
        if path.name in LICENSE_NAMES or path.name.endswith("NOTICE.md"):
            problems.extend(_dashes_only(root, path))
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(root).as_posix()
        for lineno, line in enumerate(text.splitlines(), 1):
            for dash in DASHES:
                if dash in line:
                    problems.append(f"{rel}:{lineno}: contains a dash character U+{ord(dash):04X}")
            if NOT_BUT.search(line):
                problems.append(f"{rel}:{lineno}: contains a not/but construction")
    return problems


def _dashes_only(root: Path, path: Path) -> list[str]:
    problems = []
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(root).as_posix()
    for lineno, line in enumerate(text.splitlines(), 1):
        for dash in DASHES:
            if dash in line:
                problems.append(f"{rel}:{lineno}: contains a dash character U+{ord(dash):04X}")
    return problems


def _files(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"LICENSE", "SECURITY.md"}:
            found.append(path)
    return found
