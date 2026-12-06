"""Check SKILL.md frontmatter for the fields an agent catalog needs."""

from __future__ import annotations

import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1] / "SKILL.md"
REQUIRED_NAME = "bitcoin-quantum-exposure"


def lint(text: str) -> list[str]:
    errors: list[str] = []
    if not text.startswith("---\n"):
        return ["SKILL.md must open with a YAML frontmatter block"]
    end = text.find("\n---\n", 3)
    if end < 0:
        return ["SKILL.md frontmatter does not close"]
    block = text[4:end]
    fields: dict[str, str] = {}
    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if ":" not in line:
            errors.append(f"frontmatter line is not key: value: {line}")
            continue
        key, value = line.split(":", 1)
        fields[key.strip()] = value.strip().strip("\"'")
    name = fields.get("name", "")
    description = fields.get("description", "")
    if name != REQUIRED_NAME:
        errors.append(f"name must be {REQUIRED_NAME}")
    if len(description) < 40:
        errors.append("description is missing or too short")
    if "use when" not in description.lower():
        errors.append("description must say when to use the skill")
    body = text[end + 5 :].lower()
    for label in ("inventory", "rank", "mitigation", "quantum_exposure.md"):
        if label not in body:
            errors.append(f"body does not mention {label}")
    return errors


def main(argv: list[str] | None = None) -> int:
    del argv
    path = SKILL
    if not path.is_file():
        print(f"lint_skill.py: missing {path}", file=sys.stderr)
        return 1
    errors = lint(path.read_text(encoding="utf-8"))
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"ok {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
