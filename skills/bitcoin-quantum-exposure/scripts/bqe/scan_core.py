"""Heuristic scan for source patterns that reveal Bitcoin public keys.

Every finding carries a false-positive note. A match is a candidate for a
person to read. It is not a proof that a key is revealed on chain.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from bqe import VERSION
from bqe.secrets import find_secrets

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "htmlcov",
    "dist",
    "build",
}
DOC_SUFFIXES = {".md", ".rst", ".txt", ".adoc"}
MAX_BYTES = 1_000_000

_P2PK_RE = re.compile(
    r"(?i)(p2pk\b|pay[-_ ]to[-_ ]pubkey\b|paytopubkey\b|new_p2pk\b|script\.p2pk\b|payments\.p2pk\b|"
    r"ScriptBuf::new_p2pk|\bpk\s*\()"
)
_P2PK_SCRIPT_RE = re.compile(r"(?i)CScript\s*\(\s*\[[^\]]*OP_CHECKSIG")
_HASH_TEMPLATE_RE = re.compile(r"(?i)\b(OP_DUP|OP_HASH160|OP_EQUALVERIFY)\b")
_P2PK_CONSTRUCTION_LINE_RE = re.compile(r"(?i)(payments\.p2pk\b|ScriptBuf::new_p2pk|new_p2pk\b)")
_MULTISIG_RE = re.compile(r"(?i)(payments\.p2ms\b|OP_CHECKMULTISIG|new_multisig|multisig\s*Builder)")
_REUSE_RE = re.compile(
    r"(?i)\b(reuse[_-]?address|address[_-]?reuse|receive_address|static_address|donation_address)\b"
)
_LOG_RE = re.compile(
    r"(?i)(\bprint\s*\(|\blogger\.|\blogging\.|\bconsole\.log\s*\(|\bfmt\.print|println!\s*\(|"
    r"to_base58\s*\(|toBase58\s*\(|"
    r"\blog\.(info|debug|warning|error|warn)\s*\(|requests\.(post|put|get)\s*\(|"
    r"urllib\.request|\bfetch\s*\()"
)
_MATERIAL_RE = re.compile(r"(?i)(\bxpub\b|\bypub\b|\bzpub\b|\btpub\b|\bvpub\b|\bupub\b|\bdescriptor\b|to_base58\s*\(|toBase58\s*\()")
_TR_RE = re.compile(
    r"(?i)(\btr\s*\(\s*(?:key\b|[0-9a-f]{64}\b|[0-9a-f]{66}\b|[xyztuv]pub[1-9A-HJ-NP-Za-km-z]+)|"
    r"\bkey[_-]?path[_-]?only\b|payments\.p2tr\s*\(\s*\{[^}]*internalPubkey|"
    r"Address::p2tr\s*\([^;\n]*\bNone\b)"
)
_HTTP_RE = re.compile(
    r"(?i)(requests\.(post|put|get)\s*\(|urllib\.request|\bfetch\s*\(|axios\.(post|put|get)\s*\(|"
    r"client\.post\s*\(|reqwest::)"
)
_PUB_RE = re.compile(r"(?i)pubkey")
_PUBNAME_RE = re.compile(r"(?i)\b(publish_pubkey|send_pubkey|upload_pubkey)\b")


def _search_p2pk(line: str) -> re.Match[str] | None:
    """A bare OP_CHECKSIG import or a P2PKH template is not a P2PK construction."""
    named = _P2PK_RE.search(line)
    if named is not None and _HASH_TEMPLATE_RE.search(line) is None:
        return named
    if _HASH_TEMPLATE_RE.search(line) is not None:
        return None
    script = _P2PK_SCRIPT_RE.search(line)
    if script is None:
        return None
    inside = line[line.find("[") + 1 : line.rfind("]")] if "[" in line and "]" in line else line
    parts = [part.strip() for part in inside.split(",") if part.strip()]
    if len(parts) == 2 and parts[1].upper().startswith("OP_CHECKSIG"):
        return script
    return None


def _search_xpub(line: str) -> re.Match[str] | None:
    if _LOG_RE.search(line) is None:
        return None
    return _MATERIAL_RE.search(line)


def _search_tr(line: str) -> re.Match[str] | None:
    if re.search(r"(?i)payments\.p2tr", line) and re.search(r"internalPubkey", line):
        if re.search(r"scriptTree", line):
            return None
        return re.search(r"internalPubkey", line)
    return _TR_RE.search(line)


def _search_pubkey(line: str) -> re.Match[str] | None:
    if _P2PK_CONSTRUCTION_LINE_RE.search(line) is not None:
        return None
    named = _PUBNAME_RE.search(line)
    if named is not None:
        return named
    if _HTTP_RE.search(line) and _PUB_RE.search(line):
        return _PUB_RE.search(line)
    return None


def _search_pubkey_in_window(line: str, window: str) -> re.Match[str] | None:
    """Pubkey on this line plus an HTTP call nearby, or an HTTP line sending a payload built from pubkey.

    A P2PK constructor that mentions pubkey is not a third-party send, even when an HTTP call sits nearby.
    """
    if _P2PK_CONSTRUCTION_LINE_RE.search(line) is not None:
        return None
    on_line = _search_pubkey(line)
    if on_line is not None:
        return on_line
    if _PUB_RE.search(line) is None:
        return None
    if _HTTP_RE.search(window) is None:
        return None
    return _PUB_RE.search(line)


_PATTERNS: list[tuple[str, object, str]] = [
    (
        "p2pk_construction",
        _search_p2pk,
        "A hit in a comment, a document, or a test name can be a mention of P2PK with no script being built. Read the line.",
    ),
    (
        "address_reuse",
        _REUSE_RE.search,
        "A constant name that contains RECEIVE_ADDRESS can be a one-time example. Check whether new outputs are created to that same address after a spend.",
    ),
    (
        "xpub_or_descriptor_exposure",
        _search_xpub,
        "Logging or sending the word descriptor, or an extended public key, is a candidate. A comment that names those words is a weaker signal than a call that prints a variable.",
    ),
    (
        "taproot_keypath_only",
        _search_tr,
        "tr(KEY) matches a key-like argument. tr(\"...\") is left alone, so a Qt translation call is not a Taproot descriptor. payments.p2tr({internalPubkey}) without scriptTree, and Address::p2tr(..., None, ...), are key-path candidates. A string in a test can still be an example.",
    ),
    (
        "bare_multisig_construction",
        _MULTISIG_RE.search,
        "payments.p2ms, OP_CHECKMULTISIG, and a multisig Builder are candidates. A comment that names the opcode is not by itself a script.",
    ),
    (
        "pubkey_to_third_party",
        _search_pubkey,
        "A function name such as publish_pubkey is only a name until you see the call. An HTTP call on the same line as pubkey is a stronger candidate, and it can still be a mock.",
    ),
]


def scan_path(root: Path) -> dict[str, object]:
    root = root.resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    files = [root] if root.is_file() else _walk(root)
    findings: list[dict[str, object]] = []
    skipped: list[dict[str, str]] = []
    scanned = 0
    secrets: list[dict[str, object]] = []
    for path in files:
        rel = path.relative_to(root if root.is_dir() else path.parent).as_posix()
        if root.is_file():
            rel = path.name
        try:
            size = path.stat().st_size
        except OSError as exc:
            skipped.append({"path": rel, "reason": str(exc)})
            continue
        if size > MAX_BYTES:
            skipped.append({"path": rel, "reason": "file larger than 1000000 bytes"})
            continue
        data = path.read_bytes()
        if b"\x00" in data[:8192]:
            skipped.append({"path": rel, "reason": "binary file"})
            continue
        text = data.decode("utf-8", errors="replace")
        file_secrets = find_secrets(text)
        if file_secrets:
            for item in file_secrets:
                secrets.append({"path": rel, "line": item["line"], "kind": item["kind"]})
            skipped.append({"path": rel, "reason": "secret-like material; file not scanned"})
            continue
        scanned += 1
        findings.extend(_scan_text(rel, text, path.suffix.lower()))
    findings.sort(key=lambda item: (str(item["path"]), int(item["line"]), str(item["pattern_id"])))
    notes = {pattern_id: note for pattern_id, _matcher, note in _PATTERNS}
    return {
        "tool": "scan_code",
        "version": VERSION,
        "root": str(root),
        "files_scanned": scanned,
        "skipped": skipped,
        "findings": findings,
        "secret_files": secrets,
        "false_positive_notes": notes,
    }


def _walk(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            found.append(Path(dirpath) / name)
    return found


def _scan_text(rel: str, text: str, suffix: str) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    documentation = suffix in DOC_SUFFIXES
    lines = text.splitlines()
    spanned = {"pubkey_to_third_party", "xpub_or_descriptor_exposure", "taproot_keypath_only", "bare_multisig_construction"}
    for lineno, line in enumerate(lines, 1):
        comment_at = _comment_index(line, suffix)
        first = max(0, lineno - 5)
        offset = sum(len(lines[i]) + 1 for i in range(first, lineno - 1))
        window = "\n".join(lines[first : lineno + 4])
        for pattern_id, matcher, note in _PATTERNS:
            match = matcher(line)
            if match is None and pattern_id == "pubkey_to_third_party":
                local = _search_pubkey_in_window(line, window)
                if local is not None:
                    match = local
            elif match is None and pattern_id in spanned:
                wider = matcher(window)
                if wider is not None and offset <= wider.start() < offset + len(line):
                    match = wider
            if match is None:
                continue
            key = (rel, lineno, pattern_id)
            if key in seen:
                continue
            seen.add(key)
            in_comment = comment_at is not None and match.start() >= comment_at
            rows.append(
                {
                    "path": rel,
                    "line": lineno,
                    "pattern_id": pattern_id,
                    "in_comment": in_comment,
                    "in_documentation": documentation,
                    "excerpt": line.strip()[:200],
                    "false_positive_note": note,
                }
            )
    return rows


def _comment_index(line: str, suffix: str) -> int | None:
    if suffix in {".py", ".sh", ".rb"}:
        return _python_comment(line)
    if suffix in {".c", ".h", ".cpp", ".rs", ".js", ".ts", ".go", ".java"}:
        return _slash_comment(line)
    return None


def _python_comment(line: str) -> int | None:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "#":
            return index
    return None


def _slash_comment(line: str) -> int | None:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "/" and index + 1 < len(line) and line[index + 1] == "/":
            return index
    return None


def to_markdown(document: dict[str, object]) -> str:
    lines = [
        "# Code scan",
        "",
        f"Files scanned: {document['files_scanned']}.",
        "",
        "These are heuristic matches. Read `false_positive_note` on each row before treating a line as exposure.",
        "",
        "| path | line | pattern_id | in_comment | in_documentation | excerpt |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    findings = document["findings"]
    assert isinstance(findings, list)
    for row in findings:
        excerpt = " ".join(str(row["excerpt"]).split())
        lines.append(
            "| {path} | {line} | {pattern} | {comment} | {doc} | {excerpt} |".format(
                path=str(row["path"]).replace("|", "\\|"),
                line=row["line"],
                pattern=row["pattern_id"],
                comment=str(row["in_comment"]).lower(),
                doc=str(row["in_documentation"]).lower(),
                excerpt=excerpt.replace("|", "\\|"),
            )
        )
    lines.extend(["", "## False-positive notes", ""])
    notes = document["false_positive_notes"]
    assert isinstance(notes, dict)
    for key in sorted(notes):
        lines.append(f"- `{key}`: {notes[key]}")
    lines.append("")
    return "\n".join(lines)
