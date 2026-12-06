"""Refuse input that looks like a WIF, an extended private key, or a seed phrase.

Matches are reported by location and kind. The matched text is never returned.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from bqe.base58 import WIF_VERSIONS, b58decode

_WORDLIST_PATH = Path(__file__).resolve().parent / "data" / "english.txt"

_WIF_RE = re.compile(r"\b[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}\b")
_XPRV_RE = re.compile(r"(?i)\b[xyzutv]prv[1-9A-HJ-NP-Za-km-z]{80,120}\b")
_PHRASE_COUNTS = (12, 15, 18, 21, 24)
_LINE_PHRASE_RE = re.compile(
    r"(?i)^[a-z]+(?:[ \t]+[a-z]+){11}(?:[ \t]+[a-z]+)*$"
)
_FORBIDDEN_JSON_KEYS = {
    "private_key",
    "privkey",
    "privatekey",
    "wif",
    "seed",
    "mnemonic",
    "phrase",
    "recovery_phrase",
    "xprv",
    "extended_private_key",
    "secret_key",
    "seed_phrase",
}
_LABEL_RE = re.compile(r"(?i)\b(?:recovery_phrase|seed_phrase|mnemonic|phrase|seed|recovery)\s*:\s*")
_TOKEN_RE = re.compile(r"[A-Za-z]+")
_ENTROPY_BITS = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}


class SecretRefusal(Exception):
    """Input contains material the tools must not accept.

    `locations` entries are dicts with `line`, `kind`, and optional `detail`.
    They do not contain the secret.
    """

    def __init__(self, locations: list[dict[str, object]]):
        self.locations = locations
        super().__init__(format_refusal(locations))


def load_wordlist() -> frozenset[str]:
    return frozenset(_word_index())


def _word_index() -> dict[str, int]:
    index: dict[str, int] = {}
    for line in _WORDLIST_PATH.read_text(encoding="utf-8").splitlines():
        word = line.strip().lower()
        if not word or word.startswith("#"):
            continue
        index.setdefault(word, len(index))
    if len(index) != 2048:
        raise RuntimeError("BIP 39 English wordlist does not contain 2048 words")
    return index


def bip39_checksum_ok(words: list[str], index: dict[str, int]) -> bool:
    entropy_bits = _ENTROPY_BITS.get(len(words))
    if entropy_bits is None:
        return False
    checksum_bits = entropy_bits // 32
    try:
        bits = "".join(f"{index[word]:011b}" for word in words)
    except KeyError:
        return False
    entropy = int(bits[:entropy_bits], 2).to_bytes(entropy_bits // 8, "big")
    digest = hashlib.sha256(entropy).digest()
    digest_bits = "".join(f"{byte:08b}" for byte in digest)
    return digest_bits[:checksum_bits] == bits[entropy_bits : entropy_bits + checksum_bits]


def format_refusal(locations: list[dict[str, object]]) -> str:
    lines = [
        "refusing input: found material that looks like a private key or a seed phrase",
        "locations:",
    ]
    for item in locations:
        detail = f" {item['detail']}" if item.get("detail") else ""
        lines.append(f"- line {item['line']}: {item['kind']}{detail}")
    lines.append("The matched text was not printed.")
    return "\n".join(lines)


def _wif_shape(token: str) -> bool:
    try:
        raw = b58decode(token)
    except ValueError:
        return False
    # version + 32-byte key + optional 0x01, with or without a valid checksum.
    if len(raw) not in (37, 38, 33, 34):
        # Decoded form includes the 4-byte checksum when the string is well sized:
        # 1+32+4 = 37, 1+32+1+4 = 38.
        return False
    body = raw[:-4] if len(raw) in (37, 38) else raw
    if not body or body[0] not in WIF_VERSIONS:
        return False
    key_and_flag = body[1:]
    if len(key_and_flag) == 32:
        return True
    return len(key_and_flag) == 33 and key_and_flag[-1] == 0x01


def find_secrets(text: str, wordlist: frozenset[str] | None = None) -> list[dict[str, object]]:
    index = _word_index()
    words = wordlist if wordlist is not None else frozenset(index)
    found: list[dict[str, object]] = []
    lines = text.splitlines() or [""]
    for lineno, line in enumerate(lines, 1):
        if _XPRV_RE.search(line):
            found.append({"line": lineno, "kind": "extended private key"})
        for match in _WIF_RE.finditer(line):
            if _wif_shape(match.group(0)):
                found.append({"line": lineno, "kind": "WIF private key"})
                break
    tokens: list[tuple[str, int]] = []
    for lineno, line in enumerate(lines, 1):
        stripped = _LABEL_RE.sub(" ", line)
        for match in _TOKEN_RE.finditer(stripped):
            word = match.group(0).lower()
            if word in words:
                tokens.append((word, lineno))
            else:
                tokens.append(("", lineno))
    run: list[tuple[str, int]] = []

    def close() -> None:
        nonlocal run
        if len(run) >= 12:
            for length in _PHRASE_COUNTS:
                if length > len(run):
                    continue
                for start in range(0, len(run) - length + 1):
                    window = [word for word, _line in run[start : start + length]]
                    if bip39_checksum_ok(window, index):
                        found.append({"line": run[start][1], "kind": "seed phrase"})
                        run = []
                        return
        run = []

    for word, lineno in tokens:
        if word:
            run.append((word, lineno))
        else:
            close()
    close()
    return _dedupe(found)


def _dedupe(items: list[dict[str, object]]) -> list[dict[str, object]]:
    seen: set[tuple[object, ...]] = set()
    out: list[dict[str, object]] = []
    for item in items:
        key = (item.get("line"), item.get("kind"), item.get("detail"))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _walk_json_keys(value: object, found: list[dict[str, object]]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).strip().lower() in _FORBIDDEN_JSON_KEYS and child not in ("", None, [], {}):
                found.append(
                    {
                        "line": 1,
                        "kind": "forbidden field",
                        "detail": f"json field {str(key).strip().lower()}",
                    }
                )
            _walk_json_keys(child, found)
    elif isinstance(value, list):
        for child in value:
            _walk_json_keys(child, found)


def assert_no_secrets(text: str) -> None:
    found = find_secrets(text)
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            _walk_json_keys(parsed, found)
            found = _dedupe(found)
    if found:
        raise SecretRefusal(found)
