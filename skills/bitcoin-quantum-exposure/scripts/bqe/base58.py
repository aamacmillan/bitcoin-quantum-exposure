"""Base58Check as used by Bitcoin addresses and BIP 32 extended keys."""

from __future__ import annotations

import hashlib

ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {chr(c): i for i, c in enumerate(ALPHABET)}

# BIP 32 version bytes (status Deployed).
BIP32_PUBLIC = {
    bytes.fromhex("0488b21e"): "xpub",
    bytes.fromhex("043587cf"): "tpub",
}
BIP32_PRIVATE = {
    bytes.fromhex("0488ade4"): "xprv",
    bytes.fromhex("04358394"): "tprv",
}

# Address version bytes. Mainnet P2PKH is the original version 0.
# Mainnet P2SH version 5 is BIP 13 (status Deployed). Testnet and regtest
# share version bytes 111 and 196 in Bitcoin's chain parameters.
# Version bytes 0x6f and 0xc4 are shared by testnet and regtest.
P2PKH_VERSIONS = {0x00: "mainnet", 0x6F: "testnet_or_regtest"}
P2SH_VERSIONS = {0x05: "mainnet", 0xC4: "testnet_or_regtest"}
WIF_VERSIONS = {0x80: "mainnet", 0xEF: "testnet"}


class Base58Error(ValueError):
    """The string is not valid base58 or the checksum does not match."""


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def b58encode(data: bytes) -> str:
    zeros = 0
    for byte in data:
        if byte == 0:
            zeros += 1
        else:
            break
    num = int.from_bytes(data, "big")
    chars = bytearray()
    while num:
        num, rem = divmod(num, 58)
        chars.append(ALPHABET[rem])
    chars.extend(b"1" * zeros)
    return chars[::-1].decode("ascii") or "1"


def b58decode(text: str) -> bytes:
    if not text:
        raise Base58Error("empty base58 string")
    num = 0
    for char in text:
        try:
            num = num * 58 + _INDEX[char]
        except KeyError as exc:
            raise Base58Error("invalid base58 character") from exc
    # Leading ones encode leading zero bytes.
    pad = 0
    for char in text:
        if char == "1":
            pad += 1
        else:
            break
    decoded = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * pad + decoded


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + _sha256d(payload)[:4])


def b58check_decode(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5:
        raise Base58Error("base58check payload too short")
    payload, checksum = raw[:-4], raw[-4:]
    if _sha256d(payload)[:4] != checksum:
        raise Base58Error("base58check checksum mismatch")
    return payload


def classify_address_payload(payload: bytes) -> tuple[str, str, bytes]:
    """Return (script_type, network, hash_bytes) for a P2PKH or P2SH payload."""
    if len(payload) != 21:
        raise Base58Error("address payload length is not 21 bytes")
    version = payload[0]
    body = payload[1:]
    if version in P2PKH_VERSIONS:
        return "p2pkh", P2PKH_VERSIONS[version], body
    if version in P2SH_VERSIONS:
        return "p2sh", P2SH_VERSIONS[version], body
    raise Base58Error("address version is not P2PKH or P2SH")


def script_for_address_payload(script_type: str, hash_bytes: bytes) -> bytes:
    if script_type == "p2pkh":
        return b"\x76\xa9\x14" + hash_bytes + b"\x88\xac"
    if script_type == "p2sh":
        return b"\xa9\x14" + hash_bytes + b"\x87"
    raise Base58Error("unsupported address script type")
