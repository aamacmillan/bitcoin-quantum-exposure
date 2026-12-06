"""Bech32 and Bech32m as specified in BIP 173 and BIP 350.

BIP 173 status Deployed, BIP 350 status Deployed, bitcoin/bips commit
8a959f1c18583398b56f5e727c26ce2d2619020e.
"""

from __future__ import annotations

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHAR_INDEX = {c: i for i, c in enumerate(CHARSET)}
_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

# Human-readable parts used by Bitcoin. "bc" and "tb" are specified in BIP 173.
# "bcrt" is the regtest value assigned in bitcoin/bitcoin src/kernel/chainparams.cpp
# (CRegTestParams, commit f81190c0bed3584858c51a7c07588f1b8d5b3f10).
HRP_NETWORK = {"bc": "mainnet", "tb": "testnet", "bcrt": "regtest"}


class Bech32Error(ValueError):
    """The string is not a valid segwit address for the rules we apply."""


def _polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GENERATOR[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _checksum_const(hrp: str, data: list[int]) -> int:
    return _polymod(_hrp_expand(hrp) + data)


def _create_checksum(hrp: str, data: list[int], const: int) -> list[int]:
    values = _hrp_expand(hrp) + data
    polymod = _checksum_const_with_zeroes(values) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _checksum_const_with_zeroes(values: list[int]) -> int:
    return _polymod(values + [0, 0, 0, 0, 0, 0])


def convertbits(data: list[int], from_bits: int, to_bits: int, pad: bool) -> list[int]:
    """Regroup bits. `pad=False` rejects non-zero leftover padding."""
    acc = 0
    bits = 0
    result: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise Bech32Error("integer out of range for bit conversion")
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & maxv)
    if pad:
        if bits:
            result.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        raise Bech32Error("invalid padding in bit conversion")
    return result


def encode_segwit(hrp: str, witness_version: int, program: bytes) -> str:
    if hrp not in HRP_NETWORK:
        raise Bech32Error("human-readable part must be bc, tb, or bcrt")
    if not 0 <= witness_version <= 16:
        raise Bech32Error("witness version out of range")
    if not 2 <= len(program) <= 40:
        raise Bech32Error("witness program length out of range")
    data = [witness_version] + convertbits(list(program), 8, 5, True)
    const = BECH32_CONST if witness_version == 0 else BECH32M_CONST
    combined = data + _create_checksum(hrp, data, const)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def decode_segwit(address: str) -> tuple[str, int, bytes]:
    """Return (network, witness_version, program).

    Version 0 must use the BIP 173 constant. Version 1 and above must use the
    BIP 350 constant. Version 0 programs must be 20 or 32 bytes (BIP 141).
    """
    if not address or any(ord(c) < 33 or ord(c) > 126 for c in address):
        raise Bech32Error("address has a disallowed character")
    if address.lower() != address and address.upper() != address:
        raise Bech32Error("mixed case")
    address = address.lower()
    if len(address) > 90:
        raise Bech32Error("address longer than 90 characters")
    sep = address.rfind("1")
    if sep < 1:
        raise Bech32Error("missing human-readable part")
    hrp = address[:sep]
    data_part = address[sep + 1 :]
    if len(data_part) < 6:
        raise Bech32Error("checksum too short")
    if hrp not in HRP_NETWORK:
        raise Bech32Error("human-readable part must be bc, tb, or bcrt")
    try:
        data = [_CHAR_INDEX[c] for c in data_part]
    except KeyError as exc:
        raise Bech32Error("invalid data character") from exc
    const = _checksum_const(hrp, data)
    if const == BECH32_CONST:
        encoding = "bech32"
    elif const == BECH32M_CONST:
        encoding = "bech32m"
    else:
        raise Bech32Error("invalid checksum")
    payload = data[:-6]
    if not payload:
        raise Bech32Error("empty data section")
    witness_version = payload[0]
    if witness_version > 16:
        raise Bech32Error("invalid witness version")
    if witness_version == 0 and encoding != "bech32":
        raise Bech32Error("witness version 0 requires bech32")
    if witness_version != 0 and encoding != "bech32m":
        raise Bech32Error("witness version 1 and above require bech32m")
    try:
        decoded = convertbits(payload[1:], 5, 8, False)
    except Bech32Error as exc:
        raise Bech32Error("invalid program padding") from exc
    program = bytes(decoded)
    if not 2 <= len(program) <= 40:
        raise Bech32Error("invalid program length")
    if witness_version == 0 and len(program) not in (20, 32):
        raise Bech32Error("invalid program length for witness version 0")
    return HRP_NETWORK[hrp], witness_version, program


def script_pubkey_from_witness(witness_version: int, program: bytes) -> bytes:
    if witness_version == 0:
        version_byte = b"\x00"
    else:
        version_byte = bytes([0x50 + witness_version])
    return version_byte + bytes([len(program)]) + program
