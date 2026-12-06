"""HASH160 (RIPEMD-160 of SHA-256) with a pure-Python RIPEMD-160 fallback.

hashlib's ripemd160 constructor is absent on some OpenSSL 3 builds. The
fallback is the RIPEMD-160 compression function from the original
specification, used only when hashlib cannot provide it.
"""

from __future__ import annotations

import hashlib

_K = (
    0x00000000,
    0x5A827999,
    0x6ED9EBA1,
    0x8F1BBCDC,
    0xA953FD4E,
)
_KK = (
    0x50A28BE6,
    0x5C4DD124,
    0x6D703EF3,
    0x7A6D76E9,
    0x00000000,
)
_R = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_S = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_SS = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)


def _rotl(value: int, count: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _f(round_index: int, x: int, y: int, z: int) -> int:
    if round_index == 0:
        return x ^ y ^ z
    if round_index == 1:
        return (x & y) | (~x & z)
    if round_index == 2:
        return (x | ~y) ^ z
    if round_index == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 digest. Pure Python, so it does not depend on OpenSSL."""
    message = bytearray(data)
    bit_len = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
    message.append(0x80)
    while (len(message) % 64) != 56:
        message.append(0)
    message += bit_len.to_bytes(8, "little")
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for block_start in range(0, len(message), 64):
        block = message[block_start : block_start + 64]
        words = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
        al, bl, cl, dl, el = state
        ar, br, cr, dr, er = state
        for j in range(80):
            round_index = j // 16
            temp = (al + _f(round_index, bl, cl, dl) + words[_R[j]] + _K[round_index]) & 0xFFFFFFFF
            temp = (_rotl(temp, _S[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rotl(cl, 10), bl, temp
            temp = (ar + _f(4 - round_index, br, cr, dr) + words[_RR[j]] + _KK[round_index]) & 0xFFFFFFFF
            temp = (_rotl(temp, _SS[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rotl(cr, 10), br, temp
        next_state = [
            (state[1] + cl + dr) & 0xFFFFFFFF,
            (state[2] + dl + er) & 0xFFFFFFFF,
            (state[3] + el + ar) & 0xFFFFFFFF,
            (state[4] + al + br) & 0xFFFFFFFF,
            (state[0] + bl + cr) & 0xFFFFFFFF,
        ]
        state = next_state
    return b"".join(part.to_bytes(4, "little") for part in state)


def _ripemd160_digest(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        return ripemd160(data)


def hash160(data: bytes) -> bytes:
    """Bitcoin HASH160: RIPEMD-160(SHA-256(data))."""
    return _ripemd160_digest(hashlib.sha256(data).digest())


def p2sh_p2wpkh_script_hash(pubkey_hash: bytes) -> bytes:
    """HASH160 of the P2WPKH redeem script 0x0014 || pubkey_hash."""
    if len(pubkey_hash) != 20:
        raise ValueError("public key hash must be 20 bytes")
    return hash160(b"\x00\x14" + pubkey_hash)
