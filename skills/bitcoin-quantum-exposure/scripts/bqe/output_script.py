"""Classify a Bitcoin scriptPubKey by the templates the consensus rules use.

Opcode values are from bitcoin/bitcoin src/script/script.h at commit
f81190c0bed3584858c51a7c07588f1b8d5b3f10.
"""

from __future__ import annotations

from dataclasses import dataclass

OP_0 = 0x00
OP_DUP = 0x76
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKMULTISIG = 0xAE


@dataclass(frozen=True)
class ScriptInfo:
    script_type: str
    # Creation-time key material is in the scriptPubKey for these types.
    key_in_output: bool
    # The script commits to a hash. A spend is what reveals the preimage.
    hash_commitment: bool
    witness_version: int | None = None
    program: bytes | None = None
    pubkey_count: int | None = None
    notes: tuple[str, ...] = ()


def _is_pubkey(data: bytes) -> bool:
    if len(data) == 33 and data[0] in (0x02, 0x03):
        return True
    # 0x04 uncompressed, 0x06 and 0x07 hybrid (even and odd Y).
    return len(data) == 65 and data[0] in (0x04, 0x06, 0x07)


def _read_push(script: bytes, index: int) -> tuple[bytes, int] | None:
    if index >= len(script):
        return None
    opcode = script[index]
    if 1 <= opcode <= 75:
        length = opcode
        start = index + 1
    elif opcode == 0x4C and index + 1 < len(script):
        length = script[index + 1]
        start = index + 2
    elif opcode == 0x4D and index + 3 <= len(script):
        length = int.from_bytes(script[index + 1 : index + 3], "little")
        start = index + 3
    elif opcode == 0x4E and index + 5 <= len(script):
        length = int.from_bytes(script[index + 1 : index + 5], "little")
        start = index + 5
    else:
        return None
    end = start + length
    if end > len(script):
        return None
    return script[start:end], end


def script_contains_pubkey(script: bytes) -> bool:
    index = 0
    while index < len(script):
        pushed = _read_push(script, index)
        if pushed is None:
            index += 1
            continue
        data, index = pushed
        if _is_pubkey(data):
            return True
    return False


def pubkey_hash160(script: bytes) -> bytes | None:
    """20-byte key hash from P2PKH, P2WPKH, or a P2SH-P2WPKH redeem script."""
    if len(script) == 25 and script[0] == 0x76 and script[1] == 0xA9 and script[2] == 0x14 and script[23] == 0x88 and script[24] == 0xAC:
        return script[3:23]
    if _is_p2wpkh_program(script):
        return script[2:]
    return None


def _is_p2wpkh_program(script: bytes) -> bool:
    return len(script) == 22 and script[0] == 0x00 and script[1] == 0x14


def is_p2wpkh_redeem(script: bytes) -> bool:
    return _is_p2wpkh_program(script)


def is_p2wsh_redeem(script: bytes) -> bool:
    return len(script) == 34 and script[0] == 0x00 and script[1] == 0x20


def classify_script(script: bytes) -> ScriptInfo:
    if _is_p2pkh(script):
        return ScriptInfo("p2pkh", False, True, notes=("HASH160 commitment of a public key.",))
    if _is_p2sh(script):
        return ScriptInfo("p2sh", False, True, notes=("HASH160 commitment of a redeem script.",))
    if _is_p2pk(script):
        return ScriptInfo("p2pk", True, False, pubkey_count=1, notes=("Public key is followed by OP_CHECKSIG.",))
    bare = _bare_multisig(script)
    if bare is not None:
        count, notes = bare
        return ScriptInfo("bare_multisig", True, False, pubkey_count=count, notes=notes)
    witness = _witness(script)
    if witness is not None:
        return witness
    return ScriptInfo("unrecognized", False, False, notes=("No template matched.",))


def _is_p2pkh(script: bytes) -> bool:
    return (
        len(script) == 25
        and script[0] == OP_DUP
        and script[1] == OP_HASH160
        and script[2] == 0x14
        and script[23] == OP_EQUALVERIFY
        and script[24] == OP_CHECKSIG
    )


def _is_p2sh(script: bytes) -> bool:
    return len(script) == 23 and script[0] == OP_HASH160 and script[1] == 0x14 and script[22] == OP_EQUAL


def _is_p2pk(script: bytes) -> bool:
    pushed = _read_push(script, 0)
    if pushed is None:
        return False
    data, end = pushed
    return end == len(script) - 1 and script[end] == OP_CHECKSIG and _is_pubkey(data)


def _bare_multisig(script: bytes) -> tuple[int, tuple[str, ...]] | None:
    if len(script) < 1 or script[-1] != OP_CHECKMULTISIG:
        return None
    if script[0] < 0x51 or script[0] > 0x60:
        return None
    m_value = script[0] - 0x50
    index = 1
    keys: list[bytes] = []
    while True:
        pushed = _read_push(script, index)
        if pushed is None:
            break
        data, index = pushed
        if not _is_pubkey(data):
            return None
        keys.append(data)
    if index >= len(script) - 1:
        return None
    n_opcode = script[index]
    if n_opcode < 0x51 or n_opcode > 0x60:
        return None
    if index + 1 != len(script) - 1:
        return None
    n_value = n_opcode - 0x50
    if not (1 <= m_value <= n_value == len(keys) <= 16):
        return None
    return n_value, (f"{m_value}-of-{n_value} bare multisig.",)


def _witness(script: bytes) -> ScriptInfo | None:
    if len(script) < 4:
        return None
    first = script[0]
    if first == OP_0:
        version = 0
    elif 0x51 <= first <= 0x60:
        version = first - 0x50
    else:
        return None
    program_len = script[1]
    if program_len != len(script) - 2 or not 2 <= program_len <= 40:
        return None
    program = script[2:]
    if version == 0 and program_len == 20:
        return ScriptInfo(
            "p2wpkh",
            False,
            True,
            0,
            program,
            notes=("Witness version 0 program, 20 bytes. BIP 141 P2WPKH.",),
        )
    if version == 0 and program_len == 32:
        return ScriptInfo(
            "p2wsh",
            False,
            True,
            0,
            program,
            notes=("Witness version 0 program, 32 bytes. BIP 141 P2WSH.",),
        )
    if version == 0:
        return ScriptInfo(
            "witness_v0_wrong_length",
            False,
            False,
            0,
            program,
            notes=("Witness version 0 program length is neither 20 nor 32 bytes.",),
        )
    if version == 1 and program_len == 32:
        return ScriptInfo(
            "p2tr",
            True,
            False,
            1,
            program,
            pubkey_count=1,
            notes=("Witness version 1 program, 32 bytes. BIP 341 taproot output key.",),
        )
    if version == 1 and program == b"\x4e\x73":
        return ScriptInfo(
            "pay_to_anchor",
            False,
            False,
            1,
            program,
            notes=("Witness version 1 program 4e73. Pay-to-anchor, as recognized by Bitcoin's script code.",),
        )
    return ScriptInfo(
        "witness_program_unencumbered",
        False,
        False,
        version,
        program,
        notes=(
            "Witness program is outside v0 (20 or 32 bytes) and outside 32-byte v1. "
            "VerifyWitnessProgram returns success for this combination when the "
            "discourage-upgradable-witness policy flag is off.",
        ),
    )
