"""A subset of BIP 380 output script descriptors.

Checksums follow the algorithm in BIP 380 (status Deployed). Extended private
keys and WIF keys are refused by the caller before parse, and again here if a
key token uses a private prefix.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from bqe.bech32 import decode_segwit, script_pubkey_from_witness
from bqe.base58 import (
    classify_address_payload,
    b58check_decode,
    script_for_address_payload,
)
from bqe.output_script import ScriptInfo, classify_script

INPUT_CHARSET = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)
_PRIVATE_PREFIXES = ("xprv", "yprv", "zprv", "tprv", "uprv", "vprv")
_PUBLIC_PREFIXES = ("xpub", "ypub", "zpub", "tpub", "upub", "vpub")


class DescriptorError(ValueError):
    """The descriptor is not in the subset this tool parses."""


@dataclass
class ParsedDescriptor:
    expression: str
    checksum: str | None
    script_info: ScriptInfo
    script: bytes | None
    keypath_only: bool | None
    local_material: str | None
    inner_types: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _polymod(symbols: list[int]) -> int:
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = ((chk & 0x7FFFFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GENERATOR[i]
    return chk


def _expand(text: str) -> list[int]:
    groups: list[int] = []
    symbols: list[int] = []
    for char in text:
        if char not in INPUT_CHARSET:
            raise DescriptorError("character outside the BIP 380 checksum charset")
        value = INPUT_CHARSET.find(char)
        symbols.append(value & 31)
        groups.append(value >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    return symbols


def descriptor_checksum(body: str) -> str:
    symbols = _expand(body) + [0, 0, 0, 0, 0, 0, 0, 0]
    checksum = _polymod(symbols) ^ 1
    return "".join(CHECKSUM_CHARSET[(checksum >> (5 * (7 - i))) & 31] for i in range(8))


def split_checksum(text: str) -> tuple[str, str | None]:
    if "#" not in text:
        return text, None
    body, checksum = text.rsplit("#", 1)
    if len(checksum) != 8 or any(c not in CHECKSUM_CHARSET for c in checksum):
        raise DescriptorError("descriptor checksum is not 8 bech32 characters")
    symbols = _expand(body) + [CHECKSUM_CHARSET.find(c) for c in checksum]
    if _polymod(symbols) != 1:
        raise DescriptorError("descriptor checksum does not match BIP 380")
    return body, checksum


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    for char in text:
        if char in "([{":
            depth += 1
            buf.append(char)
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                raise DescriptorError("unbalanced bracket in descriptor")
            buf.append(char)
        elif char == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(char)
    if depth != 0:
        raise DescriptorError("unbalanced bracket in descriptor")
    tail = "".join(buf).strip()
    if tail or args:
        args.append(tail)
    return args


def _parse_call(text: str) -> tuple[str, list[str]]:
    text = text.strip()
    open_paren = text.find("(")
    if open_paren < 1 or not text.endswith(")"):
        raise DescriptorError("expected a script expression")
    name = text[:open_paren]
    if not name.replace("_", "").isalnum():
        raise DescriptorError("invalid expression name")
    return name, _split_args(text[open_paren + 1 : -1])


def _key_material(key: str) -> str:
    body = key
    if body.startswith("["):
        close = body.find("]")
        if close < 0:
            raise DescriptorError("unclosed key origin")
        body = body[close + 1 :]
    token = body.split("/", 1)[0]
    lower = token.lower()
    if lower.startswith(_PRIVATE_PREFIXES) or lower.startswith("prv"):
        raise DescriptorError("extended private key")
    if any(lower.startswith(prefix) for prefix in _PRIVATE_PREFIXES):
        raise DescriptorError("extended private key")
    if lower.startswith(_PUBLIC_PREFIXES):
        return "extended_public_key"
    if len(token) in (66, 130) and all(c in "0123456789abcdefABCDEF" for c in token):
        return "public_key"
    if len(token) == 64 and all(c in "0123456789abcdefABCDEF" for c in token):
        return "xonly_public_key"
    raise DescriptorError("key is not a public key or an extended public key")


def _hex_script(text: str) -> bytes:
    if len(text) % 2 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise DescriptorError("raw() argument is not hex")
    return bytes.fromhex(text)


def parse_descriptor(text: str) -> ParsedDescriptor:
    body, checksum = split_checksum(text.strip())
    name, args = _parse_call(body)
    local: list[str] = []
    warnings: list[str] = []
    if checksum is None:
        warnings.append("descriptor has no BIP 380 checksum")
    info, script, keypath, inners = _eval(name, args, local)
    material = None
    if "extended_public_key" in local:
        material = "extended_public_key"
    elif "public_key" in local or "xonly_public_key" in local:
        material = "public_key"
    return ParsedDescriptor(
        expression=body,
        checksum=checksum,
        script_info=info,
        script=script,
        keypath_only=keypath,
        local_material=material,
        inner_types=inners,
        warnings=warnings,
    )


def _eval(name: str, args: list[str], local: list[str]) -> tuple[ScriptInfo, bytes | None, bool | None, list[str]]:
    name = name.lower()
    if name in ("pk", "pkh", "wpkh"):
        if len(args) != 1:
            raise DescriptorError(f"{name}() takes one key")
        local.append(_key_material(args[0]))
        script = _script_from_single_key(name, args[0])
        if script is not None:
            return classify_script(script), script, None, [name]
        info = {
            "pk": ScriptInfo("p2pk", True, False, pubkey_count=1),
            "pkh": ScriptInfo("p2pkh", False, True),
            "wpkh": ScriptInfo("p2wpkh", False, True, 0),
        }[name]
        return info, None, None, [name]
    if name in ("sh", "wsh"):
        if len(args) != 1:
            raise DescriptorError(f"{name}() takes one script")
        inner_name, inner_args = _parse_call(args[0])
        inner_info, _inner_script, _kp, inners = _eval(inner_name, inner_args, local)
        if name == "sh":
            info = ScriptInfo("p2sh", False, True, notes=("Outer descriptor is sh().",))
        else:
            info = ScriptInfo("p2wsh", False, True, 0, notes=("Outer descriptor is wsh().",))
        return info, None, None, [name, *inners, inner_info.script_type]
    if name == "tr":
        if len(args) not in (1, 2):
            raise DescriptorError("tr() takes a key and an optional tree")
        local.append(_key_material(args[0]))
        keypath_only = len(args) == 1
        inners = ["tr"]
        if len(args) == 2:
            inners.extend(_tree_types(args[1], local))
        info = ScriptInfo(
            "p2tr",
            True,
            False,
            1,
            pubkey_count=1,
            notes=("Descriptor tr() describes a taproot output.",),
        )
        return info, None, keypath_only, inners
    if name == "rawtr":
        if len(args) != 1:
            raise DescriptorError("rawtr() takes one key")
        local.append(_key_material(args[0]))
        script = _rawtr_script(args[0])
        info = ScriptInfo(
            "p2tr",
            True,
            False,
            1,
            pubkey_count=1,
            notes=("BIP 394 rawtr() sets the output key directly.",),
        )
        return info, script, True, ["rawtr"]
    if name == "combo":
        if len(args) != 1:
            raise DescriptorError("combo() takes one key")
        local.append(_key_material(args[0]))
        info = ScriptInfo(
            "combo",
            True,
            False,
            pubkey_count=1,
            notes=("BIP 384 combo() includes a P2PK script.",),
        )
        return info, None, None, ["combo", "pk", "pkh"]
    if name in ("multi", "sortedmulti"):
        if len(args) < 2:
            raise DescriptorError(f"{name}() needs a threshold and keys")
        try:
            threshold = int(args[0], 10)
        except ValueError as exc:
            raise DescriptorError("multisig threshold is not an integer") from exc
        keys = args[1:]
        for key in keys:
            local.append(_key_material(key))
        if not 1 <= threshold <= len(keys) <= 16:
            raise DescriptorError("multisig threshold is out of range")
        info = ScriptInfo(
            "bare_multisig",
            True,
            False,
            pubkey_count=len(keys),
            notes=(f"Top-level {name}() is a bare multisig of {threshold}-of-{len(keys)}.",),
        )
        return info, None, None, [name]
    if name == "raw":
        if len(args) != 1:
            raise DescriptorError("raw() takes one hex script")
        script = _hex_script(args[0])
        return classify_script(script), script, None, ["raw"]
    if name == "addr":
        if len(args) != 1:
            raise DescriptorError("addr() takes one address")
        script = _script_from_address(args[0])
        return classify_script(script), script, None, ["addr"]
    raise DescriptorError(f"unsupported descriptor function {name}")


def _tree_types(tree: str, local: list[str]) -> list[str]:
    tree = tree.strip()
    # BIP 386: a tree expression may be one script expression (a single leaf).
    if not tree.startswith("{"):
        inner_name, inner_args = _parse_call(tree)
        _info, _script, _kp, inners = _eval(inner_name, inner_args, local)
        return inners
    if not tree.endswith("}"):
        raise DescriptorError("taproot tree brace is not closed")
    inner = tree[1:-1].strip()
    # A tree node is {SCRIPT} or {LEFT,RIGHT}. Split at depth 0.
    parts = _split_args(inner)
    found: list[str] = []
    for part in parts:
        part = part.strip()
        if part.startswith("{"):
            found.extend(_tree_types(part, local))
        else:
            inner_name, inner_args = _parse_call(part)
            _info, _script, _kp, inners = _eval(inner_name, inner_args, local)
            found.extend(inners)
    return found


def _rawtr_script(key: str) -> bytes | None:
    token = key
    if token.startswith("["):
        close = token.find("]")
        token = token[close + 1 :]
    token = token.split("/", 1)[0]
    if len(token) == 64 and all(c in "0123456789abcdefABCDEF" for c in token):
        return b"\x51\x20" + bytes.fromhex(token)
    return None


def _script_from_single_key(name: str, key: str) -> bytes | None:
    token = key
    if token.startswith("["):
        close = token.find("]")
        token = token[close + 1 :]
    token = token.split("/", 1)[0]
    if len(token) == 66 and token[:2].lower() in ("02", "03"):
        pubkey = bytes.fromhex(token)
        if name == "pk":
            return bytes([len(pubkey)]) + pubkey + b"\xac"
        # HASH160 is not computed here. An extended key or a raw key still
        # needs a hash before a pkh/wpkh script exists. Callers that need the
        # on-chain script pass script_pubkey_hex. The type is known without it.
        return None
    if len(token) == 130 and token[:2].lower() == "04" and name == "pk":
        pubkey = bytes.fromhex(token)
        return bytes([len(pubkey)]) + pubkey + b"\xac"
    return None


def _script_from_address(address: str) -> bytes:
    try:
        _network, version, program = decode_segwit(address)
    except ValueError:
        pass
    else:
        return script_pubkey_from_witness(version, program)
    try:
        payload = b58check_decode(address)
        script_type, _network, hash_bytes = classify_address_payload(payload)
    except ValueError as exc:
        raise DescriptorError("addr() argument is not a Bitcoin address") from exc
    return script_for_address_payload(script_type, hash_bytes)
