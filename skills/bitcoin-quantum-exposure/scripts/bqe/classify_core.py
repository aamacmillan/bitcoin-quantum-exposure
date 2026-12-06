"""Classify outputs from addresses, descriptors, or a spend-history document.

The classifier reads only the supplied text. It does not contact the network.
"""

from __future__ import annotations

import json
from typing import Any

from bqe.base58 import (
    b58check_decode,
    classify_address_payload,
    script_for_address_payload,
)
from bqe.bech32 import decode_segwit, script_pubkey_from_witness
from bqe.descriptors import DescriptorError, parse_descriptor
from bqe.hash160 import p2sh_p2wpkh_script_hash
from bqe.output_script import (
    ScriptInfo,
    classify_script,
    is_p2wpkh_redeem,
    is_p2wsh_redeem,
    pubkey_hash160,
    script_contains_pubkey,
)

MAX_SUPPLY_SATS = 2_100_000_000_000_000
NOT_KEY_LOCKED = {"pay_to_anchor", "witness_program_unencumbered"}

HASHED = {"p2pkh", "p2sh", "p2wpkh", "p2wsh"}
KEY_REVEALING_TEMPLATES = {"p2pkh", "p2wpkh"}
CREATION_EXPOSED = {"p2pk", "bare_multisig", "p2tr"}

CLASS_SUMMARIES = {
    "p2pk_exposed_at_creation": "P2PK. The public key is in the output script.",
    "bare_multisig_exposed_at_creation": "Bare multisig. The public keys are in the output script.",
    "p2tr_output_key_exposed_at_creation": "Taproot. The output key is in the output script.",
    "address_reused_after_spend": "Hashed output reused after a revealing spend.",
    "spent_in_mempool_window": "Revealing spend is still unconfirmed.",
    "hashed_unspent_key_hidden": "Hashed output with no revealing spend in the record.",
    "hashed_spend_status_unknown": "Hashed output. The record does not say whether it has been spent.",
    "confirmed_spend_key_revealed": "Confirmed spend of a template that publishes a public key.",
    "confirmed_spend_script_revealed": "Confirmed spend that published a script containing a public key.",
    "confirmed_spend_script_uninspected": "Confirmed spend of a script hash. The revealed script was not supplied.",
    "witness_program_unencumbered": "Witness program that current consensus does not lock to a signature. Outside the quantum ranking.",
    "pay_to_anchor": "Pay-to-anchor output. Consensus spends it without a signature check. Outside the quantum ranking.",
    "witness_v0_wrong_length": "Witness version 0 program of a length consensus rejects.",
    "unrecognized_script": "The script matched no template.",
    "invalid_record": "The record could not be classified.",
}


def parse_input(text: str) -> tuple[str, list[dict[str, Any]]]:
    stripped = text.lstrip()
    if not stripped:
        raise ValueError("input is empty")
    if stripped[0] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"input is not valid JSON: {exc.msg}") from exc
        return _from_json(data)
    return _from_lines(text)


def _from_json(data: Any) -> tuple[str, list[dict[str, Any]]]:
    if isinstance(data, list):
        if data and all(isinstance(item, str) for item in data):
            return "string_list", [_string_record(item, i) for i, item in enumerate(data, 1)]
        if all(isinstance(item, dict) for item in data):
            return "spend_history", [_normalize_output(item, i) for i, item in enumerate(data, 1)]
        raise ValueError("JSON array must be all strings or all objects")
    if isinstance(data, dict):
        if "outputs" in data:
            outputs = data["outputs"]
            if not isinstance(outputs, list):
                raise ValueError("outputs must be a list")
            records = []
            declared = data.get("network")
            for i, item in enumerate(outputs, 1):
                if not isinstance(item, dict):
                    raise ValueError("each output must be an object")
                record = _normalize_output(item, i)
                if isinstance(declared, str):
                    record["declared_network"] = declared.strip().lower()
                records.append(record)
            return "spend_history", records
        if "addresses" in data:
            return "address_list", [_string_record(item, i) for i, item in enumerate(data["addresses"], 1)]
        if "descriptors" in data:
            records = []
            for i, item in enumerate(data["descriptors"], 1):
                records.append({"id": f"descriptor-{i}", "descriptor": str(item), "status": "unknown", "warnings": []})
            return "descriptor_list", records
    raise ValueError("JSON must be an output list, an address list, or a descriptor list")


def _from_lines(text: str) -> tuple[str, list[dict[str, Any]]]:
    records = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        records.append(_string_record(line, lineno))
    if not records:
        raise ValueError("input has no records")
    return "line_list", records


def _string_record(item: str, index: int) -> dict[str, Any]:
    text = str(item).strip()
    record: dict[str, Any] = {"id": f"item-{index}", "status": "unknown", "warnings": []}
    if "(" in text and not text.lower().startswith(("bc1", "tb1", "bcrt1")):
        record["descriptor"] = text
    else:
        record["address"] = text
    return record


def _normalize_output(item: dict[str, Any], index: int) -> dict[str, Any]:
    warnings: list[str] = []
    record: dict[str, Any] = {
        "id": str(item.get("id") or f"output-{index}"),
        "warnings": warnings,
        "value_sat": _value(item.get("value_sat"), warnings),
    }
    for key in ("script_pubkey_hex", "address", "descriptor", "revealed_script_hex"):
        if item.get(key):
            record[key] = str(item[key]).strip()
    status = item.get("status")
    spend = item.get("spend") if isinstance(item.get("spend"), dict) else None
    if spend is not None:
        record["spend"] = spend
        spend_status = str(spend.get("status") or "")
        if status is None:
            if spend_status == "mempool":
                status = "spent_mempool"
            elif spend_status == "confirmed":
                status = "spent_confirmed"
    history = item.get("address_history")
    if isinstance(history, dict) and isinstance(history.get("prior_revealing_spend"), dict):
        record["prior"] = history["prior_revealing_spend"]
        _check_txid(record["prior"].get("txid"), warnings)
    if spend is not None:
        _check_txid(spend.get("txid"), warnings)
    if "reveals_public_key" in item:
        record["reveals_public_key"] = bool(item["reveals_public_key"])
    if status is None:
        record["status"] = "unknown"
        warnings.append("status was omitted")
    else:
        status = str(status)
        if status not in ("unspent", "spent_confirmed", "spent_mempool", "unknown"):
            record["status"] = "unknown"
            warnings.append(f"status {status} is not a known value")
        else:
            record["status"] = status
    return record


def _value(value: Any, warnings: list[str]) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        warnings.append("value_sat is not a non-negative integer and was ignored")
        return None
    if value > MAX_SUPPLY_SATS:
        warnings.append("value_sat exceeds 2100000000000000, the maximum bitcoin supply in satoshis")
    return value


def _check_txid(txid: Any, warnings: list[str]) -> None:
    if txid is None:
        return
    text = str(txid)
    if len(text) != 64 or any(c not in "0123456789abcdefABCDEF" for c in text):
        warnings.append("txid is not 64 hexadecimal characters")


def classify_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    prepared: list[dict[str, Any]] = []
    for record in records:
        warnings = list(record.get("warnings") or [])
        try:
            info, script_hex, script_bytes, meta, network = _resolve(record, warnings)
        except (ValueError, DescriptorError) as exc:
            prepared.append(
                {
                    "error": str(exc),
                    "record": record,
                    "warnings": warnings,
                }
            )
            continue
        prepared.append(
            {
                "record": record,
                "warnings": warnings,
                "info": info,
                "script_hex": script_hex,
                "script_bytes": script_bytes,
                "meta": meta,
                "network": network,
                "group": _sibling_group(info, script_bytes, record),
            }
        )
    revealed_groups: set[tuple[str, bytes]] = set()
    confirmed_groups: set[tuple[str, bytes]] = set()
    grouped: dict[tuple[str, bytes], list[dict[str, Any]]] = {}
    for item in prepared:
        group = item.get("group")
        if group is None:
            continue
        grouped.setdefault(group, []).append(item)
    for group, items in grouped.items():
        if any(_row_reveals_key(item["record"]) for item in items):
            revealed_groups.add(group)
        if any(_row_confirmed_reveal(item["record"]) for item in items):
            confirmed_groups.add(group)
    linked_p2sh_revealed: set[bytes] = set()
    linked_p2sh_confirmed: set[bytes] = set()
    for group in revealed_groups:
        if group[0] == "pkh":
            linked_p2sh_revealed.add(p2sh_p2wpkh_script_hash(group[1]))
    for group in confirmed_groups:
        if group[0] == "pkh":
            linked_p2sh_confirmed.add(p2sh_p2wpkh_script_hash(group[1]))
    rows: list[dict[str, Any]] = []
    for item in prepared:
        if "error" in item:
            record = item["record"]
            rows.append(
                {
                    "id": record["id"],
                    "value_sat": record.get("value_sat"),
                    "status": record.get("status", "unknown"),
                    "warnings": item["warnings"],
                    "script_type": None,
                    "exposure_class": "invalid_record",
                    "rank": 5,
                    "category": "quantum",
                    "rationale": item["error"],
                    "sources": [],
                    "class_summary": CLASS_SUMMARIES["invalid_record"],
                }
            )
            continue
        script_hash = _p2sh_program(item.get("script_bytes"))
        p2sh_revealed = script_hash in linked_p2sh_revealed
        p2sh_confirmed = script_hash in linked_p2sh_confirmed
        sibling = (_unspent_hashed(item) and (item["group"] in revealed_groups or p2sh_revealed))
        confirmed_sibling = item["group"] in confirmed_groups or p2sh_confirmed
        rows.append(_finish_row(item, sibling, confirmed_sibling))
    return rows


def _sibling_group(info: ScriptInfo, script: bytes | None, record: dict[str, Any]) -> tuple[str, bytes] | None:
    revealed = _optional_hex(record.get("revealed_script_hex"))
    if info.script_type in ("p2pkh", "p2wpkh") and script is not None:
        digest = pubkey_hash160(script)
        if digest is not None:
            return ("pkh", digest)
    if revealed is not None and is_p2wpkh_redeem(revealed):
        return ("pkh", revealed[2:])
    if info.script_type == "p2sh" and script is not None and revealed is not None and is_p2wpkh_redeem(revealed):
        return ("pkh", revealed[2:])
    if script is not None:
        return ("script", script)
    return None


def _optional_hex(text: object) -> bytes | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def _p2sh_program(script: bytes | None) -> bytes | None:
    if script is not None and len(script) == 23 and script[0] == 0xA9 and script[1] == 0x14 and script[22] == 0x87:
        return script[2:22]
    return None


def _row_confirmed_reveal(record: dict[str, Any]) -> bool:
    """A confirmed publication of the key, on this row or as an earlier spend."""
    if (record.get("status") or "unknown") == "spent_confirmed":
        return True
    prior = record.get("prior")
    if not isinstance(prior, dict):
        return False
    # A mempool-only earlier spend is not yet a confirmed publication.
    return prior.get("status") != "mempool"


def _row_reveals_key(record: dict[str, Any]) -> bool:
    status = record.get("status") or "unknown"
    if status in ("spent_confirmed", "spent_mempool"):
        return True
    return record.get("prior") is not None


def _unspent_hashed(item: dict[str, Any]) -> bool:
    info: ScriptInfo = item["info"]
    status = item["record"].get("status") or "unknown"
    return info.script_type in HASHED and status == "unspent"


def _finish_row(item: dict[str, Any], sibling_revealed: bool, confirmed_sibling: bool = False) -> dict[str, Any]:
    record = item["record"]
    warnings = item["warnings"]
    info: ScriptInfo = item["info"]
    meta = item["meta"]
    exposure, rank, rationale, sources, category = _exposure(
        info, record, meta, warnings, sibling_revealed, confirmed_sibling
    )
    if meta.get("local_material"):
        rationale += (
            " The descriptor text contains a public key or an extended public key."
            " Anyone holding the descriptor can read that public material."
            " BIP 32 extended public keys derive child public keys."
        )
        sources = [*sources, "BIP-32", "BIP-380"]
    row = {
        "id": record["id"],
        "value_sat": record.get("value_sat"),
        "status": record.get("status", "unknown"),
        "warnings": warnings,
        "network": item.get("network"),
        "script_type": info.script_type,
        "script_pubkey_hex": item.get("script_hex"),
        "exposure_class": exposure,
        "rank": rank,
        "category": category,
        "rationale": rationale,
        "sources": sources,
        "keypath_only": meta.get("keypath_only"),
        "local_material": meta.get("local_material"),
        "class_summary": CLASS_SUMMARIES[exposure],
    }
    return {key: value for key, value in row.items() if value is not None or key in {"rank", "warnings", "category"}}


def _resolve(
    record: dict[str, Any], warnings: list[str]
) -> tuple[ScriptInfo, str | None, bytes | None, dict[str, Any], str | None]:
    meta: dict[str, Any] = {}
    script: bytes | None = None
    network: str | None = None
    declared = record.get("declared_network")
    if record.get("script_pubkey_hex"):
        script = _parse_hex(record["script_pubkey_hex"], "script_pubkey_hex")
    if record.get("address"):
        address_script, network = _script_from_address(record["address"], declared if isinstance(declared, str) else None)
        if script is not None and address_script != script:
            raise ValueError("address and script_pubkey_hex do not describe the same output")
        script = address_script
        if isinstance(declared, str) and network not in (declared, "testnet_or_regtest"):
            warnings.append(f"address network {network} does not match declared network {declared}")
    if record.get("descriptor"):
        parsed = parse_descriptor(record["descriptor"])
        warnings.extend(parsed.warnings)
        meta["keypath_only"] = parsed.keypath_only
        meta["local_material"] = parsed.local_material
        meta["inner_types"] = parsed.inner_types
        if parsed.script is not None:
            if script is not None and parsed.script != script:
                raise ValueError("descriptor and script_pubkey_hex do not describe the same output")
            if script is None:
                script = parsed.script
        info = classify_script(script) if script is not None else parsed.script_info
        if script is not None and parsed.script is None and info.script_type != parsed.script_info.script_type and parsed.script_info.script_type != "combo":
            raise ValueError(
                f"descriptor type {parsed.script_info.script_type} does not match script type {info.script_type}"
            )
        if parsed.keypath_only is not None:
            meta["keypath_only"] = parsed.keypath_only
        return info, script.hex() if script is not None else None, script, meta, network
    if script is None:
        raise ValueError("record has no script, address, or descriptor")
    return classify_script(script), script.hex(), script, meta, network


def _parse_hex(text: str, label: str) -> bytes:
    if len(text) % 2 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ValueError(f"{label} is not hexadecimal")
    return bytes.fromhex(text)


def _script_from_address(address: str, declared: str | None) -> tuple[bytes, str]:
    try:
        network, version, program = decode_segwit(address)
        return script_pubkey_from_witness(version, program), network
    except ValueError:
        pass
    try:
        payload = b58check_decode(address)
        script_type, network, hash_bytes = classify_address_payload(payload)
    except ValueError as exc:
        raise ValueError("address is not a Bitcoin P2PKH, P2SH, or segwit address") from exc
    if network == "testnet_or_regtest" and declared in ("testnet", "regtest"):
        network = declared
    return script_for_address_payload(script_type, hash_bytes), network


def _exposure(
    info: ScriptInfo,
    record: dict[str, Any],
    meta: dict[str, Any],
    warnings: list[str],
    sibling_revealed: bool,
    confirmed_sibling: bool = False,
) -> tuple[str, int | None, str, list[str], str]:
    status = record.get("status") or "unknown"
    prior = record.get("prior")
    if info.script_type == "p2pk":
        return _creation(
            "p2pk_exposed_at_creation",
            status,
            "This output script is a public key followed by OP_CHECKSIG. The public key is in the scriptPubKey.",
            ["script.h OP_CHECKSIG"],
        )
    if info.script_type == "bare_multisig":
        note = info.notes[0] if info.notes else "Bare multisig."
        return _creation(
            "bare_multisig_exposed_at_creation",
            status,
            note + " The public keys are in the scriptPubKey.",
            ["script.h OP_CHECKMULTISIG"],
        )
    if info.script_type == "p2tr":
        rationale = (
            "This output is a 32-byte witness version 1 program. BIP 341 calls that program the taproot output key "
            "and checks a key-path Schnorr signature against it. Script-path leaves are committed by the taproot "
            "tweak and are published when a script-path spend reveals them. The output key is in the scriptPubKey."
        )
        if "rawtr" in (meta.get("inner_types") or []):
            rationale += " The descriptor is rawtr(), which sets the output key directly and does not state an internal key or a script tree (BIP 394)."
        elif meta.get("keypath_only") is True:
            rationale += " The descriptor is tr(KEY) with no script tree."
        elif meta.get("keypath_only") is False:
            rationale += " The descriptor includes a script tree. The output key is still in the output."
        return _creation(
            "p2tr_output_key_exposed_at_creation",
            status,
            rationale,
            ["BIP-341", "interpreter.cpp key-path check"],
        )
    if info.script_type == "combo":
        return _creation(
            "p2pk_exposed_at_creation",
            status,
            "BIP 384 combo() always produces a P2PK script for the key, and also a P2PKH script. "
            "A compressed key also produces P2WPKH and P2SH-P2WPKH. This row uses the P2PK result, which publishes the public key.",
            ["BIP-384"],
        )
    if info.script_type == "pay_to_anchor":
        return (
            "pay_to_anchor",
            None,
            "This is the 2-byte witness version 1 program 4e73. Bitcoin's script code recognizes it as pay-to-anchor and spends it without a signature check. It is outside the quantum ranking.",
            ["script.cpp IsPayToAnchor", "interpreter.cpp VerifyWitnessProgram"],
            "not_key_locked",
        )
    if info.script_type == "witness_program_unencumbered":
        return (
            "witness_program_unencumbered",
            None,
            "This witness program is outside the v0 programs of 20 or 32 bytes and outside 32-byte v1. "
            "VerifyWitnessProgram returns success for that combination when the discourage-upgradable-witness policy flag is off. "
            "Current consensus does not require a signature. It is outside the quantum ranking.",
            ["BIP-141", "interpreter.cpp VerifyWitnessProgram"],
            "not_key_locked",
        )
    if info.script_type == "witness_v0_wrong_length":
        return _quantum(
            "witness_v0_wrong_length",
            4,
            "A witness version 0 program must be 20 or 32 bytes. Other lengths fail validation in VerifyWitnessProgram.",
            ["BIP-141", "interpreter.cpp VerifyWitnessProgram"],
        )
    if info.script_type in HASHED:
        return _hashed(info, record, status, prior, warnings, sibling_revealed, meta, confirmed_sibling)
    if info.script_type == "unrecognized":
        return _quantum(
            "unrecognized_script",
            5,
            "The script bytes did not match P2PK, P2PKH, P2SH, bare multisig, P2WPKH, P2WSH, or P2TR.",
            [],
        )
    return _quantum("invalid_record", 5, "No exposure rule matched.", [])


def _quantum(exposure: str, rank: int, rationale: str, sources: list[str]) -> tuple[str, int, str, list[str], str]:
    return exposure, rank, rationale, sources, "quantum"


def _creation(exposure: str, status: str, rationale: str, sources: list[str]) -> tuple[str, int, str, list[str], str]:
    if status == "spent_confirmed":
        rationale += " The record marks the spend confirmed, so the coins at this outpoint have moved. The public key remains public."
        return _quantum(exposure, 3, rationale, sources)
    if status == "spent_mempool":
        rationale += " The record marks a spend of this output as unconfirmed."
        return _quantum(exposure, 1, rationale, sources)
    return _quantum(exposure, 1, rationale, sources)


def _prior_state(prior: dict[str, Any] | None, warnings: list[str]) -> str | None:
    """Return confirmed, mempool, or unknown. None means there is no earlier spend."""
    if prior is None:
        return None
    status = prior.get("status")
    if status in ("confirmed", "mempool"):
        return str(status)
    warnings.append("earlier spend status is not confirmed or mempool; the key is treated as exposed")
    return "unknown"


def _hashed(
    info: ScriptInfo,
    record: dict[str, Any],
    status: str,
    prior: dict[str, Any] | None,
    warnings: list[str],
    sibling_revealed: bool,
    meta: dict[str, Any],
    confirmed_sibling: bool = False,
) -> tuple[str, int, str, list[str], str]:
    sources = ["BIP-141" if info.script_type in ("p2wpkh", "p2wsh") else "BIP-16" if info.script_type == "p2sh" else "HASH160"]
    if info.script_type in ("p2pkh", "p2wpkh"):
        sources = ["HASH160", "BIP-141" if info.script_type == "p2wpkh" else "P2PKH template"]
    prior_state = _prior_state(prior, warnings)
    if sibling_revealed and status == "unspent" and prior_state is None:
        return _quantum(
            "address_reused_after_spend",
            1,
            "This output commits to a hash and is unspent. Another row in this file spends the same script or the same 20-byte public-key hash. That spend publishes the key that can authorize this output.",
            sources,
        )
    if prior_state is not None and status in ("unspent", "unknown"):
        where = "confirmed" if prior_state == "confirmed" else "unconfirmed" if prior_state == "mempool" else "not a recognized status"
        return _quantum(
            "address_reused_after_spend",
            1,
            "This output commits to a hash. The record includes an earlier revealing spend for the same address, "
            f"and that spend is {where}. The revealed key or script can authorize this output.",
            sources,
        )
    if status == "spent_mempool" and confirmed_sibling and prior_state != "confirmed":
        return _quantum(
            "address_reused_after_spend",
            1,
            "This output's spend is unconfirmed. Another row in this file has already published the same key in a confirmed spend, or in an earlier spend of the same script. The key was public before this broadcast.",
            sources,
        )
    if status == "spent_mempool" and prior_state == "confirmed":
        return _quantum(
            "address_reused_after_spend",
            1,
            "This output's own spend is unconfirmed, and the record already has a confirmed revealing spend for the same address. The key was public before this broadcast.",
            sources,
        )
    if status == "spent_mempool" and prior_state == "unknown":
        return _quantum(
            "address_reused_after_spend",
            1,
            "This output's own spend is unconfirmed, and the record has an earlier spend whose status is not recognized. The key is treated as already exposed.",
            sources,
        )
    if status == "spent_mempool":
        return _quantum(
            "spent_in_mempool_window",
            2,
            "The record marks this output's spend as unconfirmed. A spend of this template publishes the public key or the redeeming script while the transaction is unconfirmed. "
            "The record has no fee or replacement fields.",
            sources,
        )
    if status == "unspent":
        return _quantum(
            "hashed_unspent_key_hidden",
            4,
            _hash_sentence(info) + " The record has no revealing spend for this output or this address.",
            sources,
        )
    if status == "spent_confirmed":
        return _confirmed_hash_spend(info, record, sources, meta)
    return _quantum(
        "hashed_spend_status_unknown",
        5,
        _hash_sentence(info) + " This input does not say whether a spend has revealed the preimage.",
        sources,
    )


def _hash_sentence(info: ScriptInfo) -> str:
    if info.script_type in ("p2pkh", "p2wpkh"):
        return "This output commits to HASH160, which is SHA-256 followed by RIPEMD-160."
    if info.script_type == "p2sh":
        return "This output commits to HASH160 of a redeem script."
    return "This output commits to SHA-256 of a witness script."


def _confirmed_hash_spend(
    info: ScriptInfo, record: dict[str, Any], sources: list[str], meta: dict[str, Any]
) -> tuple[str, int, str, list[str], str]:
    inners = meta.get("inner_types") or []
    if info.script_type in KEY_REVEALING_TEMPLATES or "wpkh" in inners:
        return _quantum(
            "confirmed_spend_key_revealed",
            3,
            "The record marks this spend confirmed. The coins at this outpoint have moved. "
            "A P2PKH or P2WPKH spend publishes the public key in the scriptSig or witness.",
            sources,
        )
    revealed = _optional_hex(record.get("revealed_script_hex")) if record.get("revealed_script_hex") else None
    if record.get("revealed_script_hex") and revealed is None:
        return _quantum("invalid_record", 5, "revealed_script_hex is not hexadecimal.", sources)
    witness = _optional_hex(record.get("revealed_witness_script_hex")) if record.get("revealed_witness_script_hex") else None
    if record.get("revealed_witness_script_hex") and witness is None:
        return _quantum("invalid_record", 5, "revealed_witness_script_hex is not hexadecimal.", sources)
    if revealed is not None and is_p2wpkh_redeem(revealed):
        return _quantum(
            "confirmed_spend_key_revealed",
            3,
            "The confirmed spend's redeem script is a 20-byte witness version 0 program (P2SH-P2WPKH). The witness of that spend publishes the public key.",
            sources,
        )
    if revealed is not None and is_p2wsh_redeem(revealed):
        if witness is None:
            return _quantum(
                "confirmed_spend_script_uninspected",
                5,
                "The confirmed spend's redeem script is a 32-byte witness version 0 program (P2SH-P2WSH). The witness script was not supplied, so this tool does not say whether a public key was inside it.",
                sources,
            )
        revealed = witness
    if revealed is not None:
        if script_contains_pubkey(revealed) or record.get("reveals_public_key") is True:
            return _quantum(
                "confirmed_spend_script_revealed",
                3,
                "The confirmed spend supplied a script that contains a public key. That public key is now public, and the coins at this outpoint have moved.",
                sources,
            )
        return _quantum(
            "confirmed_spend_script_revealed",
            4,
            "The confirmed spend supplied a script with no public-key push in the bytes given here. The coins at this outpoint have moved.",
            sources,
        )
    if record.get("reveals_public_key") is True:
        return _quantum(
            "confirmed_spend_script_revealed",
            3,
            "The record says the confirmed spend revealed a public key. The revealed script bytes were not included.",
            sources,
        )
    if record.get("reveals_public_key") is False:
        return _quantum(
            "confirmed_spend_script_revealed",
            4,
            "The record says the confirmed spend did not reveal a public key. The coins at this outpoint have moved.",
            sources,
        )
    return _quantum(
        "confirmed_spend_script_uninspected",
        5,
        "The record marks a P2SH or P2WSH spend confirmed, so the redeeming script was published. The script bytes were not included, so this tool does not say whether a public key was inside them.",
        sources,
    )


def ranking(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row.get("category") == "not_key_locked":
            continue
        key = row["exposure_class"]
        bucket = buckets.setdefault(
            key,
            {
                "exposure_class": key,
                "class_summary": CLASS_SUMMARIES.get(key, key),
                "rank": row["rank"],
                "count": 0,
                "value_sat": 0,
                "value_known": True,
            },
        )
        bucket["count"] += 1
        bucket["rank"] = min(bucket["rank"], row["rank"])
        if row.get("value_sat") is None:
            bucket["value_known"] = False
        else:
            bucket["value_sat"] += row["value_sat"]
    ordered = sorted(buckets.values(), key=lambda item: (item["rank"], item["exposure_class"]))
    for item in ordered:
        if not item["value_known"]:
            item["value_sat"] = None
        del item["value_known"]
    return ordered


def result_document(kind: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    from bqe import VERSION

    networks = sorted({row.get("network") for row in rows if row.get("network")})
    warnings: list[str] = []
    if len(networks) > 1:
        warnings.append("mixed networks in one input: " + ", ".join(str(item) for item in networks))
    return {
        "tool": "classify",
        "version": VERSION,
        "input_kind": kind,
        "warnings": warnings,
        "rows": rows,
        "ranking": ranking(rows),
    }


def to_markdown(document: dict[str, Any]) -> str:
    lines = [
        "# Output classification",
        "",
        f"Input kind: {document['input_kind']}.",
        "",
        "Rank 1 is the highest exposure in this ordering. Rank 4 is a hashed output with no reveal in the record. Rank 5 means the record is incomplete or the script matched no template. Rows marked not_key_locked are omitted from the ranking table.",
        "",
        "| id | script_type | exposure_class | rank | value_sat | rationale |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in document["rows"]:
        value = "" if row.get("value_sat") is None else str(row["value_sat"])
        rationale = " ".join(str(row["rationale"]).split())
        rank = "not_key_locked" if row.get("category") == "not_key_locked" else row["rank"]
        lines.append(
            "| {id} | {script_type} | {exposure_class} | {rank} | {value} | {rationale} |".format(
                id=_cell(row["id"]),
                script_type=_cell(row.get("script_type")),
                exposure_class=_cell(row["exposure_class"]),
                rank=rank,
                value=value,
                rationale=_cell(rationale),
            )
        )
    lines.extend(["", "## Ranking", "", "| rank | exposure_class | count | value_sat |", "| --- | --- | --- | --- |"])
    for item in document["ranking"]:
        value = "" if item.get("value_sat") is None else str(item["value_sat"])
        lines.append(
            f"| {item['rank']} | {_cell(item['exposure_class'])} | {item['count']} | {value} |"
        )
    extra = document.get("warnings") or []
    if extra:
        lines.extend(["", "## Input warnings", ""])
        for warning in extra:
            lines.append(f"- {warning}")
    lines.append("")
    return "\n".join(lines)


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")
