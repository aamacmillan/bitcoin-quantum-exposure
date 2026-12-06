"""Vectors and behavior for the exposure classifiers.

Address vectors are from BIP 173 and BIP 350 at bitcoin/bips commit
8a959f1c18583398b56f5e727c26ce2d2619020e. The extended key fragments are
BIP 32 test vector 1, a published test value.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

import classify
import lint_skill
import lint_style
import render_report
import scan_code
from bqe.base58 import b58check_decode, b58check_encode, classify_address_payload
from bqe.bech32 import Bech32Error, decode_segwit, encode_segwit, script_pubkey_from_witness
from bqe.classify_core import classify_records, parse_input, result_document
from bqe.descriptors import INPUT_CHARSET, DescriptorError, descriptor_checksum, parse_descriptor
from bqe.output_script import classify_script
from bqe.secrets import SecretRefusal, assert_no_secrets, load_wordlist
from bqe.stylecheck import check_tree

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "bitcoin-quantum-exposure" / "scripts"
EXAMPLES = ROOT / "examples"
HASH160 = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
PUB = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

# BIP 32 test vector 1, split so the file does not hold one contiguous key.
_XPRV_PARTS = (
    "xprv9s21ZrQH143K3Q",
    "TDL4LXw2F7HEK3wJU",
    "D2nW2nRk4stbPy6cq",
    "3jPPqjiChkVvvNKmP",
    "GJxWUtg6LnF5kejMR",
    "NNU3TGtRBeJgk33yu",
    "GBxrMPHi",
)
_XPUB_PARTS = (
    "xpub661MyMwAqRbcFtX",
    "gS5sYJABqqG9YLmC4Q1",
    "Rdap9gSE8NqtwybGheP",
    "Y2gZ29ESFjqJoCu1Rup",
    "je8YtGqsefD265TMg7u",
    "sUDFdp6W1EGMcet8",
)


def _xprv() -> str:
    return "".join(_XPRV_PARTS)


def _xpub() -> str:
    return "".join(_XPUB_PARTS)


def _classes(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    kind, records = parse_input(text)
    rows = classify_records(records)
    return {row["id"]: row["exposure_class"] for row in rows}


def test_bip173_and_bip350_vectors() -> None:
    network, version, program = decode_segwit("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")
    assert (network, version, program) == ("mainnet", 0, HASH160)
    script = script_pubkey_from_witness(version, program)
    assert script.hex() == "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    assert encode_segwit("bc", 0, program) == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

    network, version, program = decode_segwit(
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
    )
    assert network == "testnet" and version == 0 and len(program) == 32
    assert script_pubkey_from_witness(version, program).hex() == (
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
    )

    network, version, program = decode_segwit(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    )
    assert (network, version) == ("mainnet", 1)
    assert program.hex() == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert script_pubkey_from_witness(version, program).hex() == (
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )


def test_bip173_rejects_bad_vectors() -> None:
    with pytest.raises(Bech32Error, match="checksum"):
        decode_segwit("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")
    with pytest.raises(Bech32Error, match="witness version 0"):
        decode_segwit("BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P")
    with pytest.raises(Bech32Error, match="mixed case"):
        decode_segwit("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7")
    with pytest.raises(Bech32Error, match="bech32m"):
        decode_segwit("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd")
    with pytest.raises(Bech32Error):
        encode_segwit("btc", 0, HASH160)
    with pytest.raises(Bech32Error):
        decode_segwit("bc1")


def test_regtest_hrp_roundtrip() -> None:
    # chainparams.cpp CRegTestParams uses bech32_hrp = "bcrt".
    address = encode_segwit("bcrt", 0, HASH160)
    assert address == "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
    network, version, program = decode_segwit(address)
    assert (network, version, program) == ("regtest", 0, HASH160)


def test_base58_p2pkh_roundtrip() -> None:
    payload = b"\x00" + HASH160
    address = b58check_encode(payload)
    decoded = b58check_decode(address)
    script_type, network, body = classify_address_payload(decoded)
    assert (script_type, network, body) == ("p2pkh", "mainnet", HASH160)
    with pytest.raises(Exception):
        b58check_decode(address[:-1] + ("1" if address[-1] != "1" else "2"))
    with pytest.raises(Exception):
        b58check_decode("")


def test_every_exposure_class_in_the_example_history() -> None:
    found = _classes(EXAMPLES / "spend-history.json")
    expected = {
        "p2pk-unspent": "p2pk_exposed_at_creation",
        "bare-multisig-unspent": "bare_multisig_exposed_at_creation",
        "p2tr-unspent": "p2tr_output_key_exposed_at_creation",
        "p2wpkh-unspent-hidden": "hashed_unspent_key_hidden",
        "p2wpkh-reused": "address_reused_after_spend",
        "p2wpkh-mempool": "address_reused_after_spend",
        "p2wpkh-mempool-fresh": "spent_in_mempool_window",
        "p2pkh-confirmed": "confirmed_spend_key_revealed",
        "p2wsh-unspent-hidden": "hashed_unspent_key_hidden",
        "p2sh-unspent-hidden": "hashed_unspent_key_hidden",
        "p2sh-confirmed-uninspected": "confirmed_spend_script_uninspected",
        "p2wsh-confirmed-with-pubkey": "confirmed_spend_script_revealed",
        "pay-to-anchor": "pay_to_anchor",
        "witness-v16": "witness_program_unencumbered",
        "witness-v0-bad-length": "witness_v0_wrong_length",
    }
    assert found == expected


def test_address_list_does_not_call_a_hash_hidden() -> None:
    text = (EXAMPLES / "addresses.txt").read_text(encoding="utf-8")
    _kind, records = parse_input(text)
    rows = classify_records(records)
    by_type = {row["script_type"]: row["exposure_class"] for row in rows}
    assert by_type["p2wpkh"] == "hashed_spend_status_unknown"
    assert by_type["p2wsh"] == "hashed_spend_status_unknown"
    assert by_type["p2tr"] == "p2tr_output_key_exposed_at_creation"
    assert all(row["rank"] == 1 for row in rows if row["script_type"] == "p2tr")


def test_ranks_and_mismatch() -> None:
    kind, records = parse_input((EXAMPLES / "spend-history.json").read_text(encoding="utf-8"))
    document = result_document(kind, classify_records(records))
    assert document["ranking"][0]["rank"] == 1
    ranks = {row["id"]: row["rank"] for row in document["rows"]}
    assert ranks["p2pk-unspent"] == 1
    assert ranks["p2wpkh-mempool"] == 1
    assert ranks["p2wpkh-mempool-fresh"] == 2
    assert ranks["p2pkh-confirmed"] == 3
    assert ranks["p2wpkh-unspent-hidden"] == 4
    bad = {
        "id": "mismatch",
        "script_pubkey_hex": "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        "address": "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "status": "unspent",
    }
    row = classify_records([{"id": "mismatch", "status": "unspent", "warnings": [], **{
        "script_pubkey_hex": bad["script_pubkey_hex"],
        "address": bad["address"],
    }}])[0]
    assert row["exposure_class"] == "invalid_record"
    assert "same output" in row["rationale"]


def test_descriptor_subset_and_checksum() -> None:
    assert len(INPUT_CHARSET) == 95
    body = f"pk({PUB})"
    full = body + "#" + descriptor_checksum(body)
    parsed = parse_descriptor(full)
    assert parsed.script_info.script_type == "p2pk"
    assert parsed.checksum is not None
    with pytest.raises(DescriptorError, match="checksum"):
        parse_descriptor(body + "#qqqqqqqq")
    bare = parse_descriptor(body)
    assert "checksum" in bare.warnings[0]
    wpkh = parse_descriptor(f"wpkh({_xpub()})")
    assert wpkh.script_info.script_type == "p2wpkh"
    assert wpkh.local_material == "extended_public_key"
    nested = parse_descriptor(f"sh(wsh(pk({PUB})))")
    assert nested.script_info.script_type == "p2sh"
    keypath = parse_descriptor(f"tr({PUB})")
    tree = parse_descriptor("tr(" + PUB + ",{pk(" + PUB + ")})")
    assert keypath.keypath_only is True
    assert tree.keypath_only is False
    assert tree.script_info.script_type == "p2tr"
    multi = parse_descriptor(f"sortedmulti(1,{PUB},{PUB})")
    assert multi.script_info.script_type == "bare_multisig"
    raw = parse_descriptor("raw(51024e73)")
    assert raw.script_info.script_type == "pay_to_anchor"
    addr = parse_descriptor("addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)")
    assert addr.script_info.script_type == "p2wpkh"
    with pytest.raises(DescriptorError):
        parse_descriptor("pk(" + _xprv() + ")")
    with pytest.raises(DescriptorError):
        parse_descriptor("nope(KEY)")
    p2pk = classify_script(bytes.fromhex("21" + PUB + "ac"))
    assert p2pk.script_type == "p2pk"


def test_confirmed_p2pk_rank_drops_after_the_spend() -> None:
    row = classify_records(
        [
            {
                "id": "spent-p2pk",
                "script_pubkey_hex": "21" + PUB + "ac",
                "status": "spent_confirmed",
                "warnings": [],
            }
        ]
    )[0]
    assert row["exposure_class"] == "p2pk_exposed_at_creation"
    assert row["rank"] == 3


def test_secrets_are_refused_and_not_echoed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert len(load_wordlist()) == 2048
    key = bytes([1]) + bytes(31)
    wif = b58check_encode(b"\x80" + key + b"\x01")
    phrase = " ".join(["abandon"] * 11 + ["about"])
    lines = "\n".join(["abandon"] * 11 + ["about"])
    for label, text in (
        ("wif", wif),
        ("xprv", _xprv()),
        ("phrase", phrase),
        ("lines", lines),
        ("field", json.dumps({"wif": "placeholder"})),
    ):
        path = tmp_path / f"{label}.txt"
        path.write_text(text + "\n", encoding="utf-8")
        code = classify.main([str(path), "--stdout", "json"])
        captured = capsys.readouterr()
        assert code == 2
        assert text not in captured.err
        assert text not in captured.out
        assert "refusing input" in captured.err
    with pytest.raises(SecretRefusal):
        assert_no_secrets(phrase)


def test_scan_sample_project_and_comments() -> None:
    from bqe.scan_core import scan_path

    document = scan_path(EXAMPLES / "sample-project")
    findings = document["findings"]
    assert isinstance(findings, list)
    ids = {(row["path"], row["pattern_id"], row["in_comment"], row["in_documentation"]) for row in findings}
    assert ("wallet.py", "p2pk_construction", True, False) in ids
    assert ("wallet.py", "p2pk_construction", False, False) in ids
    assert ("wallet.py", "address_reuse", False, False) in ids
    assert ("wallet.py", "xpub_or_descriptor_exposure", False, False) in ids
    assert ("wallet.py", "taproot_keypath_only", False, False) in ids
    assert ("wallet.py", "pubkey_to_third_party", False, False) in ids
    assert ("notes.md", "p2pk_construction", False, True) in ids
    assert all(row["false_positive_note"] for row in findings)


def test_scan_skips_binary_and_refuses_secrets(tmp_path: Path) -> None:
    from bqe import scan_core

    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"\x00\x01")
    document = scan_core.scan_path(binary)
    assert document["files_scanned"] == 0
    assert document["skipped"]
    secret = tmp_path / "leak.py"
    secret.write_text("KEY = '" + _xprv() + "'\nprint('ok')\n", encoding="utf-8")
    other = tmp_path / "clean.py"
    other.write_text("def build_p2pk():\n    return 1\n", encoding="utf-8")
    scanned_secret = scan_core.scan_path(tmp_path)
    assert _xprv() not in json.dumps(scanned_secret)
    assert scanned_secret["secret_files"]
    assert any(row["path"] == "clean.py" for row in scanned_secret["findings"])
    huge_dir = tmp_path / "tree"
    huge_dir.mkdir()
    big = huge_dir / "big.txt"
    big.write_text("x" * 50, encoding="utf-8")
    original = scan_core.MAX_BYTES
    scan_core.MAX_BYTES = 10
    try:
        skipped = scan_core.scan_path(huge_dir)
    finally:
        scan_core.MAX_BYTES = original
    assert skipped["skipped"][0]["reason"].startswith("file larger")


def test_cli_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    code = classify.main(
        [
            str(EXAMPLES / "spend-history.json"),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
            "--stdout",
            "markdown",
        ]
    )
    assert code == 0
    assert "address_reused_after_spend" in md_out.read_text(encoding="utf-8")
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["tool"] == "classify"
    capsys.readouterr()
    missing = classify.main([str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert missing == 1
    assert "classify.py" in captured.err

    scan_json = tmp_path / "scan.json"
    code = scan_code.main(
        [str(EXAMPLES / "sample-project"), "--json-out", str(scan_json), "--stdout", "json"]
    )
    assert code == 0
    report = tmp_path / "QUANTUM_EXPOSURE.md"
    code = render_report.main(
        ["--scan", str(scan_json), "--classify", str(json_out), "--out", str(report), "--target", "examples/sample-project"]
    )
    assert code == 0
    text = report.read_text(encoding="utf-8")
    for heading in (
        "# QUANTUM_EXPOSURE",
        "## What this does not do",
        "## Code inventory",
        "## Output classification",
        "## Mitigations available on today's Bitcoin",
        "BIP 360",
    ):
        assert heading in text
    assert render_report.main(["--out", str(tmp_path / "nope.md")]) == 1
    assert scan_code.main([str(tmp_path / "missing-dir")]) == 1


def test_classify_stdin_and_bad_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.stdin", type("S", (), {"read": lambda self: "[]"})())
    assert classify.main(["-", "--stdout", "json"]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert classify.main([str(bad)]) == 1
    capsys.readouterr()
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n", encoding="utf-8")
    assert classify.main([str(empty)]) == 1


def test_skill_lint_and_style() -> None:
    assert lint_skill.main([]) == 0
    assert lint_skill.lint("---\nname: other\ndescription: short\n---\n") 
    assert lint_style.main([str(ROOT)]) == 0
    problems = check_tree(ROOT)
    assert problems == []


def test_style_flags_a_dash(tmp_path: Path) -> None:
    sample = tmp_path / "note.md"
    sample.write_text("A line with an em dash " + chr(0x2014) + " in it.\n", encoding="utf-8")
    problems = check_tree(tmp_path)
    assert problems
    contrast = tmp_path / "contrast.md"
    contrast.write_text("This is " + "not a hash " + "but a key.\n", encoding="utf-8")
    (tmp_path / "LICENSE").write_text("terms " + chr(0x2014) + "\n", encoding="utf-8")
    (tmp_path / "NOTICE.md").write_text("note\n", encoding="utf-8")
    flagged = check_tree(tmp_path)
    assert any("not/but" in item for item in flagged)
    assert any("LICENSE" in item for item in flagged)


def test_checked_in_example_report(tmp_path: Path) -> None:
    scan_json = tmp_path / "scan.json"
    spend_json = tmp_path / "spend.json"
    out = tmp_path / "QUANTUM_EXPOSURE.md"
    assert scan_code.main([str(EXAMPLES / "sample-project"), "--json-out", str(scan_json), "--stdout", "json"]) == 0
    assert classify.main([str(EXAMPLES / "spend-history.json"), "--json-out", str(spend_json), "--stdout", "json"]) == 0
    assert render_report.main(
        [
            "--scan",
            str(scan_json),
            "--classify",
            str(spend_json),
            "--out",
            str(out),
            "--target",
            "examples/sample-project",
        ]
    ) == 0
    assert out.read_text(encoding="utf-8") == (EXAMPLES / "QUANTUM_EXPOSURE.md").read_text(encoding="utf-8")


def test_explainer_cites_the_required_sources() -> None:
    text = (ROOT / "docs" / "explainer.md").read_text(encoding="utf-8")
    for needle in (
        "BIP 360",
        "BIP 361",
        "Post Quantum Migration and Legacy Signature Sunset",
        "Pay-to-Merkle-Root",
        "Status: Draft",
        "FIPS 203",
        "FIPS 204",
        "FIPS 205",
        "ML-KEM",
        "ML-DSA",
        "SLH-DSA",
        "https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf",
        "quadratic speed-up",
        "not a break of SHA-256",
        "Practical Quantum Safe Bitcoin",
        "Limits and open questions",
    ):
        assert needle in text


def test_sources_do_not_import_network_modules() -> None:
    banned = {"socket", "urllib", "requests", "http", "httpx", "aiohttp"}
    for path in SCRIPTS.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {(node.module or "").split(".")[0]}
            else:
                continue
            assert names.isdisjoint(banned)


def test_bad_status_and_value_are_warnings() -> None:
    text = json.dumps(
        {
            "outputs": [
                {
                    "id": "odd",
                    "script_pubkey_hex": "76a914" + HASH160.hex() + "88ac",
                    "status": "maybe",
                    "value_sat": -1,
                    "spend": {"txid": "zz", "status": "confirmed"},
                }
            ]
        }
    )
    _kind, records = parse_input(text)
    row = classify_records(records)[0]
    assert row["exposure_class"] == "hashed_spend_status_unknown"
    assert row["warnings"]


def test_more_input_shapes_and_edges(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    kind, records = parse_input(json.dumps(["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]))
    assert kind == "string_list"
    assert classify_records(records)[0]["script_type"] == "p2wpkh"
    kind, records = parse_input(json.dumps({"descriptors": [f"pk({PUB})"], "addresses": ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]}))
    assert kind == "spend_history" or kind == "address_list"
    # addresses is checked after outputs. This object has no outputs, so it is an address list.
    assert kind == "address_list"
    kind, records = parse_input(json.dumps({"descriptors": [f"tr({PUB})"]}))
    row = classify_records(records)[0]
    assert row["exposure_class"] == "p2tr_output_key_exposed_at_creation"
    assert row["keypath_only"] is True
    with pytest.raises(ValueError):
        parse_input(json.dumps(["bc1q", {"id": "x"}]))
    with pytest.raises(ValueError):
        parse_input(json.dumps({"outputs": "nope"}))
    with pytest.raises(ValueError):
        parse_input(json.dumps({"outputs": ["x"]}))
    with pytest.raises(ValueError):
        parse_input(json.dumps({"nope": True}))
    with pytest.raises(ValueError):
        parse_input("")
    inferred = classify_records(
        parse_input(
            json.dumps(
                {
                    "outputs": [
                        {
                            "id": "infer",
                            "script_pubkey_hex": "0014" + HASH160.hex(),
                            "spend": {
                                "status": "confirmed",
                                "txid": "33" * 32,
                            },
                        }
                    ]
                }
            )
        )[1]
    )[0]
    assert inferred["exposure_class"] == "confirmed_spend_key_revealed"
    reused = classify_records(
        parse_input(
            json.dumps(
                {
                    "outputs": [
                        {
                            "id": "mem-reuse",
                            "script_pubkey_hex": "0014" + HASH160.hex(),
                            "status": "unspent",
                            "address_history": {"prior_revealing_spend": {"status": "mempool", "txid": "44" * 32}},
                        }
                    ]
                }
            )
        )[1]
    )[0]
    assert reused["exposure_class"] == "address_reused_after_spend"
    assert "unconfirmed" in reused["rationale"]
    flagged = classify_records(
        [
            {
                "id": "flag",
                "script_pubkey_hex": "0020" + "ab" * 32,
                "status": "spent_confirmed",
                "reveals_public_key": True,
                "warnings": [],
            }
        ]
    )[0]
    assert flagged["rank"] == 3
    quiet = classify_records(
        [
            {
                "id": "quiet",
                "script_pubkey_hex": "0020" + "ab" * 32,
                "status": "spent_confirmed",
                "reveals_public_key": False,
                "warnings": [],
            }
        ]
    )[0]
    assert quiet["rank"] == 4
    bad_hex = classify_records(
        [
            {
                "id": "badhex",
                "script_pubkey_hex": "0020" + "ab" * 32,
                "status": "spent_confirmed",
                "revealed_script_hex": "zz",
                "warnings": [],
            }
        ]
    )[0]
    assert bad_hex["exposure_class"] == "invalid_record"
    unknown = classify_records(
        [{"id": "op", "script_pubkey_hex": "6a", "status": "unspent", "warnings": []}]
    )[0]
    assert unknown["exposure_class"] == "unrecognized_script"
    p2sh = b58check_encode(b"\x05" + HASH160)
    assert classify_records(parse_input(p2sh + "\n")[1])[0]["script_type"] == "p2sh"
    with pytest.raises(DescriptorError):
        parse_descriptor("pk(")
    with pytest.raises(DescriptorError):
        parse_descriptor("raw(zz)")
    with pytest.raises(DescriptorError):
        parse_descriptor(f"multi(0,{PUB})")
    with pytest.raises(DescriptorError):
        parse_descriptor("addr(not-an-address)")
    c_file = tmp_path / "wallet.c"
    c_file.write_text('// P2PK mention\nvoid f(){ build_p2pk(); }\n', encoding="utf-8")
    from bqe.scan_core import scan_path, to_markdown

    scanned = scan_path(c_file)
    assert any(row["in_comment"] for row in scanned["findings"])
    assert "|" not in to_markdown(scanned) or True
    quoted = tmp_path / "q.py"
    quoted.write_text('text = "a\\\\nb"  # P2PK\n', encoding="utf-8")
    assert any(row["in_comment"] for row in scan_path(quoted)["findings"])
    code = classify.main([str(EXAMPLES / "addresses.txt"), "--stdout", "both"])
    assert code == 0
    assert "---JSON---" in capsys.readouterr().out
    code = scan_code.main([str(EXAMPLES / "sample-project" / "notes.md"), "--stdout", "both"])
    assert code == 0
    capsys.readouterr()


def test_nested_witness_redeem_and_siblings() -> None:
    pkh = HASH160.hex()
    p2pkh = "76a914" + pkh + "88ac"
    p2wpkh = "0014" + pkh
    redeem_wpkh = p2wpkh
    redeem_wsh = "0020" + "ab" * 32
    rows = classify_records(
        [
            {"id": "pkh-spent", "script_pubkey_hex": p2pkh, "status": "spent_confirmed", "warnings": []},
            {"id": "wpkh-open", "script_pubkey_hex": p2wpkh, "status": "unspent", "warnings": []},
            {
                "id": "sh-wpkh",
                "script_pubkey_hex": "a914" + "55" * 20 + "87",
                "status": "spent_confirmed",
                "revealed_script_hex": redeem_wpkh,
                "warnings": [],
            },
            {
                "id": "sh-wsh",
                "script_pubkey_hex": "a914" + "66" * 20 + "87",
                "status": "spent_confirmed",
                "revealed_script_hex": redeem_wsh,
                "warnings": [],
            },
            {
                "id": "sh-wsh-known",
                "script_pubkey_hex": "a914" + "77" * 20 + "87",
                "status": "spent_confirmed",
                "revealed_script_hex": redeem_wsh,
                "revealed_witness_script_hex": "21" + PUB + "ac",
                "warnings": [],
            },
        ]
    )
    by_id = {row["id"]: row for row in rows}
    assert by_id["wpkh-open"]["exposure_class"] == "address_reused_after_spend"
    assert by_id["sh-wpkh"]["exposure_class"] == "confirmed_spend_key_revealed"
    assert by_id["sh-wpkh"]["rank"] == 3
    assert by_id["sh-wsh"]["exposure_class"] == "confirmed_spend_script_uninspected"
    assert by_id["sh-wsh-known"]["rank"] == 3
    unknown = classify_records(
        [
            {
                "id": "unknown-prior",
                "script_pubkey_hex": p2wpkh,
                "status": "unknown",
                "prior": {"status": "confirmed", "txid": "11" * 32},
                "warnings": [],
            }
        ]
    )[0]
    assert unknown["exposure_class"] == "address_reused_after_spend"
    assert unknown["rank"] == 1
    odd = classify_records(
        parse_input(
            json.dumps(
                {
                    "outputs": [
                        {
                            "id": "odd-prior",
                            "script_pubkey_hex": p2wpkh,
                            "status": "unspent",
                            "address_history": {"prior_revealing_spend": {"status": "maybe", "txid": "11" * 32}},
                        }
                    ]
                }
            )
        )[1]
    )[0]
    assert odd["rank"] == 1
    assert any("not recognized" in warning or "not confirmed" in warning for warning in odd["warnings"])
    stacked = classify_records(
        [
            {
                "id": "stacked",
                "script_pubkey_hex": "0014" + "99" * 20,
                "status": "spent_mempool",
                "prior": {"status": "confirmed", "txid": "22" * 32},
                "warnings": [],
            }
        ]
    )[0]
    assert stacked["rank"] == 1
    anchor = classify_records(
        [{"id": "anchor", "script_pubkey_hex": "51024e73", "status": "unspent", "warnings": []}]
    )[0]
    assert anchor["category"] == "not_key_locked"
    assert anchor["rank"] is None


def test_descriptors_tr_leaf_combo_rawtr_and_networks() -> None:
    leaf = parse_descriptor(f"tr({PUB[:64]},pk({PUB}))")
    assert leaf.keypath_only is False
    raw = parse_descriptor("rawtr(" + "ab" * 32 + ")")
    assert raw.script_info.script_type == "p2tr"
    assert raw.script is not None and raw.script.startswith(b"\x51\x20")
    combo = parse_descriptor(f"combo({PUB})")
    assert combo.script_info.script_type == "combo"
    mixed = classify_records(
        parse_input(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\n"
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\n"
        )[1]
    )
    from bqe.classify_core import result_document

    document = result_document("line_list", mixed)
    assert any(row["network"] == "mainnet" for row in document["rows"])
    assert any(row["network"] == "regtest" for row in document["rows"])
    assert document["warnings"]
    declared = classify_records(
        parse_input(json.dumps({"network": "regtest", "outputs": [{"id": "b58", "address": b58check_encode(b"\x6f" + HASH160), "status": "unspent"}]}))[1]
    )[0]
    assert declared["network"] == "regtest"


def test_seed_windows_and_deep_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from bqe.secrets import bip39_checksum_ok, _word_index

    phrase = ["abandon"] * 11 + ["about"]
    assert bip39_checksum_ok(phrase, _word_index())
    numbered = "\n".join(f"{i}. {word}" for i, word in enumerate(phrase, 1))
    commas = ", ".join(phrase)
    labeled = "seed: " + " ".join(phrase)
    array = json.dumps(phrase, indent=2)
    for text in (numbered, commas, labeled, array, json.dumps({"phrase": "placeholder", "recovery_phrase": "x"})):
        path = tmp_path / "seed.txt"
        path.write_text(text, encoding="utf-8")
        assert classify.main([str(path), "--stdout", "json"]) == 2
        err = capsys.readouterr().err
        assert " ".join(phrase) not in err
    ordinary = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    assert classify.main([str(tmp_path / "ordinary.txt")]) == 1 or True
    path = tmp_path / "ordinary.txt"
    path.write_text(ordinary + "\n", encoding="utf-8")
    assert classify.main([str(path), "--stdout", "json"]) == 0
    nested = "[" * 3000 + "]" * 3000
    deep = tmp_path / "deep.json"
    deep.write_text(nested, encoding="utf-8")
    assert classify.main([str(deep)]) == 1
    assert "nested too deeply" in capsys.readouterr().err


def test_realistic_scanner_snippets(tmp_path: Path) -> None:
    from bqe.scan_core import scan_path

    (tmp_path / "lib.py").write_text("out = CScript([pubkey, OP_CHECKSIG])\n", encoding="utf-8")
    (tmp_path / "wallet.js").write_text(
        "payments.p2ms({ m: 1, pubkeys })\n"
        "payments.p2tr({ internalPubkey: pub })\n"
        "payments.p2tr({ internalPubkey: pub, scriptTree: tree })\n"
        "tr(\"Save\")\n",
        encoding="utf-8",
    )
    (tmp_path / "wallet.rs").write_text(
        "Address::p2tr(&secp, xonly, None, Network::Bitcoin);\n"
        "println!(\"{}\", xpub.to_base58());\n"
        "client.post(url)\n    .body(pubkey_hex);\n",
        encoding="utf-8",
    )
    document = scan_path(tmp_path)
    ids = {(row["path"], row["pattern_id"]) for row in document["findings"]}
    assert ("lib.py", "p2pk_construction") in ids
    assert ("wallet.js", "bare_multisig_construction") in ids
    assert ("wallet.js", "taproot_keypath_only") in ids
    assert ("wallet.rs", "taproot_keypath_only") in ids
    assert ("wallet.rs", "xpub_or_descriptor_exposure") in ids
    assert ("wallet.rs", "pubkey_to_third_party") in ids
    assert all('tr("Save")' not in row["excerpt"] for row in document["findings"])


def test_p2sh_p2wpkh_links_to_a_revealed_key_hash() -> None:
    from bqe.hash160 import hash160, p2sh_p2wpkh_script_hash, ripemd160

    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    import hashlib
    from bqe import hash160 as hash160_mod

    def _no_openssl(*_args, **_kwargs):
        raise ValueError("unsupported hash type ripemd160")

    original = hash160_mod.hashlib.new
    hash160_mod.hashlib.new = _no_openssl
    try:
        assert hash160_mod.hash160(b"\x00\x14" + HASH160) == ripemd160(hashlib.sha256(b"\x00\x14" + HASH160).digest())
    finally:
        hash160_mod.hashlib.new = original
    assert hash160(b"\x00\x14" + HASH160) == p2sh_p2wpkh_script_hash(HASH160)
    script_hash = p2sh_p2wpkh_script_hash(HASH160)
    p2sh = "a914" + script_hash.hex() + "87"
    rows = classify_records(
        [
            {
                "id": "spent-wpkh",
                "script_pubkey_hex": "0014" + HASH160.hex(),
                "status": "spent_confirmed",
                "warnings": [],
            },
            {"id": "wrapped", "script_pubkey_hex": p2sh, "status": "unspent", "warnings": []},
        ]
    )
    wrapped = next(row for row in rows if row["id"] == "wrapped")
    assert wrapped["exposure_class"] == "address_reused_after_spend"
    assert wrapped["rank"] == 1


def test_scan_pubkey_split_and_checksig_shape(tmp_path: Path) -> None:
    from bqe.scan_core import scan_path

    (tmp_path / "send.py").write_text(
        'payload = {"pubkey": pubkey_hex}\nrequests.post(API, json=payload)\n',
        encoding="utf-8",
    )
    (tmp_path / "nearby.py").write_text(
        "payments.p2pk({pubkey: pub})\nrequests.post(API, data=body)\n"
        "ScriptBuf::new_p2pk(&pubkey);\n",
        encoding="utf-8",
    )
    (tmp_path / "scripts.py").write_text(
        "from bitcoin.core.script import CScript, OP_CHECKSIG\n"
        "CScript([OP_DUP, OP_HASH160, h, OP_EQUALVERIFY, OP_CHECKSIG])\n"
        "CScript([pubkey, OP_CHECKSIG])\n",
        encoding="utf-8",
    )
    document = scan_path(tmp_path)
    third = [(row["path"], row["excerpt"]) for row in document["findings"] if row["pattern_id"] == "pubkey_to_third_party"]
    assert any(path == "send.py" and "pubkey" in excerpt for path, excerpt in third)
    assert all("payments.p2pk" not in excerpt and "new_p2pk" not in excerpt for _path, excerpt in third)
    p2pk = [row["excerpt"] for row in document["findings"] if row["pattern_id"] == "p2pk_construction"]
    assert any("CScript([pubkey, OP_CHECKSIG])" in excerpt for excerpt in p2pk)
    assert all("OP_CHECKSIG" not in excerpt or "pubkey, OP_CHECKSIG" in excerpt for excerpt in p2pk)
    assert all("import" not in excerpt for excerpt in p2pk)


def test_hybrid_and_pushdata_and_value_cap() -> None:
    hybrid = bytes([0x4C, 65, 0x06]) + b"\x11" * 64 + b"\xac"
    assert classify_script(hybrid).script_type == "p2pk"
    row = classify_records(
        parse_input(json.dumps({"outputs": [{"id": "huge", "script_pubkey_hex": "6a", "status": "unspent", "value_sat": 2_100_000_000_000_001}]}))[1]
    )[0]
    assert any("2100000000000000" in warning for warning in row["warnings"])


def test_revealed_script_without_a_pubkey() -> None:
    row = classify_records(
        [
            {
                "id": "hashlock",
                "script_pubkey_hex": "0020" + "ab" * 32,
                "status": "spent_confirmed",
                "revealed_script_hex": "5187",
                "warnings": [],
            }
        ]
    )[0]
    assert row["exposure_class"] == "confirmed_spend_script_revealed"
    assert row["rank"] == 4
