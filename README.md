# bitcoin-quantum-exposure

bitcoin-quantum-exposure is an installable agent skill and a set of offline Python tools. It helps an engineer or a wallet operator find where Bitcoin public keys are already revealed, rank that exposure, and record the steps that today's Bitcoin script already allows. The sourced explanation is [docs/explainer.md](docs/explainer.md).

## What this does not do

This tool does not predict when quantum attacks become practical.

It does not move funds, handle keys, or sign.

It does not make any funds safe.

The heuristics have false positives and false negatives.

It is a migration and exposure assistant. It is not an audit or a certification.

## Install

This repository is private. Installing it needs GitHub credentials that can read `aamacmillan/bitcoin-quantum-exposure`, for example `gh auth login` or an SSH key that GitHub accepts for that account.

Claude Code, one command from a shell (Claude Code v2.1.292 or later). Inside a session the same flags work with `/plugin install` on Claude Code v2.1.275 or later. The marketplace file is `.claude-plugin/marketplace.json`. See the [install guide](https://code.claude.com/docs/en/plugins/install).

```text
claude plugin install bitcoin-quantum-exposure --marketplace aamacmillan/bitcoin-quantum-exposure
```

Two-step form:

```text
claude plugin marketplace add aamacmillan/bitcoin-quantum-exposure
claude plugin install bitcoin-quantum-exposure@aamacmillan-bitcoin-quantum-exposure
```

Cursor, and any other agent that reads `SKILL.md`: copy `skills/bitcoin-quantum-exposure/` to `~/.cursor/skills/bitcoin-quantum-exposure/` or to `<project>/.cursor/skills/bitcoin-quantum-exposure/`. An agent that takes a path can read `skills/bitcoin-quantum-exposure/SKILL.md` in a clone of this repository.

The skill's workflow is inventory, optional offline classification, rank, mitigations that exist on today's Bitcoin, verify, and write `QUANTUM_EXPOSURE.md`.

## Quickstart

The tools use Python 3.10 or newer and the standard library. They do not open network connections. From the repository root:

```text
python3 skills/bitcoin-quantum-exposure/scripts/classify.py examples/addresses.txt --stdout markdown
python3 skills/bitcoin-quantum-exposure/scripts/classify.py examples/spend-history.json --json-out /tmp/spend.json --stdout markdown
python3 skills/bitcoin-quantum-exposure/scripts/scan_code.py examples/sample-project --json-out /tmp/scan.json --stdout markdown
python3 skills/bitcoin-quantum-exposure/scripts/render_report.py \
  --scan /tmp/scan.json --classify /tmp/spend.json \
  --out examples/QUANTUM_EXPOSURE.md --target examples/sample-project
```

`examples/addresses.txt` holds BIP 173 and BIP 350 vectors plus one regtest P2WPKH address (`bcrt` is the regtest human-readable part in Bitcoin's chain parameters). The id on each address row is the line number in that file. Comment lines are skipped and still occupy a line number, so the first address is `item-2`. An address list has no spend history, so hashed types stay in `hashed_spend_status_unknown`. The Taproot address encodes the output key, so its class is `p2tr_output_key_exposed_at_creation`. Base58 version bytes `0x6f` and `0xc4` are labeled `testnet_or_regtest` unless the JSON file declares `testnet` or `regtest`. A file that mixes networks gets an input warning.

```text
# Output classification

Input kind: line_list.

Rank 1 is the highest exposure in this ordering. Rank 4 is a hashed output with no reveal in the record. Rank 5 means the record is incomplete or the script matched no template. Rows marked not_key_locked are omitted from the ranking table.

| id | script_type | exposure_class | rank | value_sat | rationale |
| --- | --- | --- | --- | --- | --- |
| item-2 | p2wpkh | hashed_spend_status_unknown | 5 |  | This output commits to HASH160, which is SHA-256 followed by RIPEMD-160. This input does not say whether a spend has revealed the preimage. |
| item-4 | p2wsh | hashed_spend_status_unknown | 5 |  | This output commits to SHA-256 of a witness script. This input does not say whether a spend has revealed the preimage. |
| item-6 | p2tr | p2tr_output_key_exposed_at_creation | 1 |  | This output is a 32-byte witness version 1 program. BIP 341 calls that program the taproot output key and checks a key-path Schnorr signature against it. Script-path leaves are committed by the taproot tweak and are published when a script-path spend reveals them. The output key is in the scriptPubKey. |
| item-8 | p2wpkh | hashed_spend_status_unknown | 5 |  | This output commits to HASH160, which is SHA-256 followed by RIPEMD-160. This input does not say whether a spend has revealed the preimage. |

## Ranking

| rank | exposure_class | count | value_sat |
| --- | --- | --- | --- |
| 1 | p2tr_output_key_exposed_at_creation | 1 |  |
| 5 | hashed_spend_status_unknown | 3 |  |

## Input warnings

- mixed networks in one input: mainnet, regtest
```

`examples/spend-history.json` is a local fixture with one row for each exposure class. Values are satoshis in the fixture, not a balance from the network.

```text
# Output classification

Input kind: spend_history.

Rank 1 is the highest exposure in this ordering. Rank 4 is a hashed output with no reveal in the record. Rank 5 means the record is incomplete or the script matched no template. Rows marked not_key_locked are omitted from the ranking table.

| id | script_type | exposure_class | rank | value_sat | rationale |
| --- | --- | --- | --- | --- | --- |
| p2pk-unspent | p2pk | p2pk_exposed_at_creation | 1 | 5000000000 | This output script is a public key followed by OP_CHECKSIG. The public key is in the scriptPubKey. |
| bare-multisig-unspent | bare_multisig | bare_multisig_exposed_at_creation | 1 | 100000000 | 1-of-1 bare multisig. The public keys are in the scriptPubKey. |
| p2tr-unspent | p2tr | p2tr_output_key_exposed_at_creation | 1 | 25000000 | This output is a 32-byte witness version 1 program. BIP 341 calls that program the taproot output key and checks a key-path Schnorr signature against it. Script-path leaves are committed by the taproot tweak and are published when a script-path spend reveals them. The output key is in the scriptPubKey. |
| p2wpkh-unspent-hidden | p2wpkh | hashed_unspent_key_hidden | 4 | 1500000 | This output commits to HASH160, which is SHA-256 followed by RIPEMD-160. The record has no revealing spend for this output or this address. |
| p2wpkh-reused | p2wpkh | address_reused_after_spend | 1 | 1500000 | This output commits to a hash. The record includes an earlier revealing spend for the same address, and that spend is confirmed. The revealed key or script can authorize this output. |
| p2wpkh-mempool-fresh | p2wpkh | spent_in_mempool_window | 2 | 2100000 | The record marks this output's spend as unconfirmed. A spend of this template publishes the public key or the redeeming script while the transaction is unconfirmed. The record has no fee or replacement fields. |
| p2wpkh-mempool | p2wpkh | address_reused_after_spend | 1 | 2000000 | This output's spend is unconfirmed. Another row in this file has already published the same key in a confirmed spend, or in an earlier spend of the same script. The key was public before this broadcast. |
| p2pkh-confirmed | p2pkh | confirmed_spend_key_revealed | 3 | 3000000 | The record marks this spend confirmed. The coins at this outpoint have moved. A P2PKH or P2WPKH spend publishes the public key in the scriptSig or witness. |
| p2wsh-unspent-hidden | p2wsh | hashed_unspent_key_hidden | 4 | 4000000 | This output commits to SHA-256 of a witness script. The record has no revealing spend for this output or this address. |
| p2sh-unspent-hidden | p2sh | hashed_unspent_key_hidden | 4 | 5000000 | This output commits to HASH160 of a redeem script. The record has no revealing spend for this output or this address. |
| p2sh-confirmed-uninspected | p2sh | confirmed_spend_script_uninspected | 5 | 6000000 | The record marks a P2SH or P2WSH spend confirmed, so the redeeming script was published. The script bytes were not included, so this tool does not say whether a public key was inside them. |
| p2wsh-confirmed-with-pubkey | p2wsh | confirmed_spend_script_revealed | 3 | 7000000 | The confirmed spend supplied a script that contains a public key. That public key is now public, and the coins at this outpoint have moved. |
| pay-to-anchor | pay_to_anchor | pay_to_anchor | not_key_locked | 240 | This is the 2-byte witness version 1 program 4e73. Bitcoin's script code recognizes it as pay-to-anchor and spends it without a signature check. It is outside the quantum ranking. |
| witness-v16 | witness_program_unencumbered | witness_program_unencumbered | not_key_locked | 1000 | This witness program is outside the v0 programs of 20 or 32 bytes and outside 32-byte v1. VerifyWitnessProgram returns success for that combination when the discourage-upgradable-witness policy flag is off. Current consensus does not require a signature. It is outside the quantum ranking. |
| witness-v0-bad-length | witness_v0_wrong_length | witness_v0_wrong_length | 4 | 1000 | A witness version 0 program must be 20 or 32 bytes. Other lengths fail validation in VerifyWitnessProgram. |

## Ranking

| rank | exposure_class | count | value_sat |
| --- | --- | --- | --- |
| 1 | address_reused_after_spend | 2 | 3500000 |
| 1 | bare_multisig_exposed_at_creation | 1 | 100000000 |
| 1 | p2pk_exposed_at_creation | 1 | 5000000000 |
| 1 | p2tr_output_key_exposed_at_creation | 1 | 25000000 |
| 2 | spent_in_mempool_window | 1 | 2100000 |
| 3 | confirmed_spend_key_revealed | 1 | 3000000 |
| 3 | confirmed_spend_script_revealed | 1 | 7000000 |
| 4 | hashed_unspent_key_hidden | 3 | 10500000 |
| 4 | witness_v0_wrong_length | 1 | 1000 |
| 5 | confirmed_spend_script_uninspected | 1 | 6000000 |
```

`examples/sample-project` is a small tree with deliberate text patterns. Comment and documentation hits are marked. Read `false_positive_note` before treating a line as exposure.

```text
# Code scan

Files scanned: 2.

These are heuristic matches. Read `false_positive_note` on each row before treating a line as exposure.

| path | line | pattern_id | in_comment | in_documentation | excerpt |
| --- | --- | --- | --- | --- | --- |
| notes.md | 3 | p2pk_construction | false | true | This document mentions P2PK so a documentation match is visible in the scan. |
| wallet.py | 6 | p2pk_construction | true | false | # The word P2PK in this comment is a mention, and the scanner marks the line as a comment. |
| wallet.py | 7 | address_reuse | false | false | RECEIVE_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" |
| wallet.py | 10 | p2pk_construction | false | false | def build_p2pk(pubkey: bytes) -> bytes: |
| wallet.py | 14 | xpub_or_descriptor_exposure | false | false | def log_wallet_material(descriptor: str, xpub: str) -> None: |
| wallet.py | 15 | xpub_or_descriptor_exposure | false | false | print("descriptor", descriptor, "xpub", xpub) |
| wallet.py | 18 | taproot_keypath_only | false | false | def keypath_only() -> str: |
| wallet.py | 19 | taproot_keypath_only | false | false | return "tr(KEY)" |
| wallet.py | 22 | pubkey_to_third_party | false | false | def publish_pubkey(pubkey_hex: str) -> None: |
| wallet.py | 23 | pubkey_to_third_party | false | false | requests.post("https://example.invalid/v1/keys", data={"pubkey": pubkey_hex}) |

## False-positive notes

- `address_reuse`: A constant name that contains RECEIVE_ADDRESS can be a one-time example. Check whether new outputs are created to that same address after a spend.
- `bare_multisig_construction`: payments.p2ms, OP_CHECKMULTISIG, and a multisig Builder are candidates. A comment that names the opcode is not by itself a script.
- `p2pk_construction`: A hit in a comment, a document, or a test name can be a mention of P2PK with no script being built. Read the line.
- `pubkey_to_third_party`: A function name such as publish_pubkey is only a name until you see the call. An HTTP call on the same line as pubkey is a stronger candidate, and it can still be a mock.
- `taproot_keypath_only`: tr(KEY) matches a key-like argument. tr("...") is left alone, so a Qt translation call is not a Taproot descriptor. payments.p2tr({internalPubkey}) without scriptTree, and Address::p2tr(..., None, ...), are key-path candidates. A string in a test can still be an example.
- `xpub_or_descriptor_exposure`: Logging or sending the word descriptor, or an extended public key, is a candidate. A comment that names those words is a weaker signal than a call that prints a variable.
```

`examples/QUANTUM_EXPOSURE.md` is the report those commands write for the sample project and the spend-history fixture.

## Tests

```text
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

CI runs pytest on Python 3.10 and 3.12 with a coverage gate of 85 percent, checks `SKILL.md` frontmatter, checks prose, and runs gitleaks 8.30.1 after verifying the published SHA-256 of the Linux binary.

## Layout

- `skills/bitcoin-quantum-exposure/SKILL.md` is the agent skill.
- `skills/bitcoin-quantum-exposure/scripts/classify.py` classifies addresses, descriptors, and spend history.
- `skills/bitcoin-quantum-exposure/scripts/scan_code.py` is the heuristic code scan.
- `skills/bitcoin-quantum-exposure/scripts/render_report.py` writes `QUANTUM_EXPOSURE.md`.
- `docs/explainer.md` is the sourced note.
- `references/` holds the class list, the input schema, the limits, and the mitigations the report copies.

License: Apache-2.0. Copyright 2026 Anna A. MacMillan.
