---
name: bitcoin-quantum-exposure
description: "Inventory where a Bitcoin codebase or a user-supplied set of outputs already reveals public keys, rank that exposure, and write QUANTUM_EXPOSURE.md. Use when an engineer or wallet operator asks which outputs are exposed to a future cryptographically relevant quantum computer running Shor's algorithm, how to rank that exposure, or what can be done with today's Bitcoin script."
license: Apache-2.0
---

# Bitcoin quantum exposure

Read `docs/explainer.md` and `references/` before writing any recommendation. The explainer is the source for claims about Shor, Grover, output types, resource estimates, NIST FIPS 203/204/205, BIP 360, BIP 361, and hash-based signatures in current Script. Do not add a calendar prediction. Do not add a probability. Do not accept a private key, a seed phrase, or an extended private key. If the user pastes one, stop and ask them to remove it.

Scripts live in `scripts/` next to this file. If `CLAUDE_SKILL_DIR` is set, it is that directory. Otherwise use the directory that contains this `SKILL.md`.

```text
python "$CLAUDE_SKILL_DIR/scripts/scan_code.py" TARGET --json-out scan.json --md-out scan.md
python "$CLAUDE_SKILL_DIR/scripts/classify.py" INPUT --json-out classify.json --md-out classify.md
python "$CLAUDE_SKILL_DIR/scripts/render_report.py" --scan scan.json --classify classify.json --out TARGET/QUANTUM_EXPOSURE.md --target TARGET
```

The scripts use the Python standard library. They do not open network connections. Exit code 2 means the input looked like a WIF, an extended private key, or a seed phrase. The tools do not print the matched text.

## Workflow

### (a) Inventory the target repository

Run `scan_code.py` on the target. The patterns are:

- P2PK construction (`pk(`, `P2PK`, pay-to-pubkey helpers)
- address reuse (`RECEIVE_ADDRESS` and similar names)
- extended public keys or descriptors passed to a logger or an HTTP call
- Taproot descriptors of the form `tr(KEY)` with no script tree
- public keys passed to a third party (`publish_pubkey`, or an HTTP call on the same line as `pubkey`)

Read `in_comment`, `in_documentation`, and `false_positive_note` on every finding. A documentation mention is a candidate, and it is often a false positive. Record the findings in the report. Do not delete a finding to make the target look cleaner.

### (b) Classify user-supplied outputs

If the user supplies addresses, output descriptors, or a UTXO/spend-history JSON file, run `classify.py` on that file. The schema is `references/input-schema.md`. Classes are defined in `references/output-classes.md`.

If the user has no such file, say so in the report and skip this step. Do not invent chain data. Do not fetch chain data.

Address-only input uses class `hashed_spend_status_unknown` for hashed types, because the file does not say whether a spend has revealed the key. A 32-byte witness v1 address is class `p2tr_output_key_exposed_at_creation`, because the address encodes the output key (BIP 341).

### (c) Rank

Use the `rank` field the classifier emits. Rank 1 is the highest exposure in that ordering. Do not renumber it. Do not turn a rank into a probability. The ranking table in the JSON is the summary.

### (d) Recommend mitigations available today

Use `references/mitigations.md`. Those steps are the ones that use deployed consensus rules. BIP 360 and BIP 361 are draft proposals in bitcoin/bips. FIPS 203, FIPS 204, and FIPS 205 are not Bitcoin script opcodes. Say that when the user asks about post-quantum addresses.

### (e) Verify

Run the scripts a second time and confirm the JSON matches. When the target is this tool's own repository, run `pytest` and require the coverage gate in `pyproject.toml`. When the target is another repository, verification is the second run of the scripts plus reading the false-positive notes. Say which of those you ran.

### (f) Write the report

Run `render_report.py`. It writes `QUANTUM_EXPOSURE.md` in the target. The file already contains the method, the limits, the tables, and the mitigations. You may append a `## Notes` section only with claims that already appear in `docs/explainer.md`, each with the citation that document uses. Do not append a timeline.

## Install

Claude Code, one command, from a shell (Claude Code v2.1.292 or later):

```text
claude plugin install bitcoin-quantum-exposure --marketplace aamacmillan/bitcoin-quantum-exposure
```

The same install inside a session uses `/plugin install` and requires Claude Code v2.1.275 or later. The marketplace file is `.claude-plugin/marketplace.json`. Source: https://code.claude.com/docs/en/plugins/install

Two-step form:

```text
claude plugin marketplace add aamacmillan/bitcoin-quantum-exposure
claude plugin install bitcoin-quantum-exposure@aamacmillan-bitcoin-quantum-exposure
```

Cursor and other agents that read `SKILL.md`: copy `skills/bitcoin-quantum-exposure/` to `~/.cursor/skills/bitcoin-quantum-exposure/` or to `<project>/.cursor/skills/bitcoin-quantum-exposure/`. An agent that takes a file path can read `skills/bitcoin-quantum-exposure/SKILL.md` in a clone of this repository.
