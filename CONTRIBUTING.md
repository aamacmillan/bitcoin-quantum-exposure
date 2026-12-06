# Contributing

Work on a branch. Open a pull request against `main`.

The scripts in `skills/bitcoin-quantum-exposure/scripts/` use the Python 3.10 standard library and do not open network connections. Tests live in `tests/` and use pytest. The coverage gate is 85 percent, set in `pyproject.toml`.

```text
python -m pip install -r requirements-dev.txt
python -m pytest
python skills/bitcoin-quantum-exposure/scripts/lint_skill.py
python skills/bitcoin-quantum-exposure/scripts/lint_style.py
```

Prose in this repository uses a hyphen when a compound needs one. It does not use an em dash or an en dash. Keep claims about Bitcoin script, BIPs, and quantum algorithms tied to a primary source, and record the commit or the document version you checked.

Do not add a private key, a seed phrase, or an extended private key to a fixture. BIP test vectors that are public keys or addresses are welcome when the test names the BIP. A test that needs a WIF or an `xprv` should build it at runtime.

New exposure classes need a fixture, a rank, a rationale, and a row in `references/output-classes.md`.
