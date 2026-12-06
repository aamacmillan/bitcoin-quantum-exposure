# Security

This repository classifies public Bitcoin data and source text. It does not move funds and it does not sign.

Do not send private keys, seed phrases, or extended private keys to the tools, to an issue, or to a pull request. `classify.py` exits with code 2 when input looks like a WIF, an extended private key, or a BIP 39 English seed phrase whose checksum matches, and it does not print the matched text. Stop there and remove the material before running the tool again. `scan_code.py` skips a file that contains such material, records the path, line, and kind, and continues with the other files. A 64-character hex string is not refused: the same shape is a transaction id, a witness program, and a raw private key, and this tool cannot tell those apart.

The code scanner is a heuristic. A finding is a line to read. It is not proof of an on-chain exposure, and a clean scan is not proof of the absence of one.

Report a defect in the classifier or the secret refusal path by opening a GitHub security advisory on this repository, or an issue that contains no key material. Include the command you ran and the class or exit code you observed.
