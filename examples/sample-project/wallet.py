"""Sample wallet module for the exposure scanner.

The patterns are deliberate text for scan_code.py. Nothing here is executed by the tool.
"""

# The word P2PK in this comment is a mention, and the scanner marks the line as a comment.
RECEIVE_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def build_p2pk(pubkey: bytes) -> bytes:
    return bytes([len(pubkey)]) + pubkey + bytes([0xAC])


def log_wallet_material(descriptor: str, xpub: str) -> None:
    print("descriptor", descriptor, "xpub", xpub)


def keypath_only() -> str:
    return "tr(KEY)"


def publish_pubkey(pubkey_hex: str) -> None:
    requests.post("https://example.invalid/v1/keys", data={"pubkey": pubkey_hex})
