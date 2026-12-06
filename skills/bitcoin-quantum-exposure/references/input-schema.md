# Classifier input

`classify.py` reads a local file. It refuses the file, and prints no matched text, when the file contains a WIF, an extended private key prefix (`xprv`, `yprv`, `zprv`, `tprv`, `uprv`, `vprv`), or a JSON field named `private_key`, `privkey`, `privatekey`, `wif`, `seed`, `mnemonic`, `phrase`, `recovery_phrase`, `xprv`, `extended_private_key`, `secret_key`, or `seed_phrase`. A BIP 39 English phrase of 12, 15, 18, 21, or 24 words is refused only when its BIP 39 checksum matches.

## Spend history

```json
{
  "outputs": [
    {
      "id": "example",
      "script_pubkey_hex": "0014751e76e8199196d454941c45d1b3a323f1433bd6",
      "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      "descriptor": "wpkh(02c6047f...)",
      "value_sat": 1000,
      "status": "unspent",
      "spend": {"status": "mempool", "txid": "<64 hex>", "reveals_public_key": true},
      "address_history": {
        "prior_revealing_spend": {"status": "confirmed", "txid": "<64 hex>"}
      },
      "revealed_script_hex": ""
    }
  ]
}
```

`status` is `unspent`, `spent_confirmed`, or `spent_mempool`. If `status` is omitted and `spend.status` is present, the tool infers the status from the spend. If `status` is omitted entirely, the class for a hashed output is `hashed_spend_status_unknown`, unless the same record has an earlier revealing spend. An earlier spend with an unrecognized status is treated as exposure and a warning is added.

Rows that share a script, and P2PKH, P2WPKH, and P2SH-P2WPKH rows that share a 20-byte public-key hash, are grouped. A spent sibling makes an unspent row `address_reused_after_spend`.

A confirmed P2SH spend whose redeem script is `0014` plus 20 bytes is classed as a revealed public key. A redeem script `0020` plus 32 bytes stays uninspected unless `revealed_witness_script_hex` is also supplied.

`network` may be `mainnet`, `testnet`, or `regtest`. Base58 version bytes `0x6f` and `0xc4` are `testnet_or_regtest` until that field selects one of the two. Mixed networks in one file produce a warning. `value_sat` above 2100000000000000 produces a warning.

`script_pubkey_hex`, `address`, and `descriptor` must agree when more than one is set. A BIP 380 checksum, if present, is checked. A missing checksum is a warning.

## Address list

A text file with one address per line, or a JSON array of strings, or `{"addresses": ["bc1..."]}`. Lines starting with `#` are comments. Hashed address types are classified as `hashed_spend_status_unknown`. A 32-byte witness v1 address is `p2tr_output_key_exposed_at_creation` because the address encodes the output key.

Human-readable parts `bc`, `tb`, and `bcrt` are accepted. `bcrt` is the regtest value in bitcoin/bitcoin `src/kernel/chainparams.cpp` (`CRegTestParams`, commit f81190c0bed3584858c51a7c07588f1b8d5b3f10).

## Descriptor list

One BIP 380 expression per line, or `{"descriptors": ["tr(KEY)"]}`. The subset understood here is `pk`, `pkh`, `wpkh`, `sh`, `wsh`, `tr`, `rawtr`, `combo`, `multi`, `sortedmulti`, `raw`, and `addr`. `tr(KEY,SCRIPT)` is a single script leaf, as BIP 386 allows. `rawtr()` is BIP 394. `combo()` is BIP 384.
