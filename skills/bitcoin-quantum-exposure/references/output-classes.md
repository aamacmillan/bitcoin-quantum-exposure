# Exposure classes

Rank 1 is the highest class in this ordering. The rank is a review order. It is not a probability.

| exposure_class | typical rank | meaning |
| --- | --- | --- |
| `p2pk_exposed_at_creation` | 1 unspent, 3 if the spend is confirmed | Public key followed by `OP_CHECKSIG`. |
| `bare_multisig_exposed_at_creation` | 1 unspent, 3 if confirmed | Public keys are pushes in the scriptPubKey, then `OP_CHECKMULTISIG`. |
| `p2tr_output_key_exposed_at_creation` | 1 unspent, 3 if confirmed | 32-byte witness v1 program. BIP 341 output key. |
| `address_reused_after_spend` | 1 | Hashed output, still unspent, and the record has an earlier revealing spend for that address. |
| `pay_to_anchor` | outside the quantum ranking | Witness program `4e73`. Consensus spends it without a signature check. |
| `witness_program_unencumbered` | outside the quantum ranking | Witness version 2 and other programs for which `VerifyWitnessProgram` returns success. |
| `spent_in_mempool_window` | 2 | Hashed output whose own spend is unconfirmed, so the preimage is public during that window. |
| `confirmed_spend_key_revealed` | 3 | Confirmed P2PKH or P2WPKH spend. The coins have moved and the public key was published. |
| `confirmed_spend_script_revealed` | 3 if a public key is in the supplied script, 4 if the supplied script has none | Confirmed P2SH or P2WSH spend with the revealed script, or an explicit `reveals_public_key` flag. |
| `hashed_unspent_key_hidden` | 4 | Hash commitment, unspent, no revealing spend in the record. |
| `witness_v0_wrong_length` | 4 | Witness v0 length other than 20 or 32. Consensus rejects the spend. |
| `hashed_spend_status_unknown` | 5 | Hash commitment, and the input does not say whether a spend has happened. |
| `confirmed_spend_script_uninspected` | 5 | Confirmed P2SH or P2WSH spend, revealed script not supplied. |
| `unrecognized_script` | 5 | No template matched. |
| `invalid_record` | 5 | The record could not be parsed into a script. |

`hashed_spend_status_unknown` is what an address list or a descriptor produces for P2PKH, P2SH, P2WPKH, and P2WSH. The tool refuses to call the key hidden when the spend history is absent.

A descriptor that contains a public key or an extended public key adds a sentence to the rationale. That sentence is about the descriptor text. The exposure class remains the on-chain class.
