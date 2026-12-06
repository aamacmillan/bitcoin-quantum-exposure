These steps use consensus rules that are already deployed. They are migration and hygiene steps. They are not a guarantee about future computers.

1. A new output that should keep its public key off the chain until the first spend can use a hash commitment. P2WPKH and P2WSH are specified in BIP 141 (status Deployed). P2PKH uses the HASH160 template (SHA-256 then RIPEMD-160, `CHash160` in bitcoin/bitcoin `src/hash.h`). P2SH is specified in BIP 16 (status Deployed). The public key is not a push in that scriptPubKey.

2. After a spend of a hashed output publishes the public key or the redeeming script, a later output to the same address can be spent with that same material. Give each receive a new address.

3. A P2PK script is a public key followed by `OP_CHECKSIG`. A bare multisig script pushes the public keys and ends in `OP_CHECKMULTISIG`. Creating another output of either template publishes those keys in the scriptPubKey.

4. A Taproot output publishes its 32-byte output key in the scriptPubKey. BIP 341 (status Deployed) checks a key-path Schnorr signature against that key. A script tree commits to leaves that stay unpublished until a script-path spend reveals the leaf that is used. The key-path check still applies to the published output key. `tr(KEY)` describes a key and no script tree. `tr(KEY,TREE)` still publishes the output key.

5. BIP 32 (status Deployed) lets an extended public key derive child public keys. Keep descriptors and extended public keys out of logs and out of requests to other parties.

6. Spending a hashed output publishes the key or the redeeming script in the unconfirmed transaction. A fresh change output, committed to a hash, limits which coins remain under the revealed key after confirmation. The interval between broadcast and confirmation still publishes the material in the input.

7. Coins that already sit under a revealed key can be spent to a fresh hashed output. That spend is an ordinary Bitcoin transaction. After it confirms, the new scriptPubKey does not contain the new public key. The old public key stays public. Further receipts to the old address are in class `address_reused_after_spend`.

8. Two drafts in bitcoin/bips at commit 8a959f1c18583398b56f5e727c26ce2d2619020e, checked 2026-12-06, discuss later consensus changes. BIP 360, title "Pay-to-Merkle-Root (P2MR)", status Draft, proposes a witness version 2 script-tree output. BIP 361, title "Post Quantum Migration and Legacy Signature Sunset", status Draft, type Informational, assigned 2026-02-11, proposes later restrictions on legacy spends after a post-quantum output type exists. Today's nodes enforce neither draft.

9. FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) are signature standards. They are not opcodes in Bitcoin script. FIPS 203 (ML-KEM) is a key-encapsulation mechanism: it establishes a shared secret. Bitcoin spends are authorized by signatures (`OP_CHECKSIG`, and the Schnorr check in BIP 341). A signature scheme is the kind of primitive a consensus change would add in order to verify a post-quantum signature in script.
