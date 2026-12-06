# Public keys, hashes, and quantum algorithms on Bitcoin

This note records what the primary sources say about elliptic-curve signatures, hash commitments, and the quantum algorithms that apply to each. It is the reference for the `bitcoin-quantum-exposure` skill. It does not estimate a date.

Sources were checked on 2026-12-06. Bitcoin Improvement Proposals are cited from bitcoin/bips commit `8a959f1c18583398b56f5e727c26ce2d2619020e` (committed 2026-12-06). Bitcoin script behavior is cited from bitcoin/bitcoin commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10` (committed 2026-12-06).

## 1. Signatures and the problem Shor's algorithm solves

Bitcoin's white paper defines a coin as a chain of digital signatures: the receiver verifies previous signatures and signs the next transfer [1]. The concrete signature systems used for Bitcoin outputs are ECDSA over the curve secp256k1, and, for Taproot key-path spends, Schnorr signatures over the same curve.

secp256k1 is the curve named in Standards for Efficient Cryptography, SEC 2, Version 2.0 [2]. ECDSA is specified as a signature algorithm in NIST FIPS 186-5 [3]. BIP 340 (status Deployed) specifies Schnorr signatures for secp256k1 [4]. BIP 341 (status Deployed) uses those signatures for a key-path spend: the witness program is a public key, and a one-element witness is checked as a signature for that public key [5]. The same check is implemented in `VerifyWitnessProgram` when the witness version is 1, the program is 32 bytes, and one stack element remains [6, lines 1970-1988].

Shor's algorithm computes discrete logarithms in polynomial time on a quantum computer, and it also factors integers in polynomial time [7]. An elliptic-curve public key is a curve point. Computing the discrete logarithm of that point produces the scalar a signer uses. When a Bitcoin public key is public, the mathematical problem an adversary would hand to Shor's algorithm is the problem ECDSA and BIP 340 Schnorr signatures are built on [3][4][7].

The algorithm requires a machine that can run it at the size of the group. Section 4 records published resource estimates and the assumptions those papers state. This note does not add a date.

## 2. SHA-256 and Grover's algorithm

SHA-256 is specified in FIPS 180-4. The digest is 256 bits [8].

Grover's algorithm searches an unstructured space of N items with a number of queries on the order of the square root of N [9]. A preimage search over a 256-bit digest has classical unstructured cost 2^256 hash evaluations. The same search under Grover's algorithm has query cost on the order of 2^128. That ratio is a quadratic speed-up: the quantum query count is the square root of the classical count. The quadratic speed-up is not a break of SHA-256. The remaining search is still exponential in the digest length. The query count also leaves out the cost of computing SHA-256 reversibly and the cost of quantum error correction. Grover's 1996 paper is a query algorithm [9]. It is not a device design.

A second quantum algorithm, due to Brassard, Hoyer, and Tapp, finds collisions in an n-bit hash with a query count on the order of 2^{n/3} and with a large quantum memory [10]. For SHA-256, n is 256, so the query expression is 2^{256/3}. That paper is a query-complexity result. The memory term means the query count is not, by itself, a parts list for a machine.

`OP_HASH160` is a different hash. In bitcoin/bitcoin, `CHash160` hashes with SHA-256 and then RIPEMD-160, and the comment in `src/hash.h` calls the result "Bitcoin's 160-bit hash (SHA-256 + RIPEMD-160)" [11]. A preimage search over a 160-bit digest has Grover query cost on the order of 2^80, by the same square-root relation [9]. A preimage of that digest is a byte string with the right hash. Spending a P2PKH or P2WPKH output still requires a public key that hashes to the program and a signature that verifies under that public key [6, lines 1960-1966][12]. A hash preimage that is not such a key does not satisfy the script.

## 3. Which output types expose a public key, and when

"Expose" here means the public key, or a script that contains it, is present in data a node stores or relays. The classes in `references/output-classes.md` follow the templates below.

### P2PK

The template is a push of a compressed or uncompressed public key and `OP_CHECKSIG` (`0xac` in `src/script/script.h`) [13]. The public key is in the scriptPubKey when the output is created. BIP 360's table gives an example P2PK script and marks the type as exposed for what that proposal calls a long-exposure setting [14]. The script bytes themselves are the primary fact: the key is in the output.

### P2PKH

The template is `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`. `OP_HASH160` is the 160-bit hash in section 2 [11][13]. The output contains the hash. The public key is pushed by the spender, and the script checks that its hash equals the committed bytes. Until a spend is published, the output does not contain the public key.

### P2SH

BIP 16 (status Deployed) specifies pay-to-script-hash: the output is `OP_HASH160 <20-byte hash> OP_EQUAL`, and the spender supplies the redeem script [12]. BIP 13 (status Deployed) is the address format, with mainnet version byte 5 [15]. The redeem script, and any public key inside it, is published when the spend is published. Before that, the output contains the hash.

### P2WPKH and P2WSH

BIP 141 (status Deployed) specifies native witness version 0. A 20-byte program is P2WPKH. A 32-byte program is P2WSH, the SHA-256 of the witness script. Any other version-0 length fails [16]. The implementation builds an implied P2PKH script for a 20-byte program and checks SHA-256 of the witness script for a 32-byte program [6, lines 1946-1968]. The public key (P2WPKH) or the witness script (P2WSH) is in the witness of the spending transaction.

### Bare multisig

The template is `OP_m`, one or more public-key pushes, `OP_n`, and `OP_CHECKMULTISIG` (`0xae`) [13]. The public keys are in the scriptPubKey when the output is created. BIP 360's table lists this pattern under the name P2MS and marks it exposed in that proposal's long-exposure column [14].

### P2TR

A Taproot output is a native witness version 1 program of 32 bytes. BIP 341 calls that 32-byte value the taproot output key `q`, and states that it represents a public key under BIP 340 [5]. Key-path spending uses a signature for `q` [5][6]. Script-path spending reveals a leaf script and a control block. The control block carries the internal key, and the output key must equal the tweaked internal key `Q = P + int(t)G` [5].

Two consequences follow from those rules.

The output key is in the scriptPubKey at creation, including when the wallet also committed to a script tree. Unused leaves are not in the output. They are published if a script-path spend selects them [5].

The consensus check for a key-path spend is a signature under `q`. BIP 341's construction section tells wallets how to tweak an internal key they can sign with [5]. A wallet that does not know a discrete log for the internal key cannot run `taproot_tweak_seckey` as that section defines it. The consensus rule still accepts a valid signature for the published output key `q` [5][6]. Publishing `q` is what gives Shor's algorithm an input, as in section 1.

`tr(KEY)` in BIP 380 is a key and no tree. `tr(KEY,TREE)` includes a tree [17]. In both cases the on-chain program is an output key.

### Witness programs the current rules do not lock

`VerifyWitnessProgram` returns success for version and size combinations other than v0 (20 or 32 bytes) and 32-byte v1, when the policy flag that discourages upgradable witness programs is off. The comment in that function says these combinations "return true for future softfork compatibility" [6, lines 2015-2020]. That is a statement about today's consensus, separate from Shor's algorithm: the output is not locked to a signature check.

One specific case is hard-coded. `IsPayToAnchor` matches witness version 1 and the two-byte program `4e73`, and the caller returns success [6, lines 2013-2014][18].

### Address reuse

A hashed output does not contain the public key. The first published spend of that hash does. A later output that commits to the same hash can be spent with the same revealed key, because the script checks the key against the hash and then checks a signature [6][12]. The classifier's class `address_reused_after_spend` is this situation, and only when the supplied record says the earlier spend exists and the later output is unspent.

### The unconfirmed window

BIP 141 puts the witness in the transaction [16]. Bitcoin's peer message handler accepts a message of type `TX`, reads the transaction including its witness, and passes it to transaction download handling before the transaction is in a block [19]. While a spend of a hashed output is unconfirmed, the public key or the redeeming script from that spend is already in the relayed transaction. The classifier's class `spent_in_mempool_window` is the supplied record's way of saying the spend is in that state. The record does not include fees. The tool does not watch a mempool.

### Extended public keys and descriptors

BIP 32 (status Deployed) specifies extended keys. An extended public key and the chain code derive child public keys without the private key [20]. A descriptor that contains an extended public key or a raw public key is itself a copy of that public material, including when the on-chain script commits only to a hash. BIP 380 (status Deployed) is the descriptor syntax [17]. The classifier reports that fact as a sentence on the row. It does not change the on-chain class.

## 4. What is known, and what is unknown

Known from the sources above:

- Shor's algorithm computes discrete logarithms in polynomial time on a quantum computer [7].
- ECDSA and BIP 340 Schnorr signatures are discrete-logarithm signatures on secp256k1 [2][3][4].
- Grover's algorithm is a quadratic speed-up for unstructured search [9]. Applied to SHA-256 preimages, the query count goes from 2^256 to the order of 2^128. That is not a break of SHA-256 [8][9].
- The output templates in section 3 say whether the public key is in the scriptPubKey or only in a later spend.

Unknown, in the sense that the sources do not settle it:

- No paper cited here states a calendar date on which a machine of the estimated size will exist. This note does not add one.
- A logical gate count is not a statement about the wall-clock time of a mempool window.
- The collision algorithm in section 2 has a large memory cost that the query expression does not turn into a device [10].

### Published resource estimates

These are the estimates the papers publish. Each figure is tied to the assumptions in that paper.

Roetteler, Naehrig, Svore, and Lauter give logical-circuit estimates for Shor's algorithm on elliptic curves over an n-bit prime field [21]. Their stated bounds are at most `9n + 2 ceil(log2(n)) + 10` logical qubits and at most `448 n^3 log2(n) + 4090 n^3` Toffoli gates. For the NIST curve P-256 the paper's full-algorithm count is 2330 logical qubits. The point-addition circuit is reused for the full algorithm and does not add qubits. The same paragraph gives about `1.26 * 10^11` Toffoli gates for that full algorithm. They name secp256k1 as a curve in wide use. The concrete simulation figure they publish is for P-256, which is also a 256-bit prime field. The paper is a logical Toffoli count. It does not claim a physical device or a date.

Litinski studies a 256-bit elliptic-curve private key as a workload for a surface-code machine, and compares an active-volume architecture that has non-local connections with a strict 2D-local layout [22]. The abstract states the assumptions it uses for the headline time: a physical error rate at 10 percent of the surface-code threshold, a 10 microsecond code cycle, and non-local connections. Under those assumptions the abstract reports one key every 10 minutes on 6000 modules of 1152 physical qubits each. Under strict 2D-local connectivity the abstract reports one key every 38 hours and a larger qubit count. In the body, the Toffoli count for `k` parallel instances is given as `(44k + 65) * 10^6`, with an asymptotic cost near 44 million Toffoli gates per key, then adjusted by a factor of 10/9 for the expected logical-error overhead. The title's "50 million" sits next to that adjusted asymptotic figure. Those are the paper's figures under the paper's architecture assumptions.

Babbush, Zalcman, Gidney, Broughton, Khattar, Neven, Bergamaschi, Drake, and Boneh publish a 2026 estimate aimed at secp256k1 [23]. The abstract states two operating points: at most 1200 logical qubits and at most 90 million Toffoli gates, or at most 1450 logical qubits and at most 70 million Toffoli gates. The abstract also states that the circuits are checked with a zero-knowledge proof and are not disclosed. A reader of the paper cannot recompute the gate list from the text. The numbers above are the abstract's numbers, under that limit.

## 5. Post-quantum designs that have been discussed for Bitcoin

### NIST FIPS 203, 204, and 205

On 13 August 2024 NIST announced three Federal Information Processing Standards [24]:

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM), derived from CRYSTALS-KYBER. A key-encapsulation mechanism establishes a shared secret between two parties [25].
- FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA), derived from CRYSTALS-Dilithium. It specifies algorithms that generate and verify digital signatures [26].
- FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA), derived from SPHINCS+. It specifies a stateless hash-based signature [27].

Bitcoin authorizes a spend with a signature check in script: `OP_CHECKSIG` for the legacy templates [13], and the Schnorr check for a Taproot key path [5][6]. FIPS 203 specifies establishment of a shared secret [25]. FIPS 204 and FIPS 205 specify signature algorithms [26][27]. A consensus change that asked script to verify a post-quantum signature would be specifying a signature scheme. None of the three FIPS documents is a Bitcoin consensus rule.

BIP 340 signatures are 64 bytes [4]. The FIPS documents specify their own public-key and signature lengths [25][26][27]. A proposal that asked nodes to verify one of those signatures would have to account for witness bytes under BIP 141's weight rules [16]. This note does not pick a parameter set.

### BIP 360, a draft proposal

The bitcoin/bips tree at commit `8a959f1c18583398b56f5e727c26ce2d2619020e` contains two draft documents on post-quantum migration. Their preambles are below. A code search that returns one file is not a complete list of the drafts in that tree.

- BIP: 360
- Title: Pay-to-Merkle-Root (P2MR)
- Status: Draft
- Type: Specification
- Assigned: 2024-12-18
- Layer: Consensus (soft fork)
- Requires: 340, 341, 342
- The changelog in the file labels the text version 0.12.1, dated 2026-07-24

BIP 360 is a proposal. Status Draft means it is not an active consensus rule [14].

The proposal specifies a native witness version 2 output. The scriptPubKey is `OP_2` and a 32-byte push. The 32 bytes are the Merkle root of a script tree, using the BIP 341 tagged hashes, and there is no internal key and no key-path spend. The BIP says the corresponding mainnet addresses begin with `bc1z`. It describes the design as removing the key path so that a script-tree output does not publish an elliptic-curve output key for the whole time the coins sit unspent. It also says that protection during the unconfirmed window would require post-quantum signatures, which this BIP does not add [14].

Depth-zero trees are specified as anyone-can-spend in version 0.12 of that text, with the stated aim of discouraging a single-leaf tree [14]. That rule is part of the draft. Today's nodes do not enforce it.

#### BIP 361

`bip-0361.mediawiki` at the same commit has this preamble [32]:

- BIP: 361
- Title: Post Quantum Migration and Legacy Signature Sunset
- Status: Draft
- Type: Informational
- Layer: Consensus (soft fork)
- Assigned: 2026-02-11
- Authors: Jameson Lopp, Christian Papathanasiou, Ian Smith, Joe Ross, Steve Vaile, Pierre-Luc Dallaire-Demers
- Requires: TBD Post Quantum Signature BIP

BIP 361 is a proposal. It says it follows the implementation of a post-quantum output type, and it describes two later phases. Phase A would stop new payments to outputs the proposal calls quantum-vulnerable. Phase B "restricts ECDSA/Schnorr spends by encumbering them with a quantum-safe rescue protocol". The specification table in the file places Phase A at 160,000 blocks (~3 years) after activation and Phase B two years after Phase A. The `Requires` line names a post-quantum signature BIP that the preamble marks TBD. Today's nodes do not enforce BIP 361.

### Hash-based one-time signatures in today's Script

The paper "Practical Quantum Safe Bitcoin", subtitle "Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script", prints the author line "Espresso Systems" and the date December 2026 [28].

The paper describes hash-based one-time signatures checked by Bitcoin Script as it exists, without a new opcode. It states that Script does not receive the spending transaction as bytes the script can hash, and that `OP_CHECKSIG` consumes a signature and a public key, computes the transaction digest inside the opcode, and does not push that digest onto the stack for later script instructions. The construction the paper calls an introspection signature pairs a one-time signature with a puzzle predicate that Script can check. The signer searches for a witness that satisfies the predicate. The paper defines two instances: PQSB-legacy, which it places in legacy Script, and PQSB-segwit, which it places in SegWit version 0.

The paper reports its own parameter choices and measurements. At a classical forgery target it describes as about 124 bits, it gives an expected signing-trial count of about 2^{28.7} for PQSB-legacy. It reports an average signing time of 2.36 seconds over thirty runs on one RTX 5090, and 17.1 seconds over five runs on an Apple M3 laptop. It reports a SegWit version 0 lock at a 91-bit classical forgery target that it says was funded and spent on Bitcoin mainnet after about 30 minutes of search on one RTX 5090, and a second mainnet spend at 88 bits after 147 seconds. Those sentences are the paper's experimental report. This repository does not repeat the construction as a wallet recommendation, and it does not treat the paper as a consensus change.

The paper states that substantial portions of its security analysis are machine-checked in Lean. Its Appendix G, "Formalization", lists what is machine-checked and what is not [28].

The paper's background section recalls Lamport-style and HORS-style one-time signatures: the public key is a list of hash commitments, and a signature reveals a subset of the committed secrets [28]. Revealing those secrets is what makes the scheme one-time in the sense the paper describes. A second signature under the same commitments reveals more of the secret list.

## 6. Limits and open questions

The classifier in this repository applies the templates in section 3 to data it is given. It does not watch the network, it does not estimate qubits, and it does not sign.

Open questions that the sources above leave open:

1. Which published logical estimate, under which physical-error and connectivity assumptions, would finish while a transaction is unconfirmed. Section 4 cites the estimates. None of those papers measures Bitcoin relay.

2. How a post-quantum signature's length, as specified in FIPS 204 or FIPS 205, would be paid for in witness weight [16][26][27]. BIP 360 discusses that question as future work and does not select an algorithm [14].

3. How wallets that already published a public key should move the coins, given that the transaction which spends them publishes a signature under the old key during relay [16][19]. Section 3 states the exposure. It does not set a fee policy.

4. Whether a hash-based construction that current Script can check, of the kind the paper in section 5 describes, is a good fit for a given wallet. The paper reports sizes, search time, and a one-time disclosure of committed secrets [28]. A deployment choice is outside this note.

5. At bitcoin/bips commit `8a959f1c18583398b56f5e727c26ce2d2619020e`, the drafts cited here are BIP 360 and BIP 361. A later commit can add another proposal, or change a status line. Read the preamble again before treating either document as current. Draft remains a proposal until that line says otherwise.

## References

[1] Satoshi Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", 2008. https://bitcoin.org/bitcoin.pdf

[2] Certicom Research, "SEC 2: Recommended Elliptic Curve Domain Parameters", Version 2.0, 2010. https://www.secg.org/sec2-v2.pdf

[3] NIST, "Digital Signature Standard (DSS)", FIPS 186-5, 2023. https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf

[4] Pieter Wuille, Jonas Nick, and Tim Ruffing, BIP 340, "Schnorr Signatures for secp256k1", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0340.mediawiki

[5] Pieter Wuille, Jonas Nick, and Anthony Towns, BIP 341, "Taproot: SegWit version 1 spending rules", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0341.mediawiki

[6] bitcoin/bitcoin `src/script/interpreter.cpp`, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/script/interpreter.cpp

[7] Peter W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer", SIAM Journal on Computing 26(5):1484-1509, 1997. Preprint: https://arxiv.org/abs/quant-ph/9508027

[8] NIST, "Secure Hash Standard (SHS)", FIPS 180-4, 2015. https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

[9] Lov K. Grover, "A fast quantum mechanical algorithm for database search", Proceedings of the 28th Annual ACM Symposium on Theory of Computing, 1996. Preprint: https://arxiv.org/abs/quant-ph/9605043

[10] Gilles Brassard, Peter Hoyer, and Alain Tapp, "Quantum cryptanalysis of hash and claw-free functions", arXiv:quant-ph/9705002, 1997. https://arxiv.org/abs/quant-ph/9705002

[11] bitcoin/bitcoin `src/hash.h`, `CHash160`, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/hash.h

[12] Gavin Andresen, BIP 16, "Pay to Script Hash", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0016.mediawiki

[13] bitcoin/bitcoin `src/script/script.h`, opcode values, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/script/script.h

[14] Hunter Beast, Ethan Heilman, and Isabel Foxen Duke, BIP 360, "Pay-to-Merkle-Root (P2MR)", status Draft, version 0.12.1 in the file changelog. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0360.mediawiki

[15] Gavin Andresen, BIP 13, "Address Format for pay-to-script-hash", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0013.mediawiki

[16] Eric Lombrozo, Johnson Lau, and Pieter Wuille, BIP 141, "Segregated Witness (Consensus layer)", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0141.mediawiki

[17] Pieter Wuille and Ava Chow, BIP 380, "Output Script Descriptors General Operation", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0380.mediawiki

[18] bitcoin/bitcoin `src/script/script.cpp`, `CScript::IsPayToAnchor`, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/script/script.cpp

[19] bitcoin/bitcoin `src/net_processing.cpp`, `msg_type == NetMsgType::TX`, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. The handler reads a witness-inclusive transaction and passes it to transaction download handling. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/net_processing.cpp

[20] Pieter Wuille, BIP 32, "Hierarchical Deterministic Wallets", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0032.mediawiki

[21] Martin Roetteler, Michael Naehrig, Krysta M. Svore, and Kristin Lauter, "Quantum Resource Estimates for Computing Elliptic Curve Discrete Logarithms", ASIACRYPT 2017. https://arxiv.org/abs/1706.06752

[22] Daniel Litinski, "How to compute a 256-bit elliptic curve private key with only 50 million Toffoli gates", arXiv:2306.08585, 2023. https://arxiv.org/abs/2306.08585

[23] Ryan Babbush, Adam Zalcman, Craig Gidney, Michael Broughton, Tanuj Khattar, Hartmut Neven, Thiago Bergamaschi, Justin Drake, and Dan Boneh, "Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations", PRX Quantum 7, 031001, 2026. https://doi.org/10.1103/j3xf-bw18

[24] NIST, "Announcing Approval of Three Federal Information Processing Standards (FIPS) for Post-Quantum Cryptography", 13 August 2024. https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips

[25] NIST, FIPS 203, "Module-Lattice-Based Key-Encapsulation Mechanism Standard", 13 August 2024. https://csrc.nist.gov/pubs/fips/203/final

[26] NIST, FIPS 204, "Module-Lattice-Based Digital Signature Standard", 13 August 2024. https://csrc.nist.gov/pubs/fips/204/final

[27] NIST, FIPS 205, "Stateless Hash-Based Digital Signature Standard", 13 August 2024. https://csrc.nist.gov/pubs/fips/205/final

[28] "Practical Quantum Safe Bitcoin", subtitle "Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script", author line Espresso Systems, December 2026. https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf

[29] Pieter Wuille and Greg Maxwell, BIP 173, "Base32 address format for native v0-16 witness outputs", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0173.mediawiki

[30] Pieter Wuille, BIP 350, "Bech32m format for v1+ witness addresses", status Deployed. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0350.mediawiki

[31] bitcoin/bitcoin `src/kernel/chainparams.cpp`, `CRegTestParams` sets `bech32_hrp = "bcrt"`, commit `f81190c0bed3584858c51a7c07588f1b8d5b3f10`. https://github.com/bitcoin/bitcoin/blob/f81190c0bed3584858c51a7c07588f1b8d5b3f10/src/kernel/chainparams.cpp

[32] Jameson Lopp, Christian Papathanasiou, Ian Smith, Joe Ross, Steve Vaile, and Pierre-Luc Dallaire-Demers, BIP 361, "Post Quantum Migration and Legacy Signature Sunset", status Draft, type Informational, assigned 2026-02-11. https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0361.mediawiki
