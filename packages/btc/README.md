# btc

Bitcoin primitives for Motoko. Everything needed to handle block headers and
verify data against them, and to read transactions, output scripts and
addresses — with no opinion about how you store anything. All modules are
pure: no state.

## Modules

### `Header`

- **Wire format**: `parseHeader : Blob -> ?Parsed` for raw 80-byte headers,
  plus zero-allocation field accessors straight off the blob
  (`versionOf`, `timeOf`, `bitsOf`, `nonceOf`).
- **Hashing**: `headerHashBlob(digest, raw)` — double-SHA256 on a
  caller-provided `mo:sha2` engine. Threading one long-lived engine avoids
  the ~3.3 KB Digest construction per hash.
- **Compact difficulty**: `nBitsToTarget`, `targetToNBits`,
  `chainWork` (= floor(2^256 / (target + 1))).
- **Consensus rules**: `checkPoW` (operates directly on the compact nBits
  encoding — no target bignum is computed and nothing allocates),
  `checkBits`, `checkMTP`, `checkFutureDrift`, `checkContinuity`, and the
  combined `validateParsed` / `validateAgainst`.
- **Context math**: `medianTimePast` (the 11-timestamp median) and
  `computeRetargetNBits` (the 2016-block difficulty retarget, Satoshi
  off-by-one included).
- **Constants**: `RETARGET_INTERVAL`, `TARGET_TIMESPAN`, `POW_LIMIT_NBITS`,
  `POW_LIMIT_TARGET`, `GENESIS_HEADER_HEX`, …
- **Byte/hex utilities**: `hexToBlob`, `bytesToHex` (chunked, not
  per-char), `reverse32` (internal LE <-> display BE), `leBytesToNat`.

### `Tx`

- **Parsing**: `parse : Blob -> Result<Tx, Text>` for a raw transaction,
  BIP144 (with witness) or legacy, by Bitcoin Core's rules: non-minimal
  CompactSize, counts or lengths above `MAX_SIZE` (2^25), truncation and
  trailing bytes are errors; a marker with any flag but 01, and a witness
  flag with only empty witnesses ("superfluous witness record"), too. A
  `Tx` carries version, inputs, outputs, witness stacks, locktime, and the
  sizes: `size`, `strippedSize`, `weight`, `vsize`, and `outputsEnd`.
- **Cheap walk**: `scanHead` counts inputs and outputs and finds where the
  outputs end, without allocating; it reads only that far, so a prefix
  will do. Meant for `inspect_message`-style limits on large transactions.
- **Hashes**: `txid(digest, raw, tx)` hashes the ranges of the
  serialization without witness (`strippedRanges`) in place; `wtxid`.
- **CompactSize**: `readCompactSize` (Core's `ReadCompactSize`),
  `compactSizeBytes`.
- `isCoinbase`.

### `Script`

- **UTXO-set rule**: `isUnspendable`, Core's `IsUnspendable` exactly
  (OP_RETURN first, or over `MAX_SCRIPT_SIZE` = 10,000 bytes).
- **Templates** (byte patterns, no key checks): `isP2pkh`, `isP2sh`,
  `isP2wpkh`, `isP2wsh`, `isP2tr`, `isP2pkCompressed`; `witnessProgram`
  (Core's `IsWitnessProgram`); builders `p2pkh`, `p2sh`, `witness`, `p2pk`.
- **Disassembly**: `asm`, byte for byte Esplora's `scriptpubkey_asm`
  (rust-bitcoin 0.32's formatter, truncated pushes included).
- `isP2pk`: any 33- or 65-byte push, then OP_CHECKSIG (rust-bitcoin's
  `is_p2pk`). Esplora's `scriptpubkey_type` names, which use it, are in the
  `esplora` package (`ScriptType`).

### `Address`, `Base58`, `Bech32`

- `Address.fromScript(network, script)`: Esplora's `scriptpubkey_address`
  (P2PKH, P2SH, witness programs; null for P2PK, bare multisig and the
  rest). `Address.toScript(network, address)`: Core's `DecodeDestination`.
  `Network` holds the prefixes; `MAINNET`, `TESTNET` (also testnet4 and
  signet) and `REGTEST`.
- `Base58`: `encode`, `decode`, `encodeCheck`, `decodeCheck` (Core's
  algorithm; no whitespace skipping, as in rust-bitcoin).
- `Bech32`: `encode`, `decode` (Bech32 and Bech32m), `convertBits`,
  `encodeSegwit`, `decodeSegwit` (BIP173, BIP350).

### `MerkleBlock`

- `encode(header, levels, pos)`: bitcoind's merkleblock (CMerkleBlock,
  BIP37) matching one transaction, as `gettxoutproof` returns it: the
  header, the tx count and the partial Merkle tree. `levels` is the
  block's Merkle tree, txids first and the root last, as the `merkle`
  package's `Bitcoin.merkleTree` builds it.

Merkle trees are not built in this package: the block explorer uses the
`merkle` package for them (`mo:merkle/Bitcoin`: roots, trees, the
CVE-2012-2459 check, chunked verification).

## Public API

`Header`, `Tx`, `Script`, `Address`, `Base58`, `Bech32`, `MerkleBlock`
and `Bytes` are the public surface. `Bytes` holds generic little-endian byte helpers
(`readLE16`, `readLE32`, `readLE64`, `writeLE32`, `slice32`, `slice`,
`concat`) — public because consumers that mirror raw headers in their own
storage reuse them. `src/internal/` (`Hex`) holds generic helpers used only by the
implementation — not part of the package API; don't import it directly.

## Conventions

All 32-byte hashes are in Bitcoin's *internal* little-endian order (natural
sha256d output). Big-endian display hex only at the edges, via
`reverse32` + `bytesToHex`.

## Performance notes

Written for hot canister paths: byte-level Blob indexing throughout (no
`toArray` round trips), bignum limb splits without division
(`Nat64.fromIntWrap` + `Prim.shiftRight`), and a PoW check that never
leaves fixed-width arithmetic. Measured with `Prim.rts_total_allocation`;
see the test suite.

```
mops add btc
```

```motoko
import Sha256 "mo:sha2/Sha256";
import Header "mo:btc/Header";

let sha = Sha256.Digest(#sha256);            // one engine, reuse forever
let parsed = Header.parseHeader(raw80);
let hash = Header.headerHashBlob(sha, raw80);
let ok = Header.validateAgainst(raw80, expectedBits, prevHash, mtp, now);
```
