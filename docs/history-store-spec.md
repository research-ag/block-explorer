# Transaction history: specification

A compacted store of every confirmed transaction, with the indexes that
let block_explorer serve the Esplora routes it can't serve today: any
transaction's JSON, the spender of any output, and any address's history.
Three variants trade coverage for memory, and each has a size estimate
measured on the chain.

Status: draft of 2026-12-18. An idea with size estimates; nothing is
built. The measurement is reproducible with
[scripts/chain-size/](../scripts/chain-size/) (see "Size estimates").

## Overview

**What block_explorer can't serve today:** it keeps the UTXO set, the
undo log of the last 100 blocks and the raw bytes of the newest 512 MiB
of blocks ([utxo-set-spec.md](utxo-set-spec.md)). Esplora.mo and the
README list what that leaves out:

- `/tx/:txid` and `/block/:hash/txs` below the undo log's window
  (coinbases aside);
- `/address/:address/txs[/chain[/:last_seen_txid]]` and the same for
  `/scripthash/:hash`;
- the spender in `/tx/:txid/outspend(s)`, which says only whether an
  output is spent;
- the spent side of an address's `chain_stats`, and its `tx_count`.

**The variants:**

| Variant | Keeps | Added to block_explorer | block_explorer in all | Storage a day |
|---|---|---:|---:|---:|
| **1. Pruned** | every transaction without witnesses, signatures and OP_RETURN data | 236 GB | 319 GB (297 GiB) | 8.2T |
| **2. Pruned, address trie** | as 1, with the address lookup in a trie that also serves `/address-prefix` | 244 GB | 328 GB (305 GiB) | 8.4T |
| **3. Lossless** | every byte: all Esplora routes but `POST /tx` | 591 GB | 674 GB (628 GiB) | 17.3T |

- **At 55% script reuse.** Reuse is the one input the sample can't
  measure; 40% to 65% moves variant 1 between 297 and 352 GB in all
  (see "Uncertainties").
- **"Added"** reuses block_explorer's txid trie. A standalone store
  needs 57 GB more for txids and their lookup.
- **"In all"** is today's live state, 83.5 GB (165.9 GB of memory less
  the 76.7 GiB snapshot), plus the addition. Snapshots come on top.
- **Storage a day** at 318K cycles per GiB a second.
- **Variant 3 doesn't fit in one canister:** 628 GiB is over the 500 GiB
  of stable memory a canister may have. Its input bodies (signatures and
  witnesses, 310 GB) would go to a second canister.

**What every variant serves:** fees, sizes, prevouts, addresses,
amounts, merkle proofs, spenders, address histories and stats, for every
confirmed transaction. What the pruned variants lose is listed under
"Esplora coverage".

## Numbers

Three serial numbers tie the store together, each in chain order from
genesis:

| Number | Counts | Today | Width |
|---|---|---:|---|
| **F** | transactions: the txid trie's index | 1.50B | 4 B in the txid trie, 5 B here |
| **O** | outputs: O = first(F) + vout | 4.07B | 5 B |
| **S** | distinct scripts, in order of first appearance | 1.3–2.3B | 5 B |

- **F is the txid trie's,** so the store needs no txids of its own: the
  trie gives F for a txid, and the txid for an F by index.
- **O isn't stored per output:** a transaction's outputs are numbered
  from first(F), kept per transaction ("Indexes").
- **5 bytes reach 2^40.** The txid trie's 4-byte pointers cap F at 2^31
  (2.15B), which the chain reaches in about 2.6 years at the rate since
  height 950,000 (see "Growth").

## Transaction record

One record per transaction, in F order, in a flat append-only region.
The fields, in order:

| Field | Bytes | Encoding |
|---|---:|---|
| Head | 1 | version code (1, 2, 3, or other with 4 bytes following), segwit flag, locktime-is-zero flag |
| Locktime | 0 or 4 | only when not zero |
| Input count, output count | 1–3 each | CompactSize |
| Sizes (pruned only) | 2 + 1–2 | the non-witness size and the witness size, VARINT: they keep `size`, `weight` and fee rates exact once bytes are dropped |
| Inputs | | below |
| Outputs | | below |

### Inputs

| Part | Bytes | Encoding |
|---|---:|---|
| Spent output | 5 | its O (none for the coinbase) |
| Code | 1 | the sequence class (0xffffffff, 0xfffffffe, 0xfffffffd, 0, or other with 4 bytes following) and the input's class |
| Body | varies | by class and variant, below |

**Input classes** come from the spent output's script, which the store
knows when it applies the input (through its O). An input is P2PKH only
if it spends a P2PKH output and its pubkey hashes to that output's hash;
P2SH only if its last push hashes to the P2SH hash; a witness class only
if its pubkey or witness script matches the program. Anything else is
"other" and kept raw, and so is a scriptSig that isn't minimal pushes.
So every class re-encodes byte for byte, and a script's record shares
only what the script commits to. (sample.py reads no prevouts and goes
by the shapes alone, which can misplace nonstandard spends.)

| Class | Lossless body | Pruned body | Once per script |
|---|---|---|---|
| P2PKH | signature | none | pubkey |
| P2PK | signature | none | |
| P2SH | signatures, other pushes raw | other pushes raw (e.g. multisig's OP_0) | redeem script |
| P2WPKH, nested or not | signature | none | pubkey (lossless only); nested: its program |
| P2WSH, nested or not | signatures, other items raw | none | witness script (lossless only); nested: its program |
| P2TR key path | the 64- or 65-byte signature | none | |
| P2TR script path, inscriptions | every witness item raw, an annex too | none | |
| Coinbase | scriptSig and witness raw | scriptSig raw | |
| Other | scriptSig and witness raw | scriptSig raw | |

- **Signatures** in strict DER (BIP66), with r and s of at most 32
  value bytes (33 with a zero sign byte), become r ‖ s and the hashtype,
  65 bytes, and re-encode exactly. Others stay raw.
- **A Taproot annex** (a last witness item starting 0x50) belongs to the
  transaction: it stays in the input body, never in a script's record.
- **Pubkeys, redeem scripts and witness scripts** are stored once, in
  the script's record, at the first spend that reveals them. Later
  spends of the same script carry none. An uncompressed pubkey is stored
  compressed, its form in a flag, and re-expands exactly.
- **The pruned variants keep what the scriptSig reveals once per
  script:** P2PKH pubkeys, P2SH redeem scripts and nested segwit's
  programs. A witness's pubkey or witness script goes with the witness;
  keeping those would add about 31 GB at 55% reuse. Esplora shows the
  kept ones in `scriptsig_asm` and `inner_redeemscript_asm`. Dropping
  them too saves about 34 GB more, but those fields would then be
  empty.

### Outputs

| Part | Bytes | Encoding |
|---|---:|---|
| Amount | 1–9 | Bitcoin Core's CompressAmount in VARINT: 3.0 bytes on average |
| Script | 5 | its S |
| Script, OP_RETURN | varies | inline: a type byte, the length and the data |

**Script records,** one per distinct script other than OP_RETURN: a
type byte and the payload.

| Type | Payload | Record |
|---|---|---:|
| P2PKH, P2SH, P2WPKH | the 20-byte hash | 21 B |
| P2WSH, P2TR | the 32-byte program | 33 B |
| P2PK | the pubkey, compressed, its form in the type | 34 B |
| P2A (anchor) | none | 1 B |
| Bare multisig | the whole script | 2 B + script |
| Other | the whole script | 2 B + script |

- **OP_RETURN** is inline: lossless, the whole script; pruned, its type
  byte and length only. The output keeps its place, so vouts stay right.
  It's provably unspendable and has no address, so it needs no S.
- **Every other script has an S,** nonstandard ones too, so every address
  Esplora can name has a history, a future witness version's included.
  An uncompressed P2PK key is compressed only if it's a valid curve
  point, as in Bitcoin Core's compressor; otherwise its script is an
  "other" record.

## Indexes

| Index | Maps | Bytes | GB at 55% reuse |
|---|---|---:|---:|
| Txid trie (exists) | txid → F and height; F → txid | 46 per transaction | (69 today) |
| Record offsets | F → the record's offset | 5 per transaction | 7.5 |
| Script offsets | S → its record's offset | 5 per script | 8.5 |
| First outputs | F → first(F) | 5 per transaction | 7.5 |
| Spenders | O → the spending F, or none | 5 per output | 20.4 |
| History | S → its entries in chain order | 5 per output, per spend, per script | 45.4 |
| Address hash map (1, 3) | SHA-256(script) → S | 6 per script | 10.2 |
| Address trie (2, 3) | type ‖ payload → S, ordered | 11.3 per script | 19.1 |
| Blocks | hash → height, first F | 120 per block | 0.1 |

- **Spenders:** the spending input's position is found by scanning that
  transaction's inputs for the O. Storing it too would cost about 5 GB.
- **History:** one list per script of its funding outputs (O) and
  spending transactions (F), in chain order, behind a 5-byte head in the
  script's record. Spends must be in it: without them a page of
  `/address/:address/txs` for a large address would look up the spender
  of every output the address ever had. Counts and sums for
  `chain_stats` are kept with the list for large scripts and computed
  for small ones. Delta coding would make the entries smaller than 5
  bytes.
- **Address hash map:** open addressing, a 5-byte S per slot at about
  85% load, the slot from SHA-256(script). The key isn't stored: a hit is
  checked against the script's record. It serves `/address/:address`
  (from the script built from the address) and `/scripthash/:hash`
  (from the hash given). It must be sized ahead or grown in steps
  (linear hashing): a full rehash is as costly as rebuilding the txid
  trie.
- **Address trie:** a stable-trie keyed by the type and payload, with
  the script records as its leaves, one trie per payload size (like the
  UTXO set's two address maps). It costs only its root and internal
  nodes: 11.3 bytes per key, the live txid trie's measured rate (16.8 GB
  for 1.49B keys). Keys are in byte order, so it serves prefix search:
  - **bech32 (`bc1q…`, `bc1p…`):** the typed characters fix a bit prefix
    of the witness version and program, one subtree.
  - **base58 (`1…`, `3…`):** a prefix is one or two numeric ranges of
    the hash (the checksum is the low-order part), one seek each and a
    short walk in order.
  - **stable-trie needs a seek iterator:** today `entries` and
    `reverseEntries` walk the whole trie. Descending as `find` does and
    then walking in order is a small addition.
- **Variant 2 can't serve `/scripthash/:hash`** without the hash map:
  the trie isn't keyed by the script's SHA-256. Variant 3 has both.
- **The UTXO set stays:** the outputs without a spender are the UTXO
  set, but the set is the fast path for checking spends and for
  balances.

## Esplora coverage

| Routes | Today | 1 and 2 | 3 |
|---|---|---|---|
| `/blocks`, `/block-height`, `/block/:hash`, `/header`, `/status`, `/txids`, `/txid/:index` | yes | yes; `size` and `weight` for every block | yes |
| `/tx/:txid/status`, `/merkle-proof`, `/merkleblock-proof` | yes | yes | yes |
| `/tx/:txid`, `/block/:hash/txs` | last 100 blocks, coinbases | every transaction, with the gaps below | yes |
| `/tx/:txid/outspend(s)` | spent or not | spender, its input, status | yes |
| `/address`, `/scripthash` | UTXO count and balance | full `chain_stats` (2: `/scripthash` as today) | yes |
| `/address/:a/txs`, `/txs/chain[/:last_seen_txid]` | no | yes (2: not for `/scripthash`) | yes |
| `/address/:a/utxo` | yes | yes | yes |
| `/tx/:txid/hex`, `/raw`, `/block/:hash/raw` | raw buffer | raw buffer only | yes |
| `/address-prefix/:prefix` | no | 2 only | yes |
| Mempool routes, `/fee-estimates` | yes | yes | yes |
| `POST /tx` | no | no | no |

**The pruned variants' gaps,** for transactions older than the raw
buffer (its newest ~280 blocks stay byte for byte):

- `witness` and `inner_witnessscript_asm` are empty;
- `scriptsig` and `scriptsig_asm` lack the signatures;
- OP_RETURN outputs show their type, without the data in `scriptpubkey`
  and `scriptpubkey_asm`.

Everything else is byte for byte Esplora's.

## Building it

- **Applying a block:** the UTXO set's apply already knows each input's
  spent output as (F, vout), so its O is first(F) + vout. Per output:
  one address lookup (to find or add its S) and a history entry; per
  input: a spender and a history entry. Not priced yet.
- **Check before dropping:** a txid hashes the non-witness bytes,
  signatures included. Once they're dropped, the store can't be checked
  against the txid trie again, so each transaction is checked before
  it's compacted, as the raw upload checks each against the trie today.
- **Backfill:** the history before the store starts has to be uploaded
  once. The pruned variants need the non-witness bytes (505 GB) to check
  the txids; the lossless one, every byte (796 GB). Ingress alone, at
  2,000 cycles a byte, is about 1,000T and 1,600T cycles. Hashing and
  inserts aren't priced yet.

## Size estimates

### Method

- **The node:** our Bitcoin Core 32.1, at height 980,664 on 2026-12-18:
  1,498,746,119 transactions (`getchaintxstats`), 901.9 GB of block and
  undo files (`size_on_disk`).
- **The sample:** every 100th block (heights 50, 150, …, 980,650), 9,807
  blocks, parsed and re-encoded by
  [sample.py](../scripts/chain-size/sample.py), once per mode:
  `lossless`, and `pruned` (witnesses dropped).
  [estimate.py](../scripts/chain-size/estimate.py) scales them by 100,
  takes the signatures and OP_RETURN data out of the pruned run, and
  adds the indexes. The runs' output is in
  [results/](../scripts/chain-size/results/); they reproduce with
  `sample.py lossless 100 50 lossless-100.json 980679`, the same with
  `pruned`, and `estimate.py lossless-100.json pruned-100.json`.
- **The check:** the sample's transaction count, scaled, is within 0.4%
  of the node's.
- **Per-script data is counted before deduplication** and multiplied by
  the share of new scripts, 1 − reuse.

### The chain

796 GB of blocks: 1.50B transactions, 3.63B inputs, 4.07B outputs.

| Field | GB | Share |
|---|---:|---:|
| Witnesses | 288.8 | 36.3% |
| scriptSigs (with their lengths) | 208.4 | 26.2% |
| Prevouts (txid and vout) | 130.6 | 16.4% |
| Output scripts (with their lengths) | 104.4 | 13.1% |
| Amounts | 32.6 | 4.1% |
| Sequences | 14.5 | 1.8% |
| Version, counts, locktime, segwit marker, headers | 17.0 | 2.1% |

- **Signatures:** 3.61B ECDSA signatures, 257.5 GB; 1.67B of them in
  scriptSigs (119.2 GB), the rest in witnesses.
- **Inscriptions:** 114M reveals, 46.6 GB of tapscripts. zlib shrinks
  them by 10% only: most are images, already compressed.

| Input class | Count | scriptSig + witness |
|---|---:|---:|
| P2PKH | 1,401M | 155.4 GB |
| P2WPKH | 1,038M | 112.4 GB |
| P2SH-P2WPKH | 519M | 68.2 GB |
| P2TR script path, inscriptions | 114M | 58.2 GB |
| P2SH-P2WSH | 143M | 37.6 GB |
| P2SH | 129M | 33.6 GB |
| P2WSH | 61M | 14.5 GB |
| P2TR key path | 202M | 13.6 GB |
| P2TR script path, other | 5M | 3.1 GB |
| Other, P2PK, coinbase | 15M | 0.3 GB |

| Output type | Count | Script bytes |
|---|---:|---:|
| P2PKH | 1,446M | 36.1 GB |
| P2WPKH | 1,076M | 23.7 GB |
| P2SH | 791M | 18.2 GB |
| P2TR | 373M | 12.7 GB |
| OP_RETURN | 306M | 6.9 GB |
| P2WSH | 63M | 2.1 GB |
| P2A, P2PK, bare multisig | 17M | 0.5 GB |

### Compaction

GB, without indexes, at 55% reuse (1.69B distinct scripts):

| Part | Raw | Lossless | Pruned |
|---|---:|---:|---:|
| Input bodies: signatures, witnesses, other pushes | 497.1 | 309.6 | 0.3 |
| Spent outputs (O) | 130.6 | 18.1 | 18.1 |
| Codes: sequences and input classes | 14.5 | 3.9 | 3.9 |
| Output scripts (S), OP_RETURN inline | 104.4 | 26.4 | 19.4 |
| Amounts | 32.6 | 12.3 | 12.3 |
| Transaction heads, sizes | 16.9 | 5.3 | 9.6 |
| Block headers, coinbases | 0.1 | 0.2 | 0.1 |
| Script records | | 38.0 | 38.0 |
| Pubkeys, redeem and witness scripts, once per script | | 58.4 | 34.1 |
| **Data** | **796.1** | **472.3** | **135.9** |

- **The largest savings,** lossless: prevouts to 5-byte numbers
  (−113 GB), pubkeys and redeem scripts once per script (about −70 GB),
  scripts by number (−40 GB), signatures as r ‖ s (−23 GB), amounts
  (−20 GB).
- **What lossless can't shrink:** signatures (about 248 GB as r ‖ s) and
  the inscriptions and other script-path witnesses (61 GB).
- **The pruned variants** drop 289 GB of witnesses, 119 GB of scriptSig
  signatures and 7 GB of OP_RETURN data. The largest part left is the
  script table.

### Totals

| | Reuse 40% | 55% | 65% |
|---|---:|---:|---:|
| Distinct scripts | 2.26B | 1.69B | 1.32B |
| **1. Pruned:** added | 269 GB | 236 GB | 214 GB |
| in all | 352 GB (328 GiB) | 319 GB (297 GiB) | 297 GB (277 GiB) |
| **2. Pruned, address trie:** added | 280 GB | 244 GB | 220 GB |
| in all | 364 GB (339 GiB) | 328 GB (305 GiB) | 304 GB (283 GiB) |
| **3. Lossless:** added | 639 GB | 591 GB | 559 GB |
| in all | 722 GB (672 GiB) | 674 GB (628 GiB) | 643 GB (599 GiB) |

Standalone, without block_explorer's txid trie: 57 GB more than "added"
(txids 48 GB, their lookup 9 GB).

### Growth

From the newest era of the sample (heights 950,000 to 980,679: 307
sampled blocks, about 30,700 blocks), scaled to 52,560 blocks a year,
at 55% reuse:

| A year | GB |
|---|---:|
| Raw blocks | 85.5 |
| Txid trie (245M transactions) | 11.3 |
| **1. Pruned:** added | 24.5 |
| with the txid trie | 35.9 |
| **2. Pruned, address trie:** added | 25.5 |
| with the txid trie | 36.8 |
| **3. Lossless:** added | 65.7 |
| with the txid trie | 77.1 |

- **Storage grows** by about 0.9T a day each year for variant 1, and
  2.0T for variant 3.
- **Transactions are many and small in this era:** 245M a year, against
  about 170M a year from height 800,000 to 950,000 (158M to 166M per
  50,000 blocks). The newest era's script reuse may differ from the
  chain's.
- **The txid trie's cap** of 2^31 transactions leaves 649M, about 2.6
  years at this rate.

### Uncertainties

- **Script reuse** is the largest: the sample can't tell whether an
  output's script appeared before. The revealed pubkeys and scripts are
  counted with the same rate, though spends may reuse scripts more or
  less than outputs do. Counting distinct scripts exactly
  takes a full pass over all blocks (a HyperLogLog sketch), a few hours
  on the node.
- **Data-structure slack** isn't counted: free space in regions, the
  trie's partly used nodes, the hash map's empty slots beyond 85%. Likely
  5–15% more.
- **Index widths** are 5 bytes throughout. Delta coding in the history
  lists, and 4-byte S while scripts stay below 2^32, would save some.
- **The address trie's rate** assumes the txid trie's 0.66 internal
  nodes per key, from random keys; payloads are hashes, so they spread
  the same way.
