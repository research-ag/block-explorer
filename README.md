# block-explorer

A Bitcoin block explorer running on the Internet Computer. It keeps the
Bitcoin header chain with full reorg support, a canonical transaction
index, stored coinbases and a recent raw-transaction buffer, the live UTXO
set with an undo log, per-transaction records, and a mempool with conflict
tracking. It serves the Esplora-compatible HTTP API, a typed Candid query
for the frontend, and Prometheus metrics.

Four canisters:

| Canister         | Source                              | Role                                                  |
| ---------------- | ----------------------------------- | ----------------------------------------------------- |
| `block_explorer` | [src/block_explorer/main.mo](src/block_explorer/main.mo) | All chain, block-body, raw-upload, UTXO-set and mempool state. Serves the Esplora HTTP API, the typed query `get`, and `/metrics`. |
| `header_fetcher` | [src/header_fetcher/header_fetcher.mo](src/header_fetcher/header_fetcher.mo) | Timer-driven reconciler that pushes missing headers to `block_explorer` via HTTPS outcalls. |
| `frontend`       | [frontend/](frontend/)              | Static asset canister serving the browser SPA.        |
| `verifier`       | [verifier/](verifier/README.md)     | Rust signature verifier for script checks collected by the mempool. Deployed on mainnet as `74vyd-jyaaa-aaaag-azlmq-cai`, on `block_explorer`'s subnet. |

The former separate `block_bodies` canister is gone: body/txid indexing now
lives in `block_explorer` (see `Chain.mo` and the `push_body*` methods).

Canister wiring is in [icp.yaml](icp.yaml); the verifier's build and recipe
are in [verifier/canister.yaml](verifier/canister.yaml). `header_fetcher`
resolves `block_explorer`'s principal at startup from the
`PUBLIC_CANISTER_ID:block_explorer` env var. The verifier's principal is the
constant `VERIFIER` in `main.mo`.

The UTXO set design and calibration are in
[docs/utxo-set-spec.md](docs/utxo-set-spec.md), and the long-script
allocator is in [docs/buddy-alloc-spec.md](docs/buddy-alloc-spec.md).

---

## 1. `block_explorer` storage layout

All persistent state is in top-level stable values restored directly by EOP
on upgrade. The main pieces are `chain : Chain.State`, `raw :
RawBlocks.State`, and stable values for the UTXO set (`engine`), its undo
log (`undoLog`), deletion index (`spentIndex`), per-transaction records
(`txRecords`), and stable conflict/double-spend logs.

### 1.1 Chain state — headers, forks, uploaders ([Chain.mo](src/block_explorer/Chain.mo))

- **`headerTrie`** — a `mo:stable-trie` `Enumeration` holding **only the
  canonical chain**, in height order (index == height, index 0 = genesis).
  - **Key**: 28 bytes. Bitcoin's max consensus target is `0x1d00ffff`, so
    the top 4 bytes of any valid hash are zero; those are dropped in
    internal little-endian order and re-padded on read. External callers
    always see 32-byte hashes. A lookup of a hash whose trailing bytes are
    non-zero (such as a txid) simply returns `null`.
  - **Value**: an 80-byte [HeaderValue](src/block_explorer/HeaderValue.mo):
    `version`, `firstTxIndex` (F, the global index of the block's first
    transaction), `height`, 16-byte `cumWork`, `firstSeen`, `coinbaseEnd`,
    and the raw header's `merkle`, `time`, `bits`, `nonce`. No `prev_hash`
    is stored: the parent of index `i` is the key at index `i - 1` (zero
    for genesis).
  - Root arity 4^9, `pointer_size = 3` (up to 2^23 ≈ 8.4 M headers).
- **`forks`** — a `heaviest-chain` `ForkStore` holding every non-canonical
  block in full (header fields, height, cumulative work, first-seen, and
  optionally its `ForkBody`: txids, `firstTxIndex` (global F), coinbase
  bytes on heap).
  Fork bodies are kept on heap; canonical body/coinbase bytes live in the
  trie/region below.
- **`reorgLog`** — stable `List` of `ReorgEvent`s.
- **`uploaders`** — the uploader registry: a `BlobEnumeration` of
  principal ↔ id, per-id push-ordered block-hash lists for non-anonymous
  uploaders, a hash→id map, and only an `anonymousCount` for the anonymous
  principal (whose individual blocks are intentionally not tracked).
  Genesis is seeded with the canister's own principal on fresh install.
- **`coinbasesRegion`** — a stable `Region` holding the witness-stripped
  coinbase bytes of canonical blocks back-to-back; each block's end offset
  is stored in its `HeaderValue` (`coinbaseEnd`). Fork coinbases are on
  heap; promotion/demotion moves bytes between the region and the fork
  body. `coinbaseBackfillCursor` tracks the lowest height not yet stored.

### 1.2 Transaction index and block bodies

- **`txTrie`** — a `mo:stable-trie` `Enumeration` over canonical transaction
  ids: 32-byte key (internal LE) → 3-byte LE block height. Its enumeration
  index is the transaction's global canonical serial number `F`; a block's
  `firstTxIndex` (in `HeaderValue`) is the global `F` of the block's first
  transaction. A transaction's position within its block is its global
  txid-trie index minus `firstTxIndex` (`Chain.canonicalLocation`).
  Root arity 4^14, `pointer_size = 4` (up to 2^31 txids).
- Canonical bodies must be uploaded in strict height order (genesis first)
  through `push_body` or chunked `push_body_chunk`; fork bodies can be
  stored once their parent's body is known.
- `push_body` verifies the supplied txids against the header's merkle root,
  binds the coinbase (> 64 bytes and dSHA equal to `txids[0]`), and rejects
  mutated lists (CVE-2012-2459). `push_body_chunk` instead verifies each
  chunk against the root with a right-peaks proof using `merkle`'s
  `Chunks.Verifier`, accepting txids into `txTrie` as chunks arrive; the
  next expected block/offset is `txid_tip()`.
- **BIP30 duplicates**: the two historical single-tx duplicate-coinbase
  blocks, heights 91,722 and 91,842, are stored compressed — their `F` is
  recorded, their txid segment has width zero, and their sole txid is
  recovered from the header's merkle root. The duplicate coinbase txids are
  attributed by `txTrie` to heights 91,880 and 91,812 respectively. Any
  other cross-block duplicate txid traps on insert.
- On reorg, canonical bodies above the fork point are extracted from
  `txTrie` into the demoted fork records; promoted fork bodies are appended
  back in order.

### 1.3 Raw uploads, block records, UTXO set, undo log, records

- **`raw : RawBlocks.State`** ([RawBlocks.mo](src/block_explorer/RawBlocks.mo))
  handles the wtxid upload and raw-transaction upload, starting at height
  `H0 + 1` (H0 is `max(481824, newest indexed body height)` when the raw
  state is first created). When the snapshot engine is wired, `restartAt`
  moves the upload cursor and records back to the snapshot height S, above
  H0.
  - The wtxid upload keeps `Wtxids` by block hash at most `AHEAD = 6`
    blocks ahead; the first chunk carries witness root `W` and the witness
    reserved value, checked against the coinbase's witness commitment.
  - The raw-transaction buffer is a 512 MiB ring (`RING_BYTES`). Per-block
    bytes are indexed by block hash; transactions over `PIECE` (1 MiB) are
    uploaded as `#tail` / `#middle` / `#head` pieces with SHA-256
    midstates. A transaction the mempool already holds may be sent as a
    `#mempool` placeholder, verified by the mempool's wtxid for that
    position.
  - Per-block records live in a stable `Region`: 122 bytes per block above
    H0 (fees, fee rates, size, weight, witness reserved value, etc.).
  - `push_raw` only stores (up to `RAW_AHEAD = 2` blocks above the newest
    applied block); applying is done by a chain of self-calls (`step`,
    budgeted by `BlockEngine.APPLY_LIMIT = 20B` instructions), started by
    `push_raw`, `resume`, header pushes that set an undo mark, or a
    0-second timer at start. `expected_next()` and `status()` expose the
    upload/apply cursors.
- **UTXO set** ([UtxoSet.mo](src/block_explorer/UtxoSet.mo),
  [BlockEngine.mo](src/block_explorer/BlockEngine.mo)): five
  `stable-trie` maps (`utxos`, `utxosHigh`, `large`, `addr20`,
  `addrOther`) plus a buddy allocator for long scripts. Entries are 18
  bytes; each address record holds the script once and a circular doubly
  linked list of its UTXOs. The set is initialized from a pinned snapshot
  (`SnapshotPin.PIN`) loaded in chunks via `load_chunk` with proofs against
  the pinned root; `BlockEngine` then applies each stored raw block.
  Applying checks spent outpoints exist, no overspend, and coinbase reward
  ≤ subsidy + fees; a failed check undoes the block and flags it invalid.
- **`undoLog : ?UndoLog.State`** ([UndoLog.mo](src/block_explorer/UndoLog.mo)):
  the changes made by the last `WINDOW = 100` applied blocks, stored in a
  256 MiB stable ring. Reorgs undo from the newest log backwards; long
  scripts of deleted address records are freed late via a pending queue.
  A reorg below the window (or displacing the snapshot block) halts the set.
- **`spentIndex : ?DeletionIndex.State`** ([DeletionIndex.mo](src/block_explorer/DeletionIndex.mo)):
  per-block sorted 16-byte entries mapping deleted address keys to their
  log position, plus a 32 KiB Bloom filter per block. It lets `/tx/:txid`
  recover spent output scripts within the undo window; it indexes blocks
  whose logs opened after the index was created.
- **`txRecords : TxRecords.State`** ([TxRecords.mo](src/block_explorer/TxRecords.mo)):
  one 4-byte record per transaction applied from `F₀`, kept forever in a
  stable `Region`: seconds pending before its block (or longer/not seen)
  plus history flags (versions replaced, double-spend, other witness,
  BIP125). Undo truncates records back to the undone block's first `F`.
- **`ratesFrom : ?Nat`** marks the first block whose stored fee rates
  follow Core's `getblockstats` (percentiles by weight); the rates of
  earlier records are not served. Rates are stored in milli-sat/vB
  (saturating at 2^32−1). Records written before that precision came
  (2026-12-15) hold whole sat/vB × 1000. HTTP block routes round down to
  whole sat/vB; the typed query returns the milli-sat/vB rates as stored.

### 1.4 Mempool state

- The mempool (`Mempool.mo`) is on the heap and **transient**: an upgrade
  drops its transactions, and the mempool uploader resends the node's
  mempool. Its per-transaction records (`txRecords`) and the double-spend
  logs survive.
- It stores raw transactions, outputs, a spent-by map, parent/child links,
  conflict groups (up to `GROUP_LIMIT = 25` versions per group), lost
  versions kept for `LOST_KEPT = 24h`, and ranking/projection indexes. The
  global cap is `CAP_BYTES = 100 MB`; when full, the lowest package fee
  rates are evicted with their descendants where possible.
- Admission enforces Core v31's cluster limits: transactions linked
  directly or indirectly are at most `CLUSTER_LIMIT = 64` and at most
  `CLUSTER_WEIGHT = 404_000` weight (101,000 vB, checked with sigops),
  returning `too-large-cluster` otherwise. What counts is what Core's
  mempool would hold with the newcomer in: a fee bump takes the place of
  the versions it replaces, and versions that lose use none of the 64 (if
  one later wins, its cluster can exceed 64 and nothing more joins it).
- A transaction below the min relay fee (100 sat/kvB), such as a zero-fee
  Lightning commitment, comes in only with a child that pays for it: the
  very next transaction of the same `push_mempool` batch must spend it, and
  the two together must pay that fee. Both are admitted or neither is, and
  nothing is remembered between calls. A transaction that pays no fee may
  have one dust output, which whatever spends that transaction must spend
  too while it is unconfirmed (Core's ephemeral dust). If the child leaves
  the mempool later, the parent stays, as in Core. What still differs from
  Core's package rules is in [docs/utxo-set-spec.md](docs/utxo-set-spec.md),
  “A parent its child pays for”.
- Separately, the losing versions in a family are bounded: a transaction
  has at most `FAMILY_LIMIT = 100` stored descendants, counting every
  version. Over it, the lowest package fee rates go, each with its
  descendants; a newcomer that would lose itself pushes out only what
  ranks below it or is rejected. During a block in progress, what it has
  applied still counts among ancestors and the family's 100 (since an
  undo puts it back) but does not link clusters.
- Persistent beside it: `doubleSpends : Mempool.Log` (capped at 100 MB;
  versions a block double-spent) and `reorgedSpends : Mempool.Reorged`
  (those a block had confirmed before a reorg undid it).
- Hash indexes are reseeded from `raw_rand` at every start.
- Admission uses Core's standard policy (`Policy.mo`), collects signature
  checks with `bitcoin-primitives`' interpreter, and has the Rust verifier
  verify them (`verify_paid`, at most 2,500 verifications per call, 5B
  cycles deposit).
- Reorg re-entry: transactions of a block undone after being applied whole
  wait in `Returning` with their `txRecords` history; the apply chain tries
  them through the admission filter, parents first, before applying the new
  branch's blocks. Children of a transaction that does not come back are
  evicted. A returning parent is rejected if more than 63 transactions are
  linked below it in the mempool (its cluster limit with itself).

### 1.5 Hashes

Internally everything is in Bitcoin "internal" little-endian order (what
`dSHA256` produces and the wire format uses). Big-endian display hex is
produced only at Candid/HTTP boundaries (`*_be_hex`, JSON routes).

---

## 2. Memory cost

The dominant consumers and their bounds:

| Structure | Cost / bound |
| --- | --- |
| Canonical header trie | 28-byte key + 80-byte value per canonical block, trie overhead; root 4^9; `pointer_size = 3` caps at 2^23 ≈ 8.4 M headers |
| Fork store | Non-canonical headers in full; fork bodies (txids + coinbase) on heap |
| Txid trie | 32-byte key + 3-byte height per canonical txid; fixed ~1 GiB root at arity 4^14; `pointer_size = 4` caps at ~2.1 B txids; height value caps at 2^24 blocks |
| Coinbases region | Witness-stripped canonical coinbase bytes (variable, a few hundred bytes per block) |
| Raw uploads | 512 MiB ring + 122-byte record per block above H0 + heap maps/staging |
| UTXO set | 18-byte UTXO entries, 37/49-byte address records + fixed roots (4^14, 4^14, 4^13) + buddy allocator. The spec's sizes are for height 978,844: ~162 M UTXOs and ~59.8 M address records (the pinned snapshot is at 979,170). On mainnet the whole canister, not only the set, uses about 81 GB of stable memory and 2 GB of heap (2026-12-17); a canister snapshot, while one is kept, adds as much again |
| Undo log / deletion index | 256 MiB ring; 100-block window; deletion index ~16 B per deleted address plus 32 KiB filter per block |
| Tx records | 4 bytes per applied transaction, retained permanently from F₀ |
| Mempool | Transient heap, capped at 100 MB of transaction bytes; double-spend log capped at 100 MB stable |

The build in [mops.toml](mops.toml) passes `--max-stable-pages 2097152` to
raise moc's stable-memory ceiling. See
[docs/utxo-set-spec.md](docs/utxo-set-spec.md) for detailed sizing and
calibration.

---

## 3. What is stored and what is not

Stored:

- Every accepted header, canonical or fork, with uploader and first-seen
  metadata.
- The canonical txid index (`txTrie`), canonical bodies' `F`, fork bodies'
  txids and coinbases, and every canonical coinbase witness-stripped (with
  witness reconstruction from the raw record or scanned reserved values
  where needed).
- The newest 512 MiB of raw blocks (transactions, displaced blocks until
  the ring overwrites them), per-block size/weight/fee records, wtxid
  upload staging, the live UTXO set, the last 100 applied blocks' undo logs
  and deletion index, and per-transaction pending/history records.
- Mempool transactions and conflict history (transient), plus persistent
  double-spend logs.

Not stored:

- Full transaction/address history: there is no address transaction list
  and no spent graph beyond the undo log window and mempool.
- Raw transactions older than the 512 MiB ring, except canonical
  coinbases; full block bytes outside the ring.
- UTXO history outside the 100-block undo window; transactions older than
  the deletion index's coverage have no prevout JSON.
- Big-endian display hashes or JSON/address encodings; these are produced
  on demand.

---

## 4. `block_explorer` public API

### Update calls

- `push_header(raw_header : Blob)` — push one 80-byte raw header. Returns
  `Result<{ height; hash : Blob; is_canonical; reorg_depth }, Text>`.
- `push_header_hex(raw_hex : Text)` — hex convenience wrapper returning the
  same with a big-endian `hash_be_hex`.
- `push_headers(headers : [Blob])` — batch push in order; stops at first
  error or when heap reaches 1 GiB. Returns
  `Result<{ accepted; tip_height; last_error }, Text>`: `#ok` also for a
  batch that stopped early (the reason is in `last_error`), `#err` for one
  over `MAX_PUSH_BATCH = 20_000` headers.
- `push_body(block_hash_internal : Blob, txids : [Blob], coinbase_tx : Blob)`
  — index a block body against its stored merkle root and coinbase.
- `push_body_chunk(block_hash_internal, start, txids, proof)` — chunked
  canonical body upload. `start` is `#coinbase_tx` for the first chunk and
  `#offset` afterwards; `proof` is the right-peaks proof for the leaves
  after the chunk (empty for the last chunk).
- `push_bodies(batch : [(Blob, [Blob], Blob)])` — batched `push_body`;
  returns `Result<{ accepted; duplicate; last_error }, Text>`, `#err` only
  for an empty batch.
- `push_coinbases_backfill(start_height, coinbases)` and
  `push_fork_coinbase(block_hash_internal, coinbase)` — coinbase backfill.
- `push_wtxids(block_hash_internal, start, wtxids, proof)` — wtxid chunks,
  verified against the witness root.
- `push_raw(block_hash_internal, pos, entries)` — raw transaction chunks
  (`#whole`, `#head`, `#middle`, `#tail`, `#mempool`); only stores, then
  starts the apply chain.
- `resume()` — start the apply/re-entry chain if none runs and work is
  pending.
- `load_chunk(index, chunk, proof)` — one snapshot chunk for the UTXO set.
- `push_mempool(txs : [Blob])` — batch of raw transactions, parents first;
  filter + signature collection + paid verifier call + admission, returning
  per-transaction verdicts.

`system func inspect` mirrors the input validation of pushes at ingress so
malformed first calls are rejected cheaply.

### Query calls

- `get(req : QueryRequest)` — the typed query: one call for all a view
  needs, read from one state. Parts are optional fields: `chain` (tip,
  block count, forks, txid status, txid tip), `sync` (status,
  expected_next, cycles, spent-index/rates/records start), `uploaders`,
  `blocks`, `block` (with optional paginated txs, siblings, summary,
  mediantime), `txs` (by txid, internal order, with prevouts, spent flags,
  mempool placement/conflicts/records), `script` (unspent count/sum and
  UTXO page, both from the confirmed set alone, and mempool stats),
  `mempool`, `mempool_summary`, `mempool_page`, `mempool_blocks`
  (projected blocks + fee estimates), and `double_spends`. The reply
  always carries `state_time` and the tip, and returns raw
  bytes/scripts/amounts (no hex, addresses, names, or JSON). Limits and
  errors are in [docs/utxo-set-spec.md](docs/utxo-set-spec.md), “After
  Stage 1: the typed query”, and `main.mo`/`Query.mo`.
- `get_view(height : ?Nat)` — tip + total + forks + canonical block at
  height + all siblings at that height.
- `get_by_hash(hash_be_hex : Text)` — single-block lookup.
- Every `BlockInfo` carries `coinbase_scriptsig` (when known) and
  `witness`: W (internal byte order) and the witness reserved value from
  the block's raw record, `uncommitted` for a stored block without a
  witness commitment, or `none` without a record.
- Body/tx queries: `tx_count_of(height)`, `tx_count_of_hash(hash)`,
  `get_body(height)`, `lookup_txid(txid)` (canonical height + fork hashes),
  `find_tx(txid_be_hex)`, `txid_at_index(index)`, `block_txids(hash,
  offset, limit)` (cap 1000), `bodies_next_height()`,
  `total_indexed_txids()`, `txid_tip()`, `txid_status()`,
  `get_coinbase(height)`, `get_fork_coinbase(hash_be_hex)`,
  `coinbase_backfill_status()`.
- `have_hashes(hashes_be_hex : [Text])` — batched membership check (capped
  at 50 000), used by `header_fetcher` and push pre-filters.
- `rehash(start, n)`, `uploader_leaderboard(top)`,
  `blocks_by_uploader(p, offset, limit)`, `reorg_log(offset, limit)`.
- `header_db_memory_stats()` — stable-trie bytes/leaf/node counts of the
  canonical header trie.
- `status()` — upload/apply/undo/mempool state; `expected_next()`,
  `raw_held(block_hash_internal)`.
- `dump_page`, `check_page`, `check_totals` — UTXO set dump/invariant
  checks.
- `script_checks(req)` — signature checks and instruction counts for a
  transaction whose prevouts are served (the undo window covered by the
  deletion index).
- Mempool queries: `mempool_precheck(txs)`, `mempool_inspect(txs)`,
  `mempool_txids(start, max)`, `mempool_entry(txid)`.
- `cycles_balance()`.
- `http_request(req)` and `http_request_streaming_callback(token)`.

### HTTP routes

Via `http_request`, uncertified, on the raw domain (for example
`https://<canister-id>.raw.icp0.io/api/blocks/tip/height`). Routes under
`/api/` follow Blockstream's Esplora API (formats, status codes and error
texts as its electrs backend):

- `GET /metrics` — Prometheus exposition.
- `GET /api/blocks/tip/{height,hash}`.
- `GET /api/blocks` / `GET /api/blocks/:start_height` — 10 blocks ending at
  the tip or start height, descending.
- `GET /api/block-height/:height` → canonical hash.
- `GET /api/block/:hash`, `/header`, `/status` — Esplora schema.
  `tx_count` appears once the block's body is indexed; `size` and `weight`
  once the raw upload has stored the block (above start height H₀),
  omitted before. Mempool.space's fee fields (`extras`: `totalFees`,
  `medianFee`, `feeRange`) appear once the UTXO set has applied it (above
  snapshot height S) and from `ratesFrom`: per-transaction rate is fee ×
  4000 / weight in milli-sat/vB in the record, percentiles weighted by
  weight, rounded down to whole sat/vB for HTTP. The typed query `get`
  keeps the exact milli-sat/vB rates.
- `GET /api/block/:hash/txids` (JSON array, block order) and
  `/api/block/:hash/txid/:index` (text) — canonical and fork blocks whose
  body is stored; 404 otherwise (a block mid-chunked-upload has no txids
  yet).
- `GET /api/tx/:txid/status` — `{confirmed, block_height, block_hash,
  block_time}` from the canonical txid index, or `{"confirmed":false}`
  for a txid not in a complete canonical block (including mempool txs).
- `GET /api/tx/:txid/merkle-proof` (Electrum `get_merkle`:
  `{block_height, merkle, pos}`) and `/api/tx/:txid/merkleblock-proof`
  (bitcoind `gettxoutproof` hex), from the block's txids.
- `GET /api/tx/:txid/hex` / `/raw` — raw transaction bytes: any transaction
  while the 512 MiB raw buffer holds its block, mempool transactions while
  held, and every canonical block's coinbase. Coinbases are stored
  witness-stripped; a coinbase with a witness commitment (segwit active,
  height 481 824+) gets its witness reserved value from the block record
  or a scanned value where available (the rule is in the header of
  [src/block_explorer/Esplora.mo](src/block_explorer/Esplora.mo)); 404
  when neither has it.
- `GET /api/block/:hash/raw` — the block's bytes while the raw buffer holds
  it. Bodies over a 3 MiB reply (here or in `/tx/.../hex`, `/raw`) are
  streamed in pieces via `http_request_streaming_callback`.
- `GET /api/tx/:txid` — Esplora transaction JSON (`vin` with `prevout`,
  `vout` with disassembly/script types/addresses, `size`, `weight`, `fee`,
  `status`): for mempool transactions; for coinbases whenever `/hex`
  serves them; and for other transactions through the undo log/deletion
  index (see below).
- `GET /api/mempool/txids` (404 if the mempool holds over 10,000
  transactions; use Candid `mempool_txids` to page) and
  `/api/mempool/recent` — the 10 newest admitted.
- `GET /api/mempool`, `/api/fee-estimates` — mempool count/vsize/fees/
  histogram and fee estimates (projected blocks 1–3; targets up to 1008).
  Also `/api/address/:address/txs/mempool` and
  `/api/scripthash/:hash/txs/mempool` (newest 50).
- Conflict/replacement routes: `/api/tx/:txid/conflicts`,
  `/api/mempool/replacements`, `/api/v1/tx/:txid/rbf`,
  `/api/v1/replacements`, `/api/mempool/double-spends[/reorged]` and
  `.../:last_seen_txid` (pages of 25, newest first).

From the UTXO set (503 with the reason while the set loads, is halted, or
is in transition after a reorg):

- `GET /api/address/:address` and `/api/scripthash/:hash` — Esplora stats:
  `chain_stats` has `funded_txo_count`/`funded_txo_sum` equal to the UTXO
  count and balance, spent counts/sums zero, `tx_count` null;
  `mempool_stats` comes from the counted mempool transactions (or zeros
  without a mempool view).
- `GET /api/address/:address/utxo` and `/api/scripthash/:hash/utxo` —
  as the mempool leaves them, like electrs's: without the outputs a
  counted mempool transaction spends, with those one creates and none
  spends (`"confirmed":false`). Newest first, so the unconfirmed come
  before the confirmed. Paged with `?limit=` (default and most 500) and
  `&after=<txid>:<vout>` (last of the previous page). That still works if
  the output has been spent in the mempool since; it is a 400 (start over)
  once a block has spent it or its transaction has left the mempool
  unmined. If a page ends in an unconfirmed output and the tip moves
  before the next, start over too, or outputs may repeat or be missed.
- `GET /api/tx/:txid/outspend/:vout` and `/api/tx/:txid/outspends` —
  whether each output is spent. Confirmed outputs answer
  `{"spent":true}` without the spender; where the transaction's bytes are
  stored (raw buffer, coinbase, or mempool transaction), unspendable
  outputs are unspent and a vout past the end is 404. An output spent in
  the mempool answers with `{spent:true, txid, vin, status}`. `/outspends`
  needs the output count (404 if unknown or over 10,000 outputs).

From the undo log and deletion index (the last 100 applied blocks it
covers; 404 saying why for older/uncovered blocks, 503 as above):

- `GET /api/tx/:txid` — Esplora JSON with each input's `prevout` and the
  fee, for transactions in the indexed window (coinbases excepted: served
  at any height).
- `GET /api/block/:hash/txs` and `/api/block/:hash/txs/:start_index` —
  pages of 25, electrs's start-index rules; fork blocks are 404.

A block whose body isn't completely indexed (above the body tip, or
mid-chunked-upload) has no txids yet, and its txids count as unconfirmed.

Instructions per request on a block of 10 000 txids (16 600, about the
most a block can hold, in parentheses): `merkle-proof` and
`merkleblock-proof` 0.28 B (0.47 B), almost all the tree's hashing;
`txids` 0.17 B (0.28 B); the other header/txid routes under 1 M. The query
limit is 5 B; the mempool view's reads stop at the query budget and those
routes answer 503 instead of overshooting. Every response carries
`x-instructions`, the instructions its query used (a streamed body's later
pieces carry no headers). The full route set and not-implemented routes
are listed at the top of
[src/block_explorer/Esplora.mo](src/block_explorer/Esplora.mo).

---

## 5. `header_fetcher` design

See top-of-file comment in
[src/header_fetcher/header_fetcher.mo](src/header_fetcher/header_fetcher.mo).
The recurring timer is **not armed automatically**: `startTimer(seconds)`
starts it, `stopTimer()` stops it, and the interval is persisted as
`timerSeconds` and re-armed on upgrade/start. In production it is typically
run at 30 seconds, alternating providers (`blockstream.info` and
`mempool.space`) by tick count so each is hit about once a minute.
`tick_now()` runs one tick manually.

Each tick:

0. Call `<api>/blocks/tip/hash` (2 KiB response cap to allow for CDN
   headers). If it matches `lastSeenTipHash` from the previous successful
   tick, the chain hasn't moved and the tick exits here.
1. Otherwise call `<api>/blocks` — up to 10 recent blocks descending, with
   `id`, `height`, and the header fields needed to reconstruct the raw
   header.
2. Pass all 10 hashes to `block_explorer.have_hashes` in one call; the
   highest known hash is the last common ancestor, and everything above it
   is queued.
3. If none of the 10 are known, page back via
   `<api>/blocks/<lowestHeight - 1>` and repeat, bounded by
   `MAX_BATCHES = 100` (up to 1000 blocks of walkback per tick).
4. Walk forwards from `common + 1` using the collected `BlockFields`
   (`version`, `previousblockhash`, `merkle_root`, `timestamp`, `bits`,
   `nonce`), reconstructing each 80-byte raw header locally, and push the
   whole batch in **one** `push_headers` call (raw Blobs, not hex). Bounded
   by `MAX_FORWARD = 100` per tick (well below the explorer's
   `MAX_PUSH_BATCH = 20 000`). No per-height `/block/<hash>/header`
   outcalls.

The fetcher never asks the explorer for its tip: the provider's `/blocks`
gives their tip and `have_hashes` locates ours. Each batch costs one
`/blocks` outcall plus one `have_hashes` inter-canister call; there is at
most one `push_headers` call per tick. Outcalls are non-replicated
(`is_replicated = ?false`) to keep cycle cost predictable.

The JSON parser handles the Esplora-compatible flat `/api/blocks` shape:
brace-depth object splitting and per-field marker search, robust to key
reordering and extra fields.

A 50-entry ring buffer records per-stage outcomes plus persistent
promtracker counters. Observability is exposed by `status()`,
`recent_logs(n)`, `/metrics`, and `timer_seconds`.

---

## 6. Rust verifier

See [verifier/README.md](verifier/README.md). The verifier checks ECDSA,
BIP340 Schnorr, legacy multisig and taproot tweaks / script-path
commitments collected by the explorer's interpreter. It is not fully
stateless: `stats` counts paid calls, checks, verifications and cycles in
the first 64 bytes of stable memory; `since` tracks a counted stretch
across upgrades.

- `verify(checks) : query [bool]` — free and open.
- `verify_paid(checks) : [bool]` — update requiring a 5B-cycle deposit; it
  keeps its cost plus 5% and refunds the rest, refunds all on a trap, and
  traps above 2,500 verifications per call.
- `stats() : query Stats` — counters of `verify_paid`.

`block_explorer` calls `verify_paid` from `push_mempool` and the reorg
re-entry and uses only the returned verdicts. The mainnet deployment is
`74vyd-jyaaa-aaaag-azlmq-cai`.

---

## 7. Persistence and upgrades

Both Motoko canisters (`block_explorer`, `header_fetcher`) persist top-level
stable state automatically. There is no `share`/`unshare` dance and no
`preupgrade`/`postupgrade` hook.

In `block_explorer`, top-level stable values (`chain`, `raw`, `engine`,
`undoLog`, `rawAhead`, `spentIndex`, `ratesFrom`, `txRecords`,
`doubleSpends`, `reorgedSpends`) are restored as-is on upgrade. Startup
statements run at every start, that is on install and on each upgrade;
guards make the one-time parts run once: `initGenesis` is guarded by
`chain.initialized`, and the engine/undo-log/deletion-index/rates switches
create a value only while it is still null (for example, restarting the raw
upload at the snapshot height when the engine is first created, or trapping
an undo-log upgrade that finds a block applied in part). The apply chain is
re-started by a 0-second timer at every start if work is pending, and the
mempool hash indexes are reseeded.

Transient state is rebuilt or dropped on upgrade: the Prometheus renderer,
tracker gauges and cost meters reset; the mempool (transactions, ranking,
conflicts kept in heap) is dropped and must be resent by the uploader, and
the first-seen times of transactions not mined into a `txRecords` record
are lost; `chainStarted`, error fields, and re-entry hold flags reset. The
verifier's stats live in stable memory and survive an upgrade handled by a
compatible version (see `verifier/README.md` for rollback/snapshot rules).

`header_fetcher` persists its counters and `timerSeconds`; `tickInFlight`
is transient, and the timer is re-armed on start from `timerSeconds` when
non-zero. On a fresh install it starts at 0 until `startTimer` is called.

`deployed/` holds the stable-type `.most` snapshots of the deployed
canisters and [deployed/MANIFEST.md](deployed/MANIFEST.md) records deploy
history and dependency versions baked into the stable layout. CI checks
`--stable-compatible` against `deployed/block_explorer.most`; see the
manifest for the update procedure.

---

## 8. Prometheus metrics (`mo:promtracker` 1.0.2)

Both Motoko canisters expose Prometheus metrics. Two design rules apply:

1. **Single source of truth per metric.** Values already maintained for
   operation (chain sizes, tip height, log counts) are `PullValue`s read on
   every scrape, or persistent counters in `header_fetcher` that `status()`
   reads back.
2. **Counters for diagnostics.** Per-call measurements and per-source cost
   counters live in a promtracker `Tracker`; in `block_explorer` that
   tracker is transient, while in `header_fetcher` it is stable and owns
   the diagnostic counters.

### Where metrics are exposed

| Canister | Endpoint | Implementation |
|---|---|---|
| `block_explorer` | `GET /metrics` (via the Esplora `http_request`) | `Esplora.handleWith(..., renderer.renderExposition, req)` |
| `header_fetcher` | `GET /metrics` (via `mo:promtracker/mixins/http`) | `include Http(renderer.renderExposition, "/metrics")` |

System metrics (`cycles_balance`, `rts_memory_size`, `rts_heap_size`,
`canister_version`, …) are added by `renderer.addValue(PT.allSystemMetrics)`
in each actor. Each also calls `renderer.addCanisterLabel(self)` so metrics
carry a `canister="<principal>"` label.

### `block_explorer` metrics

State `PullValue`s:

- `headers_total` — `chain.size()`; `tip_height`; `bodies_height`;
  `uploader_count`.
- `stable_trie_*` families for the canonical header trie (`trie="headers"`)
  and txid trie (`trie="txids"`), with `kind="used"|"total"`.
- Heap fork/reorg stats from `chain.heapStatsValue()`:
  `chain_fork_tips`, `chain_fork_blocks`, `chain_fork_bodies`,
  `chain_fork_longest`, `chain_fork_highest_tip_height`,
  `chain_fork_highest_tip_common_height`, `chain_reorg_count`,
  `chain_reorg_last_common_height`, `chain_reorg_max_displaced`.
- UTXO set: `set_chunks_loaded`, `set_utxos`, `set_blocks_applied`,
  `set_halted`; apply chain: `set_apply_chain_running`, `set_apply_steps`.
- Undo log/deletion index: `set_log_floor`, `set_log_blocks`,
  `set_log_bytes`, `set_undoing`, `set_pending_frees`, `set_blocks_undone`,
  `set_blocks_dropped`, `set_spent_index_blocks`,
  `set_spent_index_entries`, `set_spent_index_from`.
- Mempool: `mempool_txs`, `mempool_bytes`, `mempool_admitted`,
  `mempool_rejected`, `mempool_removed`, `mempool_dropped`,
  `mempool_evicted`, `mempool_gone`, `mempool_expired`, `mempool_trimmed`,
  `mempool_counted`, `mempool_counted_vsize`, `mempool_double_spends`,
  `mempool_double_spends_bytes`, `mempool_double_spends_dropped`,
  `mempool_double_spends_reorged`, `mempool_returning`,
  `mempool_returning_untried`, `mempool_reentered`,
  `mempool_reentry_held`.
- Transaction records: `tx_records`, `tx_records_from`.

Transient `Tracker` gauges (watermark hold-down 62 s, reset on upgrade):
batch heap/processed-count gauges for headers and txids; instruction gauges
for `push_body`, `push_body_chunk`, `load_chunk`, `push_raw` and applied
steps. Cost `Meter` counters add `cost_{messages,instructions,
allocation_bytes,gc_instructions,argument_bytes}_total` labelled by
`source` (`header`, `txids`, `coinbase`, `wtxids`, `raw`, `apply`, `chain`,
`reentry`, `reentry_callback`, `mempool`, `mempool_callback`, `load`,
`other`), plus `verifier_calls_total`, `verifier_checks_total` and
`verifier_cycles_paid_total`.

### `header_fetcher` metrics

A persistent `Tracker` (`pt`) owns the diagnostic counters; `status()`
reads them back. The tracker is registered via `renderer.addValue(pt.toValue())`.

Cumulative event counters (added with `Counter.add`):

- `ticks_total` — tick bodies actually run (skipped ticks not counted)
- `ticks_skipped_total` — ticks that found `tickInFlight = true`
- `stage_blocks_ok_total` / `stage_blocks_err_total`
- `stage_header_ok_total` / `stage_header_err_total`
- `stage_push_ok_total` / `stage_push_err_total`

“Last value” registers (set with `Counter.set` each tick):

- `last_tick_at_ns`, `last_success_at_ns`
- `last_provider_tip`, `last_fetched_height`

PullValues: `log_total`, `log_capacity`, and `timer_seconds` (the persisted
timer interval, 0 when stopped).

---

## 9. Repository tooling

- [scripts/body-uploader/](scripts/body-uploader/) — TypeScript/Node
  uploaders for block bodies/txids (chunked proofs), wtxids and raw
  transactions (including mempool placeholders), and the mempool uploader
  (a ZMQ/poll stream plus periodic passes with precheck); also the
  snapshot loader/checker and UTXO comparison tools. Its `dist/` is
  checked in and CI verifies it matches `src/`. The mempool uploader sends
  a parent below the min relay fee right before the child that pays for it,
  in the same batch (`mempool-pairs.ts`), and holds it back while that
  child can't go yet. Rejections are handled separately:
  - A failing-script rejection is final across applied-block changes and
    stays recorded while the transaction is in the node's mempool. If a
    pass finds the transaction has left the node's mempool, its record is
    dropped, so it can be retried if the transaction later reappears.
  - Any other rejection is stale and retried once the canister applies
    another block or after `RETRY_AFTER` (600 s), precheck first. A stale
    rejection holds only while the newest applied block is the one from
    when its call was made. Between passes the uploader reads `status`
    every 5 s for the newest applied block and starts the next pass
    immediately when a new block appears.
- [scripts/utxo-snapshot.py](scripts/utxo-snapshot.py) — converts Bitcoin
  Core's `dumptxoutset` into the snapshot format, cuts chunks, and builds
  the tree. Other scripts handle header fetching/pushing, coinbase backfill
  and stale/orphan headers.
- [frontend/](frontend/) — static SPA (`app.js`, `bitcoin.js`,
  `stages.js`) using the typed `get` query; frontend tests run in
  `test/frontend/`.
- `mops test` runs the Motoko test suite; `cargo test` in `verifier/` runs
  the verifier tests; see `.github/workflows/test.yml`.
