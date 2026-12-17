# block-explorer

A header-only Bitcoin block explorer running entirely on the Internet
Computer. Four canisters:

| Canister         | Source                              | Role                                                  |
| ---------------- | ----------------------------------- | ----------------------------------------------------- |
| `block_explorer` | [src/block_explorer/main.mo](src/block_explorer/main.mo)          | Stores 80-byte block headers with full reorg support. Serves an Esplora-compatible HTTP API and `/metrics`. |
| `block_bodies`   | [src/block_bodies/block_bodies.mo](src/block_bodies/block_bodies.mo) | Indexes the txids of each block, verified against the explorer's stored merkle root. |
| `header_fetcher` | [src/header_fetcher/header_fetcher.mo](src/header_fetcher/header_fetcher.mo) | Recurring timer that reconciles `block_explorer` with blockstream.info / mempool.space via HTTPS outcalls. |
| `frontend`       | [frontend/](frontend/)              | Asset canister.                                       |

The mempool's signature verifier, a stateless Rust canister, is in
[verifier/](verifier/README.md). It is deployed on mainnet as
`74vyd-jyaaa-aaaag-azlmq-cai`, on `block_explorer`'s subnet.

Canister wiring is in [icp.yaml](icp.yaml). `block_bodies` and
`header_fetcher` resolve `block_explorer`'s principal at startup from
the `PUBLIC_CANISTER_ID:block_explorer` env var.

---

## 1. `block_explorer` storage layout

The chain state is layered across three storage tiers:

```
L1 stable trie  : hash       -> (HeaderValue, dbidx)     HeaderDb       (mo:stable-trie)
L2 stable region: height     -> dbidx                    CanonChain     (mo:core/Region)
L3 EOP heap     : siblings, forkTips, uploader tables                   (Map/Set/List)
```

### 1.1 L1 — `HeaderDb` ([src/block_explorer/HeaderDb.mo](src/block_explorer/HeaderDb.mo))

A `mo:stable-trie` `Enumeration` keyed on the block hash:

- **Key**: 28 bytes. Bitcoin's max consensus target is `0x1d00ffff`, so
  the top 4 bytes of any valid hash (in big-endian) are zero — those
  become the *trailing* 4 bytes in our internal little-endian order
  and can be dropped. We re-pad with zeros on read; external callers
  always see 32-byte hashes.
- **Value**: a 76-byte [`HeaderValue`](src/block_explorer/HeaderValue.mo) blob
  (`version`, `parentDbidx`, `merkle`, `time`, `bits`, `nonce`,
  `height`, `cumWork`, `firstSeen`).
- **dbidx**: monotonic position in the trie, assigned on insert. The
  primary key for everything else (parent links, canonical-chain slot,
  uploader bookkeeping, block-body lookup).

### 1.2 L2 — `CanonChain` ([src/block_explorer/CanonChain.mo](src/block_explorer/CanonChain.mo))

A `Region` of 4-byte little-endian Nat32 slots: `height → canonical
dbidx`. Dense, append-only with truncate-on-reorg.
`canonChain.size() - 1` is the canonical tip height.

### 1.3 L3 — EOP-stable heap state ([src/block_explorer/Chain.mo](src/block_explorer/Chain.mo))

Survives upgrades via the actor's `share` / `unshare`:

- `siblings : Map<Nat, [Nat]>` — height → non-canonical dbidxs at that
  height. The canonical dbidx is *not* in this map (it lives in L2).
- `forkTips : Set<Nat>` — dbidxs of non-canonical leaves. Lets
  `forks()` return tips in O(F + ΣLᵢ) instead of scanning the chain.
- `uploaderPrincipals : List<Principal>` — distinct uploaders in
  registration order; the position is the "uploader index".
- `uploaderOfDbidx : List<Nat>` — parallel to `HeaderDb`. Position
  `dbidx` holds the uploader index for that header. Genesis's dbidx is
  0, and `uploaderPrincipals[0]` is the explorer canister's own
  principal (recorded in `initGenesis`), so the parallel arrays line
  up at dbidx 0.

Two purely-heap views are rebuilt from the lists above in `unshare`:
the per-uploader block list (`uploaders`) and an `anonymousCount` for
the anonymous principal (whose block list is intentionally not
materialised — most historical headers were imported via anonymous
calls and the list would dominate heap).

### 1.4 Hashes

Internally everything is in Bitcoin "internal" little-endian order
(what `dSHA256` produces and what the wire format uses). Big-endian
display hex is only produced at the API boundary.

---

## 2. Memory cost

Per-header cost in stable memory (from the
[HeaderDb.mo](src/block_explorer/HeaderDb.mo) comment):

| Component                       | Bytes |
| ------------------------------- | ----: |
| trie leaf (28-byte key + 76-byte value) |   104 |
| internal trie nodes (amortised) |    ~5 |
| root region (1 MB / N)          |    ~1 |
| canonical-chain slot            |     4 |
| **per canonical block**         |  **~114** |

Heap-side overhead (uploader bookkeeping, sibling/fork sets,
stable-trie node bookkeeping) is roughly proportional but dominated by
the stable side.

At ~900 K canonical Bitcoin headers, expect ~100 MB stable memory and
much less heap. Stable-trie `pointer_size = 4` caps the canister at
~2.1 B headers, well beyond any plausible use.

---

## 3. What is *not* stored

- No transactions (see `block_bodies` for the txid index — but even
  there, raw transaction data is not stored).
- No UTXO data.
- Big-endian (display) hashes are computed on demand, never stored.

---

## 4. `block_explorer` public API

Update calls:

- `push_header(raw_hex : Text)` — push a single 80-byte header.
- `push_headers(headers : [Blob])` / `push_headers_hex(headers_hex : [Text])`
  — batch push, stops at first error and reports `accepted` count.
  Capped at 10 000 per call.

Query calls:

- `get(req : QueryRequest)` — the typed query: one call for all a view
  needs. The request's optional fields name the parts (the header chain,
  the uploads and the set's status, blocks with their fees, a block and
  a page of its transactions, transactions by txid with their prevouts
  and spent flags, a script's UTXOs). The reply holds only those parts,
  read from one state, as raw bytes (no hex, no addresses, no JSON).
  Its limits and errors are in `docs/utxo-set-spec.md`, "After Stage 1:
  the typed query".
- `get_view(height : ?Nat)` — tip + total + forks + canonical block at
  height + all siblings at that height. One round trip for the
  frontend.
- `get_by_hash(hash_be_hex : Text)` — single-block lookup.
- Every `BlockInfo` (from `get_view`, `get_by_hash`, `blocks_by_uploader`)
  carries `witness`: W (internal byte order) and the witness reserved value
  from the block's raw-upload record, `uncommitted` for a stored block
  without a witness commitment, or `none` without a record.
- `lookup_header(hash_internal : Blob)` — compact ref for
  `block_bodies` (`dbidx` + canonical merkle root).
- `have_hashes(hashes_be_hex : [Text])` — batched membership check
  (capped at 50 000). Used by `header_fetcher`'s walkback (10 hashes
  per batch) and by client-side push pre-filters.
- `uploader_leaderboard(top : Nat)` / `blocks_by_uploader(p, offset, limit)`.
- `header_db_memory_stats()` — stable-trie byte size + node/leaf
  counts.
- `cycles_balance()`.

HTTP routes (via `http_request`, uncertified, on the raw domain, e.g.
`https://5alk6-kyaaa-aaaag-ay2sq-cai.raw.icp0.io/api/blocks/tip/height`).
The `/api/` routes follow Blockstream's Esplora API (formats, status
codes and error texts as its electrs backend):

- `GET /metrics` — Prometheus exposition.
- `GET /api/blocks/tip/{height,hash}`
- `GET /api/blocks` / `GET /api/blocks/:height` — 10 latest descending.
- `GET /api/block-height/:height` → canonical hash.
- `GET /api/block/:hash` / `:hash/header` / `:hash/status` — Esplora
  schema. `tx_count` appears once the block's body is indexed; `size`
  and `weight` once the raw upload has stored the block (above the start
  height H₀), omitted before; mempool.space's fee fields (`extras`:
  `totalFees`, `medianFee`, `feeRange`) once the UTXO set has applied it
  (above the snapshot's height S). The rates are Core's `getblockstats`,
  as mempool.space's `/api/v1/block/:hash`: each transaction's fee × 4
  over its weight in whole sat/vB, the percentiles weighted by weight;
  served from the first block applied under that rule (`ratesFrom`).
  The typed query `get` has them in milli-sat/vB, not rounded to whole
  sat/vB (for the blocks applied since the record keeps decimals).
- `GET /api/block/:hash/txids` (JSON array, block order) and
  `/api/block/:hash/txid/:index` (text) — canonical and fork blocks
  whose body is stored; 404 otherwise.
- `GET /api/tx/:txid/status` — `{confirmed, block_height, block_hash,
  block_time}` from the txid index, or `{"confirmed":false}` for a txid
  that isn't in an indexed canonical block (as Esplora answers for one it
  hasn't indexed).
- `GET /api/tx/:txid/merkle-proof` (Electrum's `get_merkle`:
  `{block_height, merkle, pos}`) and `/api/tx/:txid/merkleblock-proof`
  (bitcoind's `gettxoutproof` hex), computed from the block's txids.
- `GET /api/tx/:txid/hex` / `/raw` — byte for byte Esplora's: any
  transaction while the raw buffer holds its block (the newest 512 MiB
  of blocks: about 280 at 1.9 MB a block, fewer after a reorg), and
  every canonical block's coinbase. The coinbase is
  stored witness-stripped; one with a witness commitment output (from
  segwit activation, height 481 824, on) gets its witness, the 32-byte
  reserved value, from the block's per-block record or a node scan (the
  rule is in the header of
  [src/block_explorer/Esplora.mo](src/block_explorer/Esplora.mo)), and
  is 404 rather than other bytes than Esplora's where neither has it.
- `GET /api/block/:hash/raw` — the block's bytes while the raw buffer
  holds it. A body over a reply (3 MiB) here or in `/hex` and `/raw`
  goes out in pieces, as the HTTP gateway streams them: the reply's
  first, then `http_request_streaming_callback`'s.
- `GET /api/tx/:txid` — Esplora's transaction JSON (`vin` with each
  input's `prevout`, `vout` with disassembly, script types and addresses,
  `size`, `weight`, `fee`, `status`), byte for byte, for a canonical
  block's coinbase whenever `/hex` serves it, and for the other
  transactions as below (step 1g); if the JSON fits in a reply (3 MiB; a
  404 that says so otherwise: the JSON routes don't stream).
- From the UTXO set (step 1f), which keeps the unspent outputs, not the
  history; 503 with the reason while the set loads, is halted or is in
  transition after a reorg:
  - `GET /api/address/:address` and `/api/scripthash/:hash` — Esplora's
    stats with `funded_txo_count`/`funded_txo_sum` the UTXO count and
    balance, nothing spent, `tx_count` null.
  - `GET /api/address/:address/utxo` and `/api/scripthash/:hash/utxo` —
    newest first, in pages: `?limit=` (default and most 500) and
    `&after=<txid>:<vout>`, the last of the page before. As electrs's,
    with the mempool: without the outputs it spends, with those it funds
    (`"confirmed":false`), these first.
  - `GET /api/tx/:txid/outspend/:vout` and `/api/tx/:txid/outspends` —
    whether each output is spent, not by whom (`{"spent":true}`);
    `/outspends` for transactions whose bytes are stored (the raw
    buffer's, and every coinbase).
- From the UTXO set's undo log and its deletion index (step 1g), for the
  last 100 blocks the set applied that the index covers (it began at
  1g's upgrade, so it covers them all 100 blocks later); 404 that says
  why for older blocks, 503 as above:
  - `GET /api/tx/:txid` — with each input's spent output and the fee.
  - `GET /api/block/:hash/txs` and `/api/block/:hash/txs/:start_index` —
    pages of 25 of those, electrs's start-index answers; a fork block's
    is 404.

A block whose body isn't completely indexed (above the body tip, or mid
chunked upload) has no txids yet, and its txids count as unconfirmed.
Instructions per request on a block of 10 000 txids (16 600, about the
most a block can hold, in parentheses): `merkle-proof` and
`merkleblock-proof` 0.28 B (0.47 B), almost all the tree's hashing;
`txids` 0.17 B (0.28 B); the other routes under 1 M. The query limit is
5 B. Every response carries `x-instructions`, the instructions its query
used (a streamed body's later pieces carry no headers). Full route list and "not implemented" routes are in
[src/block_explorer/Esplora.mo](src/block_explorer/Esplora.mo).

---

## 5. `block_bodies` design

See top-of-file comment in
[src/block_bodies/block_bodies.mo](src/block_bodies/block_bodies.mo).

### 5.1 Storage layout

Two stable structures:

- **`txidTrie`** — `mo:stable-trie` `Enumeration` with 32-byte keys
  (txids, internal LE order) and 4-byte values (the owning block's
  `dbidx`, Nat32 LE). `pointer_size = 5` caps the trie at 2³⁹
  (~550 B) total txids.
- **Body region** — one fixed 8-byte slot per `dbidx`, indexed dense
  by the explorer's `dbidx`. Slot encoding (LE Nat64):

  ```
  bits  0..23 : tx_count        (24 bits, max 16_777_215)
  bits 24..63 : first_txdbidx   (40 bits, max ~1 T)
  ```

  `tx_count == 0` means the slot is unset (every real Bitcoin block
  has at least the coinbase tx).

### 5.2 The representation trick

Naively storing block bodies would mean keeping every txid keyed by
`(block, position)` — many GB of redundant `(dbidx, position) →
txid` entries. Instead:

1. On `put_body(block_hash, tx_count, hashes)`, look up the header's
   `dbidx` from `block_explorer` and verify the supplied merkle root
   against the stored one ([src/block_bodies/Merkle.mo](src/block_bodies/Merkle.mo)).
2. Insert every txid into `txidTrie` *in block order, in one
   synchronous batch*. The trie's enumeration assigns consecutive
   `txdbidx`s — they're a global flat index across all txids ever
   inserted.
3. Persist only `(tx_count, first_txdbidx)` per block — **8 bytes**.
   Position `i` of block `dbidx` is then implicit:
   `txdbidx = first_txdbidx + i`.

That's ~8 bytes per block + ~36 bytes per txid (32-byte trie key +
4-byte value + amortised trie overhead), with no per-tx-position
overhead at all.

### 5.3 Lookups

Both directions, no extra indirection:

```motoko
// Forward: (block dbidx, position i) → txid
body    = bodies.get(dbidx)
txdbidx = body.first_txdbidx + i
txid    = txidTrie.get(txdbidx)

// Inverse: txid → (block dbidx, position within block)
(dbidx_blob, txdbidx) = txidTrie.lookup(txid)
dbidx                 = decodeNat32LE(dbidx_blob)
body                  = bodies.get(dbidx)
position              = txdbidx - body.first_txdbidx
```

### 5.4 Invariant

The consecutive-`txdbidx` property is what makes (3) safe. It's
enforced on insert at every position *i ≥ 1*: the txid must land at
`firstTxdbidx + i` or `put_body` rejects the upload.

### 5.5 BIP30 historical duplicates

Bitcoin has four blocks pre-BIP30 whose coinbase txid was reused
across two heights (91722/91880 and 91812/91842). All four are
**1-tx blocks** (only the coinbase). Because the invariant check
only runs for `i ≥ 1` and these have `tx_count == 1`, it never
fires for the real BIP30 cases.

What happens instead — by accident-on-purpose:

- The second-uploaded block's `txidTrie.add(coinbase)` returns the
  **existing** `txdbidx` and overwrites the stored block-`dbidx`
  value with the later block's. The trie does not grow.
- `bodies.put` stores `(1, existing_txdbidx)` for the later block;
  the earlier block still has its own slot pointing to the same
  `txdbidx`.
- `tx_at(either_block, 0)` returns the shared coinbase txid —
  **correct**, since both blocks really do have the same coinbase.
- `lookup_txid(coinbase)` returns the **later** block; the earlier
  block is unreachable via the inverse index for that one txid.

So forward lookups stay correct (the common explorer query) and
only the inverse direction loses the earlier of the pair. The
explicit `#err` branch in `put_body` is still load-bearing for any
hypothetical future block whose coinbase collides *and* has
additional non-coinbase txs.

---

## 6. `header_fetcher` design

See top-of-file comment in
[src/header_fetcher/header_fetcher.mo](src/header_fetcher/header_fetcher.mo). Every 30 seconds (alternating providers so each is hit ~once a minute), one
provider (round-robin between blockstream.info and mempool.space):

0. Call `<api>/blocks/tip/hash` — returns just the provider's tip
   hash (~65 B, ~50.8M cycles). If it matches `lastSeenTipHash`
   from the previous successful tick, the chain hasn't moved and
   the tick exits here. ~90% of 30-second ticks short-circuit at
   this step, saving ~85M cycles each vs running the full `/blocks`
   path.
1. Otherwise call `<api>/blocks` — returns up to 10 most recent
   blocks from the provider in descending order, each with `id`,
   `height`, and the rest of the header fields.
2. Pass all 10 hashes to `block_explorer.have_hashes` in one call
   (it accepts an arbitrary-length array). The highest known hash
   is the last common ancestor; everything above is queued for the
   forward push.
3. If none of the 10 are known, page back via
   `<api>/blocks/<lowestHeight - 1>` and repeat. Bounded by
   `MAX_BATCHES = 100` — up to 1000 blocks of walkback per tick.
4. Walk *forwards* from `common + 1` using the `BlockFields`
   already collected during steps 1–3. The `/blocks` response
   carries `version`, `previousblockhash`, `merkle_root`,
   `timestamp`, `bits` and `nonce`, so we reconstruct each
   canonical 80-byte raw header locally and ship the whole batch
   in **one** `push_headers_hex` call — **no `/block/<hash>/header`
   outcall per height**, and only **one inter-canister push call
   per tick** regardless of how many headers are caught up.
   Bounded by `MAX_FORWARD = 100` per tick (well below the
   explorer's `MAX_PUSH_BATCH = 10 000`).

The fetcher never asks the explorer for its tip: the provider's
`/blocks` tells us their tip, and `have_hashes` tells us where ours
connects. Each tick's only inter-canister calls are the `have_hashes`
per `/blocks` batch and the single `push_headers_hex` at the end.

Outcalls are non-replicated (`is_replicated = ?false`) to keep cycle
cost predictable. A 50-entry ring buffer records the per-stage outcome
of each tick; expose via `recent_logs(n)` / `status()`.

The JSON parser handles the Esplora-compatible `/api/blocks` shape
(flat objects). Brace-depth tracking + per-field marker search keeps
it robust against key reordering and unknown extra fields.

---

## 7. Persistence model

All three actors are `persistent actor`s with a single
`system func preupgrade()` that snapshots heap-side bookkeeping into a
stable variable. The stable-trie and `Region` parts persist
automatically; the `share()` / `unshare()` dance only exists to carry
the heap-side trie indexes across the upgrade boundary.

`block_explorer` initialises the genesis header in `initGenesis` if no
`chainData` snapshot is present. Genesis's uploader is the canister's
own principal, so `uploaderPrincipals[0]` is always populated before
any user push.

---

## 8. Prometheus metrics (`mo:promtracker` 1.0.1)

All three Motoko canisters expose Prometheus metrics. Two design
rules apply across them:

1. **Single source of truth per metric.** If a number is already
   maintained for the canister's own operation (size of a trie,
   tip height, etc.), a `PullValue` reads it on every scrape — the
   metric and any `status()` field read the same underlying state.
2. **Counter as source of truth for diagnostics.** If a number
   exists only to be observed (per-stage success/error counts,
   timestamps of the last tick), it lives in a promtracker
   `Counter`. The `status()` query reads it back via
   `Int.abs(counter.value)`.

### Where metrics are exposed

| Canister | Endpoint | Implementation |
|---|---|---|
| `block_explorer` | `GET /metrics` (via the Esplora `http_request`) | `Esplora.handle(chain, renderer.renderExposition, req)` |
| `block_bodies`   | `GET /metrics` (via `mo:promtracker/mixins/http`) | `include Http(renderer.renderExposition, "/metrics")` |
| `header_fetcher` | `GET /metrics` (via `mo:promtracker/mixins/http`) | `include Http(renderer.renderExposition, "/metrics")` |

System metrics (`cycles_balance`, `rts_memory_size`, `rts_heap_size`,
`canister_version`, …) are added by `renderer.addValue(PT.allSystemMetrics)`
in each actor. Each canister also calls `renderer.addCanisterLabel(self)`
so every metric carries a `canister="<principal>"` label.

### `block_explorer` metrics

PullValues only (no Tracker — the canister has no diagnostic counters
of its own):

- `headers_total` — `chain.size()`
- `tip_height` — `chain.tipHeight()`
- `fork_count` — `chain.forks().size()`
- `uploader_count` — `chain.uploaderStats().size()`
- `header_db_byte_size` / `_leaf_count` / `_node_count` — from
  `chain.memoryStats()`

### `block_bodies` metrics

PullValues only:

- `indexed_txids` — `txidTrie.size()`
- `txid_trie_byte_size` / `_leaf_count` / `_node_count`
- `body_region_byte_size` — bytes of stable memory in the body region
- `body_capacity_blocks` — slot count

### `header_fetcher` metrics

A persistent `Tracker` (`pt`) owns the diagnostic counters; `status()`
reads back from it. The tracker is registered with the renderer via
`renderer.addValue(pt.toValue())`.

Cumulative event counters (added via `PT.Counter.add(c, 1)`):

- `ticks_total` — tick handler invocations actually run (skipped
  ticks are *not* counted here)
- `ticks_skipped_total` — ticks that found `tickInFlight = true`
  and bailed
- `stage_blocks_ok_total` / `stage_blocks_err_total`
- `stage_header_ok_total` / `stage_header_err_total`
- `stage_push_ok_total` / `stage_push_err_total`

"Last value" registers (set via `PT.Counter.set(c, n)` each tick):

- `last_tick_at_ns` — `Time.now()` of the most recent tick body
- `last_success_at_ns` — `Time.now()` of the last successful tick
- `last_provider_tip` — height of the provider's tip seen most recently
- `last_fetched_height` — highest height we pushed to `block_explorer`

Plus log-buffer PullValues `log_total` and `log_capacity`.

### Code references

- `.agents/skills/promtracker/SKILL.md` — upstream usage guide.
- `.agents/skills/promtracker/NOTES.md` — local learnings (dot-notation
  needs `import Tracker`, `Counter.value` is `Int`, 0.10.0→1.0.1 migration
  table, etc.).
