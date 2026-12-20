# A separate wasm32 mempool canister: plan (experiment)

Status: a plan, 2026-12-13, with two experiments built from it
(`experiments/gate-a/`):
- **Gate A** is measured on Linux PocketIC ("Gate A: measured").
- **Gate B runs on mainnet** since 2026-12-14, as a canister of its own
  (`zq5ia-…`) with its own verifier and uploaders. It has the code of
  commit 7c8c7ea since 2026-12-17 15:02 UTC (module `0x18dd2371…`); its
  feeder and fill tools on the node are commit 0d0875f's, its mempool
  uploader 7c8c7ea's.
- **The live frontend** has the choice between the two backends, as of
  commit 277d459 since 2026-12-16 11:53 UTC.

block_explorer (`5alk6-…`, wasm64, EOP) stays as it is; anything deployed
from this plan goes to a **new** canister.

The question is whether the mempool, rebuilt as its own wasm32 canister, is
cheaper than block_explorer's mempool by enough to be worth running. The
new canister holds only what the mempool needs: the UTXO set, the header
chain and the mempool.

## Summary

- **Step 1 is confirmed.** A 64 KiB page costs the same instructions on
  wasm32 and wasm64: 80,000 when first read and 160,000 when first written
  in a message. wasm64 charges 2 cycles per instruction, so a page costs
  twice the cycles there. That doubling applies to every other instruction
  too. See "Step 1: what a page costs".
- **moc 1.x with legacy persistence builds everything we need.** moc 1.6.0
  and 1.16.2 with `--legacy-persistence --incremental-gc` compile
  `mo:core` 2.7.2, all our mops packages and every block_explorer module.
  One parse fix in Mempool.mo is needed. Use 1.16.x rather than 1.6.0,
  since 1.16.1 fixes a Region bug (#6373).
- **The design.** The UTXO set is a salted hash table of 64 KiB buckets in
  a Region, keyed by outpoint, with no txid trie.
  - It holds ~162.7M outputs in ~9 GB.
  - An input lookup touches 1 page; spending or creating an output writes 1
    page.
  - The heap was estimated under ~0.4 GB. Gate A's measure, extrapolated
    to the mempool cap, is ~0.8 GB, with the raw transactions still on
    the heap.
- **Estimates for the UTXO set and mempool**, like for like against
  today's measured costs. The chain side of block_explorer (txid trie,
  headers, records) is left out:

  | | today | new (est.) | ratio |
  |---|---:|---:|---:|
  | canister execution per admitted tx | 13.6M | 2.9–3.3M | ~4.4× |
  | all-in per admitted tx (ingress, fees, verifier) | 20.2M | 9.5–10.1M | ~2× |
  | per block (feed and apply) | 23.0G | ~4.3–4.7G | ~5× |
  | **UTXO set and mempool per day** | **8.4T** | **~3.2T** | **~2.6× (−61%)** |
  | the same without the verifier, which both pay alike | 7.2T | ~2.0T | ~3.6× |

- **Gate A measured them** on Linux PocketIC: 10 mainnet blocks and the
  live mempool, replayed on the full-size table. See "Gate A: measured".

  | | today | Gate A |
  |---|---:|---:|
  | canister execution per admitted tx | 13.6M | **3.2M** (4.2×) |
  | all-in per admitted tx | 20.2M | ~9.9M (4.8M + the verifier's 5.11M) |
  | per block (feed and apply) | 23.0G | **5.0G**, with a fix to Mempool.mo's settle (7.9G without) |
  | **UTXO set and mempool per day** | **8.4T** | **~3.4T (2.5×, −60%)** |
  | the same without the verifier | 7.2T | ~2.1T (3.4×) |
  | heap at the mempool cap | | ~0.8 GB (extrapolated from 11.8 MB of mempool) |

- **Gate A passes criteria 1 and 3,** the block at its 5G bound, and
  criterion 5's upgrade bound.
  - Criterion 5's heap is extrapolated, not measured: ~0.8 GB at the cap,
    under 1 GB with little margin. It stays unverified until a workload
    at the cap measures it; Gate B's mainnet mempool can.
- **It found a hot spot that block_explorer has too.** Mempool.mo settles
  the mempool after every input a block spends. On blocks of chained
  runes mints, that cost up to 10.8G a block. Settling once a block gives
  the same mempool for 3–7× less on those blocks.
- **Recommendation: go to Gate B** (mainnet, ~20T, on the user's word).
  Gate A already settles once a block. Moving raw transactions off the
  heap is optional: they are ~0.1 GB of the ~0.8 GB. See "Verdict".
- **What the ratios hold:**
  - **The mempool lines are like for like:** the same code and the same
    stream. They drop from 4.90T to ~2.41T a day, or 3.1× without the
    verifier.
  - **The block lines include some scope.** Today's apply also keeps the
    address index, and the raw upload keeps the last 100 raw blocks. Part
    of the ~4.6× per block is that. The settle fix would lower today's
    apply too.
  - **Per transaction, the verifier and ingress are over half of the new
    cost.** Sampling the signature checks would cut the verifier's share,
    in either canister (see "Signature checks").

## Step 1: what a page costs

### The IC source

IC at commit `6442be59d4bc93121d950e37b526fbcd34e84076` (2026-12-12):

- **`rs/config/src/subnet_config.rs:141-142`:** `DEFAULT_PAGE_OVERHEAD` is
  5,000 instructions per 4 KiB OS page.
  - `:279-282`, its doc: the charge applies "once when the page is first
    accessed and once more when it is first written to".
- **`rs/memory_tracker/src/deterministic.rs:443-472`:**
  `mark_wasm_page_accessed` and `mark_wasm_page_dirty` charge
  `num_os_pages × page_overhead`.
  - A Wasm page is 16 OS pages, so 80,000 to access it and 80,000 more to
    dirty it.
  - `:526-562`: a write to a page not yet accessed charges both.
- **`rs/embedders/src/wasmtime_embedder.rs:727-751`:**
  `subtract_instruction_counter`; the tracker gets `page_overhead` at
  `:786`.
  - The charge comes off the instruction counter, so
    `performance_counter` shows it.
  - It is the same for the heap and for stable memory, on wasm32 and on
    wasm64.
- **`rs/config/src/subnet_config.rs:183-187`:**
  `WASM64_INSTRUCTION_COST_OVERHEAD = 2`.
  - `rs/cycles_account_manager/src/cycles_account_manager.rs:1230-1248`
    (`convert_instructions_to_cycles`) multiplies by it for wasm64.
  - On a 13-node subnet, wasm32 pays 1 cycle per instruction and wasm64
    pays 2.
- **`rs/embedders/src/wasm_utils/instrumentation.rs:370-391`:** a load or
  store counts 1 instruction on wasm32 and 2 on wasm64. Bulk memory ops
  cost 100 plus 1 per byte.
- **Queries** track accessed pages but not dirty ones.
- **Limits:**
  - `subnet_config.rs:20`: 40B instructions per update message;
  - `:34`: 2B per DTS slice;
  - `:69`: 300B per install_code (upgrades);
  - `:90`: 200 MB heap delta per round;
  - `rs/config/src/embedders.rs`: 2 GiB of accessed or dirty memory per
    message.
- **Fees** (`subnet_config.rs:474-488`):
  - 5M per update message;
  - 1.2M plus 2,000 per byte for ingress;
  - 260K plus 1,000 per byte for an inter-canister call;
  - 317,500 cycles per GiB per second for storage, ≈ 0.0274T per GiB per
    day.

**Caveat: first-touch stable reads are free today.** `stable64_read`'s
host path doesn't charge the first access to a stable page. The second
access is charged.
- IC commit `e58dcea` (#12444, "Charge for first stable page access",
  2026-12-10) fixes it: `system_api_replacements.rs` now does a
  `memory.copy`, and "the memory tracker charges for the stable pages that
  it maps".
- No PocketIC release has the fix yet (the latest is 16.1.0), and mainnet
  probably doesn't either.
- **This plan prices every stable read as charged.** Today's block_explorer
  figures are flattered by the bug, so the comparison below favours today.

### Measured (Linux PocketIC 16.1.0)

`experiments/page-cost/` holds two hand-written canisters, `page32.wat` and
`page64.wat`, generated by `gen.py`. They are identical apart from the
address type. Each method touches n distinct 64 KiB pages, n ∈ {0, 1, 10,
100, 1000}, 5 calls each. Below: the slope per page, from n = 1000 against
n = 0, which is exact.

| per 64 KiB page | wasm32 instr | wasm32 cycles | wasm64 instr | wasm64 cycles |
|---|---:|---:|---:|---:|
| heap, read | 80,028 | 80,028 | 80,029 | 160,058 |
| heap, write | 160,026 | 160,026 | 160,028 | 320,056 |
| heap, read, never-written page | 80,028 | 80,028 | 80,029 | 160,058 |
| stable, read (free: the bug) | 52 | 52 | 51 | 102 |
| stable, write | 160,052 | 160,052 | 160,051 | 320,102 |
| loop only (baseline) | 27 | 27 | 27 | 54 |
| query: heap read | 80,028 | — | 80,029 | — |
| query: stable read | 52 | — | 51 | — |

- **Fixed per ingress call** (PocketIC's cycle delta at n = 0): 6.63–6.66M
  on wasm32 and 6.80–6.82M on wasm64. That is the ingress and message fees plus
  the runtime's own work, which costs double on wasm64.
- **Mainnet cross-check, without new canisters:**
  - block_explorer's cost model at 2 cycles per instruction matched its
    balance drop within 0.3%.
  - The verifier (Rust, wasm32) is charged 1 cycle per instruction.
- **No mainnet test canisters were made.** The `me` identity holds 0.205T,
  under the 0.5T creation fee. The source and PocketIC agree exactly, so
  this needs no mainnet run. A mainnet check of the stable-read charge
  would only make sense once #12444 is rolled out.

### Motoko on each target (Linux PocketIC)

**Region access** (`motoko/RegionBench.mo`), instructions per access net of
the address generator:

| | wasm32 legacy | wasm64 EOP |
|---|---:|---:|
| loadNat64, random page | 182 | 199 |
| storeNat64, random page | 160,195 | 160,214 |
| loadBlob 32 B | 412 | 433 |
| storeBlob 32 B | 160,271 | 160,304 |
| probe (loadBlob + 4 compares) | 649 | 781 |

On a run of reads within one page, the first read is free (the bug) and
the second is charged 80K.

**Hashing** (`motoko/HashBench.mo`), instructions:

| | wasm32 | wasm64 |
|---|---:|---:|
| SHA-256d, per byte (600 B tx) | 152.2 | 167.8 |
| SHA-256d, per byte (64 KiB) | 123.2 | 141.0 |
| SipHash-1-3, 36 B | 4,626 | 5,030 |

**Maps** (the map bench from the notes, N = 30,000, `--legacy-persistence
--incremental-gc` on moc 1.6.0 against EOP on 2.2.8):
- The `mo:core` B-tree and PR #121's hash index cost the same instructions
  on both. For example, a B-tree hit at k = 1 is 1,608K against 1,609K,
  and the hash index is 405K on both.
- A flat `[var Nat64]` arena is 3× worse on wasm32 (1,689K against 570K):
  legacy wasm32 boxes 64-bit values held in heap arrays. Dense numeric data
  belongs in Regions.
- The heap was 95 MiB on wasm32 and 160 MiB on wasm64.

**So:** the same Motoko code runs in about the same instructions on wasm32,
or ~10% fewer. Each instruction and each page costs half the cycles there.
The only regression is 64-bit values in heap arrays.

## moc version

- **moc 1.6.0 (2026-04-21)** is the only 1.6.x release. 1.7.0 followed on
  2026-04-29.
- **Legacy persistence was removed in 2.0.0** (2026-10-06, #6362/#6380).
  - 1.16.1 (2026-09-16) is the last full release of the line, and 1.16.2
    (2026-11-17) a maintenance pre-release.
  - The 2.0.0 changelog says "keep an older moc (1.14.x)", but 1.16.x
    still has `--legacy-persistence`. We built with it.
- **Compile check** (each module compiled on its own, with the `mops sources` package flags):
  1.6.0 and 1.16.2 with `--legacy-persistence --incremental-gc` compile:
  - every module of `core` 2.7.2;
  - `sha2` 0.4.0, motoko-bitcoin, bitcoin-primitives, stable-trie,
    buddy-alloc, merkle, enumeration, esplora, promtracker and
    heaviest-chain;
  - every block_explorer module, UtxoKey through Esplora.
  - Gate itself builds with `sha2` 0.3.4 (the root's `sha2@0.3`, which
    `build.sh` passes as `sha2`): 0.4 is made for wasm64, and on wasm32
    it boxes large `Nat32` values. 0.3.4 takes 10-14% fewer instructions
    for a block's merkle root, 16% fewer for a transaction's admission.
- **Mempool.mo needs one change:** line 2713, `do ? {...} != ? #fee_bump`,
  must be parenthesized on 1.x.
- **block_explorer's `main.mo` doesn't compile on 1.x.** It uses contextual
  dot into nested modules (`tracker.newCounter`, `Metrics.Counter.add`), a
  2.x feature. A new canister's actor is new code anyway.
- **Pick 1.16.x** (1.16.1, or 1.16.2 once it's final), not 1.6.0. Reasons:
  - 1.16.1 fixes `Region.loadBlob`/`storeBlob` reading one block past a
    region's block table when a range ends exactly at the region's end
    (#6373). This design lives on Regions.
  - It also has the incremental GC's cheaper barriers (#6111).
  - Pin it in the new canister's own `mops.toml`, apart from the repo's
    2.2.8.

## What the mempool needs

### The UTXO set

For each unspent output: the amount, the script, the height and the
coinbase flag. That covers fees, script checks, coinbase maturity (100
blocks) and BIP68 relative locks.

- **Size at height 977,370:** 162,749,821 outputs in 112,338,232
  transactions. Script bytes: 4.6 GB.
- **Script types:** P2TR 32.4%, P2WPKH 30.6%, P2PKH 26.6%, P2SH 7.1%,
  P2WSH 1.7%, bare multisig 1.6%, the rest under 0.1%.
- **Operations:**
  - look up an outpoint (admission);
  - spend and create outputs (a block);
  - undo a block (a reorg).

### The header chain

- **What admission needs:** the tip's height and hash, and the tip's MTP
  for nLockTime and BIP113.
- **BIP68 time locks** need the MTP of the block before each coin's block.
  A coin older than the longest time lock (65,535 × 512 s, ~388 days)
  meets any time lock, so MTPs back to the first height whose MTP is that
  far before the tip's are enough: ~56K heights. A height below that
  window reads as MTP 0, which passes. The whole chain is not needed.
- **Reorgs** need the recent hashes, plus proof of work to choose a branch.
  Reuse `packages/heaviest-chain` (ForkStore, Reorg) and check the PoW of
  every header.
- **Layout:** a Region of 44 B per height (hash 32, MTP 4, time 4, first
  seen 4), indexed by height and written from the window's start: ~43 MB
  allocated at 980K heights, ~2.6 MB of it written (Gate B: from 920,146).
  The heap keeps the fork store and the last 2,016 headers.

### The last ~100 blocks: an undo log

- **Per block, in block order:** the spent outputs' records (to restore
  them) and the new transactions' txids, each with its output count (to
  delete its groups, one per 64 outputs).
- **An undo walks it backwards.** A block can spend outputs it made, so
  its creations are deleted and its spends restored in reverse order.
- **Size:** ~8,000 spends × ~40 B plus ~3,500 txids × 34 B ≈ 0.45 MB a
  block. Writing it costs ~7 page writes, ~1.1M.
- **The ring (planned, not built):** keep 144 blocks (a day), ~65 MB in a
  Region. A deeper reorg needs a new fill. The deepest reorg since 2013 was
  24 blocks.
- **Gate B has no cap yet:** it appends every block's record, so its undo
  Region grows by ~65 MB a day, ~2 GB a month, until the ring is built.

### New blocks

- **Apply in one message:** check the block against its header's merkle
  root, spend its inputs, create its outputs, write the undo record and
  update the mempool. A block fits in one message (~2.7B of the 40B
  limit).
- **What the mempool does on a block:**
  - drop what the block confirmed;
  - mark versions it double-spent as lost;
  - re-check the descendants of those.

  Today's Mempool.mo does all three.

### The mempool itself

Port today's `Mempool.mo` with PR #121's hash indexes nearly as it is.
Its behaviour stays:

- **Admission:** first-seen, with Core's standard script flags
  (`Interpreter.STANDARD`), MIN_RELAY_FEE 100, and TRUC and size policy. A
  parent below that fee comes in with the child right after it that pays
  for both, or not at all (PR #143, ported to Gate).
- **Conflicts:** a conflicting version is kept beside the others, up to
  GROUP_LIMIT 25 versions a group (`CONFLICT_N` 24). RBF trees are
  recorded.
- **Linked transactions:** Core's cluster limits (v31.0 on), 64 linked
  transactions and 101,000 vB, counted without the versions that lose, and
  at most 100 stored descendants of a transaction (PR #139, ported to
  Gate); ranking by package fee rate.
- **Eviction:** at CAP_BYTES (100 MB), by the ranking.
- **Lost versions:** a version a block beat is kept 24 h (LOST_KEPT).
  Double-spent ones are kept longer, across upgrades (step 2d.1): in
  their own log, a stable variable beside the transient mempool, as
  block_explorer's `doubleSpends` (`Mempool.keeping(log, …)`). A refill
  can't bring them back: the blocks that confirmed their winners are gone
  from the mempool's view by then. Gate A and Gate B make the log inside
  the transient mempool (`Mempool.newIn`), and Gate's `get` answers the
  double-spends part `#unavailable` (it has no txid index for the
  winner's block); the rewrite moves the log out before it serves them.
- **Admission in two messages:**
  - **First message:** parse, txid, policy, the script interpreter
    collecting signature checks, and input lookups.
  - **Verifier call.**
  - **Callback:** admit. If no block came in between (the base's
    `version`), only what other calls admitted since is checked again.
    Today's `Mempool.admit` already does this.
- **What changes:**
  - **The UTXO base:** today's `Mempool.Base` wraps block_explorer's
    `BlockEngine`. The port needs the same interface over the new table:
    `next`, `mtp`, a `version`, and a coin lookup.
  - **Raw bytes (optional):** raw transactions and their prevouts can
    move to a Region arena (`buddy-alloc`, ours on mops).
    - Gate A keeps them on the heap. At the 100 MB cap they are ~0.1 GB
      of its ~0.8 GB heap, so this is only for heap margin ("Gate A:
      measured").

### Routes and queries the mempool serves today

The survey covered `main.mo`, `Esplora.mo`, the uploader
(`scripts/body-uploader/src/mempool-uploader.ts`) and `frontend/app.js`.

| interface | used by | new canister |
|---|---|---|
| `push_mempool(txs)` | uploader | **keep, same Candid** |
| `mempool_precheck(txs)` (query) | uploader | **keep, same Candid** |
| `mempool_txids(start, max)` (query) | uploader | **keep, same Candid** |
| `mempool_inspect(txs)` (query) | diagnostics, mainnet pricing | keep |
| `mempool_entry(txid)` (query) | diagnostics | keep |
| `cycles_balance()` (query) | monitoring | keep |
| `http_request` `/metrics` (cost by source, `Cost.mo`) | Grafana, go/no-go | **keep**: the measurement depends on it |
| `GET /api/mempool`, `/api/mempool/txids`, `/api/mempool/recent`, `/api/fee-estimates` | frontend, Esplora clients | keep (Gate B, to compare answers) |
| `GET /api/tx/:txid` (+ `/status`, `/hex`, `/raw`) for a mempool tx | frontend, Esplora clients | keep (Gate B) |
| `GET /api/tx/:txid/outspend/:vout`, `/outspends`: mempool spenders | Esplora clients | after go |
| `GET /api/tx/:txid/conflicts`, `/api/mempool/replacements`, `/api/v1/tx/:txid/rbf`, `/api/v1/replacements` | frontend | after go |
| `GET /api/mempool/double-spends[/:last_seen_txid]` | frontend | after go |
| `mempool_stats` and `/txs/mempool` of `/api/address/:a` and `/api/scripthash/:h` | frontend, Esplora clients | after go (needs `byScript`) |
| typed `get`: `mempool`, `mempool_summary`, `mempool_page`, `mempool_blocks`, `double_spends` | frontend | after go |
| `script_checks` (query) | diagnostics | optional |

- **What stays with block_explorer:** confirmed transactions, blocks,
  addresses' `chain_stats` and every other route.
- **After a go**, the frontend asks the new canister for the mempool parts
  and block_explorer for the rest.
- **Queries** cost the canister nothing today, so the read routes don't
  change the cost comparison. Only the ingest path does.

## Data structures and layout

### UTXO key: salted, outpoint-keyed, no txid trie

- **The key** is an outpoint group: `(txid, vout >> 6)`. Up to 64 outputs
  of one transaction share a group and so a bucket.
  - A block's new transaction then costs one page write, not one per
    output.
  - A transaction with more than 64 outputs spans several groups.
- **The hash:** `h = SipHash-1-3-128(salt, txid ‖ varint(vout >> 6))`.
  - **Bucket:** `(h.lo × B) >> 64` (fastrange), where B is the bucket
    count.
  - **Fingerprint (fp):** `h.hi`, 8 bytes stored with the group. Its top
    16 bits are the in-page directory's tag.
- **The salt** is 16 random bytes, given at init by the operator.
  - The fill tool needs it to sort the snapshot by bucket (see "Initial
    fill").
  - No method returns it. Node providers can read canister memory, so the
    salt is secret from the public, not from them.
- **Why salt it.** A truncated key is grindable.
  - With an unsalted 64-bit key, a collision between two of an attacker's
    own transactions takes ~2^32 work (the birthday bound).
  - Matching one of 2^26.7 existing groups takes 2^37.
  - Mined collisions could flood the collision map. A bogus
    `push_mempool` (it is open to any caller) could make a nonexistent
    outpoint look like a real one.
  - With a secret salt, nobody can search offline.
  - If the salt leaked, matching an existing group's bucket and fp
    together (≈ 17 + 64 bits) would take 2^81 / 2^26.7 ≈ 2^54 SipHash
    and SHA-256d evaluations. The prize would be one bogus mempool entry:
    no funds are at stake, and the uploader relays only what bitcoind
    accepted.
- **Collisions.** Below the snapshot, only the BIP30 duplicate coinbases
  repeat a txid, and their first copies are gone. So an insert that finds
  its fp already in the bucket is a real collision.
  - The newer group goes to a heap map keyed by the full outpoint.
  - The old slot is flagged, so lookups that hit it consult the map.
  - With the salt secret, the expected number of collisions over the whole
    set is ~10⁻⁹.
- **Full txids?** Storing them instead of fps (+24 B a group, +2.7 GB,
  +0.07T/day) would remove the question. It isn't needed with the salt.

### Buckets: 64 KiB pages in a Region

- **Why page-sized buckets.** The page charge is the unit: one Wasm page of
  64 KiB, whatever is touched within it. A bucket that is exactly one page
  makes a lookup cost one page.
- **The bucket address is computed, not looked up.** An extendible-hash
  directory would add pages: a 1 MB heap directory is 16 pages, and a
  27-transaction batch touches all of them, +1.3M per message.

Page layout (a slotted page):

```
0      header 16 B: used, dead, groups (u16), overflow page (u32), flags
16     directory, sorted by tag: groups × 4 B (tag u16, offset/4 u16)
...    free
end    group data, growing down:
       fp 8 | height×2+coinbase 3 B | n 1 | n × output
       output = vout&63 1 | CompressAmount varint | script
       script = type 1 + 20/32 B (P2PKH, P2SH, P2WPKH, P2WSH, P2TR,
                P2PK compressed) | len varint + bytes (≤ 128 B)
                | arena pointer 6 B (longer)
```

- **Group size:** 12 B per group plus ~30.5 B per output (~1 for vout,
  ~3.5 for the amount, ~26 for the script on average).
  - At 1.45 outputs a group, ~56 B plus the 4 B directory entry: ~60 B.
  - Core's own format doesn't compress P2WPKH, P2WSH or P2TR. The
    script types above save 2 B on ~65% of outputs.
- **Total:** 112.3M groups × ~60 B ≈ 6.8 GB of records, ~41.5 B an output.
  At 75% fill: B ≈ 140K pages ≈ 9.0 GB.
- **This replaces the coordinator's rough split** (~56 B an entry, ~16 GB,
  ~3.5 pages per input lookup against ~7.5 today): ~41.5 B, ~9 GB and 1
  page.
- **In-page lookup:** a binary search of the tag directory (~10 probes ×
  ~180 instructions), an 8 B fp compare, then one `loadBlob` of the group.
- **Deletion** removes an output from its group, or the group and its
  directory entry once empty.
  - Free space is compacted lazily, rewriting the page in the same
    message. The page is already dirty, so it costs only the copying,
    ~0.2M, and rarely.
- **Overflow.** At 75% mean fill, a bucket holds ~800 groups with a
  standard deviation of ~4–5%. A full bucket is a 5-sigma event (~0.04 of
  140K buckets).
  - A full bucket gets an overflow page, linked from its header. A lookup
    there touches 2 pages.
  - Since the salt is secret, nobody can aim at one bucket.
- **Growth:** past 85% mean fill, re-bucket to a larger B in place. **Not
  possible with the table as built:** a group's new bucket depends on
  `h.lo`, and its page holds only `h.hi`. Nor does it hold the txid. Until
  one of these is done, growing means another fill with a larger B (~15T).
  - **Store `h.lo` too:** +8 B a group, so ~68 B instead of ~60 and ~10 GB
    instead of ~9 at 75% fill.
  - **Or take the bucket from the stored hash:** `(fp × B) >> 64`, with
    the tag from fp's low 16 bits. No extra bytes. The bucket then fixes
    ~17 of fp's bits, so a collision in the full set has a chance of
    ~3 × 10^-4 instead of ~2 × 10^-9, and those go to the `collided` map.
  - Either is a new page format, so it takes a new fill as well.
  - Fastrange keeps the order of the hash it's given, so going from B to
    B′ > B can then run top-down over the same Region. New bucket j only
    draws from old buckets ≤ j.
  - It runs in timer slices with a cursor. Lookups at or above the cursor
    use B′, below it B.
  - The Region only grows. Regions can't be freed, so this beats copying
    to a new one.
  - A full pass is ~140K × (80K + 160K) + ~162M × ~200 ≈ 70B instructions
    ≈ 0.07T cycles.
- **Long scripts** (over 128 B, rare) go to an append-only arena Region,
  under 0.1 GB.

### Page touches per operation

| operation | pages | instructions besides pages |
|---|---|---:|
| lookup an outpoint (admission) | 1 read (2 if the bucket overflows) | ~10–14K: SipHash-128 ~5.5K, directory ~2K, decode ~3K |
| spend an output (block) | 1 write | ~15K, plus the undo append |
| create a transaction's outputs (block) | 1 write per group | ~12K + ~1.5K an output |
| apply a block: ~3,500 txs, ~8,000 inputs, ~9,000 outputs | ~11,000 writes (overlap ~4% of 140K buckets), ~7 undo, 1 header | ~0.7B: txids ~0.15B, merkle, records, mempool removal ~0.1B, GC |
| undo a block | the same pages again | ~the same |

### Heap and stable memory

| where | what | size |
|---|---|---:|
| Region | UTXO buckets | ~9.0 GB |
| Region | headers, 44 B a height, written from the BIP68 window's start | ~43 MB |
| Region | undo ring, 144 blocks (planned; Gate B keeps every block's, +~65 MB a day) | ~65 MB |
| Region | mempool arena (optional): raw txs and prevouts, at the 100 MB cap | ≤ ~150 MB |
| Region | long scripts | < 0.1 GB |
| heap | mempool entries and indexes (hash indexes, ranking, `byScript`, conflict groups, lost and double-spent records) at the cap | ≤ ~150 MB (est.; ~40% smaller than wasm64's with 4 B pointers) |
| heap | fork store, last 2,016 headers, undo ring index, config, salt, counters | < 10 MB |
| heap | collision map | ~0 |

- The heap stays under ~0.4 GB with the incremental GC's headroom, well
  under the 1 GB bound.
  - **Gate A's measure gives ~0.8 GB at the cap,** with the raw bytes on
    the heap. It is extrapolated from 11.8 MB of mempool (25.6K
    transactions), not measured at the cap.
  - The entries and indexes take ~0.7 GB of that, not ~150 MB.
- Storage is ~9.4 GB, ~0.26T/day, without snapshots. Each canister
  snapshot doubles it.

## Cost model

### Per admitted transaction

The first message carries ~27 transactions a call at the uploader's 10 s
interval. On wasm32, 1 cycle per instruction; today, on wasm64, 2.

| | today (measured) | new (est.) |
|---|---:|---:|
| first message: execution | 3.05M + GC 1.04M instr × 2 = 8.18M | ~1.9–2.3M |
| first message: ingress (~530 B a tx), message fee share | 1.29M | 1.29M |
| callback: execution | 1.90M + GC 0.82M instr × 2 = 5.44M | ~1.0M |
| callback: fees | 0.16M | 0.16M |
| verifier (69 checks a call) | 5.11M | 5.11M |
| **all-in** | **20.2M** | **~9.5–10.1M** |
| canister execution alone | 13.6M | ~2.9–3.3M |

**Where the new first message's ~2.1M goes:**
- parse, txid and policy ~0.3M;
- the script interpreter collecting checks ~0.85–1.2M (the same Motoko
  code, ~10% cheaper on wasm32);
- ~2.5 input lookups × ~92K ≈ 0.23M;
- mempool index lookups ~0.1M;
- GC ~0.5M, with a heap ~1/20 of today's.

**Why today's first message costs more:** it runs on wasm64 (×2). Its
objects are scattered over a heap of many GB, so nearly every object
touched is a new page. Its GC traces that heap.

**These new figures are estimates.** Gate A measured 1.8M for the first
message and 1.1M for the callback, plus 0.4M of GC: see "Gate A:
measured".

### Per block

| cycles per block | today (measured) | new (est.) |
|---|---:|---:|
| block feed: the raw upload today (execution and ingress), the stripped block's ingress new | 6.1G | ~1.6G (~0.8 MB) |
| apply (execution) | 16.9G | ~2.7–3.1G (~2.5–2.7B instructions + GC) |
| **per block** | **23.0G** | **~4.3–4.7G** |
| per day (~140 blocks) | 3.23T | ~0.63T |

- **Left out:** today's txids, wtxids and chain, 3.3G a block. They belong
  to the chain side.
- **Scope:** today's apply also keeps the address index and the
  per-transaction records. The new figure covers only what the mempool
  needs.

### Per day: the UTXO set and mempool

**The window:** the cost-by-source counters over 4.44 h (44,911 admitted,
26 blocks), for the parts of block_explorer that serve the UTXO set and the
mempool.

**Left out:**
- the chain side: header, txids, wtxids and chain, 0.47T/day;
- the rest of the storage: the txid trie, headers, records and the
  snapshot, ~3.9T/day.

| source | today T/day | new T/day (est.) |
|---|---:|---:|
| block feed: the raw upload today, stripped blocks new | 0.86 | 0.23 |
| block apply | 2.37 | 0.40 |
| mempool (first message) | 2.30 | 0.83 |
| mempool_callback | 1.36 | 0.28 |
| verifier | 1.24 | 1.24 |
| storage (see below) | ~0.29 | 0.26 |
| **total** | **~8.4** | **~3.2** |
| total without the verifier | ~7.2 | ~2.0 |

**What the storage line holds:**
- **today:** the UTXO set (10.6 GB), the undo ring (0.27 GB), the last
  100 raw blocks and the mempool;
- **new:** the ~9.4 GB above.

**Caveats:**
- **Like for like?** The mempool lines are: the same code and the same
  stream, 4.90 → ~2.35T/day.
  - The block lines are not quite. Today's apply also keeps the address
    index (the address-linked set) and the per-transaction records, and
    the raw upload keeps the last 100 raw blocks for the hex and raw
    routes. The new canister does none of that.
  - So part of the ~5× per block is scope, not design.
- **The fill** costs ~13.6T once: ~2.6 days of the ~5.2T/day saved if
  the new canister replaces block_explorer's UTXO set and mempool.
  - Beside a running block_explorer (below), only its mempool feed stops:
    4.90T/day there against the new canister's ~3.2–3.4T/day, a net
    ~1.5–1.7T/day. The fill then takes ~8–9 days to pay back.
- **After the stable-read fix (#12444) rolls out** (est.), today's side
  rises:
  - ~7.5 trie pages × ~2.5 inputs × 160K cycles (wasm64) ≈ +3M a
    transaction, so ~23M, +0.73T/day.
  - Today's apply rises too.
  - The gap widens to ≥ 2.8×. The new figures already price every read.
- **Beside a running block_explorer,** the saving shows on the bill only
  for the work block_explorer stops doing.
  - Stopping its mempool feed saves 4.90T/day there, against the new
    canister's ~3.2T/day.
  - Its UTXO apply goes on as long as it serves address queries from its
    own set.

### Reorg

- **Depth 1:** undo one block (~11K page writes) and apply the new one,
  ~9G cycles.
- **The undo must fit one message** (40B instructions), its evictions
  and the ranking's settling with it. Past 20B (the user, 2026-12-19; 35B
  before) the whole mempool goes instead, and the uploader fills it again.
  - **The collector's increment counts too, after the body,** and moc's
    incremental collector ignores the 40B limit. At the end of each update
    message it runs min(5M + 50 x the objects allocated during the
    collection since the last increment, the rest of the collection)
    steps, and checks no instructions. With no collection under way it is
    0.3-0.7B. A message that allocates heavily while one is under way
    gets, at worst, the whole rest of it.
  - **So the 20B left are a fixed reserve** for it and the undo's end.
    Measured on macOS PocketIC 15.0.0 (mainnet may cost up to 2x), a whole
    collection takes ~22 instructions a byte of small-object live data on
    wasm32, and a message that stopped at 35B trapped from a 6.4B
    increment on a 194 MB heap. 20B covers up to ~0.7-0.8 GB of live
    data; Gate's live peak at the 200 MB cap was 451 MB.
  - **Gate kept a reserve that grew with the heap** from 2026-12-15 to
    2026-12-19: 30 instructions a byte of it, past 35B. It went for the
    fixed one: it would have stopped an undo's evictions at once, while a
    collection was under way, from a heap of ~1.27 GB.
- **What re-admits the disconnected transactions:** bitcoind puts those
  that are still valid back in its mempool, and the second uploader's txid
  diff pushes them again.
- **Not rechecked: what the lower tip makes early again.** An undo evicts
  the spenders of the outputs it takes away, not a transaction whose
  inputs are all still there but which the block before the new tip
  couldn't hold yet: a coinbase spent at exactly 100 confirmations, or a
  lock time or BIP68 lock that had just run out.
  - Gate lists such a one until the new branch's blocks come. That branch
    has more work, so in practice at least as many blocks, and then
    coinbase maturity and height locks hold again. A time lock can stay
    early a little longer, as the new branch's median time may be lower.
  - Core rechecks these after a reorg (`removeForReorg`); block_explorer
    doesn't, and Gate does as it does. The cost of doing so is a pass over
    the mempool, or a mark on the entries with such an input.
- **One the new branch double-spends must be logged** (the user,
  2026-12-15). It is a double-spend of a confirmed transaction, and matters
  more than one of a transaction that was only ever in the mempool.
  - **Gate misses it.** The transaction is in neither mempool when the new
    branch's block comes: bitcoind drops it as a conflict, and Gate has no
    re-entry (step 2f). So the block finds nothing to mark as lost.
  - **block_explorer does since PR #135** (step 2d.2 in
    `utxo-set-spec.md`), live since 2026-12-15 14:46 UTC. Its engine
    tells the mempool what each transaction of an undone block spent, and
    the mempool matches the new branch's spends against those notes. Until
    then only one the re-entry had admitted first was logged.
  - **The rewrite does the same from its undo record:** the record has each
    transaction's txid and the outpoints it spent. An undo keeps those in a
    map, outpoint to displaced txid, for LOST_KEPT. A block that spends one
    of them in another transaction has double-spent the displaced one,
    whether or not that was ever admitted again.
  - **What the log needs besides:** the transaction's bytes, so the undo
    record keeps the block's transactions too (stripped, 1 MB a block at
    most); and the block it had been in, with its height and how many
    confirmations it had, so that the two kinds can be told apart. #135
    keeps those in a stable map beside the log, so the log's format stays.

### Go/no-go: "way better"

**Measured:** the new canister's `/metrics` cost by source, against
block_explorer's over the same window. Both are fed the same stream by two
uploader processes at `SEND_INTERVAL_MS=10000`, for ≥ 4 hours.

**Go needs all of:**
1. Canister execution per admitted tx ≤ 4.5M cycles: ≥ 3× better than
   13.6M.
2. All-in per admitted tx ≤ 11M, including the new canister's own
   verifier.
3. Block feed and apply ≤ 5G cycles a block. Storage ≤ 12 GB. The UTXO
   set and mempool together ≤ 4.2T/day, half of today's 8.4T.
4. Parity:
   - the admitted set matches block_explorer's, except for races between
     the two feeds (≤ 0.1%);
   - the kept Esplora mempool routes give the same answers. Use the
     mempool part of the deploy check script.
5. Heap ≤ 1 GB at the mempool cap. An upgrade ≤ 30B instructions.

**No-go:** execution per tx > 6.8M (under 2× better), or all-in > 14M.
**Anything in between** goes to the user with the numbers.

**Gates:**
- **Gate A (PocketIC on Linux, no spend):** criteria 1, 3 and 5 on
  replayed mainnet transactions.
  - Linux PocketIC counts instructions exactly as mainnet, bug included.
    Mac benches undercount 5–18×.
- **Gate B (mainnet, needs the user's OK and ~20T):** all of them.

## Gate A: measured (2026-12-13)

Gate A ran on Linux PocketIC 16.1.0 (`chain-pic`, 13-node pricing), with no
mainnet spend. The code and the harness are in `experiments/gate-a/`; its
README says how to run them.

### What ran

**The code:**
- `UtxoPages.mo`: the table as designed above. It has lookup, spend,
  create, restore and delete, plus overflow pages, lazy compaction and
  the long-script arena. Growth is not built: the replay never needs it.
- `Gate.mo`: a wasm32 actor (moc 1.16.2, `--legacy-persistence
  --incremental-gc`).
  - Blocks arrive stripped, as `push_block(header, txs)`. Each is checked
    against the tip and its merkle root and applied whole in one message,
    with an undo record.
  - It runs block_explorer's Mempool.mo (PR #121's hash indexes) over the
    table, with `push_mempool`, `mempool_precheck` and `mempool_txids`.
  - The verifier is a stub that says yes, with the verifier's Candid.

**The replay:**
- **Data:** 10 mainnet blocks, 980,028–980,037 (55,282 txs), and the live
  mempool at 980,037 (1,164 txs). All of it comes from the DAppNode's
  bitcoind over read-only RPC, with every prevout.
- **The table:** B = 140,000 buckets, the full size.
  - In a filled run, every page the replay touches is filled with made-up
    groups at the full set's mean, 780 a page, with the set's mix of
    script types and output counts. For blocks 980,035–980,037 that is
    27,980 pages, 1.83 GB.
  - Then the replay's real coins are added.
- **Per block:** first its transactions go in as mempool transactions, at
  the tip before it, 40 a call as the uploader sends them. Then the block
  is applied and takes them out.
  - 11,525 of the blocks' transactions are left out of these pushes: they
    pay dust (runes and 2-byte witness programs) or descend from one that
    does. bitcoind's mempool never held them, so the uploader would never
    push them; miners took them directly. The blocks still apply them.
- **Then** the live mempool, an undo of the last block, its redo, and an
  upgrade.

**Checks, all passed:**
- 300 coins read back exactly after the fill.
- After each block, a sample of its outputs reads back exactly, and its
  spent prevouts are gone.
- After undo and redo, the set has the same groups and outputs.
- A randomized test of UtxoPages against a reference map (`TableTest.mo`):
  6 runs of 3,000–20,000 operations on 1–64 buckets, so pages overflow and
  compact, and long scripts go to the arena.

### A finding: the mempool's settle, once a block

**The first run missed criterion 3 by far:** 7.8G a block on average, up
to 15.1G.
- Blocks 980,028–980,031, 980,033 and 980,034 are full of runes mints in
  chains: 1,750 to 8,730 transactions a block spend a parent in the same
  block.
- Their apply spent 2.1–10.8G in Mempool.mo alone, 0.6–1.5M per
  transaction removed.
- Blocks without such chains spent 0.45–1.06G.

**The cause:** Mempool.mo's `spent` calls `settle` after every input the
block spends that has a spender in the mempool.
- `settle` refreshes each dirty transaction's whole remaining subtree. It
  walks each member's ancestors and re-ranks each one in the sorted
  `ranking` map (`place`).
- A chain the block confirms link by link is re-ranked once per link:
  quadratic in the chain's length, and each re-rank is a `mo:core` Map
  removal and insertion.

**The fix:** a block's inputs only take transactions out. Between them,
nothing reads the views that `settle` refreshes (the check below confirms
it), so `settle` can run once, at the block's `#finish`.
- Gate A now settles this way. `set_settle_each_input` (the replay's
  `--settle-each-input`) brings back the per-input settle, for comparison.
- With it, the mempool's share of a block drops from 0.45–10.8G to
  0.26–1.56G.
- **The two give the same mempool.** In a run that keeps the next block's
  transactions in the mempool (600–7,600 left after each block, many of
  them descendants of what the block confirms), the ranking is identical
  after every block: keys, txids, fees and sizes, digested. So are every
  admission and every removal.
- **block_explorer runs the same code** for every block it applies, inside
  its 16.9G-a-block apply, at 2 cycles an instruction. The fix applies
  there unchanged.

The figures below are with the fix.

### Results against the criteria

**What the figures are:** the 10-block replay with the fix, without the
synthetic fill, plus the fill's own cost.
- **The fill's cost** was measured on blocks 980,035–980,037 with and
  without it (27,980 pages, 1.83 GB): +0.17G a block in the table,
  +0.03M a transaction.
- **Why not filled:** the 10-block fill (~73K pages, ~4.8 GB) runs the
  Docker VM (6 GB) out of memory.
- **Page charges are in:** a lookup costs ~98K instructions, the page's
  80K first-read charge and ~18K of work. A spend costs ~178K with its
  page's 160K written.

| criterion | measured | bound | |
|---|---:|---:|---|
| 1. canister execution per admitted tx | **3.2M** (first 1.8M, callback 1.1M, GC 0.4M) | ≤ 4.5M | pass; today 13.6M (4.2×) |
| 3. block feed and apply, mean of 10 | **5.0G** (feed 1.44G + apply 3.5G); 3.1–5.9G a block | ≤ 5G | at the bound, with the fix; 7.9G without |
| 3. storage | ~9.4 GB (the table's 140K pages, 9.2 GB, as designed) | ≤ 12 GB | pass (not filled in full) |
| 3. UTXO set and mempool per day | **~3.4T** | ≤ 4.2T | pass; today 8.4T (2.5×) |
| 5. heap at the 100 MB cap | **~0.8 GB** (extrapolated) | ≤ 1 GB | unverified: extrapolated from 11.8 MB, tight |
| 5. an upgrade | 3.5G instructions | ≤ 30B | pass, with the mempool transient (as today) |

**Per admitted transaction** (39,282 admitted of 44,911 pushed, 1,153
calls):
- execution 3.2M instructions: the first message 1.8M, the callback
  1.1M, garbage collection 0.4M;
- all-in at the canister, without the verifier: **4.8M cycles**
  (estimate: 4.4–5.0M);
- with the verifier's 5.11M: ~9.9M, against today's 20.2M
  (criterion 2's ≤ 11M is Gate B's to measure);
- the live mempool alone (1,164 transactions, 519 B each): 3.2M
  execution, 4.9M all-in;
- 5,402 pushes failed for a missing input and 227 for the minimum relay
  fee, nearly all in the runes blocks.
  - The first are likely children of the second: packages bitcoind takes
    but a one-by-one push can't.
  - block_explorer refuses them the same way.

**Per block**, with the fix, before the fill's +0.17G. Parse, table and
mempool are G instructions; the last column is G cycles taken, the feed
included:

| block | txs | inputs | outputs | stripped MB | parse | table | mempool | cycles |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 980,028 | 4,828 | 7,167 | 6,645 | 0.64 | 0.49 | 1.62 | 1.08 | 4.51 |
| 980,029 | 3,506 | 6,320 | 7,294 | 0.62 | 0.41 | 1.59 | 0.86 | 4.14 |
| 980,030 | 4,903 | 7,536 | 7,594 | 0.73 | 0.52 | 1.79 | 1.18 | 5.04 |
| 980,031 | 5,576 | 8,222 | 8,351 | 0.77 | 0.57 | 2.01 | 1.25 | 5.42 |
| 980,032 | 1,989 | 4,591 | 5,692 | 0.43 | 0.26 | 1.26 | 0.51 | 2.92 |
| 980,033 | 7,650 | 8,239 | 7,880 | 0.80 | 0.70 | 1.83 | 1.56 | 5.75 |
| 980,034 | 9,507 | 10,196 | 10,410 | 0.87 | 0.84 | 2.19 | 0.87 | 5.69 |
| 980,035 | 5,303 | 9,566 | 8,349 | 0.80 | 0.57 | 2.18 | 0.60 | 4.95 |
| 980,036 | 3,452 | 8,130 | 9,775 | 0.78 | 0.46 | 2.12 | 0.91 | 5.09 |
| 980,037 | 8,568 | 9,526 | 9,500 | 0.78 | 0.75 | 2.01 | 0.26 | 4.63 |
| **mean** | 5,528 | 7,949 | 8,149 | 0.72 | 0.56 | 1.86 | 0.91 | **4.81** |

- **parse:** parsing, txids and the merkle root. Estimated at ~0.15G; it
  is 0.26–0.84G, mostly `BitcoinTx.parse` building every input and
  output.
- **table:** spends, creations and the undo record, ~115K per input or
  output. This is as estimated: most of it is the 160K of each page
  written.
- **mempool:** taking the block's transactions out. Estimated at ~0.1G;
  it is 0.26–1.56G with the fix.
  - Most of it is the removals themselves (`#spend`).
  - Recording each transaction (step 2f) costs 0.03–0.10G, and the one
    settle 0.04–0.28G.
- **Undo** of a block costs 2.2G and its redo 3.4G. A depth-1 reorg is
  ~7G with the new block's feed (estimate: ~9G).

**Per day,** like for like (~140 blocks and 242.8K admitted
transactions a day, as in "Per day" above), T cycles:

| source | today | estimate | Gate A |
|---|---:|---:|---:|
| block feed | 0.86 | 0.23 | 0.20 |
| block apply | 2.37 | 0.40 | 0.50 (0.91 without the fix) |
| mempool (first message and callback) | 3.66 | 1.11 | 1.17 |
| verifier | 1.24 | 1.24 | 1.24 |
| storage | ~0.29 | 0.26 | 0.26 |
| **total** | **~8.4** | **~3.2** | **~3.4 (2.5×, −60%)** |
| without the verifier | ~7.2 | ~2.0 | ~2.1 (3.4×) |

- **block_explorer's apply** would drop too with the same settle fix, so
  part of today's 2.37T for block apply isn't the design's to claim.

**The heap**, measured with a build that collects after every message
(`--force-gc`):
- All 10 blocks' transactions and the live mempool went in as one
  mempool: 25,597 transactions, 11.8 MB.
- The live heap grows ~3.7 KB a transaction, ~8 B per byte of raw
  transaction: 100 MB at 11.5 MB of mempool.
- At the 100 MB cap that is **~0.8 GB**. Gate A keeps the raw
  transactions on the heap.
  - The cap counts raw bytes, so they are ~0.1 GB of it.
  - The rest, ~0.7 GB (~3.2 KB a transaction), is everything else:
    - the entries' parsed copies (`outputs`, and `spent`, the outputs
      they spend);
    - their txids and outpoints;
    - the address index;
    - the maps' nodes.
  - The design estimated ≤ ~150 MB for all of that.
- The heap's high-water mark in wasm memory never shrinks. During the
  synthetic fill it reached 2 GB, from pages built on the heap. A real
  fill writes prepared pages and stays small.

### Page charges by structure (2026-12-14)

**How:** the same 10-block replay (no fill) on Linux PocketIC and on
macOS PocketIC, with a profiler that counts instructions by structure
(`Prof.mo`).
- macOS charges exactly a quarter of Linux's page charges and counts
  every other instruction alike, so a structure's page charges on Linux
  are 4/3 × (Linux − macOS).
- **Both runs execute the same:** the same batches, and no
  instruction count boxed on the heap. The heap, the total allocation and
  the digests are equal at every push and block. (With the profiler off,
  the collector's count must be read, and can add 40 bytes on Linux
  alone: see the Gate A README.)
- "Chunks" below are page charges / 80K: a 64 KiB chunk read first in a
  message is one, one written first is two.
- **A shared heap page counts for the first structure** that touches it
  in a message.

**Whole messages**, with the profiler off:

| | instructions | page charges | share | chunks |
|---|---:|---:|---:|---:|
| per admitted tx: first message and callback | 2.86M | 0.75M | 26% | 9.3 |
| per block: push_block | 3.42G | 1.54G | 45% | 19,270 |
| GC, per admitted tx | 0.35M | 0.11M | 32% | 1.4 |

Over a day like the one in "Per day" (~140 blocks, 242.8K admitted), that
is ~0.43T of page charges: 0.18T in the pushes, 0.22T in the blocks and
0.03T in the GC.

**Per admitted transaction**, by structure (K instructions; the
profiler adds ~12% of compute):

| structure | page charges | chunks | other instructions |
|---|---:|---:|---:|
| mempool logic: checks, entries, the batch's maps | 192K | 2.4 | 1,706K |
| orders: `byTime`, `byRate`, `bySize` | 130K | 1.6 | 31K |
| UTXO table pages: the input lookups, 1.1 pages read | 87K | 1.1 | 10K |
| hash index `txs` | 78K | 1.0 | 197K |
| hash index `spentBy` | 60K | 0.8 | 44K |
| hash index `spentOuts` | 44K | 0.5 | 28K |
| ranking | 37K | 0.5 | 23K |
| address maps and `byScript` | 30K | 0.4 | 26K |
| settle | 12K | 0.2 | 140K |
| parse | 12K | 0.1 | 126K |
| everything else | 14K | 0.2 | 59K |
| **all structures** | **696K** | **8.7** | **2,390K** |

The profiler's own page tables add 26K. The rest of a message (its
Candid arguments, the reply) is ~50K.

**Per block**, by structure (mean of 10, G instructions; the profiler
adds ~40% of compute, and its own 39 chunks are left out):

| structure | page charges | chunks | other instructions |
|---|---:|---:|---:|
| UTXO table pages: 8,480 a block, each read and written | 1.359 | 16,985 | 0.179 |
| orders | 0.032 | 396 | 0.160 |
| parse | 0.028 | 348 | 0.520 |
| UTXO table, its heap work | 0.025 | 313 | 0.590 |
| mempool logic | 0.023 | 290 | 0.327 |
| hash indexes, all | 0.034 | 427 | 0.423 |
| ranking, settle, marks | 0.024 | 304 | 0.232 |
| everything else | 0.015 | 182 | 0.367 |
| **all** | **1.540** | **19,245** | **2.798** |

The undo of a block is the same: 1.51G of its 1.56G page charges are
the table's pages (9,441 read, 9,436 written).

**What it shows:**
- **A block's page charges are the table's.** Each group a block spends
  from or creates is one random bucket page, read and written: 160K.
  That is 88% of the block's page charges and 40% of its instructions.
  - All heap structures together are 0.18G.
  - The pages a block touches (8,480) are fewer than the design
    estimated (~11,000): inputs often spend from the same group.
  - The table already keeps a group in one page. Fewer charges would
    need fewer distinct pages a block, such as creations appended and
    merged in bulk. That is a design change, not measured.
- **A transaction's page charges are spread over the heap.** 7.6 of its
  8.7 chunks are heap structures. The UTXO lookups are 1.1.
- **A Region page costs what a heap page costs:** 80K read first, 160K
  written first, per 64 KiB chunk and message. Moving a structure into a
  Region pays only if what one message touches then fits into fewer
  chunks. The table shows the floor: a random key is a chunk.
- **Where layout could pay:**
  - **The orders** (three mo:core Maps) are 80% page charges: 130K a
    transaction, against 31K of work. One map, or none where no route
    needs it, saves most of that.
  - **The hash indexes** were 196K, far more than their design's page of
    tags a miss: their tags were boxed on wasm32. Fixed, below.

### Unboxed hash-index tags (2026-12-14)

**The cause:** the hash indexes (PR #121) mark a full slot's tag with
bit 31.
- wasm32 keeps a Nat32 unboxed only below 2^31. So every tag was a
  12-byte box of its own.
- A probe read the tags array, found a pointer and followed it to a heap
  page of its own. The design's one page of tags a probe became a page
  per tag.
- block_explorer, on wasm64, never boxes a Nat32: it isn't affected.

**The fix:** bit 30 marks a full slot, over 30 bits of hash: two lines
in HashIndex.mo.

**Measured** as above, the same replay on Linux and macOS:

| per admitted transaction | before | after |
|---|---:|---:|
| hash indexes: page charges | 196K (2.5 chunks) | 64K (0.8 chunks) |
| hash indexes: instructions | 483K | 331K |
| whole messages: instructions | 2.86M | 2.71M (−5%) |
| whole messages: page charges | 0.75M (9.3 chunks) | 0.62M (7.7 chunks, −17%) |

- **Each index fell:** `txs` 78K → 26K, `spentBy` 60K → 15K,
  `spentOuts` 44K → 15K, `byScript` 14K → 8K. The structures after them
  pay a little more (orders +6K, ranking +3K): they now touch first some
  pages the boxes used to.
- **A block** falls 1%, 3.42G → 3.39G: its page charges are the table's.
- **The GC** does 2% less (3% less allocated), and the live heap loses
  a box per index entry (the replay's peak, 40.3 → 39.6 MB).
- **Over a day:** ~0.04T cycles, ~1% of Gate A's ~3.4T.

**Left:** the order maps, 136K of page charges a transaction, are now
the biggest heap lever. Dropping `byRate` and `bySize` would move their
cost to the one query that reads them, the frontend's mempool list
sorted by fee rate or vsize (`mempool_page`, polled every second while
shown). Measured on Linux PocketIC (`replay.py --heap --page-bench`), a
page of 50:

| mempool | from the maps | from one scan of every entry |
|---|---:|---:|
| 4,827 txs | 1.4M (fee rate), 5.1M (vsize) | 25M |
| 25,597 txs | 3.5M, 10.7M | 110M |
| the cap, ~216K txs (linear) | ~3–11M | ~0.9G |

- The scan is ~4.3K instructions an entry, most of it page charges:
  every entry's chunk is read.
- Dropping both maps saves the updates ~46G instructions a day (~0.05T
  cycles), run on each of the 13 replicas. The scan costs 110M on one
  replica at 25.6K transactions, so they break even at ~5,400 sorted
  pages a day: one viewer for 1.5 hours. At the cap, ~11 minutes.
- **Decided (user, 2026-12-14): keep all three maps.** Many queries are
  expected, and they would cost more than the updates save.

### After CodeRabbit's review (2026-12-14)

The review's fixes, re-run on the same replay (Linux and macOS, the
profiler on and off):
- **GC recount.** The `noop`s that let a collection finish didn't read
  it, so the last callback's collection of each push was dropped. Counted
  now: execution per admitted tx 3.06M → **3.07M** (after the tags),
  all-in 4.45M → 4.46M.
- **Blocks stay at 4.88G** (after the tags). A block's own collection
  (0.04–0.07G) was already in its cycles, and is counted once. The
  `noop`s after it collect nothing: the incremental GC works as a message
  allocates, so the pushes after a block collect its garbage, and count
  it.
- **Nothing else moved:** the same mempool digests, admissions and
  removals at every block, Linux and macOS alike; page charges by
  structure within 0.1%.
- **Restoring a spent output** (an undo) appends its record to the
  group's bytes instead of decoding and encoding the group: the table
  bench's spend and restore 183K → 162K.
- **New checks pass:** two blocks undone and applied again give each
  block's median time past as at first (without the fix, the first one's
  is off: the undo lost the time the window had dropped), and a push
  after the upgrade is admitted (the chain's tip restored).
- **Upgrade:** 3.75G (the header Region's 44 B a height, first-seen
  times included).

### Verdict

**Gate A passes criteria 1 and 3, and criterion 5's upgrade bound.**
- **Per transaction** the new canister costs 3.2M to execute, 4.2× less
  than today. The unboxed tags, measured since, take 5% off that.
- **The UTXO set and mempool** cost ~3.4T a day against 8.4T: 2.5×
  less, or 3.4× less without the verifier both pay alike.
- **Per block** it is at the 5G bound, and only with the settle fix.
  Without the fix, chain-heavy blocks cost up to 15G.
- **The heap** extrapolates to ~0.8 GB at the cap: under 1 GB, with
  little margin, and unverified until a workload at the cap measures it.
- **The upgrade** passes only because the mempool is transient, as it is
  today.

**Recommendation: go to Gate B, on the user's word (~20T).**
1. **Settling once a block** is Gate A's default now.
   - block_explorer runs the same code and gains from it too. That is a
     change of its own there.
   - It settles once per message, since its raw apply can pause in the
     middle of a block.
**Optional:**
- **A lighter block parse,** scanning rather than building every input and
  output, would bring a block well under 5G.
- **Fewer chunks a transaction:** the hash indexes' tags are done. One
  order map instead of three would save ~0.09M of its 0.62M page charges,
  but each sorted page of the mempool would then cost ~30–300× more
  ("Unboxed hash-index tags"), so all three stay (user, 2026-12-14).
- **Raw transactions in an arena Region** would free ~0.1 GB of the
  ~0.8 GB heap at the cap.
  - Gate A keeps each mempool transaction's bytes on the heap
    (`Entry.raw`). The table's arena Region holds only scripts over 128
    bytes.
  - If heap margin ever matters, a bigger lever is to stop keeping the
    parsed copies (`outputs`, `spent`), reading them again from the raw
    bytes or the table when needed.

## Feed, bootstrap and upgrades

### Initial fill from `dumptxoutset`

**On the DAppNode** (needs the user's OK; read-only for this plan):
- Run `bitcoin-cli dumptxoutset <path>` at the current tip. Not the
  `rollback` form: it rewinds the node with `invalidateblock`, which would
  disturb the running relays.
- The file is ~7–8 GB in Core's compressed coin format, close to ours.

**An offline fill tool:**
1. Read the coins.
2. Group them by `(txid, vout >> 6)` and compute `h` with the salt.
3. Sort by bucket and lay out each bucket's groups.

**Upload:**
- `fill_groups(sha256 : Blob, data : Blob)`, ~1.9 MB a call, ~3,600
  calls, in bucket order. `data` is whole buckets, each with its number,
  group count and length. The canister builds each page's directory
  itself, which saves the directory's 0.6 GB of ingress.
- **One conversion fills the table.** `fill_begin` names it first: the
  payload's sha256 (the same however the calls are cut), the snapshot's
  block, the buckets and the salt its groups are laid out for (a hash of
  the salt, not the salt). The canister refuses a conversion for another
  salt or bucket count, any second conversion until a reinstall, and calls
  that carry another sha256. Two dumps mixed in one table would pass every
  count: each fills nearly every bucket.
- **Ingress:** ~6.8 GB × 2,000 ≈ 13.6T cycles (~$18), the bulk of it.
- **Instructions:** ~140K pages × 160K plus ~112M groups × ~1K ≈ 0.13T.
- Uploading unsorted would scatter every call's writes over ~28K pages:
  ~16T instructions more.

**Headers:**
- Upload the BIP68 window only: hash and MTP from the first height whose
  MTP is one longest time lock before the tip's, ~60K heights, ~2.4 MB of
  ingress (~5G cycles). Gate B's seed took 25 s. All ~980K headers (~78
  MB, ~0.16T, ~25B instructions of PoW checks) would buy nothing
  admission uses.
- The snapshot's base block hash must equal the canister's header at that
  height.
- The snapshot itself is trusted, as the operator is. Core's
  `gettxoutsetinfo` gives a hash, but computing MuHash in Motoko over 162M
  coins is too expensive.

**The seed** (`set_tip`) closes the fill. The canister takes it only once,
for the block of the conversion that fills it, with every bucket written.
The headers (`set_headers`) carry the conversion's sha256 too, and come
only before it: a delayed batch of an earlier installation's seed can't
put another branch's median times into the BIP68 window. Nor does a block
get in before the seed (`push_block` refuses without a tip).

**Catching up:** blocks that come during the fill (~1 h) queue in the
feeder and are applied from the snapshot's height + 1 on.
- **First the header window's seed** (`set_raw_headers`, below): after
  `set_tip` Gate has no headers, and takes no header and no block until
  that seed. `gate-feeder seed` sends it after `set_tip`, and
  `gate-feeder run` sends it where Gate has none; an operator who
  uploads by hand must send it before any header or block.
- **Gate serves from the feeder's first block on,** not from the seed.
  The snapshot's block can leave the heaviest chain after the seeder last
  looked.
- **Since Gate verifies headers** (below), it sees that itself: when
  another branch is heavier than the one through the seed's block, Gate
  holds no undo record for it and stays out of service (`out_of_service`
  says so) until that branch comes back, which needs only more headers.
- **If it doesn't come back:** reinstall Gate, take a new dump and fill
  it again (~15T).
- (Before the verified headers, the feeder undid blocks itself, and
  `set_serving`, from `gate-feeder serve`, ended a stop: live until
  Gate's next upgrade. A Gate stopped then stays out of service after
  the upgrade until it applies a block on the heaviest chain.)

**Rejected:**
- **HTTPS outcalls:** ~800 × 13 cycles a byte, 5× ingress.
- **Reading block_explorer's set over inter-canister calls:** it would
  make block_explorer pay for the reads, and its canister is off limits.

### Blocks and headers: a new feeder process

A small new process, `stripped-block-feeder`, on the DAppNode beside the
running uploaders, which stay unchanged. It follows bitcoind:
- `getblock <hash> 0`, strip the witnesses, then
  `push_block(header : Blob, txs : [Blob])`, one blob a transaction.
- A stripped block is ≤ 1 MB by consensus (weight ≤ 4M), so it always
  fits one ingress message.
- **What Gate B checks:** the block's header is the next on the heaviest
  chain of headers Gate verified, its parent is the tip, and the merkle
  root matches the stripped transactions' txids.
- **The headers** (`push_headers`, up to 2,000 a call): block_explorer's
  checks (bitcoin-primitives' `Header.validateParsed`: the parent, the
  bits with their retargets, proof of work, the median time of the last
  11, two hours in the future at most, BIP34/65/66's versions) and its
  rule against a header more than a year before the tip's. Gate keeps the
  last 6,144 of the heaviest chain in a Region ring (all that a kept
  branch's checks read, its retarget too) and the branches beside
  it in `heaviest-chain`'s fork store (2,000 below the tip, or below
  Gate's blocks where the headers run further ahead); a branch takes over
  only with strictly more work, so the first seen keeps a tie. Work counts from the seed's first header: Gate trusts its seed
  once, as it trusts its snapshot. Headers run ahead of the blocks by
  2,016 at most, but for one more that makes a branch beside the
  heaviest chain the heaviest (a tie at the limit can't hold Gate on the
  first branch seen).
- **The seed of the window** (`set_raw_headers`): the raw headers from the
  difficulty period's first block to the tip, and deep enough for a branch
  that forks up to 100 below the tip (its median times, and the period
  before's first block if it crosses a retarget), whichever is lower;
  each must hash to the header Gate already holds at its height. Once for
  a feeder, any time for a controller.
- **Undos:** when the heaviest chain leaves Gate's tip, Gate undoes its
  blocks itself, one a message (self-calls, started by the header push
  that switched it, and again after an upgrade), down to the common
  block; the feeder then sends the branch's blocks. Gate is out of service
  while it undoes, and if an undo traps it stops there and says why (an
  upgrade starts the undos again). A header push whose undo can't be sent
  fails whole, the switch with it. No caller can undo a
  block. Gate keeps the last 100 blocks' undo records, in a ring of
  256 MiB; a deeper reorg puts it out of service until its branch comes
  back, and the feeder says so. Going back to a build without the ring
  takes a snapshot from before the upgrade: the older build would write
  over records the ring holds past its write position.
- **The feeder** (`gate-feeder run`) sends bitcoind's headers from the
  block Gate's tip shares with bitcoind's chain, and the other branches
  bitcoind knows (`getchaintips`) where Gate keeps a branch, one a poll
  while there is no block to send (again where Gate refused one, after a
  new seed of the window, and after an undo lowers where Gate keeps
  branches), then the block
  Gate asks for (`chain_state`'s `next`), by hash; it waits if bitcoind
  doesn't have it. It never undoes. Where bitcoind's chain leaves Gate's
  deeper than Gate weighs a branch, it says so as an error and sends none
  of that chain's headers.
- **`push_headers` is open to anyone.** A stranger's call passes
  `inspect` only with 1-100 headers whose first is new, passes every
  check and isn't one Gate would prune at once, so each one Gate pays for
  carries real proof of work and leaves a header behind. The call repeats
  those checks for a stranger first, as a canister's call skips
  `inspect`.
- **`push_block` stays the controllers' and the feeders'** (a caller
  check). An open one would need `inspect` to check the merkle root, so
  that a junk body under the right header costs Gate nothing; that takes
  175-350M instructions for recent full blocks (sha2 on wasm32), over
  inspect's 200M. The node can withhold a block, not forge one.
- **Not checked:** a branch that leaves the chain more than 2,000 below
  Gate's blocks, or below its window of 6,144 headers (Gate can't weigh
  it, and refuses its headers; Gate serves its own chain until a
  controller steps in, and the feeder logs an error). A heavier branch
  whose blocks never come (withheld, or invalid in a way Gate checks)
  keeps Gate waiting below its old tip until another branch outweighs it:
  the most-work rule, which only a majority of the hash rate can bend.

### Mempool transactions: a second uploader process

- **The same build, a second process.** The running mempool uploader's
  build (`scripts/body-uploader`, `mempool-uploader`) runs as a second
  process with `CANISTER_ID` set to the new canister. Use its own pid and
  log files, and the same `SEND_INTERVAL_MS=10000`.
- `push_mempool`, `mempool_precheck` and `mempool_txids` keep their Candid
  exactly, so it needs no code change.
- **Rejections:** since PR #139 the uploader asks about them again as soon
  as block_explorer's `status` names another applied block. Gate has no
  `status`, so there they wait for the timer (`RETRY_AFTER`, 10 minutes).
- **The cost:** a second stream of bitcoind RPC reads.

### Upgrades under legacy persistence

- **What persists where:**
  - Everything big is in Regions, which survive upgrades untouched.
  - Stable variables on the heap hold only the fork store, config,
    counters and the double-spend log. The mempool is transient (below).
  - **The double-spend log** stays at most LOG_CAP_BYTES (100 MB) of
    transactions, the oldest dropped first, and is serialized with the
    rest. That is an eighth of the ~0.8 GB that would pass the 30B bound
    (below), so it should fit; measure an upgrade with a full log before
    relying on it. If it doesn't, or the cap grows, the log goes into a
    Region, which an upgrade doesn't touch.
- **Upgrade cost:** legacy persistence serializes the stable variables in
  `pre_upgrade` and deserializes them after the upgrade. At a few MB that
  is far under the 300B install limit.
  - **Gate A measured 3.5G with the mempool transient,** as
    block_explorer's is today: an upgrade empties it, and the uploader
    fills it again.
  - **Kept across upgrades at the cap,** its ~0.8 GB of heap (Gate A,
    extrapolated) would be over the 30B bound at the rate above.
  - So the mempool stays transient, or it moves to Regions first.
- **Why the heap stays small:** a heap of several GB would make upgrades
  slow and expensive. Serializing and rebuilding it could hit the limit
  and leave the canister unable to upgrade.
- **The cost of the transient mempool:** after each upgrade the uploader
  pushes the whole mempool again, ~100K txs × ~10M ≈ 1T at the cap.
  Keeping it across upgrades needs it in Regions first.
- **The cost-by-source counters stay transient,** as in block_explorer.

## Signature checks

**Keep the Rust verifier.** Motoko secp256k1 would cost tens of millions of
instructions a signature, against the verifier's ~2M.

**For Gate B, deploy a second instance of the same verifier wasm** for the
new canister. Calling `74vyd-…` from a second canister instead would:
- double its burn (~1.2–1.7T/day more);
- risk it running dry again, as on 2026-12-11;
- mix the two canisters' costs in its numbers.

**Option for the user: sample the checks.**
- The uploader relays only what bitcoind accepted. The canister could check
  a random 10% of transactions plus every transaction a block later
  conflicts with.
- The verifier's ~5.1M a transaction drops to ~0.5M, saving ~1.1T/day.
- This requires `push_mempool` to accept only the uploader's principal:
  it's open today.
- It applies to block_explorer just as well, without a new canister.

## Plan of work

1. **Done (this PR):** the page cost, the moc versions, and the Region,
   hash and map benches.
2. **Done: Gate A, on Linux PocketIC (`chain-pic`), no spend.** Results
   in "Gate A: measured". The plan was:
   - **Code:**
     - a `UtxoPages.mo` module: the table, fill, lookup, spend, create,
       undo and grow;
     - the Mempool.mo port, with its `Base` over the table;
     - a minimal actor.
   - **Fill:** a 2–4 GB synthetic table (per-op costs don't depend on the
     size beyond page touches), plus the real prevouts of the replayed
     transactions. Those come from bitcoind `getrawtransaction <txid> 2`,
     read-only, with the user's OK.
   - **Replay** recorded mempool batches and ~10 recorded blocks. Measure
     per-tx and per-block instructions, the heap at the cap, and upgrade
     instructions.
3. **Gate B, on mainnet, on the user's word:**
   - a new canister on lspz2, and a second verifier instance (2 × 0.5T to
     create);
   - the fill, ~13.6T;
   - the feeder and the second uploader process;
   - ≥ 4 hours side by side. About 20T in all.
4. **After a go:**
   - the remaining routes and the typed query's mempool parts;
   - the frontend switch;
   - stopping block_explorer's mempool feed. The canister itself stays
     alive.
