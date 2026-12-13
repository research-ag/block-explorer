# A separate wasm32 mempool canister: plan (experiment)

Status: a plan, 2026-12-13. Nothing here is built beyond the benches in
`experiments/page-cost/`. block_explorer (`5alk6-…`, wasm64, EOP) stays as
it is; anything deployed from this plan goes to a **new** canister.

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
  - The heap stays under ~0.4 GB.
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

- **Recommendation: go to Gate A,** a PocketIC prototype with no mainnet
  spend. See "Go/no-go".
  - The estimates meet the go criteria. Gate A checks them before any
    mainnet spend.
  - **The mempool lines are like for like:** the same code and the same
    stream. They drop from 4.90T to ~2.35T a day, or 3.3× without the
    verifier.
  - **The block lines include some scope.** Today's apply also keeps the
    address index and the per-transaction records, and the raw upload
    keeps the last 100 raw blocks. Part of the ~5× per block is that.
  - **Per transaction, ingress and the verifier are two thirds of the new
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
- **BIP68 time locks** need the MTP of the block before each coin's block,
  so MTP for any height.
- **Reorgs** need the recent hashes, plus proof of work to choose a branch.
  Reuse `packages/heaviest-chain` (ForkStore, Reorg) and check the PoW of
  every header.
- **Layout:** a Region of 44 B per height (hash 32, time 4, bits 4, MTP 4):
  ~43 MB at 980K heights. The heap keeps the fork store and the last 2,016
  headers.

### The last ~100 blocks: an undo log

- **Per block:** the spent outputs' records (to restore them) and the new
  transactions' txids (to delete their outputs).
- **Size:** ~8,000 spends × ~40 B plus ~3,500 txids × 32 B ≈ 0.45 MB a
  block. Writing it costs ~7 page writes, ~1.1M.
- **The ring:** keep 144 blocks (a day), ~65 MB in a Region. A deeper reorg
  needs a new fill. The deepest reorg since 2013 was 24 blocks.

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
  (`Interpreter.STANDARD`), MIN_RELAY_FEE 100, and TRUC and size policy.
- **Conflicts:** a conflicting version is kept beside the others, up to
  GROUP_LIMIT 25 versions a group (`CONFLICT_N` 24). RBF trees are
  recorded.
- **Ancestors and descendants:** MAX_ANCESTORS and MAX_DESCENDANTS 25;
  ranking by package fee rate.
- **Eviction:** at CAP_BYTES (100 MB), by the ranking.
- **Lost versions:** a version a block beat is kept 24 h (LOST_KEPT).
  Double-spent ones are kept longer, across upgrades (step 2d.1).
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
  - **Raw bytes:** raw transactions and their prevouts move to a Region
    arena (`buddy-alloc`, ours on mops). The heap keeps entries and
    indexes only.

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
- **Growth:** past 85% mean fill, re-bucket to a larger B in place.
  - Fastrange keeps the order of `h`, so going from B to B′ > B can run
    top-down over the same Region. New bucket j only draws from old
    buckets ≤ j.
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
| Region | headers, 44 B a height | ~43 MB |
| Region | undo ring, 144 blocks | ~65 MB |
| Region | mempool arena: raw txs and prevouts, at the 100 MB cap | ≤ ~150 MB |
| Region | long scripts | < 0.1 GB |
| heap | mempool entries and indexes (hash indexes, ranking, `byScript`, conflict groups, lost and double-spent records) at the cap | ≤ ~150 MB (est.; ~40% smaller than wasm64's with 4 B pointers) |
| heap | fork store, last 2,016 headers, undo ring index, config, salt, counters | < 10 MB |
| heap | collision map | ~0 |

- The heap stays under ~0.4 GB with the incremental GC's headroom, well
  under the 1 GB bound.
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

**These new figures are estimates.** Gate A measures them.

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
- **The fill** costs ~13.6T once, ~2.6 days of the ~5.2T/day saved.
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
- **What re-admits the disconnected transactions:** bitcoind puts them
  back in its mempool, and the second uploader's txid diff pushes them
  again. No extra code is needed.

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
- `fill_groups(first_bucket, bytes)`, ~1.9 MB a call, ~3,600 calls, in
  bucket order. The canister builds each page's directory itself, which
  saves the directory's 0.6 GB of ingress.
- **Ingress:** ~6.8 GB × 2,000 ≈ 13.6T cycles (~$18), the bulk of it.
- **Instructions:** ~140K pages × 160K plus ~112M groups × ~1K ≈ 0.13T.
- Uploading unsorted would scatter every call's writes over ~28K pages:
  ~16T instructions more.

**Headers:**
- Upload all of them: ~78 MB, ~0.16T. Check PoW: ~980K × ~25K ≈ 25B
  instructions.
- The snapshot's base block hash must equal the canister's header at that
  height.
- The snapshot itself is trusted, as the operator is. Core's
  `gettxoutsetinfo` gives a hash, but computing MuHash in Motoko over 162M
  coins is too expensive.

**Catching up:** blocks that come during the fill (~1 h) queue in the
feeder and are applied from the snapshot's height + 1 on.

**Rejected:**
- **HTTPS outcalls:** ~800 × 13 cycles a byte, 5× ingress.
- **Reading block_explorer's set over inter-canister calls:** it would
  make block_explorer pay for the reads, and its canister is off limits.

### Blocks and headers: a new feeder process

A small new process, `stripped-block-feeder`, on the DAppNode beside the
running uploaders, which stay unchanged. It follows bitcoind:
- `getblock <hash> 0`, strip the witnesses, then
  `push_block(header : Blob, stripped : Blob)`.
- A stripped block is ≤ 1 MB by consensus (weight ≤ 4M), so it always
  fits one ingress message.
- The canister checks the header against its chain (PoW, the heaviest
  branch) and the merkle root over the stripped transactions' txids.
- A block whose parent isn't the tip makes it undo back to the fork point
  and apply the new branch.
- Only the feeder's principal may call `push_block` (a caller check).

### Mempool transactions: a second uploader process

- **The same build, a second process.** The running mempool uploader's
  build (`scripts/body-uploader`, `mempool-uploader`) runs as a second
  process with `CANISTER_ID` set to the new canister. Use its own pid and
  log files, and the same `SEND_INTERVAL_MS=10000`.
- `push_mempool`, `mempool_precheck` and `mempool_txids` keep their Candid
  exactly, so it needs no code change.
- **The cost:** a second stream of bitcoind RPC reads.

### Upgrades under legacy persistence

- **What persists where:**
  - Everything big is in Regions, which survive upgrades untouched.
  - Stable variables on the heap hold only the mempool's entries and
    indexes (≤ ~150 MB at the cap), the fork store, config and counters.
- **Upgrade cost:** legacy persistence serializes them in `pre_upgrade`
  and deserializes them after the upgrade. At ~150 MB that is est. ≤ 10B
  instructions, far under the 300B install limit. Measure it in Gate A.
- **Why the heap stays small:** a heap of several GB would make upgrades
  slow and expensive. Serializing and rebuilding it could hit the limit
  and leave the canister unable to upgrade.
- **The mempool survives upgrades.** Otherwise the uploader would push the
  whole mempool again after each one: ~100K txs × ~10M ≈ 1T.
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
2. **Gate A, on Linux PocketIC (`chain-pic`), no spend:**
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
