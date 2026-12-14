# Gate A: the wasm32 mempool canister on Linux PocketIC

The prototype and replay of `docs/mempool-canister-plan.md`, "Plan of work",
step 2. No mainnet canister is involved: everything runs on a PocketIC
server.

## What's here

| file | what |
|---|---|
| `src/UtxoPages.mo` | the UTXO set: a salted SipHash-1-3-128 table of 64 KiB slotted pages in a Region, groups of up to 64 outputs of a transaction, compressed amounts and scripts, an arena for long scripts, overflow pages, lazy compaction; lookup, spend, create, restore, delete, and the bench's synthetic page fill |
| `src/Gate.mo` | the actor (moc 1.16.x, `--legacy-persistence --incremental-gc`): `push_block` (a stripped block, checked against the tip and the merkle root, applied whole: spends, creations, an undo record, the mempool's events), `undo_block`, `push_mempool` / `mempool_precheck` / `mempool_txids` as block_explorer has them, the bench's setup methods, `stats`, `bench_table` (a coin's hash, lookup and spend) and `mempool_digest` (the ranking, for comparing runs) |
| `src/mempool/` | block_explorer's Mempool.mo and its modules, from the hash-index branch (PR #121), with small edits marked "Gate A"; `Chain.mo`, `RawBlocks.mo`, `BlockEngine.mo` and `Esplora.mo` are shims with the names Mempool.mo uses |
| `src/VerifierStub.mo` | a verifier that says yes, with the verifier's Candid |
| `src/TableTest.mo` | UtxoPages against a reference map, random operations on a few buckets (overflow, compaction, the arena); `table_test.py` runs 6 seeds, 3,000–20,000 operations on 1–64 buckets |
| `harness/capture.py` | reads the replay data from bitcoind's JSON-RPC (read-only), run over ssh on the node |
| `harness/replay.py` | the replay on a PocketIC server, with its checks |
| `harness/report.py` | the replay's figures against the go criteria |
| `harness/table_test.py` | runs TableTest.mo |

The edits to Mempool.mo:
- its `Base` reads coins through a function (the table), not UtxoSet;
- "in a block" is looked up only for a missing input, and not again at
  admission: the txid index is the set, and while the set stays the same
  no block can have taken a transaction;
- `pool` lost its block-engine parameter;
- a block settles once, at `#finish`, not after each input it spends:
  `push_block` applies a block whole in one message, so nothing reads the
  ranking in between. Settling per input, as block_explorer does,
  re-ranks a confirmed chain's remaining subtree once per link, which
  costs up to 10.8G on a block of chained runes mints.
  `settleEachInput` (off; `Gate.set_settle_each_input`) brings it back for
  comparison. The replay's `--lookahead` check finds the same ranking
  after every block either way.

## Running it

```bash
# moc 1.16.2 (legacy persistence): any 1.16.x from the motoko releases
MOC=/path/to/moc ./build.sh                    # out/gate.opt.wasm, out/stub.opt.wasm, out/tabletest.opt.wasm, out/gate-forcegc.opt.wasm
```

```bash
docker start chain-pic                          # Linux PocketIC 16.1.0 on 127.0.0.1:18080
```

```bash
python3 harness/table_test.py http://127.0.0.1:18080
```

The data stays out of the repository (tens of MB). From the node, read-only:

```bash
ssh -J patoshi-rig dappnode@dappnode.lan "bash -c 'source <(grep ^export\ BTC_RPC_ ~/scripts/relay.sh); exec python3 - blocks H N'" < harness/capture.py > blocks.json
```

```bash
ssh -J patoshi-rig dappnode@dappnode.lan "bash -c 'source <(grep ^export\ BTC_RPC_ ~/scripts/relay.sh); exec python3 - mempool 3000'" < harness/capture.py > mempool.json
```

Take the mempool right after the blocks, at their last height (the replay
checks). Then:

```bash
python3 harness/replay.py http://127.0.0.1:18080 blocks.json mempool.json out.json
```

```bash
python3 harness/report.py out.json
```

Replay options:
- `--settle-each-input`: settle after each input a block spends, as
  block_explorer does (the 7.9G-a-block baseline). The default settles
  once a block;
- `--no-fill`: skip the synthetic fill. It adds ~0.17G a block and
  ~0.03M a transaction. A 10-block fill (~73K pages) runs a 6 GB Docker
  VM out of memory; 3 blocks (~28K pages) fit;
- `--lookahead`: push the next block's transactions too, so descendants
  of what a block confirms stay in the mempool. Compare the blocks'
  `digest` across two runs, with and without `--settle-each-input`;
- `--heap --wasm out/gate-forcegc.opt.wasm`: every standard transaction
  of the blocks, and the live mempool, pushed as one mempool, with the
  heap read after each block's worth. The build collects after every
  message, so its heap readings are live sizes (its costs aren't
  representative).

## Caveats

- **Page charges are in the figures.** The table bench (`bench_table`)
  shows ~98K instructions a lookup: the 80K first-read charge of its page
  and ~18K of work. A spend and its restore cost ~178K, the 160K of a
  written page and the work. Whatever reads IC #12444 makes chargeable
  elsewhere, these are already charged here.
- **The verifier is a stub.** Its cost is the real verifier's, unchanged
  (1.24T/day in the plan); its calls' fees are in the cycles here.
- **The synthetic fill** writes made-up groups into every page the replay
  touches, at the full table's mean (780 groups a page), so lookups,
  spends and creations work on full pages. The other buckets stay empty:
  they're never touched.
- **Dust.** Many of these blocks' transactions pay dust outputs that
  bitcoind's mempool refuses; miners took them directly. The replay
  pushes only the others as mempool transactions, but applies the whole
  blocks.
