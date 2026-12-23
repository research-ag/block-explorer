# Gate A: the wasm32 mempool canister on Linux PocketIC

The prototype and replay of `docs/mempool-canister-plan.md`, "Plan of work",
step 2, on a PocketIC server. Gate B runs the same canister on mainnet: see
"Gate B on mainnet".

## What's here

| file | what |
|---|---|
| `src/UtxoPages.mo` | the UTXO set: a salted SipHash-1-3-128 table of 64 KiB slotted pages in a Region, groups of up to 64 outputs of a transaction, compressed amounts and scripts, an arena for long scripts, overflow pages, lazy compaction; lookup, spend, create, restore, delete, and the bench's synthetic page fill |
| `src/Gate.mo` | the actor (moc 1.16.x, `--legacy-persistence --incremental-gc`): `push_headers` and `set_raw_headers` (the headers Gate verifies, see *Headers and undos*), `push_block` (a stripped block under the heaviest chain's next header, checked against its merkle root, applied whole: spends, creations, an undo record, the mempool's events), its own undos (one block a message, when another branch is the heaviest), `chain_state`, `push_mempool` / `mempool_precheck` / `mempool_txids` as block_explorer has them, the bench's setup methods, `stats`, `bench_table` (a coin's hash, lookup and spend) and `mempool_digest` (the ranking, for comparing runs) |
| `src/HeaderChain.mo` | the headers Gate verifies: block_explorer's checks (bitcoin-primitives' `Header`), the heaviest chain over a ring of 6,144 in a Region, the branches beside it in `heaviest-chain`'s fork store, the switch by its `Reorg` |
| `src/Pow.mo` | `EASY`: regtest's difficulty, `true` only in the tests' builds, `out/gate-easy.wasm` and `out/gate-forcegc.wasm` (never for mainnet) |
| `src/mempool/` | block_explorer's Mempool.mo and its modules, from the hash-index branch (PR #121) with main's projected blocks (PR #127), cluster limits (PR #139) and the parent its child pays for (PR #143) since, with small edits marked "Gate A"; `Chain.mo`, `RawBlocks.mo`, `BlockEngine.mo` and `Esplora.mo` are shims with the names Mempool.mo uses |
| `src/Prof.mo`, `src/PR.mo` | the profiler: instructions by structure ("bucket"), and Region pages touched and written per message; `PR.mo` routes Region accesses through it |
| `src/VerifierStub.mo` | a verifier that says yes, with the verifier's Candid (`set_mode`: a no to the last check, a verdict too few or too many, or no answer) |
| `src/TableTest.mo` | UtxoPages against a reference map, random operations on a few buckets (overflow, compaction, the arena); `table_test.py` runs 6 seeds, 3,000–20,000 operations on 1–64 buckets |
| `src/RelayTest.mo` | for headers_test: two `push_headers` calls from a canister beside Gate, the second once Gate has undone a block (an ingress message can't land between two undo messages on PocketIC) |
| `src/ClusterTest.mo` | the cluster limits, and the parent its child pays for, in Gate's copy of the mempool: block_explorer's cases (`test/MempoolCluster*.test.mo`, `test/MempoolPairs.test.mo`), Gate's own (a block settled once, one that takes a version that lost, an undo that evicts, stopped at each step; a block that takes such a pair or its parent alone, and its undo; the address index's sets through blocks, an undo and a replacement; a cap lowered under what the mempool holds, and caps of 0, 1 and 2^80), the address index held to a walk of the store after each step (`Mempool.checkScripts`), random transactions against the limits worked out from the definition, and random batches of such pairs |
| `harness/capture.py` | reads the replay data from bitcoind's JSON-RPC (read-only), run over ssh on the node; `has` and `reorg` for a stale block |
| `harness/easychain.py` | made-up header chains at regtest's difficulty for the tests: seeds, real blocks under made-up headers, branches that make Gate undo |
| `harness/fetch_headers.py` | real mainnet headers from an Esplora API (block_explorer's, queries), each checked against its hash |
| `harness/headers_test.py` | the headers and Gate's own undos (*Headers and undos*): made-up branches on `gate-easy`, the undo ring, real headers through a retarget and a real block on `gate`, a real mainnet reorg (the stale block 974,400), and the window's reach (a branch header at a retarget, checked with the headers 2,016 ahead) |
| `harness/replay.py` | the replay on a PocketIC server (on `gate-easy`: the blocks under made-up headers, the undos from mined branches), with its checks (coins after each block, an undo and redo of the last block, two blocks undone and applied again with each one's median time past, a push after the upgrade); `--heap --page-bench` times a sorted page of the mempool from the order maps and from one scan of the entries (`Gate.page_bench`, `Mempool.pageScan`) as the mempool grows |
| `harness/report.py` | the replay's figures against the go criteria |
| `harness/pages.py` | page charges by structure, from a Linux and a macOS replay |
| `harness/table_test.py` | runs TableTest.mo |
| `harness/cluster_test.py` | runs ClusterTest.mo, each case on a PocketIC instance of its own: under 0.6 GB of memory, server included |
| `harness/admit_test.py` | a legacy transaction of 675 P2PKH inputs (99.9 kB) pushed alone, with the signature checks off and on: some 5.1B instructions of scripts before admission, past `ADMIT_LIMIT`; both must come in, so admission counts only its own instructions when it runs in the push's own message. Under 0.5 GB of memory, server included |
| `harness/fill_test.py` | Gate B's path on PocketIC: a dump with edge cases, `gate-fill` convert, upload (resumed, re-cut, after a reinstall, and with the directory converted again under it) and check, conversions the table must refuse (another dump's, for another salt or bucket count), an upgrade from `OLD_GATE` that keeps the set, `gate-feeder`'s seed from a made-up bitcoind (the header window's too) and the service from the first block after it, a branch beside the seed's block (nothing can undo it: out of service until it comes back), blocks refused off the heaviest chain, a verifier that answers wrong or not at all, a stranger's pushes (`inspect`), the mempool's cap (`set_mempool_cap`: refused to a stranger and a feeder, any value taken (0, 1, 2^80), the default after the upgrade from `OLD_GATE` and after a reinstall, kept by an upgrade and by the mempool an undo makes anew), `get`'s mempool parts, then real blocks on the filled set, with undos (past the seed, and past the evictions' limit), and last a parent without a fee, alone and with the child that pays for it, and the signature checks (`set_signature_checks`: refused to a stranger and a feeder, kept by an upgrade; off, a push calls no verifier and its checks pass, on again it calls it); then `gate-feeder run` end to end on a Gate of its own: the header window's seed, headers and blocks, and a reorg of bitcoind's that reaches Gate only as headers. On `gate-easy`, the blocks under made-up headers. Run it with few buckets (8) and with many, so that some are empty. Mainnet's blocks 525140-525142 with 8 and with 1000 buckets stay under 0.9 GB of memory, server included; full recent blocks, or 4000 buckets, pass 1 GB. The upgrade needs `OLD_GATE` set (that wasm's path), and the reinstall after this wasm's own whole fill needs it unset, so a full test is two runs, one each way; the last line names what a run left out; the undos of blocks need a capture of at least 3 blocks; the evictions and their limit also need a transaction of the last block, admitted to the mempool, that spends an output of the block before it. The last line is `ok, all of it`, or `ok, but not tested:` and what was left out |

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
  after every block either way;
- `sizeError` sums the instructions spent and the batch's estimate as a
  Nat64, which wasm32 keeps unboxed, not as a Nat (a bignum from 2^30);
- `otherWitness` doesn't compare bytes when a block's wtxid is unknown:
  Gate's raw buffer holds stripped transactions, which differ from a
  witnessed mempool copy whatever its witness;
- `pageScan` (for the order-map bench) sorts by fee rate or size; first
  seen stays `page`'s.

The shims: `Chain.canonicalAt` returns the block being applied at its
height, as block_explorer's chain does once a block is stored, and a
block's header value carries the time Gate first saw it (Gate's header
Region keeps it, 44 B a height).

The edit to HashIndex.mo: a full slot's tag is marked with bit 30, not
bit 31, over 30 bits of hash. wasm32 keeps a Nat32 unboxed only below
2^31, so with bit 31 every tag was a box of its own, and every probe
followed it to a heap page of its own. On wasm64 nothing changes.

## Running it

The packages come from the repository's `mops.toml`, through
[mops](https://mops.one) (`npm i -g ic-mops`). Once, at the repository's
root:

```bash
mops install
```

All but one: sha2. block_explorer takes `sha2` (0.4.0, made for wasm64),
Gate the root's `sha2@0.3` (0.3.4), which `build.sh` passes to moc as
`sha2`. On wasm32 Motoko boxes large `Nat32` values, so 0.4 costs more
there and allocates. 0.3.4 takes 10-14% fewer instructions to check a
recent block's merkle root (txids included), and 16% fewer for a
transaction's admission (34.4M to 29.0M on blocks 979,189-979,191).
Gate's stable types are the same with either.

Then here. The compiler is Gate's own, not the one `mops.toml` pins:

```bash
# moc 1.16.2 (legacy persistence): any 1.16.x from the motoko releases
MOC=/path/to/moc ./build.sh                    # out/gate.wasm, out/stub.wasm, out/tabletest.wasm, out/clustertest.wasm; for tests only, at regtest's difficulty: out/gate-easy.wasm, out/gate-forcegc.wasm
```

With `wasm-opt` on the PATH it also writes an optimized `.opt.wasm` of each,
which the harnesses then take.

The figures are Linux PocketIC 16.1.0's: macOS's server charges less for
pages. Once, with the Linux binary for the machine's architecture from the
[16.1.0 release](https://github.com/dfinity/pocketic/releases/tag/16.1.0)
unpacked and executable as `./pocket-ic` (the server needs CA certificates,
which the slim image lacks; `/etc/ssl/cert.pem` is macOS's bundle, on
Debian or Ubuntu it's `/etc/ssl/certs/ca-certificates.crt`):

```bash
docker create --name chain-pic -p 127.0.0.1:18080:18080 -e SSL_CERT_FILE=/cert.pem debian:12-slim /pocket-ic -i 0.0.0.0 -p 18080 --ttl 864000
```

```bash
docker cp pocket-ic chain-pic:/pocket-ic
```

```bash
docker cp /etc/ssl/cert.pem chain-pic:/cert.pem
```

Then, each time:

```bash
docker start chain-pic                          # Linux PocketIC 16.1.0 on 127.0.0.1:18080
```

```bash
python3 harness/table_test.py http://127.0.0.1:18080   # exits 1 if a seed fails
```

```bash
python3 harness/cluster_test.py http://127.0.0.1:18080   # exits 1 if a case fails
```

```bash
python3 harness/admit_test.py http://127.0.0.1:18080   # exits 1 unless both come in
```

```bash
python3 harness/headers_test.py http://127.0.0.1:18080 --real headers-977760-979810.json blocks-979189.json --reorg headers-973728-974401.json reorg-974400.json --window headers-973728-977824.json
```

headers_test's real parts take real headers (`fetch_headers.py FROM TO
OUT.json`, from block_explorer's Esplora API) and blocks from the node
(below): `blocks 979189 3`, and `reorg` of a stale block the node still
holds (`has HASH...` tells; block_explorer's `reorg_log` names them).

The data stays out of the repository (tens of MB). From the node, read-only.
capture.py sends the RPC credentials in clear text, only to the loopback
address, with no proxy and no redirects. `BTC_RPC_ALLOW_PLAIN_HTTP=1` lets
it send them to whatever host BTC_RPC_HOST names, unchecked: set it only
for one on the same machine, such as a container. For a node elsewhere, run
capture.py there, as here, or through an SSH tunnel:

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
- `--heap --wasm out/gate-forcegc.opt.wasm` (`out/gate-forcegc.wasm`
  where the build had no `wasm-opt`): every standard transaction
  of the blocks, and the live mempool, pushed as one mempool, with the
  heap read after each block's worth. The build collects after every
  message, so its heap readings are live sizes (its costs aren't
  representative).

## Headers and undos

Gate doesn't take its node's word for the chain, only what it can verify
after an upload:
- **Headers** (`push_headers`, up to 2,000 a call) pass block_explorer's
  checks: bitcoin-primitives' `Header.validateParsed` (the parent, the bits
  with their retargets, proof of work, the median time of the last 11, two
  hours in the future at most, BIP34/65/66's versions) and the rule against
  a header more than a year before the tip's. Gate keeps the heaviest
  chain's last 6,144 in a ring Region (128 bytes each), the branches beside
  it in `heaviest-chain`'s fork store, pruned 2,000 below the tip (below
  Gate's blocks where the headers run further ahead). A branch
  takes over only with strictly more work: the first seen keeps a tie.
  Work counts from the seed's first header. Headers run ahead of the
  blocks by 2,016 at most, but for one more on a branch beside the
  heaviest chain that makes it the heaviest: a branch that ties the
  heaviest chain at the limit still takes over. The ring holds what a
  kept branch's checks read: 2,017 ahead, 2,000 below the blocks, and the
  2,015 below that a branch's first retarget reads (6,033 heights).
- **The seed** (`set_raw_headers`): the raw headers from the tip's
  difficulty period's first block to the tip, and deep enough for a
  branch that forks up to 100 below the tip (`HeaderChain.seedFrom`),
  each hashing to the header Gate holds at its height, so it takes
  nothing on trust but the tip it was filled for. A feeder may send it
  once (the feeder's `seed` does), a controller any time. Without it Gate
  takes no header and no block and is out of service; an upgrade from a
  build without headers starts there.
- **Blocks** (`push_block`): only the heaviest chain's next header, on the
  tip (`chain_state`'s `next` says which).
- **Undos**: when the heaviest chain leaves Gate's tip, Gate undoes its
  blocks itself, one a message (self-calls started by the push that
  switched the chain, and after an upgrade), down to the common block. It
  is out of service meanwhile (`out_of_service` says to which height), and
  takes no mempool push. If an undo traps, it stops there and says why;
  an upgrade clears that and starts the undos again. A failure counts only
  for the block it was for: if the tip moved meanwhile, the undo goes on
  with the tip. A header push whose undo can't be sent (the canister's
  queue full, its cycles at the freezing threshold) fails whole, the
  switch with it, and the feeder sends it again; an undo message that
  can't be sent later tries again a minute on. With no undo record for the tip
  (the seed's block, or a reorg deeper than the records), it stays out of
  service until that branch comes back (the feeder says why, in
  `out_of_service`'s words). Nobody can undo a block by a call.
- **Undo records**: the last 100 blocks', in a ring of 256 MiB in the undo
  Region. A block's record starts at 0 again once the one before it ended
  past 256 MiB, and the records it writes over go, with all older ones,
  so the Region passes 256 MiB by one record at most (it doesn't shrink:
  the live one keeps the size it grew to). A recent block's record is
  ~0.5-1 MB, so 100 blocks take ~50-100 MB; the bytes bound only blocks
  of unusual size. `stats` shows them (`undo_records`, `undo_low`,
  `undo_bytes`, `undo_end`, `undo_region`); `set_undo_ring`, the
  controllers' alone, makes the ring smaller for the tests (an upgrade
  restores it). An upgrade from a build without the ring keeps the
  records: the first block after it drops all but the newest 99. The way
  back to a build without the ring is a snapshot taken before the upgrade,
  not that build's wasm alone: once the ring has started at 0 again,
  records it still holds lie past where it writes, and the older build,
  which writes on from there, would write over them and later read
  another block's bytes as their undo.
- **The feeder** (`gate-feeder run`) sends bitcoind's headers from the
  block Gate's tip shares with bitcoind's chain, and the other branches
  bitcoind knows (`getchaintips`) that leave its chain where Gate keeps a
  branch and whose tip Gate doesn't hold: Gate says which it holds
  (`headers_held`, a query), so the feeder keeps
  nothing about what it sent, and a branch Gate dropped (a new seed of
  its window, its prune floor) or refused comes up again at the next
  poll. Those Gate would refuse, by what it reports that poll (leaving
  below where it keeps a branch, longer than a call, more than one header
  past what it takes ahead of its blocks), are skipped. One branch a
  poll, in turn, and only at the tip, so a block waits for one branch at
  most. Then the block Gate asks for, by hash, and waits if
  bitcoind doesn't have it. While Gate holds bitcoind's branch beside its
  heaviest chain, each call goes on from the last header sent, that one
  sent again first: Gate's answer says it still holds it (a controller
  may have seeded the window again). Where Gate's heaviest chain leaves
  bitcoind's, it sends the one header past the limit that a tie there
  needs. Where bitcoind's chain leaves Gate's below the lowest branch
  point Gate weighs (2,000 below its blocks, or its window's low end), it
  logs an error at every new bitcoind tip and sends none of that chain's
  headers: Gate serves its own chain, and a
  controller must look. A `seed` cut short after `set_tip` sends the
  header window's seed when run again.
- **Who may send what:** `push_headers` is open: nothing rests on the
  sender. A stranger's call passes `inspect` (at no cost to Gate) only
  with 1-100 headers of 80 bytes whose first is new and passes every check
  (`HeaderChain.verify`, ~0.14M instructions), so each one that comes in
  carries real proof of work, and not one Gate would prune at once (a
  branch's header more than 2,000 below its blocks, which would leave
  nothing behind and could come again and again: `verify` refuses it to
  anyone). A canister's call skips `inspect`, so the call makes the same
  checks first for any caller that isn't a controller or a feeder. The
  call checks the rest and stops at the first it refuses. The 100 bound keeps each call small (~8 KB of
  ingress), since every copy of one sent in the same round passes
  `inspect` until the first runs. `push_block` stays the feeders' and the
  controllers': to refuse a junk body under the right header at no cost,
  `inspect` would have to check the merkle root, ~150-270 instructions a
  byte of hashing with the sha2 package on wasm32: 175-350M for recent
  full blocks, over inspect's 200M. bitcoind can withhold a block from
  Gate, not forge one; another feeder covers that.
- **Tests**: `out/gate-easy.wasm` and `out/gate-forcegc.wasm` take
  headers at regtest's difficulty (`Pow.EASY`, set only by build.sh's
  copy; neither may go on mainnet), so the tests can mine
  branches over real blocks; the production build refuses such headers
  (headers_test checks both). The replay and fill_test run on it.
- **Measured** (headers_test): a real header 0.14M instructions to check
  and keep; a real one-block reorg (974,400) undone by Gate in 1.49G.
- **Not covered:** a branch that leaves the chain below the lowest branch
  point Gate weighs (Gate refuses it and serves its own chain; the feeder
  says so); an undo that traps, an undo message that can't be sent, and
  the restart of undos after an upgrade, aren't exercised by a test.

## Page charges by structure

PocketIC on macOS charges exactly a quarter of Linux's page charges
(20K a 64 KiB chunk read first in a message, 40K written, against 80K
and 160K) and counts every other instruction alike. So the same replay on
both, with the profiler's instructions by bucket, gives each bucket's
Linux page charges: 4/3 × (Linux − macOS).

That holds only if both runs execute the same, so:
- **The same messages:** a push splits a batch over its instruction
  estimate, and Linux counts more. A first Linux run writes the batches
  it sent (`--parts-out`); both measured runs send those
  (`--parts-in`), never splitting.
- **The same heap:** on wasm32 a Nat of 2^30 or more, or a Nat64 of
  2^31 or more, is boxed when stored, passed or returned. An instruction count, larger on
  Linux, would allocate more there, collect at other times and lay the
  heap out differently. Every count lives in the profiler's Region
  (Prof.mo), Gate's own counters too, and push_block's reply carries
  none (`last_block` has them).
- `pages.py` checks it: the heap, the total allocation, the batches and
  the digests are equal at every push and block.

```bash
python3 harness/replay.py http://127.0.0.1:18080 blocks.json mempool.json a.json --no-fill --parts-out parts.json
```

```bash
python3 harness/replay.py http://127.0.0.1:18080 blocks.json mempool.json linux.json --no-fill --parts-in parts.json
```

```bash
python3 harness/replay.py http://127.0.0.1:<macOS port> blocks.json mempool.json mac.json --no-fill --parts-in parts.json
```

```bash
python3 harness/pages.py linux.json mac.json
```

The macOS server is the mops cache's PocketIC binary
(`~/Library/Caches/mops/pocket-ic/16.1.0/pocket-ic --port-file …`).
Caveats:
- **First toucher pays.** Heap structures share pages, so a page
  counts for the first bucket that touches it in a message.
- **The profiler costs compute:** +12% a push, +40% a block (every
  Region access goes through its page tables). Its own page charges are
  its bucket. `--no-profile` turns it off: the runs without it give the
  page charges per message, to check the buckets' sum against.
- **GC** comes from the runs without the profiler: with it, each Region
  access allocates a tuple. With the profiler on, Gate doesn't read the
  collector's count at all: `rts_collector_instructions()` is a Nat, a
  bignum from 2^30, so a collection over 2^30 on Linux and under it on
  macOS allocates 40 bytes on Linux alone. Off, it must be read, and
  that can happen: the runs then differ by those 40 bytes from that
  message on, which moves every later object 40 bytes along.
- **Whose collection.** A message's collection runs at its end, so the
  next message reads it (`seeGc`), for the source that ran last; the
  `noop`s that let a collection finish read it too. The replay settles
  after each push and each block, and the report adds what the noops
  collected to the all-in cycles (no message's cycles have it), and
  counts a block's own collection once.

## Gate B on mainnet

- **Canisters** (subnet lspz2, controller `mrr`): Gate
  `zq5ia-6qaaa-aaaag-azl3a-cai`, 140,000 buckets; its own verifier
  `zx4ou-tiaaa-aaaag-azl3q-cai` (`verifier/`, as block_explorer's).
- **The set:** bitcoind's `dumptxoutset latest` at 980,146 (Core 32.1,
  version 2), converted by `scripts/body-uploader`'s `gate-fill` and sent
  in 3,327 `fill_groups` calls (6.41 GB, ~15T); `gate-fill check` matched
  the totals and a sample of 2,000 coins.
- **Headers:** hash and median time from 920,146, one longest BIP68 time
  lock back (`gate-feeder seed`), then each block's. The verified
  headers' window starts at 979,776: `gate-feeder run` seeded it at
  980,974 (1,199 headers), right after the upgrade that brought them.
- **On the node** (`~/gate-b/`, apart from block_explorer's uploaders):
  `gate-b.sh` (`scripts/body-uploader/gate-b.sh`: `convert`, `fill-start`,
  `check`, `seed`, `start` the block feeder) and `mempool/gate-mempool.sh`,
  a copy of the mempool uploader that sends to Gate.
- **`get`:** block_explorer's typed query for the mempool's parts, in its
  types. The frontend's ⚙ Backend choice asks Gate for those parts and
  block_explorer for the rest. The projected blocks are PR #127's (linear
  time on chains).
- **The live version** is commit 81a8d08 (module `0xe5d74da0…`), #169's
  head before its last rebase: its source and its feeder are 28aaa04's,
  this branch with #167, #168 and #169. It's live since 2026-12-20 19:52
  UTC, the cap kept at 200 MB, the signature checks kept off. Built with
  `build.sh` and moc 1.16.2 from a checkout of the commit.
  - **Its way back** is the snapshot `00000000000000010000000000c0caf60101`
    (28857da and its state; 10.44 GiB, ≈0.28T cycles a day to keep at the
    13-node storage price), taken at 19:52:01 with the feeder and Gate
    stopped, right before the install, and with it the feeder kept in
    `~/gate-b/bak-pre-81a8d08`. 28857da's wasm alone is none: see the undo
    records above.
  - **On the node,** the feeder and `gate-b.sh` are 81a8d08's since 19:53
    UTC that day (9d6fe00's before; no feeder code changed up to 28857da).
    The mempool uploader is 7c8c7ea's (as `main`'s since #143, the same as
    this branch's), since 15:57 UTC on 2026-12-17.
  - **Before it:** 28857da (`0x900ae0d1…`, with #163, #165 and #166, built
    with sha2 0.3.4) since 2026-12-19 17:43 UTC; 9d6fe00 (`0x4b3d984c…`,
    with #151, #152, #157 and #160) since 09:45 UTC that day, the signature
    checks on until 10:37 UTC; 34696a5 (`0x27efa72c…`, PR #151, the cap as a
    setting: 150 MB, then 200 MB from 14:09 UTC) since 2026-12-18 10:15 UTC;
    7c8c7ea since 2026-12-17 15:02 UTC. moc refuses to go back from 9d6fe00
    to 34696a5 (it would drop #157's stable variable, `signatureChecks`) and
    from 34696a5 to 7c8c7ea (`mempoolCap`). 277d459, 4046466 and 0d0875f
    have 7c8c7ea's interface and stable variables. 3f40eb3 isn't a way
    back either.
  - **A rebuild** of 9d6fe00 the same way gave its installed module's code,
    data and Candid byte for byte (only the `motoko:stable-types` metadata
    differs, in path-dependent type-name hashes).
- **The way back from the flat spend (#166) is a snapshot.** From the
  upgrade that brings #166 on, a spend marks its record in place and a
  group spent whole stays in its page, dropped. A wasm from before #166
  installs on that state (its stable variables are the same) but reads it
  wrong: it walks a group's records only up to its live count, so the
  outputs behind a marked record go missing, and it takes a dropped group
  for a known transaction. A valid block that spends a missing output then
  traps on every retry. Its compaction also copies marked records while
  clearing the page's dead bytes, so installing the newer wasm again
  afterwards doesn't repair the table. So take a canister snapshot right
  before that upgrade, and back out by loading it (code and state
  together). Never install the older wasm on the state #166 has written.
  The snapshot taken then, `00000000000000000000000000c0caf60101`, is gone:
  81a8d08's took its place, so nothing leads back past #166 any more.
- **After 2026-12-15's reviews,** live since 0d0875f: the fill and the
  seed's headers are bound to one conversion and closed by the seed, no
  block goes in before it, the bench's made-up groups and a conversion
  can't share a table, Gate serves from the feeder's first block after
  a seed, a wrong or missing verifier reply admits nothing, and the
  mempool's hash indexes get a secret seed at every start. (A stopped
  service came on again only by `gate-feeder serve`, until 81a8d08: Gate
  now undoes its blocks itself and serves again when it's done.)
- **Core's cluster limits,** live since 4046466 (10:35 UTC that day): 64
  linked transactions and 101,000 vB, and at most 100 stored descendants of
  a transaction, ported from PR #139. Before, 25 ancestors and 25
  descendants.
- **`inspect`,** live with 277d459. Gate pays for every ingress call, some
  2,000 cycles a byte, whatever comes of it. It refuses at no cost, from
  strangers, a push in which any transaction fails the filter, as
  block_explorer's `inspect` does, and what only a controller or a feeder
  may call. Pushes stay open to anyone. The uploader on the node pushes as a
  stranger (it has no identity), and handles the refusals as it does
  block_explorer's. A transaction of more than 100 inputs
  (`INSPECT_INPUTS`) that comes alone is only sampled, as block_explorer's
  is: the checks that read no coin, and that its first 100 inputs' coins
  are there. The rest, its fee too, is the update's, so such a one can pass
  and fail at Gate's cost. The update also checks a push's bytes
  (1,900,000), for canisters' calls. The instructions `inspect` takes for a full batch (200M
  at most on the IC) aren't measured. A query called as an update still
  costs Gate, as it does block_explorer.
- **The bench's queries** that read the whole mempool (`mempool_digest`,
  `page_bench`) answer only the controllers and the feeders, live since
  7c8c7ea.
- **The mempool's cap,** 200 MB since 2026-12-18 14:09 UTC (150 MB from
  10:15):
  `set_mempool_cap(bytes)`, the controllers' alone, any value (they are
  trusted to choose it with care; at 0 nothing comes in), in a stable variable, so an upgrade keeps it; `Mempool.CAP_BYTES` (100 MB) until it's set, and
  `stats` reads it (`mempool_cap`). Every mempool Gate makes takes it: at a
  start, after an upgrade, and where an undo drops the mempool whole.
  Full at 100 MB on 2026-12-18, Gate's memory had grown to 1.11 GB, with
  390 MB live at most; wasm32 can't pass 4 GiB, and Gate's memory limit is
  3 GiB. Full at 150 MB (11:16-14:09, ~100K transactions), 1.24 GB, 369 MB
  live at most, the heap 0.33-1.01 GB, blocks 2.1-4.3B with no collection
  under way at their end. Full at 200 MB (14:09 to 09:12 the next day,
  the node's whole mempool, 148-166 MB, up to 112K transactions), 1.275 GB,
  451 MB live at most, the heap up to 1.14 GB; blocks up to 4.95B, and 5
  of the 113 from 2026-12-18 10:15 ended while a collection was under way,
  which took up to 3.66B at their end (8.6B in all at most). A much
  higher cap needs two things checked again. One is memory: 1.275 GB of
  Gate's 3 GiB at 200 MB, and wasm32 can't pass 4 GiB. The other is the
  collector: its increment at a message's end ignores the 40B limit and
  can be the whole rest of a collection, ~22 instructions a byte of live
  data (macOS PocketIC). An undo stops its evictions at 20B and keeps
  the other 20B for it, enough for ~0.7-0.8 GB of live data. Lowered under what the mempool holds, nothing goes for it in that
  message: an upload then needs room as when the mempool is full, from the
  200 lowest ranked below it (`ROOM_WALK`), else it's "mempool full"; and
  blocks take the mempool down under the cap (`ClusterTest`'s
  `capLowered`). Back to 100 MB is the quick way back from a larger cap.
- **The signature checks,** a switch of the controllers', live since
  2026-12-19 09:45 UTC (9d6fe00), on until 10:37 UTC and off since:
  `set_signature_checks(on)`, on until it's set, in a stable variable, so an
  upgrade keeps it; `stats` reads it (`signature_checks`). Off, for a
  trusted uploader, `push_mempool` makes no `verify_paid` call (none of its
  deposit or instructions) and takes every check to pass: a transaction
  with a bad signature goes in as a good one would. Uploads are open to
  anyone, so that holds for everyone's while it's off; the other checks
  (coins, fee, standardness, the limits) stay. `checks_trusted` counts the
  checks taken on trust. Off, admission runs in the push's own message,
  after the filter and the scripts: `ADMIT_LIMIT` counts from admission's
  start, as it does in the reply, or a large legacy transaction (5.1B of
  scripts at 100 kB, quadratic in its size) would be refused off and
  admitted on (`admit_test.py`).
- **A parent its child pays for,** live since 7c8c7ea, ported from PR #143
  (the rule is in `docs/utxo-set-spec.md`). A transaction below the min relay
  fee comes in only with the child right after it in the same push, if the
  two together pay the fee; both come in or neither does. One dust output
  passes if its transaction pays no fee and the child spends it. The stable
  variables and the interface stay as they are.
  - **Unlike block_explorer:** an undo evicts whatever spent the undone
    block's outputs, and Gate has no re-entry. So the child of a parent
    that a block took goes with the block's undo, and the uploader sends
    the two again, together. The case where block_explorer's re-entry batch
    ends between the two doesn't exist here.
  - **From CodeRabbit's reviews of PR #145,** in block_explorer's copy too
    since PR #148: what the parent takes the place of goes once the child
    is in too, so a pair that is refused then has evicted nothing; the
    first look at the child counts the versions that the parent conflicts
    with in its conflict group; the kept versions (`gone`) go for the room
    both leave, not for the parent's alone; and that look doesn't copy the
    batch's admitted transactions. #148's other fixes are for a parent
    that comes back after an undo while what spends it waits, which Gate's
    undo doesn't leave; here a pair that the look at the child passes and
    the admission refuses has evicted nothing either.
  - **Cost:** about 3,500 instructions more a transaction (0.4% of what a
    link of a chain of 24 takes in `cluster_test.py`). Admitting one of such
    a pair takes 0.37M, the child being checked twice, in a batch of 500
    pairs as of 50; a link of that chain takes 0.21M.
  - **The uploader** must send the two side by side: `mempool-uploader`
    does since PR #143, and so does the one on the node
    (`~/gate-b/mempool`).
- **Gaps:** `push_block` (controllers and the feeders only) takes only the
  heaviest verified chain's next block, with its merkle root matched and
  its inputs in the set, but it doesn't check the transactions' scripts,
  signatures or amounts: for those it relies on the block's proof of work
  and on the feeder's bitcoind, which validated it. Gate's
  verifier is block_explorer's build, so its free `verify` is open to
  anyone here too, called as an update at the verifier's own cost
  (`verifier/README.md`; kept open by decision). Out of cycles, it would
  fail every push that needs a signature checked: watch its balance. An
  upgrade empties the mempool, and the uploader's next pass fills it again
  (97,000 transactions in 52 minutes on 2026-12-17).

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
  blocks. A descendant of a dust transaction in the same block is left
  out too (11,525 transactions in all); one in a later block isn't, as
  its parent is a coin by then (with `--heap`, where no block is
  applied, it is).
- **Fingerprint collisions.** A group whose 64-bit salted fingerprint
  another group in its bucket has goes to the `collided` map, by its full
  key, and lookups ask that map first. Its last spend leaves its header
  there, so its key never resolves to the other group. Left over: `add`
  (an undo's restore) takes a page group with the same fingerprint for
  its own unless its height or coinbase flag differs, and `hasTx` reads
  only a transaction's first group (outputs 0–63). A collision at all has
  a chance of ~2 × 10^-9 in the full set (140K buckets of ~780 groups),
  so neither is handled further.
