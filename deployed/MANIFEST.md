# Deployed snapshot (IC mainnet)

Record of what is **currently live**, so a future `Memory-incompatible program
upgrade` trap can be diagnosed by diffing the stable signature. Update this on
every deploy (the git history of this directory is the deploy log).

| field | value |
|---|---|
| commit | `73d9c3a` (`main`, the squash of #159): the signature checks as a controllers' switch (`set_signature_checks`, a stable field, on by default; off, a push is admitted without a verifier call), and admission's 1.8B stop (`ADMIT_LIMIT`) counted from admission's start; on `f7f4263` (the squash of #153, the history-store spec; block_explorer unchanged by it), on `63d1c73` (the squash of #158): the mempool's cap a controller sets (`set_mempool_cap`, 1 MB to 300 MB, a stable field, 100 MB by default); on `980f029` (the squash of #155): the typed query's mempool outputs of a script, and each UTXO's spender there; on `a7a4666` (the squash of #154): the mempool's compact address index (`#few` / `#many`, as Gate's #152); on `a1217e6` (the squash of #150, the `d4b6aaf` deploy's record; block_explorer unchanged by it), on `d4b6aaf` (deployed before; `main`, the squash of #148): a refused pair of a parent below the min relay fee and its child evicts nothing, and the look at the child costs the same in any batch; on `e5b1996` (the squash of #147, the `d27f798` deploy's record; block_explorer unchanged by it), on `d27f798` (deployed before; `main`, the squash of #146, the `ed05a51` deploy's record; block_explorer unchanged by it), on `b10c6b3` (the squash of #144, first deployed with this): the `/utxo` lists of an address or script apply the mempool, as electrs's; on `ed05a51` (deployed before; `main`, the squash of #142): moc 2.3.1 in place of 2.2.8; on `b04787c` (the squash of #143, first deployed with this): a transaction below the min relay fee comes in with the child right after it that pays for both, and one that pays no fee may have a dust output; on `f4eca07` (the squash of #140, the `0ae1729` deploy's record; block_explorer unchanged by it), on `0ae1729` (deployed before; `main`, the squash of #139): the mempool's limits are Core 32's, 64 linked transactions and 101,000 vB, in place of 25 ancestors and 25 descendants, and the uploader asks again about what was rejected, but for a failing script, once a block is applied; on `9892242` (the squash of #137, the `6fdf414` deploy's record; block_explorer unchanged by it), on `6fdf414` (deployed before; `main`, the squash of #135): step 2d.2, every double-spend of a transaction a reorg unconfirmed is logged, with the block it was in and the confirmations it had; on `37378ed` (the squash of #136, the `0520282` deploy's record; block_explorer unchanged by it), on `0520282` (deployed before; `main`, the squash of #134): a block's fee rates kept in milli-sat/vB instead of whole sat/vB (the HTTP routes round down, as Core; the typed query has them exact); on `f911a62` (the squash of #130, first deployed with this): an undo evicts the mempool's children of a displaced transaction that doesn't come back; between them #131 to #133, uploaders only; on `0e5e011` (deployed before; `main`, the squash of #128, the `3d4d99e` deploy's record; block_explorer unchanged by it), on `039ee60` (`main`, the squash of #127): the mempool view's projected blocks in linear time on chains (Core's `mapModifiedTx`: a package's descendants keyed again lazily, a child parked below its parent, packages memoized), and the HTTP routes that read the view stop at the typed query's budget, `Query.INSTRUCTIONS` 4B, answering 503 instead of trapping; on `100b75a` (deployed before; `main`, the squash of #126; its `src/` is `3d4d99e`'s, #126's head, which was deployed before the merge): the raw upload takes a transaction the mempool holds as a placeholder (`#mempool`, priced at `RawBlocks.COST_PER_HELD` 120K in `inspect`), checked against the mempool's txid and the block's wtxid; the free query `raw_held`, the positions of the block the raw upload expects that the mempool holds; on `ad8f4cd` (`main`, the squash of #125, the `e90163c` deploy's record; block_explorer unchanged by it), on `e90163c` (deployed before; `main`, the squash of #124): the mempool settles its ranking once a block (`#finish`) and once a step of the chain that applies (`#rest`), not after every spend; `BlockEngine.APPLY_LIMIT` 20B, up from 1.8B, so a step may run over several rounds (DTS); on `0222891` (`main`, the squash of #122, the `529b159` deploy's record; block_explorer unchanged by it), on `958780e` (`main`, the squash of #121; its `src/` is `529b159`'s), on `529b159` (deployed before; #121's head): the mempool's Blob-keyed maps as hash indexes (`HashIndex.mo`: `txs`, `spentBy`, `gone`, `lostTo`, `replacedBy`, `journaled`, `byScript`, keyed with a seed from `raw_rand` at every start), a transaction's spent outputs as an `OutputSet` (`OutputSet.mo`, read lazily), `mempool_txids` in first-seen order with an opaque cursor; on `57a4f1b` (`main`, the squash of #117: the spec's optional step 2h; block_explorer unchanged by it), on `dcb79d9` (deployed before; `main`, the squash of #119): what the update messages cost, by source of work, in `/metrics` (`Cost.mo`: `cost_messages_total`, `cost_instructions_total`, `cost_allocation_bytes_total`, `cost_gc_instructions_total` and `cost_argument_bytes_total` by `source`; `verifier_calls_total`, `verifier_checks_total`, `verifier_cycles_paid_total`), for a 24-hour observation without an upgrade; on `45c185b` (the squash of #118: the mempool uploader's stream sends at most every 3 s; block_explorer unchanged by it), on `ba0c8f7` (deployed before; `main`, the squash of #112): block_explorer pays for its checks, calling the verifier's `verify_paid` with 5B a call (`VERIFIER_DEPOSIT`) instead of the free `verify` (from `push_mempool` and 2f's re-entry, `checkAndAdmit`); on `0a2c4e5` (the squash of #113, the verifier's `stats`: block_explorer unchanged by it), on `eb4f8e7` (deployed before; `main`, the squash of #111): `inspect` samples a large transaction (one of more than 100 inputs that comes alone: the checks that read no coin and its first 100 inputs' coins; the rest is the update's), on `0e076d1` (the squash of #110: `Policy.outpoint` 7.6K instead of 22K, built once an input in the filter) and `dcbab53` (the squash of #107: the query `mempool_inspect`, `inspect`'s verdict on a batch and its instruction count), on `2068ba5` (live before this deploy but not recorded here: step 2f, the per-transaction record, the squash `b9ba9c9` of #108; and the verifier's record #109), on `c3314b0` (recorded before: `c3314b0` (`main`, the squash of #103, the `131dd8b` deploy's record; its `src/` and `frontend/` are `c58c54c`'s, the squash of #102): the Double-spends page (`get`'s `double_spends = ?{after}`, answered by `Query.doubleSpends`, the function of `/api/mempool/double-spends`; the frontend's `#double-spends` page under the Mempool tab, linked from the Mempool page, the Canister page's coverage and a transaction's "kept as a double-spend"), on `131dd8b` (deployed before; the squash of #99: step 2e, the mempool view (package fee rates and the counting rule by package; projected blocks, "how many are in front" and the fee advice; the global cap of 100 MB evicting the lowest package rates; an address index of the mempool; `/api/mempool`, `/api/fee-estimates`, `mempool_stats` and `/txs/mempool` in the address and scripthash routes; the typed query's `mempool_blocks`, a transaction's `view` and a script's `mempool`; the Mempool page's "Next block" card), on `50b6662` (deployed before; the squash of #100: buddy-alloc pinned from mops 0.0.1, on `d26e4b8` (the squash of #98): step 2d.1, double-spends kept (a version a block double-spent kept on the heap, in the persistent field `doubleSpends`, up to 100 MB, the oldest dropped first; `/api/mempool/double-spends[/:last_seen_txid]`; `status`'s mempool gains `double_spends`, `double_spends_bytes`, `double_spends_dropped`), on `1141299`)))) |
| date | 2026-12-19, 09:11 UTC |
| canister upgraded | block_explorer, with identity `me` (the command of the `ed05a51` upgrade, below, with `9c9428e1….wasm`, the module `icp build block_explorer` of `73d9c3a` had just built), 09:10:52–09:10:59, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running (the files the chunk, raw and mempool uploaders run are `main`'s `dist/` byte for byte, so none was reinstalled; the body uploader isn't running); header_fetcher and the verifier unchanged; the frontend synced after it (below); Gate's upgrade, from #123's branch, is apart (its own record). Before that, `d4b6aaf`: block_explorer, with identity `me` (the command of the `ed05a51` upgrade, below, with `e445c9db….wasm`, the module `icp build block_explorer` of `d4b6aaf` had just built), 17:44:58–17:45:06, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before that, `d27f798`: block_explorer, with identity `me` (the command of the upgrade before, below, with `1bed1738….wasm`, the module `icp build block_explorer` of `d27f798` had just built), 11:10:55–11:11:03, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before that, `ed05a51`: block_explorer, with identity `me` (`icp canister install 5alk6-kyaaa-aaaag-ay2sq-cai -n https://icp0.io -k mainnet --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/ff5209d9….wasm`, the module `icp build block_explorer` of `ed05a51` had just built), 08:19:22–08:19:32, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running, the mempool's restarted with #143's build three minutes before (below); header_fetcher, the verifier and the frontend unchanged. Before that, `0ae1729`: block_explorer, with identity `me` (`icp canister install 5alk6-kyaaa-aaaag-ay2sq-cai -n ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/445efb4c….wasm`, the module `icp build block_explorer` of `0ae1729` had just built), 10:37:16–10:37:23, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running, the mempool's restarted with #139's retries an hour later (below); header_fetcher, the verifier and the frontend unchanged. Before that, `6fdf414`: block_explorer, with identity `me` (`icp canister install 5alk6-kyaaa-aaaag-ay2sq-cai -n ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/44ffd0cf….wasm`, the module `icp build block_explorer` of `6fdf414` had just built), 14:46:31–14:46:39, after a snapshot (below), the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher and the verifier unchanged; the frontend synced later (below). Before that, `0520282`: block_explorer, with identity `me` (`icp canister install 5alk6-kyaaa-aaaag-ay2sq-cai -n ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/b20412cf….wasm`, the module `icp build block_explorer` of `0520282` had just built), 09:30:53–09:31:09, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher and the verifier unchanged; the frontend synced after it (below). Before that, `0e5e011`: block_explorer, with identity `me` (`icp canister install 5alk6-kyaaa-aaaag-ay2sq-cai -n ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/b36461ec….wasm`, the module `icp build block_explorer` of `0e5e011` had just built; by name, `-e ic`, it fails in a worktree, which has no `.icp/data/mappings/ic.ids.json`), 19:38:31–19:38:38, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before that, `3d4d99e`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/dbac4779….wasm`, the module `icp build block_explorer` of `3d4d99e` had built at 15:57), 17:18:52–17:19:02, the apply chain idle (`set_apply_chain_running` 0 just before); the raw uploader on the DAppNode restarted with #126's build right after (see below), the other uploaders left running; header_fetcher, the verifier and the frontend unchanged. Before that, `e90163c`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/84e61621….wasm`, the module `icp build block_explorer` of `e90163c` had just built), 09:46:48–09:46:55, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before that, `529b159`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/9fa34f73….wasm`, the module `icp build block_explorer` of `529b159` had just built), 09:30:11–09:30:22, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running (the mempool stream's one send during the install was refused, IC0508 "not running"); header_fetcher, the verifier and the frontend unchanged. Before that, `dcb79d9`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/8b03a071….wasm`, the module `icp build block_explorer` of `dcb79d9` had just built), 17:54:31–17:54:38, the apply chain idle (`set_apply_chain_running` 0 just before); the mempool uploader on the DAppNode restarted with #118's build right after (see below); header_fetcher, the verifier and the frontend unchanged. Before that, `ba0c8f7`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/ccabff20….wasm`, the module `icp build block_explorer` of `ba0c8f7` had just built), 10:51:59–10:52:05, the apply chain idle (`set_apply_chain_running` 0 just before); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before that, `eb4f8e7`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep --wasm .icp/cache/artifacts/.modules/baee789f….wasm`, the module `icp build block_explorer` had just built), 10:43:34–10:43:40, the apply chain idle (`set_apply_chain_running` 0); the uploaders on the DAppNode left running; header_fetcher, the verifier and the frontend unchanged. Before it, module `0xdfd1d1006db7afbd65cba35307d32cbc07cf696ba5d72d4d45efda4c74baf032`, what `icp build block_explorer` gives for `2068ba5` (2f): live when this deploy began, but not recorded here; by the mempool's counters, which an upgrade resets (`admitted` 12,903 at 09:56:45, 5,139 at 10:35:37), it was installed between 09:56 and 10:35 UTC. Before that, `c3314b0`: block_explorer, with identity `me` (`icp canister install block_explorer -e ic --identity me --mode upgrade --wasm-memory-persistence keep`, 08:47:48–08:47:54, the module `icp deploy` had just built), the apply chain idle (`set_apply_chain_running` 0); the uploaders on the DAppNode left running; header_fetcher and the verifier unchanged. The usual `icp deploy block_explorer -e ic --identity me --mode upgrade --no-create` (icp 1.9.0), at 08:45:55, was refused before any change: "Missing upgrade option: Enhanced orthogonal persistence requires the `wasm_memory_persistence` upgrade option"; `icp deploy` takes no such flag, `icp canister install` does. Before that, `131dd8b`: `icp deploy` (the command above), 08:06:55–08:07:17, the apply chain idle; the verifier topped up with 30T cycles from `mrr` at 08:09:05 (see below) |
| frontend | `frontend/` of `9d6fe00` (#123's branch `claude/mempool-wasm32-658f90`, the squash of #160 there; its `frontend/` has #156, an address's unconfirmed outputs with their values and its outputs' spenders in the mempool), synced 2026-12-19 09:12:31–09:12:37 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `a6b417ea…f3b5`; `app.js`, `bitcoin.js`, `index.html`, `stages.js` and `style.css` at `5jibc` are the branch's byte for byte. Before it, `frontend/` of `277d459` (#123's branch `claude/mempool-wasm32-658f90`: a failure of either backend is shown), synced 2026-12-16 11:53 UTC (`app.js` at `bitcoin.ic0.info` is that commit's byte for byte, read 2026-12-17); unchanged by the `ed05a51`, `d27f798` and `d4b6aaf` deploys. Before it, `frontend/` of `e5f7522` (#123's branch `claude/mempool-wasm32-658f90`: a page goes on without Gate when it doesn't answer within 10 s, and lists no rows of the backend before a switch), synced 2026-12-16 04:38:29–04:38:36 UTC (`icp sync frontend -e ic --identity me`), asset state hash `30bef6bf…d41e`; unchanged by the `0ae1729` deploy. Before it, `frontend/` of `a97ef3a` (the same branch), synced 2026-12-15 20:41:45–20:41:52 UTC, asset state hash `025e675f…08c5`. Before it, `frontend/` of `d2c57eb` (#123's branch `claude/mempool-wasm32-658f90` with `6fdf414` merged in, so #135's change and the ⚙ Backend selector), synced 2026-12-15 17:42:04–17:42:12 UTC (`icp sync frontend -e ic --identity me`, 7 assets), asset state hash `7d0c875d…6ee9`; unchanged by the `6fdf414` deploy itself, three hours before. Before it, `frontend/` of `3f40eb3` (#123's branch `claude/mempool-wasm32-658f90` with `0520282` merged in, so #134's change and the ⚙ Backend selector), synced 2026-12-15 09:35:11–09:35:20 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `c401ec7e…262f`; before it, since 2026-12-15 05:44 UTC, `629fdec`'s, of the same branch. Unchanged by the `039ee60` and `3d4d99e` deploys. Since 2026-12-14 16:46 UTC it serves #123's `frontend/` (branch `claude/mempool-wasm32-658f90`, not on `main`: the ⚙ Backend selector for the Gate canister `zq5ia-6qaaa-aaaag-azl3a-cai`), synced from #123 with `icp sync frontend -e ic --identity me` (assets only); a frontend deploy from `main` removes the selector. Before that, unchanged by the `e90163c`, `529b159`, `dcb79d9` and `ba0c8f7` deploys (its `frontend/` is `b9ba9c9`'s). assets of `2068ba5` (`main`; its `frontend/` is `b9ba9c9`'s, the squash of #108, step 2f): the live `app.js` and `index.html` equal `main`'s (checked 10:36 UTC), synced with 2f's unrecorded deploy; this deploy changed no asset. Before them, assets of `c3314b0` (`main`; its `frontend/` is `c58c54c`'s, the squash of #102) synced 2026-12-11 08:48:02–08:48:07 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `af5e3eef…d5c0`; before them, assets of `131dd8b` (`main`, the squash of #99) synced 2026-12-11 08:09:18–08:09:25 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `f84e02d5…d461`; before them, assets of `50b6662` (`main`; its `frontend/` is `d26e4b8`'s, the squash of #98) synced 2026-12-10 21:10:02–21:10:08 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `b60ca7f3…c66a`; before them, assets of `1141299` (`main`, the squash of #96) synced 2026-12-10 13:45:12–13:45:18 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `dc12d8d3…91f8`; before them, `b203fc7`'s (#93's head; `f689e16`, `main`'s squash of #93, has the same `frontend/`) synced 2026-12-10 11:36:26–11:36:32 UTC (`icp sync frontend -e ic --identity me`, 7 assets), asset state hash `c252a4e1…5268`; before them, `9ce4bf5`'s (#93's head) synced 11:12:47–11:12:53 UTC, state hash `0561457e…5537`; before them, `fe95fdf`'s (#93's first head) synced 11:06:12–11:06:18 UTC, state hash `0936da82…e6a2`; before them, `a789620`'s (`main`, the squash of #86) synced 2026-12-10 09:17:14–09:17:21 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `2ba36f55…558c`; before them, `704ced1`'s (#86's head) synced 2026-12-10 08:59:56–09:00:02 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `ca7220f1…fdc6`; before them, `5783db7`'s (#86's first head) synced 08:29:47–08:29:53 UTC, before the upgrade (until it, the Mempool page said "the canister didn't answer it"), state hash `0bdc4a22…1e11`; before them, `2384b57`'s (`main`, the squash of #83) synced 2026-12-10 07:45:52–07:45:59 UTC (`icp sync frontend -e ic --identity me`, 7 assets), after the block_explorer upgrade, asset state hash `f3c1d890…2289`; before them, `7d0e026`'s (`main`, the squash of #70) synced 2026-12-09 14:11:05–14:11:14 UTC (`icp sync frontend -e ic --identity me`, 7 assets), asset state hash `ee0f0d80…ff62`; before them, `e17a213`'s (`main`, the squash of #62) synced 2026-12-09 09:04:31–09:04:38 UTC (`icp sync frontend -e ic`), asset state hash `48d13856…4a58`; before them, `f84eaa5`'s (#62's head) from 22:36 UTC (state hash `e83a8780…a516`), `4cf9be6`'s from 22:28 UTC (state hash `0563c676…5432`), `434162b`'s from 22:17 UTC (state hash `4f656347…715a`), `fbc9b85`'s (#55's head, whose `frontend/` main has since `2bda36d`) from 20:00 UTC (state hash `5b4f99f1…2cd1`), `5fc5131`'s from 19:18 UTC (state hash `c7a45a74…1967`), `b231247`'s from 17:58 UTC (state hash `5683e4b8…4aed`), `1d3f706`'s from 17:40 UTC (state hash `de6e6276…0097`), and `cf7b2fa`'s (#55's head before its rebase onto main) from 16:04 UTC, state hash `47e6d522…d4e9`. Its module is unchanged (`0xcd768dc1…32bd`, the static-site recipe's) |
| module hash | `0x9c9428e1b3e3dfad0cb66f833253a95115057f3f6587ca9adca99effaa4b6777` (before it, `0xe445c9db…337f`, `d4b6aaf`; before that, `0x1bed1738…87b8`, `d27f798`; before that, `0xff5209d9…607e`, `ed05a51`; before that, `0x445efb4c…01e8`, `0ae1729`; before that, `0x44ffd0cf…089f`, `6fdf414`; before that, `0xb20412cf…2fab`, `0520282`; before that, `0xb36461ec…0c87`, `0e5e011`; before that, `0xdbac4779…91fc`, `3d4d99e`; before that, `0x84e61621…91b2`, `e90163c`; before that, `0x9fa34f73…ee5d`, `529b159`; before that, `0x8b03a071…6557`, `dcb79d9`; before that, `0xccabff20…98cc`, `ba0c8f7`; before that, `0xbaee789f…16c2`, `eb4f8e7`) |
| moc | 2.3.1 (core 2.7.2, sha2 0.4.0, merkle `74fe77f`, bitcoin-primitives `main@b254c25` (#73), bitcoin (motoko-bitcoin) `main@43430a4`, esplora `main@d1d6b5c`, stable-trie `claude/map-leaf-index-572505@f1ddcb0`, buddy-alloc `0.0.1` (mops; its `lib.mo` is `980917e`'s but for a doc comment)) |
| moc flags | `--max-stable-pages 2097152` (128 GiB) — block_explorer only |
| block_explorer | `5alk6-kyaaa-aaaag-ay2sq-cai` |
| header_fetcher | `5hkmk-haaaa-aaaag-ay2sa-cai` |
| frontend (assets) | `5jibc-4qaaa-aaaag-ay2ta-cai` |
| verifier | `74vyd-jyaaa-aaaag-azlmq-cai` (Rust, Wasm32, no `.most`: its only state is the counters of `verify_paid`, 72 bytes of stable memory), created 2026-12-09 on block_explorer's subnet `lspz2` with identity `mrr`, controllers `mrr` and `me`; module `0x20e67cfa9f803746db14caafe1928fd8b6833e10f1a1990adfab7c22421af0ee` (`icp build verifier` of `0a2c4e5`, main's squash of #113, the same `verifier/` as #113's head `63cd67e`: adds the query `stats`, the counters of `verify_paid`), upgraded 2026-12-11 10:49:39–10:49:45 UTC with identity `me` (`icp canister install verifier -e ic --identity me --mode upgrade`), 29.790T cycles before it and 29.783T after; before it, module `0xd27ec3ccfa4f668f7ddf051a2728d49485812d1cd25fd256d857ffd99dc768b0` (`icp build verifier` of `0fa9715`, #106's head, upgraded 2026-12-11 09:56: the paid update `verify_paid`), the back-out: a plain upgrade, which leaves the counters in stable memory unread; the upgrade forward after it starts them again. Before that, module `0xbcee8d5d422034a6f3d0b855cdb538920a58805c014315d022c04f67ab462ad1` (`icp build verifier` of `a6492b5`). Created with 1.494T cycles, it ran out on 2026-12-11 at 00:15 UTC (35.4B left, under its 30-day freezing reserve), after some 16.5 hours of the mempool's checks (about 2T a day); every `push_mempool` failed until `icp canister top-up verifier -e ic --identity mrr --amount 30t` at 08:09:05 UTC (30.035T after); 29.964T at 08:49:53: 0.071T in the 41 minutes since the top-up, about 2.5T a day, the uploader's first pass (0.015T by 08:12:13, 30.020T) and the mempool's refill after the upgrade included; from 08:12:13 on, about 2.1T a day |
| controllers | block_explorer: `mrr` (added 2026-12-09, before the `a6492b5` deploy), `me`, `cpbhu-5iaaa-aaaad-aalta-cai` |
| snapshot before the upgrade | none taken. The stable layout adds two fields, `mempoolCap` and `signatureChecks` (`moc --stable-compatible` against `d4b6aaf`'s `.most` passes), so a plain upgrade back to `0xe445c9db…337f` is refused (M0169: neither may be dropped implicitly); the back-out is `d4b6aaf` built with a migration function that drops the two. The mempool, transient, is dropped either way and sent again. The snapshot of the `6fdf414` deploy is still there (below). Before that: none taken. The stable layout is unchanged from `d27f798`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x1bed1738…87b8` (`d27f798`: a refused pair may evict others); the mempool, transient, is dropped either way and sent again. The snapshot of the `6fdf414` deploy is still there (below). Before that: none taken. The stable layout is unchanged from `ed05a51`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xff5209d9…607e` (`ed05a51`: `/utxo` from the confirmed set alone); the mempool, transient, is dropped either way and sent again. The snapshot of the `6fdf414` deploy is still there (below). Before that: none taken. The stable layout is unchanged from `0ae1729`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x445efb4c…01e8` (`0ae1729`: no zero-fee parents; rebuilt to the same hash just before this upgrade); the mempool, transient, is dropped either way and sent again. The uploader needs no back-out: that module refuses such a pair as before. The snapshot of the `6fdf414` deploy is still there (below). Before that: none taken. The stable layout is unchanged from `6fdf414`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x44ffd0cf…089f` (`6fdf414`: the limits of 25 again; rebuilt to the same hash just before this upgrade); the mempool, transient, is dropped either way and sent again. The snapshot of the `6fdf414` deploy is still there: `00000000000000050000000000c0c6a50101` (76.7 GiB, 2026-12-15 14:46:27 UTC, the canister on `0520282` at 980,287): the back-out point, as a plain upgrade back to `0xb20412cf…2fab` is refused (M0169: it has no `reorgedSpends`). Restoring it takes the canister back to 980,287; the uploaders send what came after. It is the only one, and costs about 2.1T cycles a day until deleted. Before that: none taken. The stable layout is unchanged from `0e5e011`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xb36461ec…0c87` (`0e5e011`: whole rates again; it reads the records written with decimals, and its HTTP routes would show them); the mempool, transient, is dropped either way and sent again. Before that: none taken. The stable layout is unchanged from `3d4d99e`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xdbac4779…91fc` (`3d4d99e`: the projection quadratic on chains, the routes trapping at 5B); the mempool, transient, is dropped either way and sent again. Before that: none taken. The stable layout is unchanged from `e90163c`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x84e61621…91b2` (`e90163c`: no placeholders). The raw uploader needs no back-out: without the query `raw_held` it logs so once and sends every transaction whole (`MEMPOOL_PLACEHOLDERS=0` does the same). Before that: none taken. The stable layout is unchanged from `529b159`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x9fa34f73…ee5d` (`529b159`: the settle after every spend and the 1.8B step again); the mempool, transient, is dropped either way and sent again. Before that: none taken. The stable layout is unchanged from `dcb79d9`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0x8b03a071…6557` (`dcb79d9`); the mempool, transient, is dropped either way and sent again. Before that: none taken. The stable layout is unchanged from `ba0c8f7`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xccabff20…98cc` (`ba0c8f7`; the cost counters go with it). Before that: none taken. The stable layout is unchanged from `eb4f8e7`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xbaee789f…16c2` (`eb4f8e7`; the verifier then pays for the explorer's calls again). Before that: none taken. The stable layout is unchanged from `2068ba5`'s (the two `.most` files identical), so the back-out is a plain upgrade to module `0xdfd1d100…f032` (`icp build` of `2068ba5`); the mempool, transient, is dropped either way and sent again. A plain upgrade back to `c3314b0` (`0x21358389…950c`) is refused: 2f added the stable field `txRecords` (M0169). The `e66dd27` deploy's snapshot, `00000000000000040000000000c0c6a50101` (75.6 GiB, 2026-12-08 12:51:50 UTC, the canister on `c3a9230` at 979,275), was the only one; deleted 2026-12-14 |

> **block_explorer, upgraded 2026-12-19 09:11 UTC** to `73d9c3a` (#159),
> module `0x9c9428e1…6777`. Stable layout: **two fields added**,
> `mempoolCap` and `signatureChecks`; the Candid interface adds
> `set_mempool_cap`, `set_signature_checks` and #155's typed-query fields.
> - **#154:** the mempool's address index as `#few` / `#many` (Gate's #152).
> - **#155:** the typed query's mempool outputs of a script, and each
>   UTXO's spender in the mempool (what #156's address page reads).
> - **#158:** `set_mempool_cap`, for controllers, 1 MB to 300 MB; 100 MB
>   after the upgrade (`mempool_cap`). Past about 150 MB the canister's
>   `wasm_memory_limit` (3 GiB) has to be raised first.
> - **#159:** `set_signature_checks`, for controllers; on after the upgrade
>   (`mempool_signature_checks` 1). Admission's 1.8B stop counts from
>   admission's start, so a large transaction alone is admitted with the
>   checks off too.
> - **Before and after the upgrade,** all 158 Esplora answers were byte for
>   byte the same (tip 980,773). Kept: the 4,495,069 transaction records,
>   the 18,813 double-spends logged (25.0 MB) and the set's 161,076,377
>   UTXOs (`status`'s `set.utxos`). The mempool (55,633 transactions,
>   99.7 MB) was dropped and is being sent again (256 at 09:12).
> - **Cycles:** 235.154T before, 235.144T after.
> - **The frontend** of #123's branch at `9d6fe00` was synced right after.
>   An address with mempool activity showed its 28 unconfirmed
>   transactions, their outputs with values; the console had no errors.

> **block_explorer, upgraded 2026-12-17 17:45 UTC** to `d4b6aaf` (#148),
> module `0xe445c9db…337f`. Stable layout **unchanged** from `d27f798`'s:
> the `.most` is byte for byte this directory's, and the Candid interface
> is the same.
> - **#148, pairs:** a parent below the min relay fee and the child that
>   was to pay for it evict nothing when they are refused, also after an
>   undo, and the look at the child no longer copies the batch's admitted
>   transactions.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so was `/api/blocks` (tip 980,571). The
>   3,939,594 transaction records and the 15,676 double-spends logged
>   (23.0 MB) were kept.
> - **`set_utxos` on `/metrics` isn't the set's size** in this module and
>   those before it. `main.mo` imports only stable-trie's `Enumeration`, so
>   its `.size()` on the set's maps is `Enumeration.size`, which also
>   counts the leaves that spent outputs freed: the most UTXOs the set has
>   ever held, 161,617,966. The figure in the records below shows nothing
>   about those upgrades. The set's own count is `status`'s `set.utxos`:
>   161,095,442 at 980,572, where the metric still read 161,617,966 and our
>   node counts 161,095,442 (`gettxoutsetinfo`). #149, merged after this
>   deploy, corrects the metric from the next one on.
> - **`/utxo`, after the refill:** the 3,592 coins of the same 14 addresses
>   as below were looked up in our node (`gettxout` with its mempool). At
>   18:50:29, 3,590 agreed. The other two, both of one address, were listed
>   here and spent there; at 18:51:33 all 1,846 of that address's agreed.
> - **The mempool,** dropped by the upgrade (97,900 counted just before
>   it), was sent again, the oldest first: 10,718 at 17:56, 58,010 at
>   18:11, 82,253 at 18:26, and 100,920 of the node's 102,223 at 18:46. The
>   uploader's pass ended at 18:50:59; the next one read 103,128 in the
>   node and 103,348 here.
> - **Cycles:** 180,348,023,414,394 just before the upgrade,
>   180,322,574,568,212 a minute after it, and 177,631,225,615,496 at
>   18:46:20: 2.72T for the refill, two blocks and the idle burn. Memory
>   and the idle burn are as before: 165.6 GB with the snapshot, 4.23T a
>   day.

> **block_explorer, upgraded 2026-12-17 11:11 UTC** to `d27f798` (#144),
> module `0x1bed1738…87b8`. Stable layout **unchanged** from `ed05a51`'s:
> the `.most` is byte for byte this directory's, and the Candid interface
> is the same.
> - **#144, `/utxo`:** `/api/address/:address/utxo` and
>   `/api/scripthash/:hash/utxo` leave out what a mempool transaction
>   spends and list what one pays, as electrs does. Before, they listed
>   the confirmed set alone.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so was `/api/blocks` (tip 980,538). The
>   161,617,966 UTXOs, the 3,841,463 transaction records and the 14,639
>   double-spends logged (22.2 MB) were kept.
> - **The new lists, after the refill:** for 14 addresses with mempool
>   transactions, every coin listed here or at blockstream.info was looked
>   up in our node (`gettxout` with its mempool). At 12:15:33, 3,361 of
>   13 addresses' 3,365 agreed, and at 12:15:44 so did the other 4, spent
>   seconds before, and the 14th's 251. One list of 1,337 came in three
>   pages, none twice. At 12:13, 7 of the 14 lists were blockstream.info's;
>   the others differ where its mempool isn't our node's. Before the
>   upgrade 3 were, all empty, and of one address's 250 coins all were
>   spent.
> - **The mempool,** dropped by the upgrade (95,747 counted just before
>   it), was sent again, the oldest first: 8,829 at 11:22, 44,615 at
>   11:37, 74,123 at 11:52, and 98,974 of the node's 100,355 at 12:12.
> - **Cycles:** 187,601,075,768,998 just before the upgrade,
>   187,587,596,571,740 a minute after it, and 184,830,767,952,624 at
>   12:12:30: 2.76T for the refill, two blocks and the idle burn. Memory
>   and the idle burn are as before: 165.5 GB with the snapshot, 4.23T a
>   day.

> **block_explorer, upgraded 2026-12-17 08:19 UTC** to `ed05a51` (#143 and
> #142), module `0xff5209d9…607e`. Stable layout **unchanged** from
> `0ae1729`'s: the `.most` is byte for byte this directory's, and the
> Candid interface is the same.
> - **#143, zero-fee parents:** a transaction below the min relay fee comes
>   in if the very next one of the same batch spends it and the two
>   together pay that fee; both or neither. One that pays no fee may have
>   one dust output, which whatever spends that transaction must spend too
>   while it's unconfirmed.
> - **#143, the uploader:** the mempool uploader on the DAppNode restarted
>   at 08:16:27 with `b04787c`'s `dist/` (`mempool-uploader.js`,
>   `mempool-push.js`, `mempool-stream.js`, `mempool-rejections.js` and the
>   new `mempool-pairs.js`; the files replaced are kept as
>   `*.bak-b04787c-prev`). It sends such a parent right before its child, in
>   one batch. Its settings are unchanged; the header, chunk and raw
>   uploaders were left running.
> - **#142, moc 2.3.1:** every other dependency is as before.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so was `/api/blocks` (tip 980,527). The
>   161,617,966 UTXOs and the 14,451 double-spends logged (22.1 MB) were
>   kept.
> - **The first block after it,** 980,528 (2,969 transactions), was applied
>   by 08:24; its fees, 2,789,085 sat, and `feeRange`
>   `[0, 1, 1, 2, 3, 5, 166]` are those of the node's `getblockstats`.
> - **The first zero-fee pair:** the node saw the parent `91716da1…` (no
>   fee, 287 vB) at 08:56:37; it and its child `9ee7367b…` (720 sat) were
>   in the mempool by 08:56:53. Both answers of `/api/tx/:txid` were
>   blockstream.info's, byte for byte. Two earlier pairs, refused before
>   the upgrade, were mined in 980,528 before the refill reached them.
> - **The mempool,** dropped by the upgrade (90,135 counted just before
>   it), was sent again, the oldest first: 2,748 at 08:24:08, 24,842 at
>   08:34:48, 56,356 at 08:45:30, 75,506 at 09:01:13, and 88,639 of the
>   node's 91,134 at 09:13:05.
> - **Cycles:** 191,420,572,685,383 just before the upgrade,
>   191,379,797,879,245 a minute after it, and 188,929,332,037,145 at
>   09:13:13: 2.45T for the refill, five blocks and the idle burn. Right
>   after the upgrade the balance read 191,083,124,887,130, some of it
>   held for the messages then running. Memory and the idle burn are as
>   before: 165.5 GB with the snapshot, 4.23T a day.

> **block_explorer, upgraded 2026-12-16 10:37 UTC** to `0ae1729` (#139),
> module `0x445efb4c…01e8`. Stable layout **unchanged** from `6fdf414`'s:
> the `.most` is byte for byte this directory's, and `moc --idl` gives
> the same Candid interface.
> - **#139, Core's cluster limits:** a transaction is refused when it would
>   link more than 64 in the mempool, or more than 101,000 vB together, as
>   in Core since 31.0, counting the versions Core would hold. The limits
>   of 25 ancestors and 25 descendants are gone. The versions that lose are
>   bounded apart: at most 100 stored descendants of any ancestor.
> - **#139, the uploader's retries:** the mempool uploader on the DAppNode
>   restarted at 11:35:22 with `0ae1729`'s `dist/mempool-uploader.js` and
>   the new `dist/mempool-rejections.js` (the file replaced is kept as
>   `mempool-uploader.js.bak-0ae1729-prev`); its settings are unchanged. It
>   asks again about what was rejected once a block is applied, not only
>   after 10 minutes. A failing script stays rejected, as before, while
>   the node's mempool has the transaction. The first time: the last chunk of 980,403 was
>   accepted at 11:38:47.6, a pass started at 11:38:48.0 with the 57
>   rejected meanwhile, and by 11:38:56.8 it had sent 308, all admitted.
>   The header, chunk and raw uploaders were left running.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so was `/api/blocks` (tip 980,394). The
>   161,617,966 UTXOs and the 11,888 double-spends logged (16.3 MB) were
>   kept.
> - **The first block after it,** 980,395 (2,728 transactions), was applied
>   by 10:48:21; its fees, 6,251,800 sat, and `feeRange`
>   `[0, 2, 2, 3, 4, 9, 15485]` are those of the node's `getblockstats`.
> - **The mempool,** dropped by the upgrade (59,387 counted just before
>   it), was sent again in one pass that ended at 11:09:17: 5,118 counted
>   at 10:44:24 (the oldest go first, and these were 2,541 vB on
>   average), 14,975 at 10:48:21, 57,850 at 11:10:01. With the blocks in
>   between and the idle burn, 1.6T cycles went by then.
> - **The new limits on mainnet:** in the hour before the upgrade, 481
>   transactions were refused for a chain over 25. The node still held 350
>   of them at 11:13, and the canister held all 350. At 11:30:44 the node had
>   103 clusters of more than 25 transactions, up to 64, 4,742 transactions
>   in all, and the canister held every one. What the node had and the
>   canister didn't was 87 transactions, each under 60 s old. Nothing had
>   been refused for its cluster or its family by then. From then to 14:27,
>   ten were, at 13:11:08 and 13:19:51 to 13:19:56: the node had block
>   980,414 or 980,415 already, which shortened their clusters, and the
>   canister was still to apply it. The pass after the block sent them,
>   and all ten are confirmed.
> - **Cycles:** 212,628,459,668,325 just before the upgrade,
>   212,619,159,869,440 right after it. Memory and the idle burn are as
>   before: 165.2 GB with the snapshot, 4.22T a day.

> **block_explorer, upgraded 2026-12-15 14:46 UTC** to `6fdf414` (#135),
> module `0x44ffd0cf…089f`. Stable layout **extended** from `0520282`'s:
> one new field, `reorgedSpends`, which starts empty, so no migration ran
> (`moc --stable-compatible` passes against `0520282`'s `.most`, and
> refuses the way back with M0169).
> - **#135, reorged double-spends (step 2d.2):** while an undo takes back a
>   block, the mempool notes what its transactions spent, and logs each one
>   the new branch double-spends, whether the mempool held it or not, with
>   the block it was in and the confirmations it had. The double-spend
>   answers carry `was_confirmed`; `/api/mempool/double-spends/reorged` and
>   the typed query's `reorged` list those alone; `/metrics` has
>   `mempool_double_spends_reorged`.
> - **The snapshot:** the canister was stopped at 14:46:24–14:46:26, the
>   snapshot taken at 14:46:27, and the canister started at 14:46:29, before
>   the upgrade.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so was `/api/blocks` (tip 980,287). The 161,617,966
>   UTXOs and the 10,071 double-spends logged (15.0 MB) were kept.
> - **The new route** answers `[]`, and `double_spends_reorged` is 0: no
>   block has been undone on mainnet, so nothing has exercised the log
>   there yet. The 25 newest double-spends are as before but for
>   `was_confirmed`, null.
> - **The first block after it,** 980,288 (2,562 transactions), was applied
>   by 14:52:03; its fees, 2,613,363 sat, and `feeRange`
>   `[0, 1, 1, 2, 2, 4, 722]` are mempool.space's. It logged 3 more
>   double-spends.
> - **The mempool,** dropped by the upgrade (30,228 counted just before
>   it), was sent again: 763 counted at 14:47:46, 2,244 at 14:48:44, and
>   7,339 at 14:52:08, after that block.
> - **The frontend,** synced at 17:42 from #123's branch (`d2c57eb`): the
>   Double-spends page's "only after a confirmation" answers "None
>   double-spent after a confirmation yet", and the page lists the same
>   with Gate chosen, as it always asks block_explorer. The Mempool page
>   was checked with both backends.
> - **Memory and cycles:** memory went from 82.4 GB to 164.7 GB with the
>   snapshot, and the idle burn from 2.11T to 4.21T a day. Cycles:
>   229,235,099,684,345 just before the stop, 229,140,652,145,757 right
>   after the upgrade.

> **block_explorer, upgraded 2026-12-15 09:30 UTC** to `0520282` (#134),
> module `0xb20412cf…2fab`. Stable layout **unchanged** from `0e5e011`'s:
> the `.most` is byte for byte this directory's, and `moc --idl` gives
> the same Candid interface.
> - **#134, fee rates:** a block's record keeps its seven rates in
>   milli-sat/vB, not rounded down to whole sat/vB; half the recent
>   blocks had a median of 0. `/api/block/:hash` and `/api/blocks` round
>   down, so they still answer Core's `getblockstats` rates; the typed
>   query `get` has the exact ones, and the frontend shows them to 0.1
>   sat/vB. Blocks up to 980,262, applied before the upgrade, keep whole
>   rates.
> - **#130, undone blocks:** when a transaction of an undone block doesn't
>   come back, the mempool's children of it are evicted with their
>   descendants, about 1,000 a call; they stayed before, with an input in
>   neither the set nor the mempool. No reorg has exercised it on mainnet
>   yet.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same, and so were the ten blocks of `/api/blocks` with
>   their fee fields (tip 980,262).
> - **The first block after it,** 980,263 (2,984 transactions): the
>   frontend shows a median of 1.5 sat/vB, the range 0.2 to 302.1.
>   `/api/block/:hash` answers `medianFee` 1 and `feeRange`
>   `[0, 1, 1, 1, 2, 4, 302]`, the same as mempool.space's block route,
>   as are the fees, 2,675,056 sat.
> - **The mempool,** dropped by the upgrade (26,255 counted just before
>   it), was sent again: 1,641 counted at 09:33:06, 3,975 at 09:34:54 and
>   4,956 at 09:35:32. Then 980,263 came; 9,520 at 09:38:25.
> - **Cycles:** block_explorer 232,978,673,827,782 just before the
>   upgrade, and 232,969,134,882,112 at 09:31:09, just after.

> **block_explorer, upgraded 2026-12-14 19:38 UTC** to `039ee60` (#127),
> module `0xb36461ec…0c87` (built from `0e5e011`, whose `src/` is
> `039ee60`'s). Stable layout **unchanged** from `3d4d99e`'s: the `.most`
> is byte for byte this directory's, and `moc --idl` gives the same
> Candid interface as for `100b75a`.
> - **#127, projected blocks:** in linear time on chains of
>   transactions, as Core's BlockAssembler with `mapModifiedTx`. A
>   package's descendants are keyed again lazily, a child is parked below
>   its parent, and packages are memoized. On Linux PocketIC, 800 chains
>   of 25 (20,000 transactions) went from 20.0B to 2.26B with random fees
>   and from over 40B to 2.90B with falling fees (the spec's
>   "Calibration, projected blocks of chains").
> - **#127, the routes' budget:** the HTTP routes that read the mempool
>   view (`/api/fee-estimates`, `/api/mempool`, an address's or
>   scripthash's summary and `/txs/mempool`) stop at `Query.INSTRUCTIONS`,
>   4B, and answer 503 ("the mempool view took more instructions than a
>   query may here") instead of trapping at 5B.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 980,176).
> - **The routes on mainnet,** by their `x-instructions`. Just before
>   the upgrade (19:37:16), with 29,668 transactions counted (6.48 MvB),
>   `/api/fee-estimates` answered in 3.29B and `/api/mempool` in 352M.
>   (The trap of 16:10 came with 15,324: the old cost grew with the
>   chains' lengths, not with the count.) After it, at
>   19:56:24 (tip 980,178), with 22,590 counted (5.16 MvB):
>   `/api/fee-estimates` 924M, `/api/mempool` 253M, an address's summary
>   8.5M and its `/txs/mempool` 32.0M, `/api/tx/:txid` 4.3M. The two
>   mempools differ, so these figures are not like for like.
> - **The mempool,** dropped by the upgrade, was sent again: 727 counted
>   at 19:40:09, 4,730 at 19:42:09, 9,511 at 19:44:10, 17,500 at
>   19:48:11 and 24,280 at 19:54:14. Then 980,177 and 980,178 took it to
>   22,233. `/api/fee-estimates` on the way: 56M, 269M, 461M, 905M and
>   740M; 924M after the two blocks.
> - **Cycles:** block_explorer 242,787,188,929,270 just before the
>   upgrade, and 242,069,123,310,160 at 19:56:24.

> **block_explorer, upgraded 2026-12-14 17:18 UTC** to `3d4d99e` (#126's
> head; `100b75a`, its squash on `main`, has the same `src/`), module
> `0xdbac4779…91fc`. Stable layout **unchanged** from `e90163c`'s: the
> `.most` of `3d4d99e` is byte for byte this directory's. The Candid
> interface gains the query `raw_held` and the `#mempool` entry of
> `push_raw`; `didc check` of it against the old interface passes.
> - **#126, placeholders:** a raw chunk may carry `#mempool` for a
>   transaction the mempool holds with the block's wtxid. Never for the
>   coinbase, nor for a transaction over 1 MiB. The canister takes the
>   bytes from the mempool, and `inspect` prices the entry at
>   `COST_PER_HELD`, 120K, instead of 134 a byte.
> - **`raw_held(hash)`** answers the bitmap of those positions, and only
>   for the block the raw upload expects next. The uploader asks it again
>   before each chunk, because the chain applies a block as its chunks
>   arrive and the mempool loses the block's transactions on the way.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 980,163).
> - **The raw uploader on the DAppNode** restarted at 17:20:16 with #126's
>   `dist/raw-upload.js`, `dist/raw-uploader.js` and
>   `block_explorer.did.js`; the old ones are kept as `*.bak-ad8f4cd`.
>   Placeholders are on by default, and `MEMPOOL_PLACEHOLDERS=0` turns
>   them off. The header, mempool and chunk uploaders were left running.
> - **The first blocks:** both stored blocks equal bitcoind's `getblock`
>   byte for byte, and no placeholder chunk was refused. The mempool,
>   dropped by the upgrade, was still refilling (3,103 transactions at
>   17:21).
>   - 980,164: 2,529 transactions, 1,718,906 bytes. 964 placeholders in
>     2 chunks, 1,093,937 argument bytes, 687.5M instructions.
>   - 980,165: 4,775 transactions, 1,688,789 bytes. 1,456 placeholders
>     in 3 chunks, 903,558 argument bytes, 818.2M instructions.
>   - The raw upload cost about 3.5B cycles a block. In the steady window
>     before (14:42–17:16, bitcoind at Core 32.1), it cost 6.3B a block,
>     and the mempool held 75.7% of the blocks' transactions.
> - **`raw_held`** cost 14–17K instructions a position.
> - **Cycles:** block_explorer 244,839,628,752,043 just before the
>   upgrade (17:18:51). The `e90163c` run since 09:46:55 cost 14.81T/day
>   by the balance (7.49 h, 51 blocks). On Core 32.1, after its first
>   hour of refilling, it cost 15.87T/day.

> **block_explorer, upgraded 2026-12-14 09:46 UTC** to `e90163c` (#124),
> module `0x84e61621…91b2`. Stable layout **unchanged** from `529b159`'s:
> `icp build`'s `.most` of `e90163c` is byte for byte this directory's
> (`Apply` and the mempool's state aren't stable), and `moc --idl` gives
> the same Candid interface as for `0222891`, whose `src/` is `529b159`'s.
> - **#124, the mempool's settle:** a block's spends leave their marks,
>   and the ranking is settled once at the block's end and once at the end
>   of each step of the chain that applies, not after every spend.
>   Settling after every spend was quadratic in the length of the chains a
>   block confirms link by link (up to 10.8G a block in Gate A, #123). On
>   the bench (`bench/mempool-settle.bench.mo`, pocket-ic 15.0.0),
>   Mempool.mo's share of a block confirming 50 chains of 24 to their 20th
>   link went from 2.00G to 0.22G.
> - **#124, the step's budget:** `APPLY_LIMIT` is 20B, up from 1.8B, so a
>   step may run over several rounds (DTS) while the canister's other
>   updates wait. The first block after the upgrade, 980,113 (3,625
>   transactions, 1.62 MB), was applied in two steps of 5.11B and 5.31B,
>   one for each of its two `push_raw` calls (a step applies what has
>   arrived). Under the old budget, block 979,528 took 8 steps (12.25B);
>   the 889 steps since the `529b159` deploy averaged 1.42B, at most
>   1.82B. With metrics polled every 2 s: the first step had run by
>   09:52:26, the block was applied by 09:52:32, and the chain was idle
>   again by 09:52:39. No halt or undo. How the heap-delta rate limit
>   counts a step over several rounds is still unmeasured.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 980,112).
> - **The mempool,** dropped by the upgrade, was sent again: 21 counted
>   at 09:47:03, 972 by 09:47:56 and 4,259 by 09:52:13 (3,309 before the
>   upgrade). Block 980,113 then took it to 816.
> - **Cycles:** block_explorer 249,488,608,836,347 just before the upgrade.

> **block_explorer, upgraded 2026-12-13 09:30 UTC** to `529b159` (#121's
> head, a draft, not yet merged), module `0x9fa34f73…ee5d`. Stable layout
> **unchanged** from `dcb79d9`'s: `icp build`'s `.most` of `529b159` is
> byte for byte this directory's (the mempool is transient), and `moc
> --idl` gives the same Candid interface for it and for `main`.
> - **#121, the mempool's hash index:** the mempool's Blob-keyed maps are
>   `HashIndex.mo`s, open addressing over unboxed 32-bit tags, keyed with
>   a seed `raw_rand` gives at every start (`Mempool.reseed`); each
>   transaction's spent outputs are an `OutputSet.mo` (after CodeRabbit's
>   review, which approved `529b159`). On Linux PocketIC, filtering and
>   admitting a transaction cost 60–71% less with 1,000–100,000 in the
>   mempool. `mempool_txids` pages in first-seen order; its `next` is
>   opaque.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 979,956).
> - **The mempool,** dropped by the upgrade, was sent again: 1,012
>   counted by 09:31:34 and 3,300 by 09:32:28 (4,296 just before). The
>   uploader's `bad-txns-inputs-missingorspent` rejections ran at 10 and 7
>   in the two minutes of the refill, against about 1 a minute before.
> - **The mempool uploader** sends at most every 10 s since 2026-12-13
>   05:45:34 UTC, and stays there (the user's word). It is set only in
>   the running process's environment (`SEND_INTERVAL_MS=10000`); the
>   wrapper's default is still 3 s, so a restart needs it again. Over
>   05:46–09:30 (the last reading at 09:29:54, before the upgrade, which
>   starts the counters at 0), a send carried 19.9 transactions (9.0 at
>   3 s), and an admitted transaction cost 32.1M cycles with the
>   verifier's checks, against 46.0M over the 24 hours at 3 s: the first
>   message 6.34M instructions a transaction (7.50M), the callback 4.30M
>   (8.61M). The mempool's part came to 5.9T a day (11.9T) and all
>   sources to 14.7T (20.6T), on a quieter morning: 7,600 admitted an
>   hour against 10,800.
> - **Cycles:** block_explorer 262,760,139,619,705 just before the upgrade.

> **block_explorer, upgraded 2026-12-11 17:54 UTC** to `dcb79d9` (#119),
> module `0x8b03a071…6557`. Stable layout **unchanged** from `ba0c8f7`'s:
> `icp build`'s `.most` of `dcb79d9` is byte for byte this directory's
> (the counters are transient), and the Candid interface is unchanged.
> - **#119, cost by source:** counters in `/metrics` of the update
>   messages' parts, instructions, allocation, garbage collection and
>   argument bytes, by `source` (header, txids, coinbase, wtxids, raw,
>   apply, chain, reentry, reentry_callback, mempool, mempool_callback,
>   load, other), and of the verifier's calls, checks and the cycles
>   `verify_paid` kept. The spec's "Cost" section, "Measured by source",
>   prices them. An upgrade starts them at 0.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 979,710).
> - **The mempool uploader** (`~/mempool-uploader/` on the DAppNode)
>   runs #118's build (`45c185b`) since 17:55:49: its `dist/`
>   `mempool-push.js`, `mempool-stream.js` and `mempool-uploader.js`
>   copied in (the old ones, `2b102c1`'s, kept as `*.bak-2b102c1`), then
>   `mempool-uploader.sh stop` and `start`. It logs "1 calls out at most,
>   a send every 3000 ms at most" (the wrapper's `MAX_IN_FLIGHT` is 1).
>   The mempool, dropped by the upgrade, was sent again: 1,891 by
>   17:56:24.
> - **The 24-hour observation** starts at 17:56:34 UTC: no upgrade of
>   block_explorer and no restart of the uploader until 2026-12-12 17:56
>   UTC. At its start: block_explorer 194,186,758,439,265 cycles, memory
>   163,196,510,852 bytes, idle burn 4.170T a day; the verifier
>   29,807,848,252,489 cycles, its `stats` 16,784 calls and
>   673,195,119,643 cycles charged.

> **block_explorer, upgraded 2026-12-11 10:52 UTC** to `ba0c8f7` (#112),
> module `0xccabff20…98cc`. Stable layout **unchanged** from `eb4f8e7`'s:
> `icp build`'s `.most` of `ba0c8f7` is byte for byte this directory's,
> and the Candid interface is `eb4f8e7`'s. #112:
> - **block_explorer pays for its checks:** `checkAndAdmit` (the path of
>   `push_mempool` and of 2f's re-entry) calls `verify_paid` with 5B a
>   call (`VERIFIER_DEPOSIT`) instead of the free `verify`. The verifier
>   keeps its cost plus 5%, the IC refunds the rest.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (tip 979,676). (Between this deploy's "before" and
>   the 2f deploy's "after", 8 `/tx/:txid` 404s changed: their text names
>   the undo log's window, which moved from 979,575 to 979,577.)
> - **Right after:** the mempool, dropped by the upgrade, was sent again
>   through `verify_paid`: 1,034 admitted by 10:52:57, 2,793 by 10:57:44,
>   none rejected, the re-entry not held. The verifier's `stats` at
>   10:57:44: 253 calls, none refused, 15.57B cycles charged.
> - **Cycles,** 10:53:33 to 10:57:44 (4 min 11 s, after the upgrade): the
>   verifier 29.780121T to 29.780383T, +0.26B while it charged 6.34B
>   (before the upgrade it lost about 1.5B a minute paying for `verify`:
>   29.782063T at 10:50:42); block_explorer 201.906843T to 201.761022T,
>   145.8B, of which the verifier's charges were 6.34B (about 2.2T a
>   day), the rest the mempool's refill and its own work. Before the
>   upgrade, 201.981T at 10:50:42.
> - **2f's records** (deployed at 10:19, recorded in #114): from 979,675
>   (`records_from`), 6,338 through 979,676. In 979,676, transaction 1
>   was not seen; 2, 3 and 1,000 were pending 22, 21 and 170 seconds, 3
>   and 1,000 signaling BIP125. Those times are short because the
>   10:43 upgrade dropped the mempool: the uploader sent it again, and
>   each transaction's first-seen time became its re-admission's.
> - **The uploaders** on the DAppNode were left running: no method they
>   call changed.

> **The verifier, upgraded 2026-12-11 10:49 UTC** to `0a2c4e5` (#113),
> module `0x20e67cfa…f0ee`, the hash `icp build verifier` gave locally:
> - **What it adds:** the query `stats`: since `since`, the `verify_paid`
>   calls answered and refused (less than the 5B deposit), the answered
>   calls' checks and verifications (a multisig counts its keys), and
>   the cycles kept. Kept in stable memory across upgrades, but only an
>   upgrade straight from a version that counts keeps them: `pre_upgrade`
>   saves the canister version, `post_upgrade` wants it plus one. Calls
>   of `verify`, the free query block_explorer still calls, can't be
>   counted (a query's writes are discarded even when it runs
>   replicated), so the counters stay at 0 until something calls
>   `verify_paid`.
> - **Checked on mainnet, right after:** `stats` answered every counter
>   0 and `since` 10:49:42.197 UTC, the `post_upgrade`; `verify` as a
>   query answered `true` for a mainnet ECDSA check; an ingress call of
>   `verify_paid` was refused ("Canister rejected the message"); the
>   `candid:service` metadata lists `verify`, `verify_paid` and `stats`,
>   and the service now reads `service : () -> {…}` (the `init` hook).
> - **block_explorer's mempool went on:** `admitted` 7,031 at 10:49:31,
>   7,173 at 10:50:25, 7,374 at 10:50:57. `rejected` went from 0 to 12,
>   with `last_failed_check` null: block 979,676 (timestamp 10:49:51)
>   came in, and a transaction in a batch it mined or spent from is
>   rejected in the callback ("txn-already-known: in a block", or its
>   input missing). A failed verifier call rejects none; it fails the
>   whole batch. block_explorer and the uploaders were left running.

> **block_explorer, upgraded 2026-12-11 10:43 UTC** to `eb4f8e7`, module
> `0xbaee789f…16c2`:
> - **What it adds:** `mempool_inspect(txs)`, a query: what `inspect`
>   makes of a `push_mempool` of `txs` and the instructions it takes,
>   counted to its end. `inspect` samples a transaction of more than 100
>   inputs that comes alone: the checks that read no coin and its first
>   100 inputs' coins; the update checks the rest. `Policy.outpoint`
>   costs 7.6K instead of 22K. The stable layout is unchanged.
> - **Checked before:** `icp build` of `2068ba5` gives `0xdfd1d100…f032`,
>   the live module, so 2f was live, unrecorded; `eb4f8e7`'s `.most` is
>   identical to `2068ba5`'s; `--stable-compatible` against `deployed/`
>   (`c3314b0`'s) and against `2068ba5`'s OK; `didc check` against the
>   live interface OK (it gains `mempool_inspect`); the live `app.js` and
>   `index.html` equal `main`'s.
> - **Checked after:** the live module hash is `icp build`'s. Of 158
>   Esplora answers, all identical before and after (tip 979,674).
>   `mempool_inspect` on two unconfirmed transactions that `inspect` had
>   refused all morning: `04697b69…` (501 Taproot inputs, 53.6 KB) passes
>   at 40.3M instructions, `f1e9d4b3…` (665 P2WPKH inputs, 98.8 KB) at
>   59.0M.
> - **The mempool**, transient, was dropped by the upgrade and sent
>   again: 1,211 admitted by 10:44:38 UTC.

> **The verifier, upgraded 2026-12-11 09:56 UTC** to `0fa9715` (#106's
> head; the verifier's code is #106's first commit, `89c43f4`; `b00f204`,
> main's squash of #106, has the same `verifier/`), module
> `0xd27ec3cc…68b0`, the hash `icp build verifier` gave locally:
> - **What it adds:** `verify_paid`, an update that takes cycles. A call
>   must carry 5B, else it is rejected before its argument is decoded;
>   the verifier keeps 5M plus 1 cycle per instruction, plus 5%, and the
>   IC refunds the rest. `inspect_message` refuses ingress to it.
>   `verify` is unchanged, a free query, and block_explorer still calls
>   it (decided 2026-12-11; it moves to `verify_paid` later).
> - **Checked on mainnet, right after:** `verify` as a query answered
>   `true` for a mainnet ECDSA check; an ingress call of `verify_paid`
>   was refused ("Canister rejected the message"); the `candid:service`
>   metadata lists both methods.
> - **block_explorer's mempool went on:** `admitted` 12,759 at 09:55:56,
>   12,903 at 09:56:45, `rejected` 4 both times, no verifier call in
>   flight. block_explorer and the uploaders were left running.

> Stable layout **unchanged** from the previous deploy (`131dd8b`, module
> hash `0xdceaa44c…ae91`): `mops build`'s `.most` of `c3314b0` is byte
> for byte this directory's (`--stable-compatible` passed too). #102, the
> Double-spends page:
> - **The Candid interface only adds opt fields:** `get`'s request gains
>   `double_spends : opt record { after : opt blob }`, its response
>   `double_spends : opt variant { ok : vec DoubleSpend; err : Error }`
>   (25 a page, newest first, after a txid of the list; `#not_found` for
>   a txid the log doesn't keep). `didc check` of the new interface
>   against the live one passed before the upgrade.
> - **The frontend:** `#double-spends`, under the Mempool tab: the log's
>   count, size (of the 100 MB ceiling) and dropped, and a page of the
>   list (block, txid, status, the winner, first seen, value, fee, fee
>   rate) with newest, newer and older. Linked from the Mempool page's
>   head, the Canister page's coverage and a transaction's "kept as a
>   double-spend".
> - **The double-spend log came through the upgrade:** 597 records,
>   344.3 kB, none dropped (576 at the `131dd8b` deploy, then 21 more
>   once the verifier was topped up). The mempool, transient, was
>   dropped and sent again: 26 transactions at 08:48:02, 1,127 at
>   08:49:53.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (the tip stayed at 979,664). Cycles: 203.8T.
> - **On mainnet, right after:** the page showed "double-spends 1–25 of
>   597, newest first", the newest at 979,664, and paged older and back
>   to newest; the console had no errors. The served `app.js`,
>   `index.html` and `style.css` are `c58c54c`'s, byte for byte.
> - **The uploaders** on the DAppNode were left running: no method they
>   call changed.

> Before that, `131dd8b`'s stable layout was **unchanged** from the previous deploy (`50b6662`, module
> hash `0x0c656a62…309e`): `icp build`'s `.most` of `131dd8b` is byte for
> byte this directory's. 2e's view is transient, as the mempool is: the
> upgrade dropped both, and the uploader sent the mempool again. #99, the
> mempool view:
> - **Package fee rates:** a transaction with its unconfirmed ancestors
>   in the store. A conflict group ranks by package; a version is
>   counted if it and each of its ancestors win their groups.
> - **Projected blocks and the fee advice:** three blocks of 1,000,000
>   vB by package rate, "how many are in front" of a transaction, and
>   `/api/fee-estimates` for every Esplora target from depth (1 to 3
>   from the projected blocks, 4 and up where that many blocks end;
>   past the mempool's depth, and for a block that takes everything,
>   the min relay fee, 0.1 sat/vB).
> - **The global cap, 100 MB** of raw transactions, now evicts the
>   lowest package rates first (with their descendants); a newcomer that
>   would rank lowest is refused, "mempool full".
> - **An address index of the mempool:** `mempool_stats` in
>   `/api/address/:address` and `/api/scripthash/:hash`, and their
>   `/txs/mempool`; `/api/mempool` with electrs's fee histogram.
> - **The Candid interface only adds opt fields** and the record fields
>   that come with them: `get`'s request gains `mempool_blocks`, its
>   response `mempool_blocks`, a transaction's `view` (its package,
>   counted, the vsize in front, its projected block) and a script's
>   `mempool`; `status`'s mempool gains `trimmed`. `didc check` of the new
>   interface against the live one passed before the upgrade.
> - **The frontend:** the Mempool page's "Next block" card (the rate to
>   get in, blocks 2 and 3, the estimates), lines on the fee histogram
>   where each projected block ends, a transaction's projected block and
>   the vsize ahead of it, and an address's unconfirmed transactions.
>
> CI passed on #99's last head (`a7b7fa0`: 279 tests, the upgrade check
> against this directory's `.most`), after a close and reopen of the PR
> made GitHub rebuild its merge ref (a push had left it on an older
> head, and no `pull_request` run started). CodeRabbit approved
> `210d913` (the same tree) after ten rounds of fixes.
>
> - **The verifier was out of cycles** from 2026-12-11 00:15 UTC: its
>   1.494T from 2026-12-09 lasted some 16.5 hours of the mempool's
>   checks, about 2T a day. Every `push_mempool` failed (IC0207 from the
>   verifier call), so the mempool held 3 transactions before the
>   upgrade. Topped up with 30T from `mrr` at 08:09:05 (30.035T after,
>   the cycles ledger's fee 0.0001T); admissions resumed at once: 3,759
>   transactions by 08:17:58, 20 rejected.
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (no block fell in between: the tip stayed at
>   979,658). Cycles: 204.5T (4.16T a day idle).
> - **The uploaders** on the DAppNode were left running: no method they
>   call changed.
> - **The fee check** (2026-12-11 08:18:45, both at tip 979,659, our
>   mempool 1.39M vB counted): our next block was full, 998,953 vB,
>   2,122 transactions, 2,129,190 sat in fees, package rates 1.000 to
>   141.618 sat/vB, the highest left out 1.001; mempool.space's first
>   projected block 997,950 vB, 2,518 transactions, 2,174,275 sat, rates
>   1.005 to 141.618 (median 1.51; its recommended fees: fastest 2,
>   half-hour 2, hour 1, economy 1). Same top rate, fees 2.1% apart,
>   the floor 1.000 against 1.005: `/api/fee-estimates` answered 1 for
>   target 1. Targets 2 and up answered 0.1: our second block isn't full
>   (394,409 vB), since the node that feeds the mempool (Core 26.2)
>   relays from 1 sat/vB, while mempool.space's second block reaches
>   down to 0.228. Of mempool.space's first block at 08:20 (2,318
>   transactions), 107 (66,080 vB, 6.6%) weren't ours, nor did they come
>   in the next minutes; 2 of them were in the node's mempool. Our node
>   refuses the rest by its policy: of those sampled with
>   `testmempoolaccept`, a v3 transaction (`version`), a non-standard
>   output (`scriptpubkey`) and two whose parent it doesn't hold
>   (`missing-inputs`); 9 more had been mined in 979,660 meanwhile.
> - **On mainnet, right after:** an address's `mempool_stats`
>   (`bc1qj72f…tqgk`: 1 output funded, 41,108 sat, 1 transaction) was
>   mempool.space's, and its `/txs/mempool` listed the transaction;
>   `/txs` stays 404. The served `app.js` is `131dd8b`'s, byte for byte.

> Before that, `50b6662`'s stable layout **changed** from the previous deploy (`1141299`, module
> hash `0x8f26eb39…0f8f`): one new stable value, `doubleSpends` (the
> double-spend log), which starts empty; no migration ran. Otherwise the
> signature only renames buddy-alloc's types (the hashes in `Ptr__…` and
> `State__…`), whose shapes are unchanged. #98, double-spends kept, and
> #100, buddy-alloc from mops:
> - **A version a block double-spent is kept** on the heap, in
>   `doubleSpends`, past the 24 hours and across upgrades: a lost version
>   whose winner, by 2d's `relation`, drops a payee or pays more than one
>   of them less. Not kept: a version a fee bump beat, nor one lost
>   through its ancestor. The record (raw, prevouts, fee, vsize, the
>   winner's figures) has a shape of its own, apart from the mempool's.
> - **The log's ceiling is 100 MB** of estimated record sizes; past it
>   the oldest go first, never the one just kept, and are counted as
>   dropped.
> - **The reads:** `/api/tx/:txid/conflicts` and `get` answer a logged
>   double-spend while a block holds its winner, at that block's current
>   height. The new list `/api/mempool/double-spends[/:last_seen_txid]`
>   shows every record, newest first, 25 a page, each `double_spent`,
>   `confirmed` or `pending`.
> - **The Candid interface only adds fields** to a returned record:
>   `status`'s mempool gains `double_spends`, `double_spends_bytes` and
>   `double_spends_dropped`. `didc check` of the new interface against the
>   live one passed before the upgrade.
> - **buddy-alloc 0.0.1 from mops** (was `initial-package-16@980917e`, by
>   URL): its `lib.mo` differs only in a doc comment, and the wasm's code,
>   data, name and Candid sections were byte for byte the same with
>   either pin.
> - **The frontend** changes two texts: the transaction page says a
>   version a block double-spent is "kept as a double-spend" (not "kept
>   24 hours from that block"), and the Canister page's coverage adds
>   "(those it double-spent for good)".
>
> CI passed on #98's head (`20c8e73`), on #100's (`f3e4c68`; its first
> run was killed by the runner at 72 s, the rerun passed) and on main
> (`50b6662`), including `--stable-compatible` against this directory's
> previous `.most` (`1141299`'s). CodeRabbit approved both PRs. `icp
> build`'s `.most` of `50b6662` is this directory's.
>
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (no block fell in between: the tip stayed at
>   979,602). Cycles: 210.6T.
> - **The uploaders** on the DAppNode were left running: no method they
>   call changed. The mempool held 2,248 transactions before the upgrade
>   and 2,110 again by 21:09:55.
> - **On mainnet, right after:** `status` and `/metrics` showed the log
>   empty (0 records, 0 bytes, 0 dropped); `/api/mempool/double-spends`
>   answered `[]`, an unknown cursor 400 ("… is not a double-spend the
>   explorer keeps") and bad hex 400. The served `app.js` has 2d.1's
>   texts.

> Before that, `1141299`'s stable layout was **unchanged** from the previous deploy (`a789620`,
> module hash `0x610a12ca…de98`): `icp build`'s `.most` of `1141299` is
> byte for byte this directory's. 2d's mempool is transient, as 2c's:
> the upgrade dropped it, and the uploader sent it again. #96, conflicts
> kept:
> - **A conflicting version is kept** beside the versions it conflicts
>   with, in a group (linked by shared outpoints) that keeps the 25 that
>   rank first: a version a block holds, then the fee rate, then first
>   seen. Fee bump or double-spend is told by the outputs; whether Core
>   would refuse the replacement is a label. A version a block beats is
>   lost, with its descendants, and kept 24 hours for its history.
> - **The Candid interface only adds opt fields:** `get`'s `Tx` and
>   `Info` gain `conflicts`. `didc check` of the new interface against
>   the live one (`icp canister metadata block_explorer
>   candid:service`) passed before the upgrade.
> - **New routes:** `/api/tx/:txid/conflicts`,
>   `/api/mempool/replacements`, and mempool.space's
>   `/api/v1/tx/:txid/rbf` and `/api/v1/replacements`.
> - **The frontend:** the transaction page shows a version's status
>   (replaced, double-spent, outranked), what it replaced and what
>   replaced it, Core's label, and its group's other versions.
>
> CI passed on #96's head (`bc45fae`) and on main (`1141299`), including
> `--stable-compatible` against this directory's `.most`. CodeRabbit
> approved `bc45fae` after five passes (18 findings, each fixed with a
> test). main is #96 on #95, checked file by file (the spec a clean
> three-way merge).
>
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (no block fell in between). A first "after" run,
>   right after `icp deploy` returned, got 503s ("is stopped and
>   therefore does not have a CallContextManager") from replicas still
>   catching up; the run again a minute later was identical. Cycles:
>   216.4T (4.16T a day idle).
> - **The uploaders** on the DAppNode were left running: no method they
>   call changed. #95's mempool uploader build is not part of this
>   deploy. The mempool held 1,362 transactions before the upgrade and
>   2,013 again by 13:45:36, its oldest first seen 13:43:17.
> - **On mainnet, right after:** `/api/mempool/replacements` listed a
>   fee bump, `31b34408…5870` replacing `fcdf5d59…d24c` (282 sat at
>   2.00 sat/vB over 141 sat at 1.00), and `/api/v1/replacements` its
>   tree. The transaction page of `fcdf5d59…` at `bitcoin.ic0.info`
>   showed "unconfirmed, replaced" and "Replaced by 31b34408…f1085870,
>   which a miner takes in its place: outranked", its group's table with
>   `31b34408…` a pending fee bump; the console had no errors. The
>   Mempool page refilled, new rows trickling in.

> Before that, `a789620`'s stable layout **changed** from the previous deploy (`704ced1`, module
> hash `0xa4bb9d98…d11a`): one new stable value, `rawAhead` (the blocks
> stored ahead of the one being applied), which starts empty; no migration
> ran. `RawBlocks.State`'s stable type is unchanged: its per-block types
> moved to `RawProgress.mo`, which renames nothing in the signature. #76,
> storing apart from applying:
> - **`push_raw` only stores** (and checks), up to 2 blocks above the
>   newest applied one; past that, `expected_next` answers `#waiting
>   #applying`. A chunk is limited by `inspect`'s hashing alone.
> - **A chain of self-calls applies,** in steps of up to 1.8B: undo, then
>   pending frees, then the stored transactions, block after block. It is
>   started by `push_raw`, by a header push that sets the mark, by a timer
>   at every start, and by `resume()`; nothing restarts it otherwise.
> - **The Candid interface breaks in two places, both meant:**
>   `continue_raw` is gone, and `expected_next` may answer `#waiting
>   #applying`. `didc check` against the live interface failed on just
>   those, so the upgrade ran with `--yes`. Only the raw uploader and the
>   frontend call `expected_next`; `status` gains `stored` and
>   `set.applying` (`running_since`, `work_pending`, `steps`,
>   `last_step`, `last_error`, `last_failed_check`).
>
> CI passed on #76's head and on main (`a789620`), including
> `--stable-compatible` against this directory's previous `.most`
> (`704ced1`'s). `icp build`'s `.most` of `a789620` is this directory's.
> Before the upgrade, PocketIC replays of ten mainnet blocks (979,449 to
> 979,458) passed: plain, 25 of 25 checks (the set equal to the node's
> `dumptxoutset`), and with a reorg of 3 blocks, 38 of 38.
>
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same (no block fell in between). `status` was the same
>   but for the new fields. Cycles: 219.0T.
> - **The raw uploader** on the DAppNode was stopped at 09:16:53, while
>   `expected_next` waited for txids with nothing in progress, so the
>   chain started at a block boundary; the old build calls
>   `continue_raw` and can't read `#waiting #applying`. The new build
>   (`a789620`'s `dist/`: `raw-uploader.js`, `raw-upload.js`,
>   `btc-rpc.js`, `chunk-proof.js`, `sha256-midstate.js`, and the
>   bindings; `package-lock.json` unchanged, so no `npm ci`) started at
>   09:17:30. The old one is in `~/raw-uploader-backup-704ced1.tgz`. The
>   header relay, the chunk uploader and the mempool uploader were left
>   running: none calls a method that changed.
> - **The first block, 979,528** (3,801 transactions, 6,979 inputs,
>   12,051 outputs), came at 09:50: wtxids in one call, then stored in 2
>   `push_raw` calls (813 KB for 519M, then 749 KB for 484M: about 640
>   instructions a byte, 3.46 times `inspect`'s estimate of 150M and
>   140M), with the chain
>   applying from the first one on, in 8 steps of at most 1.816B (12.25B
>   in all). It was applied at 09:50:26.55, 0.1 s after the second store
>   came back; `set.applying` ended with `work_pending = false` and no
>   error. Applying cost about 1.8 times the PocketIC fit (314K an input,
>   305K an output, 133M a step), the set being 400 times larger.
> - **The frontend, checked in a browser after the sync:** home's strip
>   with four segments a block (txids, wtxids, raw, applied), the Canister
>   page's "Newest stored" and "Newest applied" (979,527 then) and "The
>   chain that applies: not running (nothing to apply)", and the Mempool
>   page, without errors.
> - **At 11:06 UTC the frontend moved to #93's heads,** and at 11:36 UTC
>   to `b203fc7`, whose `frontend/` `main` has since as `f689e16`. #93 is
>   frontend only: the Mempool page no longer rebuilds every part each
>   second. Its list keeps its rows by txid and updates them in place, and
>   on the first page, newest first, new transactions come in one at a
>   time at the top, spread over the poll's interval. They hold while the
>   list is paused or under the mouse, and with more than 25 waiting they
>   come in at once. The tiles, the sparkline and the histogram change
>   only what changed. Checked at `bitcoin.ic0.info` after each sync:
>   new rows trickled in one by one (27 in 10 s after the first), no row
>   on screen and neither chart was rebuilt, and the console had no
>   errors. The back-out is a sync of `a789620`'s `frontend/`.

> Before that, `704ced1`'s stable layout was **unchanged** from the previous deploy (`2384b57`, module
> hash `0x48316983…8fc8`): `block_explorer.most` is identical, and no
> migration ran. The mempool is `transient`, so the upgrade dropped it
> (about 550 transactions: block 979,527 had just taken most of it).
> Deployed is #86's head, not main: main also has #76 (`push_raw` only
> stores; a chain of self-calls applies), merged at 08:47 UTC, which
> changes the stable signature and drops `continue_raw`, still called by
> the raw uploader on the DAppNode. The user chose #86 alone; #76's
> deploy is its own. #86, the Mempool page:
> - **`get`:** a `mempool_summary` part (count, bytes, vsize, fees, the
>   oldest, the vsize and count per fee-rate band, what came in per
>   minute for 30 minutes) and a `mempool_page` part (the whole mempool,
>   sorted by first seen, fee rate or vsize, either way, by offset and
>   limit), both kept by the store as transactions enter and leave.
> - **The Candid interface only adds opt fields and new types:** `didc
>   check` of the new interface against the live one passed before the
>   upgrade.
> - **The frontend:** a Mempool page (`#mempool`, in the nav) with
>   tiles, a fee-rate histogram, a live paged list, a pause, and both
>   charts as tables; polled every second while it's shown. Home's card
>   links to it.
>
> CI passed on #86's head (`704ced1`), including `--stable-compatible`
> against this directory, and again on its merge with main. The `.most`
> of `mops build` of `704ced1` is identical to this directory's.
>
> - **Before and after the upgrade,** 150 of the 158 Esplora answers
>   were byte for byte the same. The other 8 are 404s for old
>   non-coinbase transactions, whose text names the undo window's first
>   block: 979,427 before, 979,428 after, as block 979,527 was applied in
>   between. `status` was identical but for that block (blocks applied
>   356 to 357, the floor 979,426 to 979,427) and the mempool's counts,
>   reset by the upgrade. Cycles: 219.1T.
> - **The mempool uploader** was left running (its build unchanged, from
>   `dad30f7`); no pass fell in the 6 s the canister was stopped. Its
>   first pass after the upgrade, at 09:00:04, sent the node's whole
>   mempool, 569 transactions, in 10 calls, none refused or rejected.
>   The block uploaders were left running.
> - **The frontend, checked in a browser after the sync:** the Mempool
>   page's tiles, its histogram of 23 bands and its list filled, with
>   the count growing as the uploader resent the mempool (817, then 857
>   eight seconds later), new rows sliding in at the top; sorted by fee
>   rate, the list began at 200, 30 and 27.37 sat/vB; both tables and
>   home's card showed.

> Before that, `2384b57`'s stable layout was **unchanged** from the previous deploy (`dad30f7`, module
> hash `0x5c09a59d…f1a2`): `block_explorer.most` is identical, and no
> migration ran. The mempool is `transient`, so the upgrade dropped it
> (2,552 transactions). Since `dad30f7`, main gained #82 (this
> directory) and #83, step 2c's mempool in the typed query and the
> frontend:
> - **`get`:** `txs` answers a mempool transaction no block whose txids
>   are complete holds (no block; `mempool`, its first-seen time and
>   vsize; its body, prevouts and fee). Each output has a `spender`
>   where the set has it unspent: the mempool transaction, its input,
>   and the block holding it once its txids are complete. A `mempool`
>   part gives the store's transaction count, and up to the last 10
>   admitted that no block whose txids are complete holds.
> - **The Candid interface only adds opt fields:** `didc check` of the
>   new interface against the live one passed before the upgrade.
> - **The frontend:** a transaction page shows a mempool transaction as
>   unconfirmed, an output names its spender in the mempool, home lists
>   the last 10 in the mempool, and the search finds a mempool txid.
>
> CI passed on #83's head (`fef7c48`), including `--stable-compatible`
> against this directory, and so did the 223 Motoko tests and the
> frontend tests run locally. `--stable-compatible` passed again on the
> `.most` of `mops build` of `2384b57`, which is identical, and on the
> one embedded in the installed Wasm, identical but for a trailing
> newline.
>
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same. `status` was identical but for the mempool's
>   counts, reset by the upgrade: the set's floor 979,421, a window of
>   100 blocks, no halt, nothing in progress, newest 979,521. Cycles:
>   219.8T.
> - **The mempool uploader** was stopped at 07:41:39, before the
>   upgrade, and started again at 07:45 UTC (its build unchanged, from
>   `dad30f7`). Its first pass sent 1,145 of the node's 2,878
>   transactions in 60 calls, and set aside 1,731 that block 979,522
>   held (its txids were in the canister, the node's mempool hadn't
>   dropped them yet); the next pass sent 322 in 13 calls, none refused
>   or rejected. The block uploaders were left running.
> - **The frontend, checked in a browser after the sync:** home's
>   "Recent in the mempool" showed 782 transactions and the last ten; a
>   mempool transaction showed as unconfirmed, first seen at 07:45:59,
>   with its prevouts and fee; its parent, also unconfirmed, named it as
>   its outputs' spender; the grandparent, in block 979,522, showed both
>   outputs "spent by 26f07810…:0/1 unconfirmed"; the search found the
>   mempool txid.

> Before that, `dad30f7`'s stable layout was **unchanged** from the previous deploy (`1a78190`, module
> hash `0x16574bb1…029f`): `block_explorer.most` is identical, and no
> migration ran. The mempool is `transient`, so the upgrade dropped it
> (1,914 transactions). Since `1a78190`, main gained #79 (the uploader),
> #80 (this directory) and #81:
> - **`inspect` without its 190M stop:** its filter runs to the IC's
>   200M instructions for `inspect`. Past them the message traps, a
>   refusal at no cost like a `false`, so the stop only took 10M from
>   it. A transaction too large for 200M still can't pass, even alone.
> - **The mempool uploader** (#79) counts that trap as a refusal: it
>   retries, halves, and sets a lone transaction aside.
>
> CI passed on #81's branch, including `--stable-compatible` against
> this directory, and so did the 29 mempool tests run locally.
> `--stable-compatible` passed again on the `.most` of `mops build` of
> `dad30f7`, which is identical, and on the one embedded in the
> installed Wasm, identical but for a trailing newline.
>
> - **Before and after the upgrade,** all 158 Esplora answers were byte
>   for byte the same. `status` was identical but for the mempool's
>   counts, reset by the upgrade: the set's floor 979,417, a window of
>   100 blocks, no halt, nothing in progress, newest 979,517. Cycles:
>   220.3T.
> - **The mempool uploader** was stopped at 06:32:05, before the
>   upgrade, and started again at 06:34 UTC with `main`'s build of
>   `dad30f7` (its change since `248affe` is a comment). Its first pass
>   sent the node's 2,195 transactions in 35 calls, the next ones 160 and
>   51; none was refused in `inspect` or rejected. The block uploaders
>   were left running.

> Before that, `1a78190`'s stable layout was **unchanged** from the previous deploy (`19897c0`, module
> hash `0x8c29489b…5952`): `block_explorer.most` is identical, and no
> migration ran. The mempool is `transient`, so the upgrade dropped it
> (it held 5 transactions, just after block 979,515). Since `19897c0`,
> main gained #77 (this directory) and #78:
> - **`inspect` without the sample of signatures:** its filter has all
>   of its 190M, where the sample's three Motoko checks left it about
>   25M. On mainnet that had held a batch to 2 to 4 transactions, and the
>   uploader to about one transaction a second.
> - **The mempool uploader** (`scripts/body-uploader`): batches of 100,
>   and a batch the update finds over its 1.8B goes in halves.
>
> CI passed on `1a78190` (main), including `--stable-compatible`
> against this directory, and so did the 222 Motoko tests run locally
> on #78's branch. `--stable-compatible` passed again on the `.most` of
> `mops build`, which is identical, and on the one embedded in the
> installed Wasm, identical but for a trailing newline.
>
> - **Before and after the upgrade,** 154 of the 158 Esplora answers
>   were byte for byte the same. The other 4 are `/tx/:txid` 404s for
>   transactions below the undo log's window: their text names the
>   window's first block, which moved from 979,415 to 979,416 because
>   block 979,515 was applied between the first snapshot and the
>   upgrade. Every status code and length is the same. `status` was
>   identical but for the mempool's counts, reset by the upgrade: the
>   set's floor 979,415, a window of 100 blocks, no halt, nothing in
>   progress, newest 979,515. Cycles: 220.6T.
> - **The mempool uploader** was stopped at 05:50:10, before the
>   upgrade. The block uploaders were left running.
> - **What fits `inspect` now, on mainnet** (one pushed batch each, of
>   the node's transactions without mempool parents): batches of 39 to
>   186 transactions with 72 to 421 inputs passed, and every
>   transaction was admitted (2 to 4 seconds a call); 132 with 576
>   inputs were refused. One transaction of 400 inputs passed alone.
>   One of 683 inputs took `inspect` past its 200M instructions, a
>   trap: a refusal at no cost, but one the uploader didn't recognize
>   (#79).
> - **The mempool uploader** started again at 06:19 UTC with `main`'s
>   build of `248affe` (#79: that trap is a refusal too) and
>   BATCH_SIZE 100. Its first pass sent 191 transactions in 3 calls,
>   and each pass after it 28 to 33 in one call, none refused.
>   `--compare` at 06:19:54: the node held 286, the canister 257, all
>   of them on both; the 29 only on the node had come since the last
>   pass and all pass the precheck.

> Before that, `19897c0`'s stable layout was **unchanged** from the previous deploy (`a6492b5`, module
> hash `0x426d0d0f…71e9`): `block_explorer.most` is identical, and no
> migration ran. The mempool is `transient`: the upgrade starts it empty,
> as the spec allows through step 2e. Since `a6492b5`, main gained #73,
> #74 and #75. For the canister:
> - **Step 2c, the mempool, first-seen** (#74): `push_mempool` (a batch
>   of raw transactions: `inspect`'s filter and sample, admission in the
>   verifier's callback), `mempool_precheck`, `mempool_txids`,
>   `mempool_entry`, `status`'s `mempool`; the sync with the raw upload;
>   the mempool's Esplora routes (`/tx/:txid` and its parts for mempool
>   transactions, `/mempool/txids`, `/mempool/recent`, outspends naming a
>   mempool spender).
> - **bitcoin-primitives at `b254c25`** (#73): a taproot input carries
>   the spent scripts' hashing in `script_checks`' instruction count
>   until it's done.
> - #75 changes only the uploaders.
>
> The 221 Motoko tests passed locally on `3a7829d` (#74's head), and CI
> on `main`. `--stable-compatible` against this directory passed on the
> `.most` of `mops build`, which is identical, and on the one embedded in
> the installed Wasm (`icp build` of `19897c0`), identical but for a
> trailing newline.
>
> - **Before and after the upgrade,** all 158 Esplora answers (the same
>   set as earlier deploys) were byte for byte the same. `status` was
>   identical but for the new `mempool` record (empty, a cap of 100 MB):
>   the set's floor 979,355, a window of 100 blocks, no halt, nothing in
>   progress, newest 979,455. Cycles: 225.5T; idle burn 4.16T a day.
> - **The mempool on mainnet:** `/mempool/txids` and `/mempool/recent`
>   answer `[]`, `mempool_txids` an empty page, and `mempool_precheck`
>   rejects a transaction of block 979,455 (`7d896efe…3d9d`) with
>   `txn-already-known: in a block`.
> - **The uploaders** were left running. Block 979,456, the first after
>   the upgrade, was applied by 18:41 UTC (13,881 outputs, 6,473
>   inputs), with nothing in progress and no halt; the window's floor
>   moved to 979,356.
> - **The mempool uploader** isn't started: it waits for the user's word.

> Before that, `a6492b5`'s stable layout was **unchanged** from the previous deploy (`e08a1dc`, module
> hash `0xa2a480b8…d258`): `block_explorer.most` is identical, and no
> migration ran. Since `e08a1dc`, main gained #61, #62, #65, #66, #67,
> #68 and #70, and #69 adds step 2b. For the canister:
> - **bitcoin-primitives at `74433de`** (#61): segwit addresses 3.0 to
>   3.9 times cheaper. #8's `7cecd27`, pinned now, is on that commit.
> - **`script_checks`** (#69, step 2b): a public query that runs a
>   transaction's scripts, one whose prevouts the explorer serves, and
>   answers its signature checks and instructions per input.
> - **`get`** (#70): `state_time`, the state's time, at the top of the
>   reply, and `txid_tip` in `ChainInfo`.
> - **moc 2.2.8** (#67), in place of 2.2.5.
>
> The 181 Motoko tests passed locally on `a6492b5` before the upgrade,
> and so did `--stable-compatible` against this directory, also on the
> `.most` embedded in the installed Wasm, and the verifier's Rust tests.
> The upgrade came from the rebase onto #70 before CI had run on it.
>
> - **Before and after the upgrade,** all 158 Esplora answers (the same
>   set as earlier deploys) were byte for byte the same. `status` was
>   identical: the set's floor 979,335, a window of 100 blocks, no halt,
>   nothing in progress, newest 979,435.
> - **The uploaders** were left running. Block 979,436, the first after
>   the upgrade, was applied.
> - **The verifier** answered a smoke call as expected: an ECDSA check
>   that passes and one that fails, a Schnorr check of 32 bytes that
>   passes and one of 17 bytes that fails.
> - **The mainnet check of step 2b** followed (14:02–14:06 UTC), with
>   both canisters, over blocks 979,336 to 979,435:
>   - 381,486 transactions and 696,935 inputs;
>   - all 728,906 checks pass, and no input fails under the mandatory
>     flags;
>   - one mined input is non-standard.
>
>   The full results are in `docs/utxo-set-spec.md` on #69 (step 2b's
>   "Done", and Appendix A, "Calibration, step 2b"), which brings them
>   to main.
> - **At 14:11 UTC the frontend moved to `7d0e026`** (main, the
>   frontend part of #68 and #70), with `icp sync frontend -e ic
>   --identity me` from the frontend's session, after the upgrade.
>   - **What it brings:**
>     - `@icp-sdk/core` 6.1.4 in place of `@dfinity/agent` 2.4.1;
>     - replies ordered by `get`'s `state_time`, and a reply from an
>       older state asked again;
>     - the txid tip read from the same reply;
>     - "updated" showing the state's time;
>     - confirmations counted from each view's own reply.
>   - **The sync:** 7 assets, asset state hash
>     `ee0f0d80767c8d15417f643ad7ca9efd10b7b2ed05a402c81f5012f39c46ff62`;
>     the module is unchanged.
>   - **The files:** its five files match `7d0e026`'s byte for byte, at
>     the canister's URL and at `bitcoin.ic0.info`.
>   - **Checked at `bitcoin.ic0.info`,** with no console errors:
>     - it loads `@icp-sdk/core` 6.1.4;
>     - the home page at the tip, 979,436, with its strip and Latest
>       blocks;
>     - "updated" stepping every two seconds, a second or two behind
>       the browser's clock;
>     - a transaction's confirmations (`0aefe070…`, 92);
>     - the Canister page, with its 5 forks.
>
>   The back-out is a sync of `e17a213`'s `frontend/`.

> Before that, `e08a1dc`'s stable layout was **unchanged** from the previous deploy (`ba3fa43`, module
> hash `0x95dd62a7…d449`): `block_explorer.most` is identical, and no
> migration ran. Since `ba3fa43`, two changes:
> - A page of `max` 0 is `#invalid` (`b9686ec`, #54's last commit). It
>   used to answer no transactions, with `next` at its own start.
> - The raw buffer's 404 texts (#57). They now say "the raw buffer keeps
>   the newest 512 MiB of blocks: about 280 at 1.9 MB a block, fewer
>   after a reorg", not "about the last 100 blocks".
>
> CI passed on `e08a1dc` (main), including `--stable-compatible` against
> this directory, and so did the 173 tests run locally before the
> upgrade.
>
> - **Esplora answers:** of the 158 (the same set as earlier deploys),
>   152 were byte for byte the same before and after the upgrade. The
>   other 6 are `/tx/:txid/hex` 404s for transactions whose bytes aren't
>   stored. Only their text changed, to the one above; every status code
>   is the same.
> - **`status().set`** was unchanged across the upgrade: floor 979,275,
>   a window of 35 blocks, no halt, nothing undoing, newest 979,310.
>   Memory: 162.5 GB.
> - **`get` on mainnet:**
>   - A page of `max` 0 answers `#invalid` ("max is 0: a page holds at
>     least one transaction").
>   - The blocks from the tip have the same fees as before the upgrade
>     (979,310: 896,850 sat).
> - **The uploaders** were left running. The raw uploader's calls were
>   refused (IC0508) only from 17:45:52 to 17:45:56. Both uploads are
>   caught up, waiting for block 979,311 to be mined.
> - **The frontend** (`1d3f706`) was checked at `bitcoin.ic0.info` after
>   the upgrade, with no console errors:
>   - the home page's recent blocks;
>   - the tip block and its page of transactions;
>   - the sync panel.
> - **At 17:58 UTC the frontend moved to `b231247`** (#55 with
>   CodeRabbit's ten further findings fixed, and the sync panel without
>   the snapshot's fields). Its four files match `b231247`'s byte for
>   byte, at the canister's URL and at `bitcoin.ic0.info`; the module is
>   unchanged. Checked at `bitcoin.ic0.info`, with no console errors:
>   - the home page at the tip, 979,312, with its fees and transactions;
>   - the sync panel: the set's provenance line and long scripts, and no
>     snapshot fields;
>   - the genesis address's first and second pages;
>   - the fork block at 962,722, whose txids list.
>
>   The back-out is a sync of `1d3f706`'s `frontend/`.
> - **At 19:18 UTC the frontend moved to `5fc5131`** (#55 with
>   CodeRabbit's findings on `b231247` fixed; only `app.js` changed).
>   Its four files match `5fc5131`'s byte for byte, at the canister's URL
>   and at `bitcoin.ic0.info`; the module is unchanged. Checked at
>   `bitcoin.ic0.info`, with no console errors:
>   - the home page at the tip, 979,319: paging its transactions stays
>     on Home;
>   - the fork block at 962,722: its txids list, its sibling hashes are
>     links, and Refresh asks for it by hash ("Up to date").
>
>   The back-out is a sync of `b231247`'s `frontend/`.
> - **At 20:00 UTC the frontend moved to `fbc9b85`** (#55 with
>   CodeRabbit's finding on `5fc5131` fixed, in `app.js` only: Home stays,
>   when its tip is paged, only while that block is still canonical).
>   Its four files match `fbc9b85`'s byte for byte, at the canister's URL
>   and at `bitcoin.ic0.info`; the module is unchanged. Checked at
>   `bitcoin.ic0.info`, with no console errors:
>   - the home page at the tip, 979,324: paging its transactions stays
>     on Home;
>   - the fork block at 962,722: its txids list, and its sibling hashes
>     are links.
>
>   The back-out is a sync of `5fc5131`'s `frontend/`.
> - **At 22:17 UTC the frontend moved to `434162b`** (#62: the six
>   newest blocks as upload bars in three thirds, txids, wtxids and raw
>   transactions, polled every 2 s; the canister's state on its own
>   page, `#status`; CodeRabbit's first findings fixed, its re-review
>   not yet in). Its five files, `stages.js` new, match `434162b`'s
>   byte for byte, at the canister's URL and at `bitcoin.ic0.info`; the
>   module is unchanged. Checked at `bitcoin.ic0.info`, with no console
>   errors:
>   - the strip at the tip, 979,343, with its raw upload under way
>     ("raw transactions 306 of 342"), then complete;
>   - the Canister page: the UTXO set at 979,343, five forks, the
>     leaderboard.
>
>   The back-out is a sync of `2bda36d`'s `frontend/` (main, the same
>   files as `fbc9b85`).
> - **At 22:28 UTC the frontend moved to `4cf9be6`** (#62 with
>   CodeRabbit's re-review finding fixed, in `app.js` only: Latest blocks
>   takes no reply older than the one it shows, so a Refresh answered
>   after a later poll doesn't put an older list back). Its five files
>   match `4cf9be6`'s byte for byte, at the canister's URL and at
>   `bitcoin.ic0.info`; the module is unchanged. Checked at
>   `bitcoin.ic0.info`, with no console errors: the home page at the
>   tip, 979,345, its strip and Latest blocks, and Refresh ("Up to
>   date.", the list unchanged).
>
>   The back-out is a sync of `434162b`'s `frontend/`.
> - **At 22:36 UTC the frontend moved to `f84eaa5`** (#62 with two more
>   commits: the poll every second while a block near the tip uploads,
>   every 2 s between blocks as before (`0fb6c83`); a Stripped column in
>   Latest blocks, the size without witnesses, (weight − size) / 3
>   (`f84eaa5`)). Its five files match `f84eaa5`'s byte for byte, at the
>   canister's URL and at `bitcoin.ic0.info`; the module is unchanged.
>   Checked at `bitcoin.ic0.info`: Latest blocks with its Stripped
>   column, and block 979,345 (3.90 MB, 32.6 kB stripped) with its 129
>   transactions, paged.
>
>   The back-out is a sync of `4cf9be6`'s `frontend/`.
> - **On 2026-12-09 at 09:04 UTC the frontend moved to `e17a213`**
>   (`main`, #62 squashed after CodeRabbit approved `b0fe680`; since
>   `f84eaa5` only the strip's undo note changed: "reorg: the UTXO set is
>   undoing block …", without saying where the block is, as the mark
>   stays also if its branch wins back). Its five files match
>   `e17a213`'s byte for byte, at the canister's URL and at
>   `bitcoin.ic0.info`; the module is unchanged. Checked at
>   `bitcoin.ic0.info`, with no console errors: the home page at the tip,
>   979,403, its strip and Latest blocks with the Stripped column.
>   Measured on `f84eaa5` the evening before: the poll every 1.1–1.3 s
>   while 979,346 uploaded, every 2.2 s once it was done.
>
>   The back-out is a sync of `f84eaa5`'s `frontend/`.
>
> Before that, `ba3fa43` (15:55 UTC, module `0x95dd62a7…d449`, no
> snapshot) left the stable layout **unchanged** from `e66dd27` (module
> hash `0x253ade24…3e42`): `block_explorer.most` was identical, and no
> migration ran. #54 adds the typed query `get` (`Query.mo`; the Candid
> interface gains it, nothing else changes) and fixes `Headers.lookup`,
> which trapped on a 32-byte hash whose bytes 28 to 31 (internal order)
> aren't zero, such as a txid: `/api/block/<txid>`, `get_by_hash`, and a
> pushed header with such a parent now answer "not found". The code
> deployed is `ba3fa43`, #54's head at the deploy (one commit before its
> squash-merge); CI
> passed on it, including `--stable-compatible` against this directory.
>
> - **Before and after the upgrade,** all 158 Esplora answers (the same
>   set as earlier deploys) were byte for byte the same. `status().set`
>   was unchanged across it: floor 979,275, a window of 22 blocks, no
>   halt, nothing in progress, newest 979,297. Cycles: 233.9T; memory
>   162.5 GB (with the `e66dd27` snapshot).
> - **`get` on mainnet:**
>   - For block 979,297, the fees (3,035,503 sat), reward and median
>     fee rate match mempool.space's. The fee range follows Core's
>     `getblockstats` (0 to 481 sat/vB), not mempool.space's
>     CPFP-adjusted rates.
>   - For a transaction of that block, the fee, vsize, prevout and
>     addresses match Blockstream's. Its outputs are unspent in the set,
>     and the one Blockstream calls spent is spent only in its mempool.
>   - For `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`, the set gives 83,754
>     UTXOs and 57.77256861 BTC: Blockstream's confirmed numbers at the
>     same tip.
>   - Pages through its UTXOs follow the cursor.
>   - Searching a txid as a block hash answers "not found".
> - **The uploaders** were left running. The raw uploader's calls were
>   refused (IC0508) only while the canister was stopped. Block 979,298,
>   the first after the upgrade, was applied with its fees.
> - **The frontend** (#55) then went live: it reads each view with one
>   `get` call instead of the JSON routes. Its files on the canister
>   matched `cf7b2fa`'s byte for byte (`app.js`, `bitcoin.js`,
>   `index.html`, `style.css`). It was checked at the canister's URL and
>   at `bitcoin.ic0.info`, with no console errors:
>   - recent blocks with fees;
>   - a transaction's fee, sizes and addresses;
>   - the genesis address's UTXOs.
>
>   The back-out was a sync of main's `frontend/` (`fa4e2b9`), the files
>   that were live before.
> - **At 17:40 UTC the frontend moved to `1d3f706`** (#55 rebased onto
>   main, with CodeRabbit's fourteen findings fixed): the upload wait
>   lines with their heights, links as anchors, the leaderboard on every
>   view, a fork block's txids from `block_txids`, pages by hash with
>   Previous to the start shown before, address cursors kept only for
>   pages shown, Jump to tip asking for the tip. Its four files match
>   `1d3f706`'s byte for byte, at the canister's URL and at
>   `bitcoin.ic0.info`. Checked at `bitcoin.ic0.info`, with no console
>   errors:
>   - `#h=0` in a fresh tab, with the top 6 uploaders;
>   - a txid link to its transaction;
>   - Jump to tip to 979,310 (its fees, Next and Previous);
>   - both uploads "caught up: waiting for block 979,311 to be mined";
>   - the genesis address, where a double Older shows outputs 26–50;
>   - the fork block at 962,722, whose 4,137 txids page;
>   - Refresh at a height above the tip says "Not updated".
>
>   The back-out is a sync of `cf7b2fa`'s `frontend/`.
>
> Before that, `e66dd27`'s stable layout was **extended** from the deploy
> before it (`c3a9230`, module
> hash `0x6adb8148…0aab`): three new fields, each created on the first
> start that has an engine, so no migration ran. On 2026-12-08 the 1d
> snapshot (`…0030…0101`, 65.5 GiB) was deleted at 12:51:40, the canister
> stopped at 12:51:44, `00000000000000040000000000c0c6a50101` (75.6 GiB)
> taken at 12:51:50 as the back-out point, the module upgraded at
> 12:51:59–12:52:02, and the canister started at 12:52:10.
>
> - `undoLog : ?UndoLog.State` (step 1e): the undo log, opened at the
>   newest applied block, 979,275 (its floor). A reorg can undo blocks
>   above it; the window fills as blocks are applied. The upgrade traps
>   if a block is applied in part, so the raw uploader was stopped at a
>   block boundary first (12:50:40 UTC, newest 979,275, nothing in
>   progress).
> - `spentIndex : ?DeletionIndex.State` (step 1g): the deletion index,
>   which indexes the blocks whose logs open after it, so `/tx/:txid` and
>   `/block/:hash/txs` answer for 979,276 and up, and cover the whole
>   window about 100 blocks later.
> - `ratesFrom : ?Nat` (Stage 1's leftovers, #51): 979,276, the first
>   block whose record's fee rates follow Core's rule, so the first whose
>   `extras` are served.
>
> `--stable-compatible` passes, and `block_explorer.most` is this build's.
> The engine's lag is 0 (`RAW_LAG`): the raw upload no longer waits for 6
> headers above a block.
>
> - **Before the upgrade**, the comparison of the spec ("The comparison")
>   passed: at 979,264 the set's invariants held, and its 161,516,932
>   coins were the node's (`dumptxoutset`), bucket for bucket (12:28 UTC).
>   The snapshot load had ended at 09:41 UTC (5,687 chunks, about 128T
>   cycles), and the catch-up to the tip at 10:21 UTC.
> - **Right after the upgrade,** `status().set` showed the log's floor at
>   979,275, an empty window, no halt and nothing loading, and
>   `expected_next` named block 979,276 at position 0. Of 158 Esplora
>   answers fetched before and after the upgrade, only the 8 non-coinbase
>   `/tx/:txid` answers changed: still 404, now saying that the block is
>   older than the undo log's window. For block 979,276, `/tx/:txid` of
>   transactions 1, 2, 50 and 400 and `/block/:hash/txs` are byte for
>   byte Blockstream's JSON; `/tx/:txid` of transaction 1 (4 inputs) took
>   7.85M instructions (`x-instructions`). Memory went from 151.5 GB (with
>   the previous snapshot) to 81.2 GB after deleting it, and to 162.4 GB
>   with the new snapshot (81.2 GB of it). Cycles: 235.0T.
> - **The raw uploader** runs `e66dd27`'s `dist/` (PR #52: it keeps the
>   position its last accepted call answered, so a lagging replica no
>   longer causes refusals) since 12:53 UTC; the previous `dist/` and
>   Candid files are in `~/raw-uploader-pre-e66dd27-backup.tgz` on the
>   DAppNode. Its first 38 chunks (blocks 979,276 to 979,278 and part
>   of 979,279) had no refusal and no error, at about 25 s a block.
>
> Before that, `c3a9230`'s stable layout was **extended** from the deploy
> before it (`a694e1f`, module hash `0x35a4d2ce…3a38`): one new field, `stable var engine :
> ?BlockEngine.State`, the UTXO set's block engine. No migration ran: the
> field starts as `null`, and on start `main.mo` creates the engine
> because `SnapshotPin.PIN` is set and the header chain is past the pin.
> `raw.restartAt` checked that the canonical block at 979,170 is the
> pinned hash and moved the raw upload's newest record back to it (it
> had been at 979,195; the raw uploader re-sends the blocks above). The
> other fields are unchanged; `--stable-compatible` passes, and
> `block_explorer.most` is this build's.
>
> - **Right after the upgrade,** `status().set` showed the pin (height
>   979,170, root `24c0de82…2656`, 5,687 chunks), `loading` chunk 0 of
>   5,687, no halt, and `newest` 979,170. Of 158 Esplora answers fetched
>   before and after the upgrade, none changed. Memory went from 70.3 GB
>   to 143.1 GB, about 70 GB of it the snapshot (65.5 GiB), so the idle
>   burn about doubles until the snapshot is deleted.
> - **The raw uploader** was stopped at 20:49:29 UTC (newest block
>   979,195) and runs PR #43's `dist/` since 20:51 UTC; it waits on
>   `#loading`. The previous `dist/` and Candid files are in
>   `~/raw-uploader-pre1d-backup.tgz` on the DAppNode.
> - **The load** started at 20:52 UTC: `snapshot-loader` from
>   `~/raw-uploader` on `~/utxo-1d/work` (`--check` passed: root over
>   5,687 chunks, and `index.json` is the canister's pin), under nohup,
>   log `~/utxo-1d/loader.log`, pid in `~/utxo-1d/loader.pid`.
>   - **Re-sends:** after a chunk, a lagging replica's `expected_next`
>     could still name it, and the re-send was refused ("expects chunk
>     n+1"), after about 0.6 of the chunks. With the default 30 s wait
>     after an error that halved the rate, so the loader was restarted
>     at 20:55 UTC with `POLL_INTERVAL=1`: about 435 chunks an hour.
>   - **Since 21:04 UTC** the loader runs PR #46's `dist/snapshot-loader.js`
>     (with `POLL_INTERVAL=5`): it sends the chunk the last update named
>     and asks the query only at the start and after errors. No re-sends
>     in its first 5 minutes, and 48 chunks in them (about 575 an hour);
>     the average to 23:19 UTC (chunk 1,141) was about 470 an hour, so the
>     load ends about 09:00 UTC on 2026-12-08. The previous copy is
>     `~/raw-uploader/snapshot-loader.js.bak-query`.
>   - **Measured over the first 45 chunks** (to 21:00 UTC): 6.9B
>     instructions and 29.5K coins a chunk on average (0.24M a coin; 7.4B
>     at most), and about 22B cycles a chunk with the upload, the re-sends
>     and the idle burn: about 120T cycles for the load.
>
> Before that, `a694e1f`'s stable layout was **unchanged** from the previous deploy (`37467ac`, module
> hash `0xe47f1d5d…a447`); no migration ran. #38 (step 1c) adds the UTXO
> set's code, but `main.mo` gives RawBlocks no engine, so the canister
> behaves as in 1b and holds no set state. #41 (esplora pinned to
> `main@a62c7eb`) built the same wasm as the previous deploy.
>
> #38 moved stable-trie from 0.2.0 to `claude/map-leaf-index-572505@f1ddcb0` (0.2.1:
> leaf-index access to Map, the free-leaf links of a Map in the key bytes,
> and the zeroing of bytes freed by a pointer-size shrink). The live state
> holds only Enumerations of it (`headerTrie`, `txTrie`). Enumeration
> never frees a leaf, so its free-leaf list stays empty, and the canister
> never resizes a trie, so the shrink code never runs. The records'
> fields are unchanged: `block_explorer.most`, this build's, differs only
> in the hashed suffixes of stable-trie's type names (and one alias less
> in a chain); `--stable-compatible` passes. Only UtxoSet uses
> stable-trie's Map and buddy-alloc, and the live canister creates
> neither. The Candid interface adds `loading` and `continue` to the
> expected-next variants; the canister answers them only once an engine
> is wired in (1d). Of 158 Esplora answers fetched before and after the
> upgrade, none changed.
>
> Before that, `37467ac`'s stable layout was **unchanged** from the deploy
> before it (`44ead7b`, module hash `0xa9ec463a…ab4c`); no migration ran. #37 moved to moc 2.2.5 and
> core 2.7.2. `block_explorer.most` is this build's: it differs from the
> previous one only in the hashed suffixes of core's type names (`Map`,
> `List`, `Nat`, `Region`, the trie's `Node`); with them stripped, the two
> list the same lines. moc's `--stable-compatible` check passes. Of 158 Esplora
> answers fetched before and after the upgrade, none changed.
>
> Before that, `44ead7b`'s stable layout was **unchanged** from the deploy
> before it (`779ae02`, module hash `0xfbe613f8…9ceb`):
> `block_explorer.most` is identical, and no migration ran. #34 moved
> `packages/esplora` to research-ag/esplora, and the tip's `/block/:hash/status` now has `"next_best":null`, as
> Blockstream's does. #35 adds `GET /api/tx/:txid` for coinbases (the
> writer is esplora's `Json.tx`, research-ag/esplora#2, pinned by branch
> commit); other transactions answer 404. Of 158 Esplora answers fetched
> before and after the upgrade (the 140 of earlier deploys plus 18
> `/tx/:txid`), only the 18 changed: the 10 coinbases from 404 to 200, each
> byte for byte Blockstream's JSON (heights 0 to 979,141), and the 8 other
> transactions' 404 now says why. The raw upload was stalled at 979,163
> across the upgrade: its first chunk (estimated at 190M) was rejected with
> IC0522 from 13:33:37, before the stop, until the raw uploader was
> restarted at 13:48 with chunks bounded at 150M (#39). The block's record
> then completed at once.
>
> Before that, `779ae02`'s stable layout was **unchanged** from the deploy
> before it (`b98d175`, module hash `0xdaaaf4c5…50c2`): `block_explorer.most`
> is identical, and no migration ran. #27 moved `packages/btc` to research-ag/bitcoin-primitives
> (pinned at `main@1586993`), which adds two of Bitcoin Core's header rules
> for new headers: the version floors of BIP34, BIP66 and BIP65 and the
> rejection of a negative compact target. #32 changed only comments. Of 140
> Esplora answers fetched before and after the upgrade, none changed.
> header_fetcher was not upgraded: it still runs its 2026-10-19 build
> (moc 2.0.0, module hash `0x1f41b50f…f652`). Since then its source changed
> only in an import path (#27: `mo:btc/Header` → `mo:bitcoin-primitives/Header`;
> it uses only `hexToBlob`). main builds it with moc 2.2.4, so main's wasm
> differs from the deployed one.
>
> Before that, `b98d175`'s stable layout was **unchanged** from the deploy
> before it (`382495f`, module
> hash `0x89e5f944…faef`). No migration ran; `block_explorer.most` differs
> only in no longer listing that deploy's migration input
> (`in var cyclesPerCall : Nat`). #29 closed step 1b's reserved-value gap:
> `RESERVED_SCANNED_TO` went from 979,126 to H₀ = 979,139 (the node scan
> of 979,127 to 979,139 found 13 zero values), and `RESERVED_SCANNED_HASH`
> to block 979,139. Of 140 Esplora answers fetched before and after, only
> the gap coinbases' `/hex` (979,130 and 979,139) changed, from 404 to 200;
> `/hex` and `/raw` of 979,127, 979,130 and 979,139 match the node's bytes.
>
> Before that, `382495f`'s stable layout **changed** from the deploy before
> it (`eaffb5a`, module
> hash `0x9a15e0a1…0b7c`): the stable `cyclesPerCall` was dropped, with
> `import_next` (#25: block_explorer makes no outgoing calls). A one-off
> migration (`Migration.mo`, removed since) consumed it; it was still the
> default 10,000,000,000. `block_explorer.most` is this build's and lists
> the migration input (`in var cyclesPerCall : Nat`); the build without the
> migration is stable-compatible with it. Nothing else in the stable layout
> changed. #24 (packages/esplora) left every Esplora answer the same: 140
> answers fetched before and after the upgrade matched byte for byte. #25
> added `BlockInfo.witness` (W and the witness reserved value, from the raw
> records, from 979,140 on).
>
> Before that, `eaffb5a`'s stable layout **changed** from the deploy before
> it (`e1f9ed4`, module hash
> `0x01065c80…2f78`): step 1b of `docs/utxo-set-spec.md` adds
> `stable raw : RawBlocks.State`, the state of the wtxid and raw uploads
> (the raw buffer, the per-block records, the block in progress). Its
> initializer ran at this upgrade and pinned the start height
> H₀ = max(481,824, bodies height − 1) = **979,139**. No migration ran; the
> previous deploy's migration input (`in chain : OldState`) is no longer
> listed, since `Migration.mo` was removed.
>
> After the upgrade the raw uploader (`~/raw-uploader/raw-uploader.sh` on
> the DAppNode) was started; block 979,140 was the first uploaded.
> Committed coinbases from 979,127 to 979,139 answered 404 until the
> reserved-value scan was extended to H₀ (`Coinbases.RESERVED_SCANNED_TO`,
> step 1b's gap rule; closed by `b98d175`).
>
> Before that, `e1f9ed4`'s stable layout **changed** from the deploy before
> it (`81e630b`, module hash `0x94af1ad5…1811`). A migration ran
> (`Migration.mo`, removed since):
> merkle (mmr's `initial-package`, `74fe77f`) and sha2 0.4.0 replaced
> `chain.chunkTree : Peaks.Peaks` with `chain.chunkVerifier :
> Chunks.Verifier` (one verifier, created `#idle`, reset per upload) and
> dropped the verifier from `BodyChunks`. The hashers of the tree went from
> sha2 0.3's `[var Nat16]` (16 words) to sha2 0.4's `[var Nat32]` (8 words).
> The old verifiers were dropped. The migration refuses to run during a
> chunked upload; `txid_tip` offset was 0 at the upgrade, so it ran.
> Its `block_explorer.most` listed the migration input (`in chain : OldState`).
>
> Before that, `81e630b`'s stable layout was **unchanged** from the deploy
> before it (`c69e7e0`,
> 2026-11-23, module hash `0xd6b7695e…4126`). sha2 0.3.4 only speeds up the
> compressor's Ch and Maj; the `Hasher` is still `[var Nat16]`. No migration
> ran, and `block_explorer.most` differs only in the hashed suffixes of the
> `Hasher` and `State` type alias names; both are still `[var Nat16]`.
>
> Before that, `c69e7e0`'s stable layout was **unchanged** from the deploy
> before it (`32827e4`, module hash `0x805832a1…03a9`). No migration ran, and
> its `block_explorer.most` differed only in no longer listing that deploy's
> migration input (`in chain : OldState`). That deploy ran a one-off
> migration (`Migration.mo`, removed since): enumeration 0.3 changed its
> tree's node layout, so the tree of `chain.uploaders.enum` was converted
> from `?({#R; #B}, Tree, Nat, Tree)` to `?(Tree, Nat32, Tree)`. The key
> array passed through, so every uploader kept its id.
>
> Earlier the same day, `7e21ac0` ran the mmr migration: `chunkHashers`
> became `chunkTree : Peaks.Peaks`.

## Dependency versions baked into the stable layout

- `stable-trie` (GitHub `research-ag/stable-trie`, branch `claude/map-leaf-index-572505`,
  pinned commit `f1ddcb0`, 0.2.1; 0.2.0 until the `a694e1f` deploy): the two
  tries (`headerTrie`, `txTrie`) persist *as* this package's stable type,
  and since the `c3a9230` deploy so do the set's Maps (`engine.set`:
  `utxos`, `utxosHigh`, `large`, `addr20`, `addrOther`). An earlier bump of it changed the trie's
  on-disk layout and caused a `Memory-incompatible program upgrade` trap.
  Bump it only with a migration plan.
- `merkle` (GitHub `research-ag/mmr`, pinned commit): `chunkVerifier`, and
  since the 1b deploy `raw.verifier` (the wtxid upload's), is a
  `Chunks.Verifier` (its `tree` a `Peaks.Tree`, its `state` carrying a
  `Reject`). merkle declares these shapes part of its interface and lists a
  change to one as "Breaking (stored state)" in its CHANGELOG: check that
  before bumping it.
- `enumeration` 0.3.1: `uploaders.enum` persists as its `BlobEnumeration`.
  0.3.0 changed the tree's node layout (listed as "Breaking (stable type)"
  in its CHANGELOG) and needed a migration: check that before bumping it.
- `sha2` 0.4.0: its `Hasher` (`[var Nat32]` of length 8) sits inside
  `Peaks.Tree`, so its representation is part of the stable layout too.
- `heaviest-chain` (`./packages/heaviest-chain`): `forks` persists as its
  `ForkStore`.
- `buddy-alloc` (GitHub `research-ag/buddy-alloc`, branch
  `initial-package-16`, pinned commit `980917e`): since the `c3a9230`
  deploy, `engine.set.alloc` persists as its `State` (the long scripts'
  allocator). Bump it only with a migration plan.
- `core` 2.7.2: since the `e66dd27` deploy, the undo log persists core's
  `List` (a block log's `frees`) and a `Region` (the ring), and the
  deletion index core's `Map` (`pending`).

## Files

- `block_explorer.most` — stable signature of the deployed block_explorer build.
- `header_fetcher.most` — stable signature of the deployed header_fetcher build.

## Using these on a future upgrade trap

Build the new candidate's `.most` and diff it against the deployed one — moc
names the exact incompatible field/type:

```sh
export PATH="$(dirname "$(mops toolchain bin moc)"):$PATH"   # ensure node v22 for mops
MOC=$(mops toolchain bin moc); SRC=$(mops sources)
$MOC ${SRC} --stable-types -o /tmp/new.wasm src/block_explorer/main.mo   # -> /tmp/new.most
$MOC --stable-compatible deployed/block_explorer.most /tmp/new.most       # exit 0 = upgrade is safe
```

If incompatible: either make the new code compatible (e.g. re-pin stable-trie
to the deployed commit), write a migration, or reinstall + re-sync (the
explorer's state is fully derivable from Bitcoin — headers via push-headers.py,
bodies via the body-uploader after resetting its local state file).
