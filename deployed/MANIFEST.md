# Deployed snapshot (IC mainnet)

Record of what is **currently live**, so a future `Memory-incompatible program
upgrade` trap can be diagnosed by diffing the stable signature. Update this on
every deploy (the git history of this directory is the deploy log).

| field | value |
|---|---|
| commit | `a694e1f34bb080dd6c663c831bf6d6a9c7005c26` (`a694e1f`, `main`, squash of PR #38) |
| date | 2026-12-07, 18:55 UTC |
| canister upgraded | block_explorer only (stopped 18:55:24, started 18:55:32); header_fetcher and frontend unchanged |
| module hash | `0x35a4d2ce7893efe5f76e62e91b94f0d11fcd663d6ce787fe499e87bad7fa3a38` |
| moc | 2.2.5 (core 2.7.2, sha2 0.4.0, merkle `74fe77f`, bitcoin-primitives `1586993`, esplora `main@a62c7eb`, stable-trie `claude/map-leaf-index-572505@f1ddcb0`, buddy-alloc `initial-package-16@980917e`) |
| moc flags | `--max-stable-pages 2097152` (128 GiB) — block_explorer only |
| block_explorer | `5alk6-kyaaa-aaaag-ay2sq-cai` |
| header_fetcher | `5hkmk-haaaa-aaaag-ay2sa-cai` |
| frontend (assets) | `5jibc-4qaaa-aaaag-ay2ta-cai` |
| snapshot before the upgrade | none taken, and none exists: the earlier ones (the newest `00000000000000020000000000c0c6a50101`, 65.4 GiB, 09:10:10 UTC, before the step 1b deploy `eaffb5a`) were deleted on 2026-12-07 |

> Stable layout **unchanged** from the previous deploy (`37467ac`, module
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
  tries (`headerTrie`, `txTrie`) persist *as* this package's stable type. An earlier bump of it changed the trie's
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
