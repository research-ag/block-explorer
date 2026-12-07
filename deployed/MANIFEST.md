# Deployed snapshot (IC mainnet)

Record of what is **currently live**, so a future `Memory-incompatible program
upgrade` trap can be diagnosed by diffing the stable signature. Update this on
every deploy (the git history of this directory is the deploy log).

| field | value |
|---|---|
| commit | `382495f4f3f985e3ccdadc3b04f21d0af36a432d` (`382495f`, `main`, squash of PR #24, on top of #25 and #26) |
| date | 2026-12-07, 09:58 UTC |
| canister upgraded | block_explorer (stopped 09:58:20, started 09:58:26); frontend assets synced (state hash `b8844548…7f11`); header_fetcher unchanged |
| module hash | `0x89e5f9446244a228115abb8fa4be5fa916cd66cb8f2141a7ca25b75bf6b6faef` |
| moc | 2.2.4 (core 2.7.0, sha2 0.4.0, merkle `74fe77f`) |
| moc flags | `--max-stable-pages 2097152` (128 GiB) — block_explorer only |
| block_explorer | `5alk6-kyaaa-aaaag-ay2sq-cai` |
| header_fetcher | `5hkmk-haaaa-aaaag-ay2sa-cai` |
| frontend (assets) | `5jibc-4qaaa-aaaag-ay2ta-cai` |
| snapshot before the upgrade | none taken; the newest is still `00000000000000020000000000c0c6a50101` (65.4 GiB, 09:10:10 UTC, before the step 1b deploy `eaffb5a`) |

> Stable layout **changed** from the previous deploy (`eaffb5a`, module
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
> Committed coinbases from 979,127 to 979,139 answer 404 until the
> reserved-value scan is extended to H₀ (`Coinbases.RESERVED_SCANNED_TO`,
> step 1b's gap rule).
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

- `stable-trie` 0.2.0: the two tries (`headerTrie`, `txTrie`) persist *as*
  this package's stable type. An earlier bump of it changed the trie's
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
