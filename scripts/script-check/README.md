# script-check

Step 2b's check ([docs/utxo-set-spec.md](../../docs/utxo-set-spec.md),
"2b. Script checks, stateless"): every transaction of the explorer's
window goes through both queries, the explorer's `script_checks` for its
signature checks, then the verifier's `verify` with them. Every check
must pass. Both are queries: the run is free.

```bash
npm ci
node check.mjs --verifier <verifier id>                # the 100 newest applied blocks
node check.mjs --verifier <id> --from 979400 --to 979410 --out results-a
```

For each block, oldest first (the window moves as blocks are applied):

1. its transactions' checks under Core's standard flags, page by page
   (`next`);
2. the same under the mandatory (consensus) flags. An input that fails
   under the standard flags but not under the mandatory ones is valid and
   non-standard: each standard flag is then added alone to the mandatory
   ones, and the flags that fail it are what changes it;
3. the checks, to the verifier, in calls of at most 2,500 verifications.

A transaction fails if an input fails under the mandatory flags or one of
its checks fails: a bug, or a transaction valid only because a non-empty
signature fails (NULLFAIL), which consensus allows outside tapscript. Each
is listed in `failures.json` with its inputs, for a closer look.

A block is asked for by height once, then by the hash of that answer: its
pages, its mandatory run and its non-standard inputs' runs are all of one
block. One that an answer shows has left the best chain or the window is
skipped whole (`skipped` in `summary.json`, with `complete` false). One
that leaves after its last query goes unnoticed, and its results stand
as those of the block it was when checked (`blocks.json` has its hash).

The range: its start (`--from`, or what `--blocks` gives) is raised to
the lowest height whose prevouts the explorer serves, and `--to` must
not be above the newest applied block. The run prints that range, and
`summary.json` records its bounds (`from` and `to`); a block of it that
was skipped stays within them and is listed in `skipped`. For example,
`--from 100 --to 200` with prevouts from 150 checks 150 to 200.

Exit code: 0, every block of that range checked and every transaction
passes; 1, a transaction fails; 3, none fails but blocks were skipped
(rerun them); 2, an error, such as a bad option or an empty range.

Results in `--out` (default `results/`): `summary.json` (counts, what
each standard flag changed, the instructions per input by kind and per
transaction to read it and compute its shared signature-hash data),
`failures.json`, `nonstandard.json`, `blocks.json`.

Options: `--host` (https://icp0.io), `--explorer`
(5alk6-kyaaa-aaaag-ay2sq-cai), `--verifier` (required), `--blocks N`,
`--from H --to H`, `--concurrency N` (6 blocks at a time),
`--no-mandatory`, `--local` (fetches a local replica's root key).
