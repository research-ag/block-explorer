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
is listed in `failures.json` with its inputs, for a closer look. The exit
code is 1 if any transaction fails.

Results in `--out` (default `results/`): `summary.json` (counts, what
each standard flag changed, the instructions per input by kind and per
transaction to read it and compute its shared signature-hash data),
`failures.json`, `nonstandard.json`, `blocks.json`.

Options: `--host` (https://icp0.io), `--explorer`
(5alk6-kyaaa-aaaag-ay2sq-cai), `--verifier` (required), `--blocks N`,
`--from H --to H`, `--concurrency N` (6 blocks at a time),
`--no-mandatory`, `--local` (fetches a local replica's root key).
