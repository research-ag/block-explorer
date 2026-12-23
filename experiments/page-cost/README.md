# Page cost: wasm32 against wasm64

These benches back step 1 of `docs/mempool-canister-plan.md`. They run on
Linux PocketIC; a Mac PocketIC undercounts the page charges.

## Hand-written canisters

- **`gen.py`** writes `page32.wat` and `page64.wat`. The two are identical
  apart from the address type (`i32` against `i64`).
- **Each update method** touches n distinct 64 KiB pages and replies with
  the instructions it used (`ic0.performance_counter`). The methods:
  `heap_read`, `heap_write`, `heap_read_fresh`, `stable_read`,
  `stable_write`, `stable_read_fresh` and `loop`.
- **The queries** do the same as `q_*`. `setup` grows the memories.
- **Argument and reply:** a Candid `nat32` n in, a Candid `nat64` out.

```bash
python3 gen.py
wat2wasm page32.wat -o page32.wasm
wat2wasm --enable-memory64 page64.wat -o page64.wasm
python3 run.py http://127.0.0.1:18080   # a PocketIC server; writes results-pocketic.json
```

- **What `run.py` does:** each wasm gets a fresh instance. Every update
  runs at n ∈ {0, 1, 10, 100, 1000}, 5 calls each, and every query 3
  times.
- **What it records:** instructions from the reply, and cycles from the
  canister's balance before and after.
- **`pic.py`** is a small stdlib-only PocketIC client and Candid codec.
- **The results** in `results-pocketic.json` came from PocketIC server
  16.1.0 in Docker on Linux.

## Motoko benches

- **`motoko/RegionBench.mo`:** Region loads and stores at random pages, and
  runs within one page.
- **`motoko/HashBench.mo`:** SHA-256d (the `sha2` package) and an inline
  SipHash-1-3 over a 36 B outpoint.

Build each benchmark twice, then shrink each wasm with `wasm-opt`. Below,
`$PKGS` stands for the `--package` flags that `mops sources` prints.

wasm32 with legacy persistence:

```bash
moc-1.16.2 $PKGS --legacy-persistence --incremental-gc -c RegionBench.mo -o rb32.wasm
```

wasm64 with EOP:

```bash
moc-2.2.8 $PKGS -c RegionBench.mo -o rb64.wasm
```

Shrink each wasm:

```bash
wasm-opt -O3 --enable-memory64 --enable-bulk-memory --enable-multivalue --enable-mutable-globals --enable-sign-ext --enable-nontrapping-float-to-int rb32.wasm -o rb32.opt.wasm
```

Then run each runner on the two optimized wasm files:

```bash
python3 run_region.py http://127.0.0.1:18080 rb32.opt.wasm rb64.opt.wasm
```

```bash
python3 run_hash.py http://127.0.0.1:18080 hb32.opt.wasm hb64.opt.wasm
```
