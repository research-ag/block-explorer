# verifier

The explorer's signature verifier (step 2a in
[docs/utxo-set-spec.md](../docs/utxo-set-spec.md), "The update verifies
every signature, in a Rust canister"). It takes the signature checks
the explorer's script interpreter collects (bitcoin-primitives'
`Interpreter` and `Check`) and returns whether each passes. It gets no
transactions and no prevouts; the explorer computes every signature hash
itself. Its only state is the counters of `verify_paid` (see
"Counters").

Deployed in step 2b on the explorer's subnet as
`74vyd-jyaaa-aaaag-azlmq-cai`, where the mempool's update (2c) calls it.
`verify` is a query that anyone can call for free, and the explorer
calls it from its update. `verify_paid` takes cycles (see "Paid calls").

## Interface

[verifier.did](verifier.did):

```candid
service : () -> {
  verify : (vec Check) -> (vec bool) query;
  verify_paid : (vec Check) -> (vec bool);
  stats : () -> (Stats) query;
}
```

`verify` and `verify_paid` answer the same; `verify_paid` is paid.
`stats` returns the counters of `verify_paid`.

Four kinds of check, the same as `Check.mo`:

- **`ecdsa`:** a public key as pushed (33 or 65 bytes), the signature
  hash, the DER signature without its hash-type byte. Verified as Bitcoin
  Core's `CPubKey::Verify`: Core's lax DER parser (ported), then S
  normalized to low S.
- **`schnorr`:** BIP340, a 32-byte x-only key, the signature hash, a
  64-byte signature. The signature hash must be 32 bytes, as Core's
  `XOnlyPubKey::VerifySchnorr` takes it, though BIP340 verifies a message
  of any size (`verify_schnorr`, tested on BIP340's vectors, does).
- **`multisig`:** legacy `CHECKMULTISIG` as one unit, keys and
  signatures in the order Core tries them, each signature with its own
  hash. A signature is tried against the next key; on a match both
  advance, otherwise only the key; it fails when more signatures remain
  than keys. An empty signature matches no key.
- **`taptweak`:** a taproot script path's commitment (BIP341): for the
  x-only internal key P, Q = P + tweak·G has x(Q) = `output` and odd y
  iff `odd`.

A call traps if its checks need more than 2,500 verifications, a
multisig counting one per key: about 3.9B instructions at most, within
the 5B of a query (replicated ones included) and just under the 4B of a
round. Every transaction of a mainnet sample since block 400,000 (13.8M)
fits one call; the largest needed 2,232. Malformed input (a bad size, an invalid
key or signature) is a failing check, not a trap. An ECDSA signature
over 519 bytes fails at once: no script can pass one (a push holds at
most 520 bytes, the hash-type byte included), and the bound keeps the
work per verification constant.

## Paid calls

`verify_paid` (added 2026-12-11) is an update: a query can't accept
cycles. The explorer calls `verify` from its update, so the call runs
replicated and the verifier pays for it. It ran out of cycles on
2026-12-11, and the mempool admitted nothing for 8 hours. The explorer
moves to `verify_paid` later (decided 2026-12-11); until then the
verifier keeps paying for its calls.

- **The deposit:** a call must carry 5B cycles (`DEPOSIT`). A guard runs
  before the argument is decoded and rejects a call that carries less;
  the IC refunds its cycles, and the call costs the verifier 5.15M, the
  message fee and the guard's instructions. Its caller pays more: at
  least 5.35M, with an empty argument and a one-way call (measured; the
  IC charges the caller for its response's execution even when the
  callback isn't executed).
- **The price:** after verifying, the verifier keeps `price`, what the
  call cost it plus 5% (`MARGIN_PERCENT`): 5M for the message
  (`MESSAGE_FEE`) and 1 cycle per instruction counted so far
  (`CYCLES_PER_INSTRUCTION`, the rate of a Wasm32 canister on a 13-node
  subnet), decoding included. The reply's encoding, a few thousand
  instructions, comes after and is left to the margin. The rest of the
  deposit comes back with the reply.
- **The deposit covers any call within the cap:** at most 1.7M per
  verification and 100M to decode, about 4.6B with the margin (tested).
  An argument that costs more to decode than that pays the whole
  deposit, and the verifier pays the rest.
- **A trap** (over 2,500 verifications) refunds everything.
- **Ingress** carries no cycles: `inspect_message` refuses ingress to
  `verify_paid`, which costs nothing, and accepts it for `verify`.
- **`verify` stays free and open.** Called as an update, by ingress or
  from a canister, it runs replicated and the verifier pays, up to about
  3.9B a call.

Measured on a local replica (icp-cli 1.9.0, a Motoko canister calling
with cycles):

| Call | Charged | The verifier's balance |
|---|---|---|
| 1 ECDSA | 7.5M | about +0.4M |
| 100 ECDSA | 167M | +7.9M |
| 1,000 ECDSA | 1.62B | +77M |
| 2,500 ECDSA | 4.04B | +190M |
| 2,501 ECDSA (traps) | 0 | −46M (decoding) |
| Less than the deposit | 0 | −5.15M |

The balance rows are net of the replica's idle burn (about 2M between
two readings). So the replica charges the verifier 5M and 1 cycle per
instruction, as `price` assumes: the verifier keeps 5% of each charge.

## Counters

`stats` (added 2026-12-11) returns the counters of `verify_paid` since
`since` ([src/stats.rs](src/stats.rs)):

- **`calls`:** calls answered; **`refused`:** calls refused for carrying
  less than the deposit;
- **`checks`** and **`verifications`:** those of the answered calls, a
  multisig counting one verification per key;
- **`cycles`:** the cycles kept, the answered calls' prices.

They live in the first 64 bytes of stable memory, so an upgrade keeps
them; a reinstall starts them again.

- **`since` starts a stretch in which every call was counted.** An
  upgrade keeps the counters only if it comes straight from a version
  that keeps them. A rollback by upgrade to the version before the
  counters would answer and charge calls without counting them, so the
  upgrade back starts the counters again, as does the first upgrade to
  this version. `pre_upgrade` saves the canister version after the
  counters, and `post_upgrade` keeps them only if the version is that
  plus one: the IC bumps it once between the two (the replica's
  `upgrade.rs`), and a rollback and the way back are two installs.
- **Loading a snapshot rewinds them.** It restores stable memory with the
  rest and runs no hook, so the counters go back to the snapshot's and
  `since` stays: the calls between the snapshot and its load drop out of
  the counts. Read `stats` before loading one.

- **Not counted: calls of `verify`.** A query's memory writes are
  discarded even when it runs replicated: the IC keeps only its system
  state (cycles), as the replica's `call_or_task.rs` does for a query.
  So the explorer's calls aren't counted until it calls `verify_paid`.
- **Not counted: a call that traps** (more than 2,500 verifications): the
  trap undoes its writes. A refusal is a reject, which keeps them.
- **Their cost:** counting comes after the price is taken, so the margin
  pays for it. A refused call costs the verifier about 35K more, 5.18M
  (measured as above).

Measured on a local replica, from the deployed version upgraded to this
one: two paid calls (1 and 100 ECDSA checks) counted 2 calls, 101 checks
and 174,652,551 cycles, exactly their two charges; two multisigs of 3
keys added 2 checks and 6 verifications; 5 refused calls counted 5; a
trapping call and a `verify` counted nothing; a further upgrade kept
every counter and `since`. A rollback to the deployed version, a paid
call there, and the upgrade back started the counters again at 0 with a
new `since`; an upgrade after that kept them.

## Build

The `secp256k1` crate (0.33, without default features) compiles the C
libsecp256k1 with `cc`. Apple's clang has no WebAssembly backend, so
[.cargo/config.toml](.cargo/config.toml) points `cc` at Homebrew's LLVM
(`brew install llvm`). It also sets `USE_FORCE_WIDEMUL_INT64`: clang
defines `__SIZEOF_INT128__` on wasm32, so libsecp256k1 would pick its
5x52 field, whose 64x64→128-bit products become `__multi3` calls in
Wasm; the 10x26 field (native `i64.mul`) verifies about 3 times cheaper.

```bash
cargo build --release --target wasm32-unknown-unknown
```

The Wasm is about 1.9 MB. In the project it is the canister `verifier`
of `icp.yaml`, a path-based one ([canister.yaml](canister.yaml), the
`@dfinity/rust` recipe with `verifier.did`), so that `icp build verifier`
runs cargo in this directory and reads `.cargo/config.toml`.

## Tests

```bash
cargo test
```

- **The interface:** the exported Candid equals `verifier.did`.
- **The counters:** their stable-memory bytes round-trip, zeroed memory
  holds none, and they saturate.
- **ECDSA:** Core's lax DER cases, high S accepted, bad sizes rejected.
- **Schnorr:** the BIP340 test vectors
  ([tests/data/bip340-test-vectors.csv](tests/data/bip340-test-vectors.csv)).
- **Multisig:** the in-order matching and the counts.
- **The cross-check** ([tests/crosscheck.rs](tests/crosscheck.rs)): the
  225 checks the Motoko interpreter collects from Bitcoin Core's and the
  BIPs' vectors ([tests/data/checks-core.txt](tests/data/checks-core.txt),
  68 of them failing), each verified here and compared with the Motoko
  verifier's verdict.

## Cross-checking mainnet blocks

bitcoin-primitives' `scripts/stage-block.py` and `scripts/dump-blocks.mo`
run every input of a block (from `getblock <hash> 3`, with its prevouts)
through the Motoko interpreter and dump each check with the verdict 1: a
mined block's checks must all pass (the format is in
[src/dump.rs](src/dump.rs)). They are verified here, not in Motoko. Then:

```bash
cargo run --release --example crosscheck -- checks-450000.txt
```

prints a table per kind and exits 1 if this crate's verdict differs from
the dumped one on any check. The dumps are large and are not checked in.

The package verifies only a sample in Motoko: its `test/Check.test.mo`
(from `scripts/sample-checks.py`) holds mainnet checks and variants that
reach every branch of its verifier. `tests/data/checks-mainnet-sample.txt`
has the same cases with their verdicts, and `cargo test` checks that this
crate agrees on each.

## Cost

Measured on a local replica (icp-cli 1.9.0) with the `bench` feature,
which adds a `verify_counted` query returning the instructions spent:

```bash
cargo build --release --target wasm32-unknown-unknown --features bench --target-dir target/bench
```

| Call | Decoding | Verifying |
|---|---|---|
| No checks | 318K | — |
| 1 ECDSA, compressed key | 334K | 1.90M |
| 1 ECDSA, uncompressed key | 334K | 1.71M |
| 1 ECDSA, failing | 334K | 1.81M |
| 1 Schnorr | 334K | 1.79M |
| 1 taptweak | 336K | 1.60M |
| 1 multisig 2-of-3 (3 verifications) | 357K | 5.06M |
| 10 ECDSA (mainnet, block 450,000) | 479K | 15.8M |
| 100 ECDSA | 1.92M | 154M |
| 1,000 ECDSA | 16.5M | 1.54B |
| 2,000 ECDSA | 32.7M | 3.07B |
| 2,500 ECDSA | 40.7M | 3.84B |

So about 1.54M per ECDSA check in a full call, 16K to decode it, and a
fixed 0.3M a call.

**No input takes more than 2,500 ordinary checks.** A multisig unit
parses each signature once, however many keys it meets, and a signature
over 519 bytes fails before it is parsed. A unit of 1,000 keys against a
511-byte signature that parses but matches nothing takes 1.49B, one of
2,500 keys 3.73B; one against a 1 MB signature takes 72K, plus 5.8M to decode the argument.
Decoding grows with the argument's size, which the IC bounds. The Motoko verifier in bitcoin-primitives takes about
50M per check (`mops bench checks` there), about 33 times as much.
