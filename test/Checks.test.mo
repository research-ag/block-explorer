// @testmode wasi
// Tests for the checks query (Checks.mo; main.mo's `script_checks`) on
// synthetic worlds (support/World):
//   - each input's checks, or its error, are what the interpreter collects
//     from the transaction and the coins the world spent, under the flags
//     asked for; its kind by what it spends;
//   - a block's page skips the coinbase, and walking `next` with a small
//     budget gives the same inputs as one answer, transaction by
//     transaction and input by input;
//   - where answers stop: a coinbase, a txid not indexed, a block below
//     the window, the block in progress, bad flags or ranges;
//   - what one query can take: the spent scripts' hashing on each taproot
//     input until one hashes them (not one signed ANYONECANPAY), a later
//     transaction's spent scripts as far as the instructions left go, an
//     input too large for any query;
//   - Core's sigop count, and the estimates.
// The interpreter itself is tested in bitcoin-primitives (Core's and the
// BIPs' vectors, mainnet blocks).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";

import Check "mo:bitcoin-primitives/Check";
import Interpreter "mo:bitcoin-primitives/Interpreter";
import Script "mo:bitcoin-primitives/Script";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import Chain "../src/block_explorer/Chain";
import Checks "../src/block_explorer/Checks";
import Query "../src/block_explorer/Query";
import RawBlocks "../src/block_explorer/RawBlocks";
import UndoLog "../src/block_explorer/UndoLog";
import B "support/Blocks";
import W "support/World";

// --- Harness -------------------------------------------------------------

let SHA = Sha256.new(#sha256);

func readsWith(w : W.World, budget : Query.Budget) : Query.Reads {
  w.raw.syncSet(w.chain, ?w.eng());
  w.raw.hideMarked(?w.eng());
  w.raw.sync(w.chain);
  Query.Reads(w.chain, w.raw, ?w.eng(), budget, null);
};

func zero() : Nat64 = 0;

func full() : Query.Budget = Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, zero);

func run(w : W.World, req : Checks.Request) : Checks.Response = Checks.run(readsWith(w, full()), zero, req);

func ok(r : Checks.Response) : Checks.Reply = switch r {
  case (#ok x) x;
  case (#err e) Runtime.trap("checks: " # debug_show e);
};

func byTxid(txid : Blob, input : Nat, flags : ?Nat32) : Checks.Request = { tx = #txid txid; input; flags };

func page(hash : Blob, position : Nat, max : Nat, input : Nat) : Checks.Request = {
  tx = #block { id = #hash hash; position; max };
  input;
  flags = null;
};

// Scripts and witnesses. A key with a valid encoding (on the curve or
// not: the interpreter checks encodings only), and a strict-DER signature
// with low S and SIGHASH_ALL, which the interpreter takes and collects.
func key(seed : Nat) : Blob = B.join(["\02", B.fill(32, seed)]);
let SIG : Blob = "\30\06\02\01\01\02\01\01\01";
func push(b : Blob) : Blob = B.join([B.le(b.size(), 1), b]);

func p2pk(seed : Nat) : Blob = B.join(["\21", key(seed), "\ac"]);
func p2pkh(seed : Nat) : Blob = Script.p2pkh(Interpreter.hash160(key(seed)));
func p2wpkh(seed : Nat) : Blob = Script.witness(0, Interpreter.hash160(key(seed)));
func p2tr(seed : Nat) : Blob = Script.witness(1, B.fill(32, seed));
func multisig1of2(a : Nat, b : Nat) : Blob = B.join(["\51\21", key(a), "\21", key(b), "\52\ae"]);
let OP_TRUE : Blob = "\51";

// A spend of a coin: its scriptSig and witness.
type Spend = { coin : W.Coin; scriptSig : Blob; witness : [Blob] };

// A transaction of `spends` to `outs`, built here: World.pay's has empty
// scriptSigs and one witness item an input. The coins leave the model by
// World.pay, whose transaction is dropped.
func payWith(w : W.World, spends : [Spend], outs : [B.Out], lock : Nat) : W.Paid {
  let coins = spends.map<Spend, W.Coin>(func(s) = s.coin);
  let (_, _, fee) = w.pay(coins, outs, null, lock);
  let segwit = spends.find(func(s : Spend) : Bool = s.witness.size() > 0) != null;
  let parts = List.empty<Blob>();
  parts.add(B.cs(spends.size()));
  for (s in spends.values()) parts.add(B.join([s.coin.txid, B.le(s.coin.vout, 4), B.cs(s.scriptSig.size()), s.scriptSig, "\ff\ff\ff\ff"]));
  parts.add(B.cs(outs.size()));
  for ((a, s) in outs.values()) parts.add(B.join([B.le(a, 8), B.cs(s.size()), s]));
  let body = B.join(parts.toArray());
  let stripped = B.join([B.le(2, 4), body, B.le(lock, 4)]);
  let full_ = if (not segwit) stripped else {
    let wit = List.empty<Blob>();
    for (s in spends.values()) {
      wit.add(B.cs(s.witness.size()));
      for (item in s.witness.values()) wit.add(B.join([B.cs(item.size()), item]));
    };
    B.join([B.le(2, 4), "\00\01", body, B.join(wit.toArray()), B.le(lock, 4)]);
  };
  ({ full = full_; stripped; txid = B.dsha(SHA, stripped); wtxid = B.dsha(SHA, full_) }, outs, fee);
};

func parse(t : B.Tx) : BitcoinTx.Tx = switch (BitcoinTx.parse(t.full)) {
  case (#ok x) x;
  case (#err e) Runtime.trap(e);
};

// What the interpreter collects for input `k` of `t`, which spent `coins`.
func expected(t : B.Tx, coins : [W.Coin], k : Nat, flags : Nat32) : { #ok : [Check.Check]; #err : Text } {
  let spent = coins.map<W.Coin, BitcoinTx.Output>(func(c) = { value = c.amount.toNat64(); script = c.script });
  let ctx = Interpreter.context(parse(t), spent);
  let out = List.empty<Check.Check>();
  switch (Interpreter.verifyInput(ctx, k, flags, out)) {
    case (#ok) #ok(out.toArray());
    case (#err e) #err e;
  };
};

// A world with a block of two transactions over every kind the tests
// name: transaction 1 spends six coins (a P2PK, a P2WPKH, a P2TR key path,
// a bare 1-of-2 multisig, an OP_TRUE, and a P2PKH with an empty scriptSig,
// which fails), transaction 2 one P2TR coin.
type World6 = { w : W.World; b : B.Blk; t1 : W.Paid; c1 : [W.Coin]; t2 : W.Paid; c2 : [W.Coin] };

func world6() : World6 {
  let w = W.World(12, 0);
  let scripts = [p2pk(1), p2wpkh(2), p2tr(3), multisig1of2(4, 5), OP_TRUE, p2pkh(6), p2tr(7)];
  for (s in scripts.values()) ignore w.fund(s);
  let cs = w.takeWhere(func(_) = true, scripts.size());
  func coin(s : Blob) : W.Coin = switch (cs.find(func(c : W.Coin) : Bool = c.script == s)) {
    case (?c) c;
    case null Runtime.trap("no coin");
  };
  let c1 = [coin(p2pk(1)), coin(p2wpkh(2)), coin(p2tr(3)), coin(multisig1of2(4, 5)), coin(OP_TRUE), coin(p2pkh(6))];
  let spends : [Spend] = [
    { coin = c1[0]; scriptSig = push(SIG); witness = [] },
    { coin = c1[1]; scriptSig = ""; witness = [SIG, key(2)] },
    { coin = c1[2]; scriptSig = ""; witness = [B.fill(64, 9)] },
    { coin = c1[3]; scriptSig = B.join(["\00", push(SIG)]); witness = [] },
    { coin = c1[4]; scriptSig = ""; witness = [] },
    { coin = c1[5]; scriptSig = ""; witness = [] },
  ];
  var sum = 0;
  for (c in c1.values()) sum += c.amount;
  let t1 = payWith(w, spends, [(sum - 5_000 : Nat, p2wpkh(20)), (1_000, p2tr(21))], 0);
  let c2 = [coin(p2tr(7))];
  let t2 = payWith(w, [{ coin = c2[0]; scriptSig = ""; witness = [B.fill(65, 10)] }], [(c2[0].amount - 1_000 : Nat, p2wpkh(22))], 0);
  let b = w.blockOf([t1, t2], p2wpkh(23), true);
  ignore w.upload(b, 10, 1_000);
  w.notHalted();
  { w; b; t1; c1; t2; c2 };
};

// The answer for transaction `t` (spending `coins`), from input `start`,
// is the interpreter's under `flags`, and the kinds are `kinds`.
func expectTx(x : Checks.TxChecks, t : W.Paid, coins : [W.Coin], start : Nat, flags : Nat32, kinds : [Text]) {
  let p = parse(t.0);
  assert x.txid == t.0.txid and x.size == p.size and x.weight == p.weight and x.input_count == p.inputs.size();
  assert x.start == start;
  for (j in x.inputs.keys()) {
    let k = start + j;
    let i = x.inputs[j];
    if (i.result != expected(t.0, coins, k, flags)) Runtime.trap("input " # k.toText() # ": " # debug_show i.result # " not " # debug_show expected(t.0, coins, k, flags));
    if (i.kind != kinds[k]) Runtime.trap("input " # k.toText() # ": kind " # i.kind # " not " # kinds[k]);
  };
};

let KINDS1 = ["p2pk", "p2wpkh", "p2tr-key", "multisig", "nonstandard", "p2pkh"];

// --- The checks ---------------------------------------------------------

suite(
  "Checks: an input's checks are the interpreter's",
  func() {
    test(
      "by txid, under the standard flags and the mandatory ones; each kind",
      func() {
        let x = world6();
        for (flags in [Interpreter.STANDARD, Interpreter.MANDATORY, Interpreter.MANDATORY | Interpreter.NULLFAIL].values()) {
          let r = ok(run(x.w, byTxid(x.t1.0.txid, 0, ?flags)));
          assert r.height == x.b.height and r.hash == x.b.hash and r.flags == flags and r.next == null;
          assert r.txs.size() == 1 and r.txs[0].position == 1 and r.txs[0].inputs.size() == 6;
          expectTx(r.txs[0], x.t1, x.c1, 0, flags, KINDS1);
        };
        // The default is Core's standard flags.
        let r = ok(run(x.w, byTxid(x.t1.0.txid, 0, null)));
        assert r.flags == Interpreter.STANDARD;
        // What each collected: an ECDSA check (P2PK, P2WPKH), a Schnorr
        // one (P2TR), a multisig unit, none (OP_TRUE), an error (P2PKH).
        let ins = r.txs[0].inputs;
        func one(k : Nat) : Check.Check = switch (ins[k].result) {
          case (#ok cs) if (cs.size() == 1) cs[0] else Runtime.trap("input " # k.toText() # ": " # debug_show cs);
          case (#err e) Runtime.trap("input " # k.toText() # ": " # e);
        };
        switch (one(0), one(1), one(2), one(3), ins[4].result, ins[5].result) {
          case (#ecdsa a, #ecdsa c, #schnorr s, #multisig m, #ok none, #err _) {
            assert a.key == key(1) and a.sig == "\30\06\02\01\01\02\01\01" and a.sighash.size() == 32;
            assert c.key == key(2) and c.sighash != a.sighash;
            assert s.key == B.fill(32, 3) and s.sig == B.fill(64, 9);
            assert m.keys == [key(5), key(4)] and m.sigs.size() == 1;
            assert none.size() == 0;
          };
          case _ Runtime.trap(debug_show ins);
        };
        // From an input on.
        let r3 = ok(run(x.w, byTxid(x.t1.0.txid, 3, null)));
        assert r3.txs[0].start == 3 and r3.txs[0].inputs.size() == 3 and r3.next == null;
        expectTx(r3.txs[0], x.t1, x.c1, 3, Interpreter.STANDARD, KINDS1);
        // The second transaction: a 65-byte signature (SIGHASH_ALL|...).
        let r2 = ok(run(x.w, byTxid(x.t2.0.txid, 0, null)));
        expectTx(r2.txs[0], x.t2, x.c2, 0, Interpreter.STANDARD, ["p2tr-key"]);
      },
    );

    test(
      "a block's page: the coinbase skipped, every transaction, no next",
      func() {
        let x = world6();
        for (position in [0, 1].values()) {
          let r = ok(run(x.w, page(x.b.hash, position, 10, 0)));
          assert r.txs.size() == 2 and r.next == null;
          expectTx(r.txs[0], x.t1, x.c1, 0, Interpreter.STANDARD, KINDS1);
          expectTx(r.txs[1], x.t2, x.c2, 0, Interpreter.STANDARD, ["p2tr-key"]);
        };
        // By height and as the tip: the same.
        assert run(x.w, { page(x.b.hash, 0, 10, 0) with tx = #block { id = #height(x.b.height); position = 0; max = 10 } }) == run(x.w, page(x.b.hash, 0, 10, 0));
        assert run(x.w, { page(x.b.hash, 0, 10, 0) with tx = #block { id = #tip; position = 0; max = 10 } }) == run(x.w, page(x.b.hash, 0, 10, 0));
        // `max` 1: the next page at transaction 2.
        let r = ok(run(x.w, page(x.b.hash, 1, 1, 0)));
        assert r.txs.size() == 1 and r.next == ?{ position = 2; input = 0 };
        // From the second transaction.
        let r2 = ok(run(x.w, page(x.b.hash, 2, 10, 0)));
        assert r2.txs.size() == 1 and r2.txs[0].position == 2 and r2.next == null;
        // A block of its coinbase alone: an empty page.
        let only = x.w.fund(p2wpkh(30));
        assert ok(run(x.w, page(only.hash, 0, 10, 0))) == { height = only.height; hash = only.hash; flags = Interpreter.STANDARD; txs = []; next = null };
      },
    );

    test(
      "walking `next` with a small budget gives one answer's inputs",
      func() {
        let x = world6();
        let whole = ok(run(x.w, page(x.b.hash, 0, 10, 0)));
        // Reply bytes for about one input an answer.
        for (bytes in [0, 200, 700, 2_000].values()) {
          let got = List.empty<(Nat, Nat, { #ok : [Check.Check]; #err : Text })>();
          var cursor : ?Checks.Cursor = ?{ position = 0; input = 0 };
          var answers = 0;
          label walk loop {
            let ?c = cursor else break walk;
            let r = ok(Checks.run(readsWith(x.w, Query.Budget(bytes, Query.INSTRUCTIONS, zero)), zero, page(x.b.hash, c.position, 10, c.input)));
            assert r.txs.size() > 0 and r.txs[0].inputs.size() > 0;
            for (t in r.txs.values()) for (j in t.inputs.keys()) got.add((t.position, t.start + j, t.inputs[j].result));
            cursor := r.next;
            answers += 1;
          };
          let want = List.empty<(Nat, Nat, { #ok : [Check.Check]; #err : Text })>();
          for (t in whole.txs.values()) for (j in t.inputs.keys()) want.add((t.position, j, t.inputs[j].result));
          assert got.toArray() == want.toArray();
          if (bytes == 0) assert answers == 7;
        };
        // Instructions: a counter that each read advances by 1B, so an
        // answer holds the first input and stops at the next one, whose
        // estimate is over what is left.
        var used : Nat64 = 0;
        func counter() : Nat64 { used += 1_000_000_000; used };
        let r = ok(Checks.run(readsWith(x.w, Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, counter)), counter, byTxid(x.t1.0.txid, 0, null)));
        assert r.txs[0].inputs.size() == 1 and r.next == ?{ position = 1; input = 1 };
        // The counts are the counter's: 1B each.
        assert r.txs[0].read == 1_000_000_000 and r.txs[0].context == 1_000_000_000 and r.txs[0].inputs[0].instructions == 1_000_000_000;
      },
    );
  },
);

// --- Where answers stop ---------------------------------------------------

suite(
  "Checks: errors",
  func() {
    test(
      "a coinbase, a txid not indexed, bad flags, bad ranges",
      func() {
        let x = world6();
        assert run(x.w, byTxid(x.b.txs[0].txid, 0, null)) == #err(#invalid("a coinbase runs no scripts"));
        assert run(x.w, byTxid(B.fill(32, 77), 0, null)) == #err(#not_found("Transaction not in the best chain's indexed blocks"));
        assert run(x.w, byTxid("\01", 0, null)) == #err(#invalid("a txid is 32 bytes, 1 given"));
        assert run(x.w, byTxid(x.t1.0.txid, 6, null)) == #err(#invalid("input 6 out of range: the transaction has 6 inputs"));
        assert run(x.w, byTxid(x.t1.0.txid, 0, ?0x20_0000)) == #err(#invalid("flags: unknown flag bits 2097152"));
        assert run(x.w, byTxid(x.t1.0.txid, 0, ?Interpreter.WITNESS)) == #err(#invalid("flags: WITNESS needs P2SH"));
        assert run(x.w, byTxid(x.t1.0.txid, 0, ?(Interpreter.CLEANSTACK | Interpreter.P2SH))) == #err(#invalid("flags: CLEANSTACK needs P2SH and WITNESS"));
        assert run(x.w, page(x.b.hash, 3, 10, 0)) == #err(#invalid("position out of range: the block has 3 transactions"));
        assert run(x.w, page(x.b.hash, 1, 0, 0)) == #err(#invalid("max is 0: a page holds at least one transaction"));
        assert run(x.w, page(B.fill(32, 78), 1, 10, 0)) == #err(#not_found("Block not found"));
        // No flags at all: the scripts run without P2SH or segwit.
        let r = ok(run(x.w, byTxid(x.t1.0.txid, 0, ?0)));
        expectTx(r.txs[0], x.t1, x.c1, 0, 0, KINDS1);
      },
    );

    test(
      "below the window: no prevouts, so no checks",
      func() {
        let w = W.World(12, 0);
        w.window(3, UndoLog.RING_BYTES);
        ignore w.fund(OP_TRUE);
        let cs = w.takeWhere(func(_) = true, 1);
        let t = payWith(w, [{ coin = cs[0]; scriptSig = ""; witness = [] }], [(cs[0].amount - 1_000 : Nat, p2wpkh(10))], 0);
        let b = w.blockOf([t], p2wpkh(11), false);
        ignore w.upload(b, 10, 1_000);
        assert ok(run(w, byTxid(t.0.txid, 0, null))).txs[0].inputs[0].result == #ok([]);
        for (i in Nat.range(0, 3)) ignore w.fund(p2wpkh(20 + i));
        assert run(w, byTxid(t.0.txid, 0, null)) == #err(#not_found("Prevouts not available: block 2 is older than the last blocks the UTXO set applied (its undo log's window, blocks 3 and up), whose spent outputs are kept; coinbases are served at any height"));
      },
    );

    test(
      "the block in progress: a page stops at the cursor",
      func() {
        let w = W.World(12, 0);
        for (i in Nat.range(0, 3)) ignore w.fund(OP_TRUE);
        let cs = w.takeWhere(func(_) = true, 3);
        let ts = cs.map<W.Coin, W.Paid>(func(c) = payWith(w, [{ coin = c; scriptSig = ""; witness = [] }], [(c.amount - 1_000 : Nat, p2wpkh(50))], 0));
        let b = w.blockOf(ts, p2wpkh(51), false);
        // Paused in transaction 2 (as Query.test's).
        let entries = b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        ignore B.get(B.pushBoth(SHA, w.raw, w.chain, w.eng(), b.hash, 0, entries, B.steps(4)));
        let r = ok(run(w, page(b.hash, 0, 10, 0)));
        assert r.txs.size() == 1 and r.next == ?{ position = 2; input = 0 };
        assert run(w, page(b.hash, 2, 10, 0)) == #err(#unavailable("the UTXO set hasn't applied this transaction yet (block 4; the newest applied block is 3)"));
        ignore B.drain(SHA, w.raw, w.chain, w.eng(), 1_000);
        w.notHalted();
        let all = ok(run(w, page(b.hash, 0, 10, 0)));
        assert all.txs.size() == 3 and all.next == null;
      },
    );
  },
);

// --- What one query can take ---------------------------------------------

// A coin with script `script`, alone in the world's wallet.
func coinOf(w : W.World, script : Blob) : W.Coin {
  ignore w.fund(script);
  let cs = w.takeWhere(func(c : W.Coin) : Bool = c.script == script, 1);
  if (cs.size() != 1) Runtime.trap("no coin");
  cs[0];
};

// A transaction of `spends` to one P2WPKH output, in a block of its own.
func mined(w : W.World, spends : [Spend]) : W.Paid {
  var sum = 0;
  for (s in spends.values()) sum += s.coin.amount;
  let t = payWith(w, spends, [(sum - 5_000 : Nat, p2wpkh(40))], 0);
  ignore w.upload(w.blockOf([t], p2wpkh(41), true), 10, 1_000);
  w.notHalted();
  t;
};

// A bare script of `n` bytes of pushes, no sigops: 75-byte pushes, then
// OP_TRUEs.
func pushes(n : Nat) : Blob {
  let parts = List.empty<Blob>();
  var left = n;
  while (left >= 76) { parts.add(push(B.fill(75, left))); left -= 76 };
  while (left > 0) { parts.add(OP_TRUE); left -= 1 };
  B.join(parts.toArray());
};

suite(
  "Checks: what one query can take",
  func() {
    test(
      "the spent scripts' hashing is carried by the first taproot input to run, when it hashes them",
      func() {
        let w = W.World(12, 0);
        let big = pushes(10_000);
        let coins = [coinOf(w, big), coinOf(w, p2tr(31)), coinOf(w, p2tr(32))];
        let txid = mined(w, [
          { coin = coins[0]; scriptSig = ""; witness = [] },
          { coin = coins[1]; scriptSig = ""; witness = [B.fill(64, 11)] },
          { coin = coins[2]; scriptSig = ""; witness = [B.fill(64, 12)] },
        ]).0.txid;
        // A P2TR key path's estimate, and the hashing of the spent scripts.
        let keyPath = Checks.COST_INPUT_RUN + Checks.COST_SCRIPT_BYTE * 65;
        let hashing = Checks.sharedCost(10_000 + 34 + 34);
        func answer(instructions : Nat, input : Nat) : Checks.TxChecks {
          let r = ok(Checks.run(readsWith(w, Query.Budget(Query.REPLY_BYTES, Nat64.fromNat(instructions), zero)), zero, byTxid(txid, input, null)));
          r.txs[0];
        };
        // Input 1 needs its run and the hashing: without room for both,
        // the answer ends after input 0, which it starts with.
        assert answer(keyPath + hashing - 1, 0).inputs.size() == 1;
        assert answer(keyPath + hashing, 0).inputs.size() == 3;
        // Input 2 needs only its run: input 1, which starts the answer,
        // took the hashing.
        assert answer(keyPath, 1).inputs.size() == 2;
        assert answer(keyPath - 1, 1).inputs.size() == 1;
      },
    );

    test(
      "a taproot input signed ANYONECANPAY hashes no spent scripts: the next one carries them",
      func() {
        let w = W.World(12, 0);
        let big = pushes(10_000);
        let coins = [coinOf(w, big), coinOf(w, p2tr(33)), coinOf(w, p2tr(34))];
        let txid = mined(w, [
          { coin = coins[0]; scriptSig = ""; witness = [] },
          // SIGHASH_ALL | ANYONECANPAY: its signature hash leaves out the
          // other inputs' spent scripts.
          { coin = coins[1]; scriptSig = ""; witness = [B.join([B.fill(64, 13), "\81"])] },
          { coin = coins[2]; scriptSig = ""; witness = [B.fill(64, 14)] },
        ]).0.txid;
        let keyPath = Checks.COST_INPUT_RUN + Checks.COST_SCRIPT_BYTE * 65;
        let hashing = Checks.sharedCost(10_000 + 34 + 34);
        func answer(instructions : Nat) : Checks.TxChecks {
          let r = ok(Checks.run(readsWith(w, Query.Budget(Query.REPLY_BYTES, Nat64.fromNat(instructions), zero)), zero, byTxid(txid, 1, null)));
          r.txs[0];
        };
        // Input 1 starts the answer and runs: a Schnorr check collected.
        let a = answer(keyPath + hashing - 1);
        switch (a.inputs[0].result) {
          case (#ok cs) if (cs.size() != 1) Runtime.trap(debug_show cs) else switch (cs[0]) {
            case (#schnorr _) {};
            case c Runtime.trap(debug_show c);
          };
          case (#err e) Runtime.trap(e);
        };
        // It hashed no spent scripts, so input 2 needs its run and the
        // hashing.
        assert a.inputs.size() == 1;
        assert answer(keyPath + hashing).inputs.size() == 2;
      },
    );

    test(
      "a later transaction's spent scripts are read only as far as the instructions left can hash them",
      func() {
        let w = W.World(12, 0);
        let big = [coinOf(w, pushes(10_000)), coinOf(w, pushes(9_999))];
        let small = coinOf(w, OP_TRUE);
        let a = payWith(w, [{ coin = small; scriptSig = ""; witness = [] }], [(small.amount - 1_000 : Nat, p2wpkh(42))], 0);
        let spends : [Spend] = big.map<W.Coin, Spend>(func(c) = { coin = c; scriptSig = ""; witness = [] });
        let tb = payWith(w, spends, [(big[0].amount + big[1].amount - 5_000 : Nat, p2wpkh(43))], 0);
        let blk = w.blockOf([a, tb], p2wpkh(44), true);
        ignore w.upload(blk, 10, 1_000);
        w.notHalted();
        // Room for the second transaction's read and its first input's
        // run, but not for its spent scripts' 19,999 bytes: the answer
        // ends before it.
        let p = parse(tb.0);
        let readCost = Query.COST_TX + Checks.COST_TX_BYTE * p.size + Query.COST_INPUT * 2;
        let enough = readCost + Checks.estimate(p, 0, "");
        assert Checks.spentRoom(enough - readCost : Nat) < 19_999;
        let r = ok(Checks.run(readsWith(w, Query.Budget(Query.REPLY_BYTES, Nat64.fromNat(enough), zero)), zero, page(blk.hash, 1, 10, 0)));
        assert r.txs.size() == 1 and r.next == ?{ position = 2; input = 0 };
        // With room for them, it is answered.
        let more = readCost + Checks.sharedCost(19_999);
        let r2 = ok(Checks.run(readsWith(w, Query.Budget(Query.REPLY_BYTES, Nat64.fromNat(more), zero)), zero, page(blk.hash, 1, 10, 0)));
        assert r2.txs.size() == 2 and r2.txs[1].inputs.size() == 2 and r2.next == null;
      },
    );

    test(
      "an input that even a fresh query couldn't take is too large",
      func() {
        let w = W.World(12, 0);
        // A bare script of 10,000 CHECKMULTISIGs without a key count:
        // 200,000 sigops, each a legacy hash of the whole transaction.
        let sigops = Array.tabulate<Nat8>(10_000, func(_) = 0xae).toBlob();
        let coin = coinOf(w, sigops);
        let scriptSig = B.join([push(B.fill(75, 1)), push(B.fill(75, 2))]);
        let t = mined(w, [{ coin; scriptSig; witness = [] }]);
        let cost = Checks.estimate(parse(t.0), 0, sigops);
        assert cost > Query.INSTRUCTIONS.toNat();
        assert run(w, byTxid(t.0.txid, 0, null)) == #err(#too_large("Input 0 not run: about " # cost.toText() # " instructions by its estimate, over what one query can take"));
        // In a block's page too: no answer could take it.
        let ?l = w.chain.indexedTxLocation(t.0.txid) else Runtime.trap("not indexed");
        let ?b = w.chain.canonicalAt(l.height) else Runtime.trap("no block");
        assert run(w, page(b.hash, 1, 10, 0)) == run(w, byTxid(t.0.txid, 0, null));
      },
    );
  },
);

// --- Sigops and estimates -------------------------------------------------

suite(
  "Checks: sigops and estimates",
  func() {
    test(
      "Core's accurate sigop count",
      func() {
        assert Checks.sigops(p2pkh(1)) == 1;
        assert Checks.sigops(p2pk(1)) == 1;
        assert Checks.sigops(multisig1of2(1, 2)) == 2;
        assert Checks.sigops(B.join(["\00\ae"])) == 20; // no key count before it
        assert Checks.sigops("\ad\ad\af") == 22;
        assert Checks.sigops(p2wpkh(1)) == 0;
        // A push past the end stops the count.
        assert Checks.sigops("\ac\4c\ff\ac") == 1;
        assert Checks.sigops("\ac\05\ac") == 1;
      },
    );

    test(
      "a legacy input's estimate grows with the transaction's size, a P2TR key path's with its witness",
      func() {
        let x = world6();
        let p = parse(x.t1.0);
        let base = Checks.COST_INPUT_RUN;
        // P2PK: one sigop, a legacy hash of the whole transaction.
        assert Checks.estimate(p, 0, x.c1[0].script) == base + Checks.COST_SIGHASH_BYTE * p.size + Checks.COST_SCRIPT_BYTE * push(SIG).size();
        // P2TR key path: its witness's bytes only.
        assert Checks.estimate(p, 2, x.c1[2].script) == base + Checks.COST_SCRIPT_BYTE * 65;
        // The reply bytes cover what the checks took.
        let r = ok(run(x.w, byTxid(x.t1.0.txid, 0, null)));
        for (k in r.txs[0].inputs.keys()) switch (r.txs[0].inputs[k].result) {
          case (#ok cs) assert Checks.checksBytes(cs) + Checks.INPUT_BYTES <= Checks.estimateBytes(p, k, x.c1[k].script);
          case (#err _) {};
        };
      },
    );
  },
);
