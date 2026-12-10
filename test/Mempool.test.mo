// @testmode wasi
// Tests for the mempool (Mempool.mo, steps 2c and 2d) on synthetic worlds
// (support/World) whose coins are P2WPKH outputs of one key, spent by
// transactions signed for real (support/Sign), so that the checks the
// interpreter collects pass or fail as a verifier would say (Check.verify,
// the Motoko verification, stands in for the verifier canister):
//   - admission: parents first, first seen, known, a bad signature and its
//     child, the policy's and the fee's reasons, the cap, the ancestor
//     limit;
//   - inspect: a good batch passes, and so do bad signatures (the update
//     rejects them) and known transactions beside a new one; a missing
//     input, a batch of only known transactions, don't;
//   - the sync: a transaction in a block whose txids are complete is
//     confirmed and leaves the routes' view; applied by the raw upload it
//     is removed, its child stays; a block spending an outpoint of a
//     mempool transaction drops it with its descendants;
//   - the routes: /tx/:txid, /hex, /raw, outspends, /mempool/txids,
//     /mempool/recent;
//   - the Mempool page: the summary (count, vsize, fees, the oldest, the
//     fee-rate bands, the admissions per minute) and the sorted pages, as
//     admission, a block applied and an undo leave them;
//   - conflicts kept (2d): a fee bump and a double-spend, told apart by
//     their outputs, each version's status and the group's ranking, Core's
//     rules as a label, the per-group cap and its eviction, the conflicts
//     still refused, versions lost to a mined one and kept 24 hours (or
//     the cap's slack), a version beside a journaled conflict, and the
//     routes and the typed query that show them;
//   - the mempool view (2e): packages and what's in front, the projected
//     blocks and the estimates, the global cap's eviction (in a batch
//     too), a conflict group ranked by package, the address index,
//     what a block holds left out, `/mempool` and `/fee-estimates`.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";

import Check "mo:bitcoin-primitives/Check";
import Header "mo:bitcoin-primitives/Header";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import BlockEngine "../src/block_explorer/BlockEngine";
import Esplora "../src/block_explorer/Esplora";
import RawBlocks "../src/block_explorer/RawBlocks";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";

// --- Harness -------------------------------------------------------------

let SHA = Sha256.new(#sha256);
let KEY = 0x5eed_1234_5678;
let SCRIPT = Sign.p2wpkh(KEY);
let AMOUNT = 1_000_000;

// `clock`: the time the block engine's applies are reported at (ns).
type Setup = { w : W.World; pool : Mempool.State; coins : [W.Coin]; clock : { var ns : Int } };

// A world with `n` coins of AMOUNT paid to SCRIPT (not a coinbase's), and
// an empty mempool that the raw upload's spends reach.
func setup(n : Nat) : Setup {
  let w = W.World(12, 0);
  ignore w.fund(W.p2wpkh(1));
  let seed = w.take(0);
  let fan = w.pay([seed], Array.tabulate<B.Out>(n, func(_) = (AMOUNT, SCRIPT)), null, 0);
  ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
  w.notHalted();
  let coins = w.takeWhere(func(c) = c.txid == fan.0.txid, n);
  let pool = Mempool.new();
  let clock = { var ns : Int = 0 };
  w.onApply := func(a) = pool.applied(w.chain, w.raw, a, clock.ns);
  { w; pool; coins; clock };
};

func inOf(c : W.Coin) : (Blob, Nat, Nat) = (c.txid, c.vout, c.amount);

// A transaction spending `ins` to SCRIPT, `fee` left over.
func pay(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, SCRIPT)]);
};

// Output 0 of `t`, which pays `amount`.
func out0(t : B.Tx, amount : Nat) : (Blob, Nat, Nat) = (t.txid, 0, amount);

func base(w : W.World) : Mempool.Base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
  case (#ok b) b;
  case (#err e) Runtime.trap("base: " # e);
};

// The update's path, the verifier played by Check.verify, admitting at
// `now` (ns).
func uploadAt(s : Setup, raws : [Blob], now : Int) : [Mempool.Verdict] {
  let b = base(s.w);
  let items = s.pool.filter(b, SHA, raws, true, func() = false);
  let col = Mempool.collect(items);
  let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
  s.pool.admit(b, base(s.w), SHA, items, col, verdicts, now, func() = false);
};

func upload(s : Setup, raws : [Blob]) : [Mempool.Verdict] = uploadAt(s, raws, 0);

func outcomes(vs : [Mempool.Verdict]) : Text = debug_show (vs.map<Mempool.Verdict, { #ok : Nat; #admitted; #known; #rejected : Text }>(func v = v.outcome));

func expectOutcomes(vs : [Mempool.Verdict], expected : [Text]) {
  if (vs.size() != expected.size()) Runtime.trap(outcomes(vs));
  for (i in vs.keys()) {
    let ok = switch (vs[i].outcome, expected[i]) {
      case (#admitted, "admitted") true;
      case (#known, "known") true;
      case (#rejected r, e) e != "admitted" and e != "known" and r.contains(#text e);
      case _ false;
    };
    if (not ok) Runtime.trap("transaction " # i.toText() # ": " # outcomes(vs) # ", expected " # debug_show expected);
  };
};

func has(s : Setup, txid : Blob) : Bool = switch (s.pool.get(txid)) { case (?_) true; case null false };

func inspect(s : Setup, raws : [Blob]) : Bool = s.pool.inspect(base(s.w), SHA, raws);

func hex(txid : Blob) : Text = Header.bytesToHex(Header.reverse32(txid));

func occurrences(t : Text, part : Text) : Nat {
  var n = 0;
  for (_ in t.split(#text part)) n += 1;
  n - 1 : Nat;
};

func route(s : Setup, url : Text) : (Nat16, Text) {
  let set = ?s.w.eng();
  let r = Esplora.handleWith(s.w.chain, s.w.raw, set, ?s.pool.pool(s.w.chain, s.w.raw, set, s.clock.ns, func() = false), SHA, func() = "", { method = "GET"; url; headers = []; body = "" });
  (r.status_code, switch (r.body.decodeUtf8()) { case (?t) t; case null "<bytes>" });
};

func expectRoute(s : Setup, url : Text, status : Nat16, part : Text) {
  let (code, body) = route(s, url);
  if (code != status or not body.contains(#text part)) Runtime.trap(url # ": " # code.toText() # " " # body);
};

// The typed query's reads with the mempool, as main.mo's `get` makes
// them, with `bytes` of reply left.
func reads(s : Setup, bytes : Nat) : Query.Reads = readsStopping(s, bytes, func() = false);

// The same, with the view's reads stopping where `stop` says (main.mo:
// where the budget runs out).
func readsStopping(s : Setup, bytes : Nat, stop : () -> Bool) : Query.Reads = readsCounting(s, bytes, func() = 0, stop);

// The same, the budget's instructions counted by `counter`.
func readsCounting(s : Setup, bytes : Nat, counter : () -> Nat64, stop : () -> Bool) : Query.Reads {
  let set = ?s.w.eng();
  Query.Reads(s.w.chain, s.w.raw, set, Query.Budget(bytes, Query.INSTRUCTIONS, counter), ?s.pool.pool(s.w.chain, s.w.raw, set, s.clock.ns, stop));
};

func bodyOf(t : Query.Tx) : Query.TxBody = switch (t.body) {
  case (#ok b) b;
  case (#err e) Runtime.trap(debug_show e);
};

func recentOf(s : Setup) : [Query.Recent] = s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), s.clock.ns, func() = false).recent();

// --- Admission -----------------------------------------------------------

suite(
  "admission",
  func() {
    test(
      "a parent and its child, in batch order",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        let b = pay([out0(a, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let st = s.pool.status();
        assert st.count == 2 and st.bytes == a.full.size() + b.full.size() and st.fees == 2_000;
        assert s.pool.spender(s.w.chain, a.txid, 0) == ?(b.txid, 0);
        assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(a.txid, 1);
        switch (s.pool.family(a.txid), s.pool.family(b.txid), s.pool.get(a.txid)) {
          case (?fa, ?fb, ?ea) assert fa.descendants == 1 and fa.children == [b.txid] and fb.parents == [a.txid] and ea.wtxid == a.wtxid;
          case _ assert false;
        };
        // Uploaded again: known.
        expectOutcomes(upload(s, [a.full]), ["known"]);
      },
    );
    test(
      "a child before its parent is missing its input",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [b.full, a.full]), ["bad-txns-inputs-missingorspent", "admitted"]);
      },
    );
    test(
      "a conflicting transaction is kept (2d), but not two versions in one batch",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        let c = pay([inOf(s.coins[1])], 1_000);
        let c2 = pay([inOf(s.coins[1])], 2_000);
        expectOutcomes(upload(s, [c.full, c2.full]), ["admitted", "conflicts with an earlier transaction of the batch"]);
      },
    );
    test(
      "a failing signature is rejected, and so is its child",
      func() {
        let s = setup(2);
        let bad = Sign.spendP2wpkhBadSig(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT)]);
        let child = pay([out0(bad, AMOUNT - 1_000)], 1_000);
        let good = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [bad.full, child.full, good.full]), ["a signature check failed", "bad-txns-inputs-missingorspent", "admitted"]);
        assert s.pool.status().rejected == 2;
      },
    );
    test(
      "the fee rules, the policy, a block's transaction, a garbled one",
      func() {
        let s = setup(4);
        let free = pay([inOf(s.coins[0])], 0);
        let over = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[1])], [(AMOUNT + 1, SCRIPT)]);
        let dust = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[2])], [(AMOUNT - 2_000 : Nat, SCRIPT), (100, SCRIPT)]);
        let garbled = B.join([pay([inOf(s.coins[3])], 1_000).full, "\00"]);
        expectOutcomes(
          upload(s, [free.full, over.full, dust.full, garbled, s.coins[0].txid]),
          ["min relay fee not met", "bad-txns-in-belowout", "dust", "TX decode failed", "TX decode failed"],
        );
        // The funding transaction is in a block.
        let fan = s.w.raw.txBytes(s.w.tip, 1);
        switch fan {
          case (?raw) expectOutcomes(upload(s, [raw]), ["txn-already-known"]);
          case null Runtime.trap("no bytes of the funding transaction");
        };
      },
    );
    test(
      "the cap",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        s.pool.cap := a.full.size() + b.full.size() - 1;
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "mempool full"]);
      },
    );
    test(
      "the descendant limit: 24 children of one parent, in a batch and after",
      func() {
        let s = setup(1);
        let share = AMOUNT / 40;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], Array.tabulate<B.Out>(30, func(_) = (share, SCRIPT)));
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        let kids = Array.tabulate<Blob>(26, func(i) = pay([(p.txid, i, share)], 1_000).full);
        let vs = upload(s, kids);
        for (i in vs.keys()) assert (if (i < 24) vs[i].outcome == #admitted else vs[i].outcome == #rejected "too-long-mempool-chain: too many descendants of an ancestor");
        expectOutcomes(upload(s, [pay([(p.txid, 29, share)], 1_000).full]), ["too many descendants of an ancestor"]);
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.children.size() == 24 and f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "the update's and the callback's stops reject the rest",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        let stopped = s.pool.filter(base(s.w), SHA, [a.full, b.full], true, func() = true);
        for (it in stopped.values()) assert it.outcome == #rejected(Mempool.OVER_UPDATE);
        let items = s.pool.filter(base(s.w), SHA, [a.full, b.full], true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        var calls = 0;
        let vs = s.pool.admit(base(s.w), base(s.w), SHA, items, col, verdicts, 0, func() { calls += 1; calls > 1 });
        assert vs[0].outcome == #admitted and vs[1].outcome == #rejected(Mempool.OVER_UPDATE);
      },
    );
    test(
      "the ancestor limit: a chain of 25, not 26",
      func() {
        let s = setup(1);
        let chain = List.empty<B.Tx>();
        var prev = inOf(s.coins[0]);
        for (i in Nat.range(0, 26)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let raws = chain.toArray().map<B.Tx, Blob>(func t = t.full);
        let vs = upload(s, raws.sliceToArray(0, 25));
        for (v in vs.values()) assert v.outcome == #admitted;
        expectOutcomes(upload(s, [raws[25]]), ["too-long-mempool-chain"]);
        switch (s.pool.family(chain.at(0).txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
  },
);

// --- inspect -------------------------------------------------------------

suite(
  "inspect",
  func() {
    test(
      "a good batch and a single transaction pass",
      func() {
        let s = setup(4);
        let ts = Array.tabulate<B.Tx>(3, func(i) = pay([inOf(s.coins[i])], 1_000));
        assert inspect(s, ts.map<B.Tx, Blob>(func t = t.full));
        assert inspect(s, [ts[0].full]);
      },
    );
    test(
      "bad signatures pass, and the update rejects them",
      func() {
        let s = setup(3);
        let bads = Array.tabulate<B.Tx>(3, func(i) = Sign.spendP2wpkhBadSig(SHA, KEY, [inOf(s.coins[i])], [(AMOUNT - 1_000 : Nat, SCRIPT)]));
        assert inspect(s, bads.map<B.Tx, Blob>(func t = t.full));
        assert inspect(s, [bads[0].full]);
        expectOutcomes(upload(s, bads.map<B.Tx, Blob>(func t = t.full)), ["a signature check failed", "a signature check failed", "a signature check failed"]);
        assert s.pool.status().count == 0;
      },
    );
    test(
      "a missing input, known transactions",
      func() {
        let s = setup(2);
        let bad = Sign.spendP2wpkhBadSig(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT)]);
        let good = pay([inOf(s.coins[1])], 1_000);
        let orphan = pay([out0(bad, AMOUNT - 1_000)], 1_000);
        assert not inspect(s, [good.full, orphan.full]);
        expectOutcomes(upload(s, [good.full]), ["admitted"]);
        assert not inspect(s, [good.full]);
        // A known transaction beside a new one passes (`bad` never came, so
        // its coin is unspent).
        let next = pay([inOf(s.coins[0])], 1_000);
        assert inspect(s, [good.full, next.full]);
        expectOutcomes(upload(s, [good.full, next.full]), ["known", "admitted"]);
      },
    );
  },
);

// --- The sync -------------------------------------------------------------

suite(
  "the sync",
  func() {
    test(
      "confirmed with the block's txids, removed when applied; the child stays",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(40), true);
        // Its txids are complete: confirmed, out of the routes' view.
        switch (s.pool.witnessOf(s.w.chain, s.w.raw, a.txid)) {
          case (?#confirmed c) assert c.height == blk.height;
          case _ assert false;
        };
        assert s.pool.witnessOf(s.w.chain, s.w.raw, b.txid) == ? #pending;
        assert s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), s.clock.ns, func() = false).raw(a.txid) == null;
        // Applied: removed; its outputs are the set's, the child's input.
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and has(s, b.txid);
        let st = s.pool.status();
        assert st.count == 1 and st.removed == 1 and st.dropped == 0 and st.bytes == b.full.size();
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == null;
        // The child keeps its prevout as it was admitted: A's output, in
        // the set now.
        switch (s.pool.get(b.txid)) {
          case (?e) assert e.spent == [{ value = (AMOUNT - 1_000 : Nat).toNat64(); script = SCRIPT }];
          case null assert false;
        };
      },
    );
    test(
      "a block spending a mempool transaction's outpoint drops it with its descendants",
      func() {
        let s = setup(3);
        let c = pay([inOf(s.coins[0]), inOf(s.coins[2])], 1_000);
        let d = pay([out0(c, 2 * AMOUNT - 1_000)], 1_000);
        let e = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full, d.full, e.full]), ["admitted", "admitted", "admitted"]);
        let c2 = pay([inOf(s.coins[0])], 5_000);
        ignore s.w.upload(s.w.blockOf([(c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000)], W.p2wpkh(41), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, c.txid) and not has(s, d.txid) and has(s, e.txid);
        let st = s.pool.status();
        assert st.count == 1 and st.dropped == 2 and st.removed == 0 and st.bytes == e.full.size();
        // The block applied whole: C's other coin is free again, and C2's
        // output is spendable.
        assert s.pool.spender(s.w.chain, s.coins[2].txid, s.coins[2].vout) == null;
        expectOutcomes(upload(s, [pay([inOf(s.coins[2])], 2_000).full, pay([out0(c2, AMOUNT - 5_000)], 1_000).full]), ["admitted", "admitted"]);
      },
    );
    test(
      "a block undone in progress puts back what its spends removed and dropped",
      func() {
        let s = setup(5);
        // A is mined as it is, C's first outpoint by C2; D is C's child.
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1]), inOf(s.coins[3])], 1_000);
        let d = pay([out0(c, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, c.full, d.full]), ["admitted", "admitted", "admitted"]);
        let st0 = s.pool.status();
        let sum0 = s.pool.summary(0);
        let byRate0 = s.pool.page(s.w.chain, #fee_rate, true, 0, 10);
        let byTime0 = s.pool.page(s.w.chain, #first_seen, false, 0, 10);
        let parent = (s.w.tip, s.w.height);
        let c2 = pay([inOf(s.coins[1])], 5_000);
        // One more transaction, to pause in.
        let fan = pay([inOf(s.coins[2])], 1_000);
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(42), true);
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
        // Stored; then the coinbase (2 outputs), A and C2 applied, and the
        // last transaction's input: paused before its output.
        ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
        assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(7)) == null;
        switch (BlockEngine.status(s.w.eng()).in_progress) {
          case (?p) assert p.applied == 3;
          case null Runtime.trap("nothing in progress");
        };
        assert not has(s, a.txid) and not has(s, c.txid) and not has(s, d.txid);
        // Out of the summary and the pages too.
        let sum1 = s.pool.summary(0);
        assert sum1.count == 0 and sum1.vsize == 0 and sum1.oldest == null;
        assert sum1.bands.all(func(b : Mempool.Band) : Bool = b.count == 0 and b.vsize == 0);
        assert s.pool.page(s.w.chain, #vsize, true, 0, 10).rows.size() == 0;
        // C's other outpoint stays reserved for it while the block is in
        // progress: not the mempool's spender of it (an upload spending it
        // is its conflict, kept: "conflicts kept").
        assert s.pool.spender(s.w.chain, s.coins[3].txid, s.coins[3].vout) == null;
        // An output of the block in progress (C2's) isn't spendable yet.
        expectOutcomes(upload(s, [pay([out0(c2, AMOUNT - 5_000)], 1_000).full]), ["bad-txns-inputs-missingorspent"]);
        // What the block removed and dropped still counts against the cap.
        let cap = s.pool.cap;
        s.pool.cap := st0.bytes;
        expectOutcomes(upload(s, [pay([inOf(s.coins[4])], 1_000).full]), ["mempool full"]);
        s.pool.cap := cap;
        // Displaced by two headers on its parent: undone, and the three are back.
        var prev = parent.0;
        for (i in Nat.range(0, 2)) {
          let h = B.mkBlock(SHA, prev, parent.1 + 1 + i, [(1 + i, W.p2wpkh(900 + i))], [], false);
          B.addHeader(SHA, s.w.chain, h);
          s.w.raw.syncSet(s.w.chain, ?s.w.eng());
          prev := h.hash;
        };
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        assert BlockEngine.status(s.w.eng()).in_progress == null;
        assert has(s, a.txid) and has(s, c.txid) and has(s, d.txid);
        let st = s.pool.status();
        assert st.count == 3 and st.bytes == st0.bytes and st.fees == st0.fees and st.removed == 0 and st.dropped == 0;
        // The summary and the pages as before, each in its place again: an
        // entry put back keeps its admission's number.
        assert s.pool.summary(0) == sum0;
        assert s.pool.page(s.w.chain, #fee_rate, true, 0, 10) == byRate0;
        assert s.pool.page(s.w.chain, #first_seen, false, 0, 10) == byTime0;
        assert s.pool.spender(s.w.chain, c.txid, 0) == ?(d.txid, 0);
        assert s.pool.spender(s.w.chain, s.coins[3].txid, s.coins[3].vout) == ?(c.txid, 1);
        switch (s.pool.family(c.txid)) {
          case (?f) assert f.children == [d.txid] and f.descendants == 1;
          case null assert false;
        };
      },
    );
    test(
      "a block in progress keeps room in a family for the parent it mined",
      func() {
        for (finish in [false, true].values()) {
          let s = setup(2);
          let chain = List.empty<B.Tx>();
          var prev = inOf(s.coins[0]);
          for (i in Nat.range(0, 25)) {
            let t = pay([prev], 1_000);
            chain.add(t);
            prev := out0(t, prev.2 - 1_000);
          };
          let a = chain.at(0);
          for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
          let parent = (s.w.tip, s.w.height);
          // A block mines A, and one more transaction to pause in.
          let fan = pay([inOf(s.coins[1])], 1_000);
          let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(if finish 71 else 70), true);
          B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
          ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
          assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(5)) == null;
          switch (BlockEngine.status(s.w.eng()).in_progress) {
            case (?p) assert p.applied == 2;
            case null Runtime.trap("nothing in progress");
          };
          assert not has(s, a.txid);
          // Y, a child of the last descendant, would have 25 ancestors with
          // A, which an undo puts back.
          let y = pay([prev], 1_000);
          expectOutcomes(upload(s, [y.full]), ["too many unconfirmed ancestors"]);
          if (finish) {
            // Applied whole: A is confirmed, and Y has 24.
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            expectOutcomes(upload(s, [y.full]), ["admitted"]);
          } else {
            // Undone: A is back, with its 24 descendants.
            var h = parent.0;
            for (i in Nat.range(0, 2)) {
              let hd = B.mkBlock(SHA, h, parent.1 + 1 + i, [(1 + i, W.p2wpkh(910 + i))], [], false);
              B.addHeader(SHA, s.w.chain, hd);
              s.w.raw.syncSet(s.w.chain, ?s.w.eng());
              h := hd.hash;
            };
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            assert has(s, a.txid) and s.pool.status().count == 25;
            switch (s.pool.family(a.txid)) {
              case (?f) assert f.descendants == 24;
              case null assert false;
            };
          };
        };
      },
    );
    test(
      "a known transaction gone while the batch waited is rejected",
      func() {
        let s = setup(3);
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        let b = pay([inOf(s.coins[2])], 1_000);
        let before = base(s.w);
        let items = s.pool.filter(before, SHA, [a.full, c.full, b.full], true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        // While the verifier answers, a block mines A, and C2, which spends
        // C's input.
        let c2 = pay([inOf(s.coins[1])], 5_000);
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000)], W.p2wpkh(72), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and not has(s, c.txid);
        expectOutcomes(s.pool.admit(before, base(s.w), SHA, items, col, verdicts, 0, func() = false), ["txn-already-known: in a block", "bad-txns-inputs-missingorspent", "admitted"]);
      },
    );
    test(
      "a parent back after an undo has its child again",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let m = s.w.mark();
        let parent = (s.w.tip, s.w.height);
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(43), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and has(s, b.txid);
        // A longer branch without A: the block is undone, A's outputs leave
        // the set, and A comes back through an upload.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(44), false);
        let e2 = s.w.blockOf([], W.p2wpkh(45), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        assert s.w.raw.newest == ?(e2.hash, parent.1 + 2);
        // The typed query: B waits, its prevout as it was admitted (2d
        // keeps it with the entry), its fee known.
        let waiting = Query.tx(reads(s, Query.REPLY_BYTES), b.txid);
        assert waiting.prevouts_missing == null and waiting.fee == ?1_000;
        // Its package is its own (2e): A is in no block, nor in the mempool.
        assert (do ? { waiting.mempool!.view!.package_fee }) == ?1_000;
        assert bodyOf(waiting).inputs[0].prevout == ?{ value = (AMOUNT - 1_000 : Nat).toNat64(); script = SCRIPT };
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        let back = Query.tx(reads(s, Query.REPLY_BYTES), b.txid);
        assert back.prevouts_missing == null and bodyOf(back).inputs[0].prevout != null;
        // A back: B's package has it again.
        assert (do ? { back.mempool!.view!.package_fee }) == ?2_000;
        switch (s.pool.family(a.txid)) {
          case (?f) assert f.children == [b.txid] and f.descendants == 1;
          case null assert false;
        };
        // Admitted twice, listed once.
        let (_, recent) = route(s, "/api/mempool/recent");
        assert occurrences(recent, hex(a.txid)) == 1 and occurrences(recent, hex(b.txid)) == 1;
        // A block spending A's input another way drops A and B with it.
        let a2 = pay([inOf(s.coins[0])], 7_000);
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 7_000 : Nat, SCRIPT)], 7_000)], W.p2wpkh(46), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and not has(s, b.txid);
        assert s.pool.status().count == 0 and s.pool.status().bytes == 0;
      },
    );
    test(
      "a parent back after an undo, at the limits: a chain of 25 again",
      func() {
        let s = setup(1);
        let chain = List.empty<B.Tx>();
        var prev = inOf(s.coins[0]);
        for (i in Nat.range(0, 25)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let a = chain.at(0);
        for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(53), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(54), false);
        let e2 = s.w.blockOf([], W.p2wpkh(55), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // The filter, as the precheck: with A back first in the batch, a
        // child of the last descendant would have 25 ancestors.
        let y = pay([prev], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [a.full, y.full], true, func() = false);
        assert (switch (items[0].outcome, items[1].outcome) { case (#ok _, #rejected r) r.contains(#text "too many unconfirmed ancestors"); case _ false });
        // And with Y first: A would have Y as its 25th descendant.
        let items2 = s.pool.filter(base(s.w), SHA, [y.full, a.full], true, func() = false);
        assert (switch (items2[0].outcome, items2[1].outcome) { case (#ok _, #rejected r) r.contains(#text "too many descendants"); case _ false });
        // A back: 24 descendants, the last with 24 ancestors.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        switch (s.pool.family(a.txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "parents back after an undo whose descendants overlap: counted once",
      func() {
        let s = setup(1);
        // P pays two outputs; A spends one; C spends A's and P's other;
        // 12 more after C. P's family is 15.
        let half = AMOUNT / 2;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let a = pay([(p.txid, 0, half)], 1_000);
        let c = pay([(a.txid, 0, half - 1_000 : Nat), (p.txid, 1, half - 1_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(c, 2 * half - 3_000 : Nat);
        for (i in Nat.range(0, 12)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [p.full, a.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines P and A; undone, they come back together.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(56), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and not has(s, a.txid) and has(s, c.txid);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(57), false);
        let e2 = s.w.blockOf([], W.p2wpkh(58), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // C and its 12 are P's and A's descendants both: P's family is
        // 15 again, not 28.
        expectOutcomes(upload(s, [p.full, a.full]), ["admitted", "admitted"]);
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.descendants == 14;
          case null assert false;
        };
        // And one at a time, through the store's counts.
        let m2 = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(59), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m2);
        let f1 = s.w.blockOf([], W.p2wpkh(60), false);
        let f2 = s.w.blockOf([], W.p2wpkh(61), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(f1, 10, 10_000_000);
        ignore s.w.upload(f2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert s.pool.status().count == 15;
      },
    );
    test(
      "a batch of parents back after an undo, sharing descendants through each other",
      func() {
        let s = setup(1);
        // P pays two outputs; X spends one, A the other; C spends X's and
        // A's; 12 more after C. P's family is 16.
        let half = AMOUNT / 2;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let x = pay([(p.txid, 0, half)], 1_000);
        let a = pay([(p.txid, 1, half - 1_000 : Nat)], 1_000);
        let c = pay([(x.txid, 0, half - 1_000 : Nat), (a.txid, 0, half - 2_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(c, 2 * half - 4_000 : Nat);
        for (i in Nat.range(0, 12)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [p.full, x.full, a.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines P, X and A; undone, they come back in one batch.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (x, [(half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(62), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and not has(s, x.txid) and not has(s, a.txid) and has(s, c.txid);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(63), false);
        let e2 = s.w.blockOf([], W.p2wpkh(64), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // C and its 12 reach P through X and through A: counted once.
        expectOutcomes(upload(s, [p.full, x.full, a.full]), ["admitted", "admitted", "admitted"]);
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.descendants == 15;
          case null assert false;
        };
      },
    );
    test(
      "a parent back after an undo has the batch's earlier descendants",
      func() {
        let s = setup(1);
        // R pays two outputs; 23 in a chain after its first.
        let half = AMOUNT / 2;
        let r = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let chain = List.empty<B.Tx>();
        var prev = (r.txid, 0, half);
        for (i in Nat.range(0, 23)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        for (v in upload(s, [r.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full))).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(r, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(73), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(74), false);
        let e2 = s.w.blockOf([], W.p2wpkh(75), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // Y extends the chain, R comes back, X spends R's other output:
        // R's 23, Y and X are 25 descendants, one too many.
        let y = pay([prev], 1_000);
        let x = pay([(r.txid, 1, half - 1_000 : Nat)], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [y.full, r.full, x.full], true, func() = false);
        assert (switch (items[0].outcome, items[1].outcome, items[2].outcome) { case (#ok _, #ok _, #rejected t) t.contains(#text "too many descendants of an ancestor"); case _ false });
        expectOutcomes(upload(s, [y.full, r.full, x.full]), ["admitted", "admitted", "too many descendants of an ancestor"]);
      },
    );
    test(
      "parents back after an undo, after a batch descendant: counted once",
      func() {
        let s = setup(1);
        // R pays D0 and A; D1 spends D0's and A's outputs; D2 to D21 after
        // it. R's family is 24.
        let half = AMOUNT / 2;
        let r = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let d0 = pay([(r.txid, 0, half)], 1_000);
        let a = pay([(r.txid, 1, half - 1_000 : Nat)], 1_000);
        let d1 = pay([out0(d0, half - 1_000 : Nat), out0(a, half - 2_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(d1, 2 * half - 4_000 : Nat);
        for (i in Nat.range(0, 20)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [r.full, d0.full, a.full, d1.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines R and A; undone, they come back after Y, which
        // extends D21.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(r, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(76), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(77), false);
        let e2 = s.w.blockOf([], W.p2wpkh(78), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // R's family with Y and A is 25: Y, R's through R's return, isn't
        // counted again for A.
        let y = pay([prev], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [y.full, r.full, a.full], true, func() = false);
        for (it in items.values()) assert (switch (it.outcome) { case (#ok _) true; case _ false });
        expectOutcomes(upload(s, [y.full, r.full, a.full]), ["admitted", "admitted", "admitted"]);
        switch (s.pool.family(r.txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "a parent back after two undos reaches the mempool through the batch",
      func() {
        for (n in [21, 20].values()) {
          let s = setup(1);
          // A pays P and X; P, R, C and n after C in a chain.
          let half = AMOUNT / 2;
          let a = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
          let p = pay([(a.txid, 0, half)], 1_000);
          let r = pay([out0(p, half - 1_000 : Nat)], 1_000);
          let c = pay([out0(r, half - 2_000 : Nat)], 1_000);
          let chain = List.empty<B.Tx>();
          var prev = out0(c, half - 3_000 : Nat);
          for (i in Nat.range(0, n)) {
            let t = pay([prev], 1_000);
            chain.add(t);
            prev := out0(t, prev.2 - 1_000);
          };
          let all = [a.full, p.full, r.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
          for (v in upload(s, all).values()) assert v.outcome == #admitted;
          // A block mines A, the next P and R.
          let m1 = s.w.mark();
          ignore s.w.upload(s.w.blockOf([(a, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(79), true), 10, 10_000_000);
          s.w.notHalted();
          let m2 = s.w.mark();
          ignore s.w.upload(s.w.blockOf([(p, [(half - 1_000 : Nat, SCRIPT)], 1_000), (r, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(80), true), 10, 10_000_000);
          s.w.notHalted();
          // The second undone: P comes back, R doesn't.
          s.w.back(m2);
          let e1 = s.w.blockOf([], W.p2wpkh(81), false);
          let e2 = s.w.blockOf([], W.p2wpkh(82), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          ignore s.w.upload(e1, 10, 10_000_000);
          ignore s.w.upload(e2, 10, 10_000_000);
          s.w.notHalted();
          expectOutcomes(upload(s, [p.full]), ["admitted"]);
          // The first undone too: P waits for A.
          s.w.back(m1);
          let fs = Array.tabulate<B.Blk>(4, func i = s.w.blockOf([], W.p2wpkh(83 + i), false));
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          for (f in fs.values()) ignore s.w.upload(f, 10, 10_000_000);
          s.w.notHalted();
          assert has(s, p.txid) and has(s, c.txid) and not has(s, a.txid) and not has(s, r.txid);
          // [R, A, X]: A reaches C and its n through R, in the batch. With
          // X, A's family is n + 5.
          let x = pay([(a.txid, 1, half - 1_000 : Nat)], 1_000);
          let items = s.pool.filter(base(s.w), SHA, [r.full, a.full, x.full], true, func() = false);
          let expected = if (n == 21) ["admitted", "admitted", "too many descendants of an ancestor"] else ["admitted", "admitted", "admitted"];
          assert (switch (items[0].outcome, items[1].outcome, items[2].outcome) { case (#ok _, #ok _, #rejected t) n == 21 and t.contains(#text "too many descendants of an ancestor"); case (#ok _, #ok _, #ok _) n == 20; case _ false });
          expectOutcomes(upload(s, [r.full, a.full, x.full]), expected);
        };
      },
    );
    test(
      "a parent back after an undo, over the descendant limit",
      func() {
        let s = setup(1);
        // A and 24 descendants: the limit.
        let chain = List.empty<B.Tx>();
        var prev = inOf(s.coins[0]);
        for (i in Nat.range(0, 25)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let a = chain.at(0);
        for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(50), true), 10, 10_000_000);
        s.w.notHalted();
        // Without A, the chain has room for one more.
        expectOutcomes(upload(s, [pay([prev], 1_000).full]), ["admitted"]);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(51), false);
        let e2 = s.w.blockOf([], W.p2wpkh(52), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // A back would have 25 descendants.
        expectOutcomes(upload(s, [a.full]), ["too-long-mempool-chain: too many descendants"]);
        assert not has(s, a.txid) and s.pool.status().count == 25;
      },
    );
    test(
      "a block indexed while the verifier answers: rejected in the callback",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let before = base(s.w);
        let items = s.pool.filter(before, SHA, [a.full], true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        // The txid upload indexes a block holding A; the set doesn't move.
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(47), true);
        expectOutcomes(s.pool.admit(before, base(s.w), SHA, items, col, verdicts, 0, func() = false), ["txn-already-known: in a block"]);
        assert not has(s, a.txid);
      },
    );
    test(
      "a block holding a mempool transaction with another witness",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = Sign.spendP2wpkhNonce(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT)], 5);
        assert a2.txid == a.txid and a2.wtxid != a.wtxid;
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        let blk = s.w.blockOf([(a2, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(48), true);
        // Txids complete, wtxids not yet: confirmed, the witness unknown.
        switch (s.pool.info(s.w.chain, s.w.raw, a.txid, func() = false)) {
          case (?i) assert i.status == #confirmed { height = blk.height; same_witness = null } and i.wtxid == a.wtxid;
          case null assert false;
        };
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
        switch (s.pool.info(s.w.chain, s.w.raw, a.txid, func() = false)) {
          case (?i) assert i.status == #confirmed { height = blk.height; same_witness = ?false };
          case null assert false;
        };
      },
    );
  },
);

// --- Routes ---------------------------------------------------------------

suite(
  "routes",
  func() {
    test(
      "a mempool transaction, its outspends, the mempool's txids and recent",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        expectRoute(s, "/api/tx/" # hex(a.txid), 200, "\"status\":{\"confirmed\":false}");
        expectRoute(s, "/api/tx/" # hex(a.txid), 200, "\"fee\":1000");
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/hex", 200, Header.bytesToHex(a.full));
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/status", 200, "{\"confirmed\":false}");
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/outspend/0", 200, "\"txid\":\"" # hex(b.txid) # "\",\"vin\":0,\"status\":{\"confirmed\":false}");
        expectRoute(s, "/api/tx/" # hex(b.txid) # "/outspends", 200, "[{\"spent\":false}]");
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/outspend/1", 404, "output not found");
        // The funding transaction's output, spent in the mempool.
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/outspend/" # s.coins[0].vout.toText(), 200, "\"txid\":\"" # hex(a.txid) # "\"");
        expectRoute(s, "/api/mempool/txids", 200, hex(a.txid));
        expectRoute(s, "/api/mempool/txids", 200, hex(b.txid));
        expectRoute(s, "/api/mempool/recent", 200, "[{\"txid\":\"" # hex(b.txid) # "\",\"fee\":1000,");
        let page = s.pool.txids(null, 1);
        assert page.txids.size() == 1 and page.next != null;
        switch (page.next) {
          case (?n) assert s.pool.txids(?n, 10).txids.size() == 1 and s.pool.txids(?n, 10).next == null;
          case null {};
        };
      },
    );
    test(
      "the typed query: a mempool transaction, a spender in the mempool, the recent",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let r = reads(s, Query.REPLY_BYTES);
        // A: unconfirmed, its prevout the coin in the set, its output spent
        // by B.
        let ta = Query.tx(r, a.txid);
        assert ta.block == null and ta.index == null and ta.fee == ?1_000;
        assert ta.prevouts_missing == null and ta.spent_missing == null;
        let ba = bodyOf(ta);
        switch (ta.mempool) {
          case (?m) assert m.first_seen == 0 and m.vsize == (ba.weight + 3) / 4;
          case null assert false;
        };
        assert ba.inputs[0].prevout == ?{ value = AMOUNT.toNat64(); script = SCRIPT };
        assert ba.outputs[0].spent == ?false and ba.outputs[0].spender == ?{ txid = b.txid; vin = 0; height = null };
        // B: its prevout A's output, in the mempool; its output unspent.
        let bb = bodyOf(Query.tx(r, b.txid));
        assert bb.inputs[0].prevout == ?{ value = (AMOUNT - 1_000 : Nat).toNat64(); script = SCRIPT };
        assert bb.outputs[0].spent == ?false and bb.outputs[0].spender == null;
        // The coin, confirmed: unspent in the set, spent in the mempool.
        let o = bodyOf(Query.tx(r, s.coins[0].txid)).outputs[s.coins[0].vout];
        assert o.spent == ?false and o.spender == ?{ txid = a.txid; vin = 0; height = null };
        // The recent, newest first.
        let rec = recentOf(s);
        assert rec.size() == 2 and rec[0].txid == b.txid and rec[1].txid == a.txid;
        assert rec[1].fee == 1_000 and rec[1].value == AMOUNT - 1_000 and rec[1].first_seen == 0;
        // Held nowhere.
        switch (Query.tx(r, B.fill(32, 7)).body) {
          case (#err(#not_found t)) assert t.contains(#text "nor in the mempool");
          case _ assert false;
        };
        // A spender over the bytes left: the outputs' flags left out.
        let tight = Query.tx(reads(s, Query.bodyBytes(a.full.size()) + Query.PREVOUT_BYTES + SCRIPT.size() + 10), a.txid);
        switch (tight.spent_missing) {
          case (?(#too_large _)) {};
          case _ assert false;
        };
        assert tight.prevouts_missing == null and bodyOf(tight).outputs[0].spent == null and bodyOf(tight).outputs[0].spender == null;
      },
    );
    test(
      "confirmed before it's applied: out of the lists, a confirmed spender",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(49), true);
        let (_, ids) = route(s, "/api/mempool/txids");
        assert not ids.contains(#text (hex(a.txid))) and ids.contains(#text (hex(b.txid)));
        let (_, recent) = route(s, "/api/mempool/recent");
        assert not recent.contains(#text (hex(a.txid))) and recent.contains(#text (hex(b.txid)));
        // The funding output's spender is A, in the block now.
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/outspend/" # s.coins[0].vout.toText(), 200, "\"txid\":\"" # hex(a.txid) # "\",\"vin\":0,\"status\":{\"confirmed\":true,\"block_height\":" # blk.height.toText());
        // The candid list is the store's: A is there until it's applied.
        assert s.pool.txids(null, 10).txids.size() == 2;
        // The typed query: A in its block, a spender confirmed there; B
        // still unconfirmed, its prevout A's output.
        let r = reads(s, Query.REPLY_BYTES);
        let ta = Query.tx(r, a.txid);
        assert ta.mempool == null and ta.block != null;
        let o = bodyOf(Query.tx(r, s.coins[0].txid)).outputs[s.coins[0].vout];
        assert o.spent == ?false and o.spender == ?{ txid = a.txid; vin = 0; height = ?blk.height };
        let tb = Query.tx(r, b.txid);
        assert tb.mempool != null and bodyOf(tb).inputs[0].prevout != null;
        let rec = recentOf(s);
        assert rec.size() == 1 and rec[0].txid == b.txid;
      },
    );
  },
);

// --- The Mempool page ----------------------------------------------------

let MIN : Int = 60_000_000_000;

func entryOf(s : Setup, txid : Blob) : Mempool.Entry = switch (s.pool.get(txid)) {
  case (?e) e;
  case null Runtime.trap("not in the store");
};

func txidsOf(p : Mempool.Page) : [Blob] = p.rows.map<Mempool.Row, Blob>(func r = r.txid);

suite(
  "the Mempool page",
  func() {
    test(
      "the summary: totals, the oldest, the fee-rate bands, the admissions per minute",
      func() {
        let s = setup(5);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 300);
        let c = pay([inOf(s.coins[2]), inOf(s.coins[3])], 20_000);
        let d = pay([out0(a, AMOUNT - 1_000)], 50);
        expectOutcomes(uploadAt(s, [a.full, b.full], 10 * MIN + 5_000_000_000), ["admitted", "admitted"]);
        expectOutcomes(uploadAt(s, [c.full], 11 * MIN), ["admitted"]);
        expectOutcomes(uploadAt(s, [d.full], 12 * MIN + 59_000_000_000), ["admitted"]);
        let es = [a, b, c, d].map<B.Tx, Mempool.Entry>(func t = entryOf(s, t.txid));
        let sum = s.pool.summary(12 * MIN + 59_999_999_999);
        var vsize = 0;
        var fees = 0;
        for (e in es.values()) { vsize += e.vsize; fees += e.fee };
        assert sum.count == 4 and sum.vsize == vsize and sum.fees == fees and sum.bytes == s.pool.status().bytes;
        assert sum.oldest == ?(10 * MIN + 5_000_000_000);
        // Each in its own fee rate's band: C over 100 sat/vB, A from 8, B
        // from 2, D from 0.4.
        assert sum.bands.size() == Mempool.BANDS.size();
        let expected = Array.tabulate<Mempool.Band>(
          Mempool.BANDS.size(),
          func i {
            var count = 0;
            var v = 0;
            for (e in es.values()) if (Mempool.bandOf(Mempool.rateOf(e.fee, e.vsize)) == i) { count += 1; v += e.vsize };
            { rate = Mempool.BANDS[i]; count; vsize = v };
          },
        );
        assert sum.bands == expected;
        let bandAt = func(rate : Nat) : Mempool.Band = sum.bands[Mempool.bandOf(rate)];
        assert bandAt(100_000).count == 1 and bandAt(8_000).count == 1 and bandAt(2_000).count == 1 and bandAt(400).count == 1;
        assert Mempool.bandOf(0) == 0 and Mempool.bandOf(199) == 0 and Mempool.bandOf(200) == 1 and Mempool.bandOf(5_000_000) == Mempool.BANDS.size() - 1;
        // Per minute, the oldest first, the current one last.
        assert sum.incoming == [
          { start = 10 * MIN; count = 2; vsize = es[0].vsize + es[1].vsize },
          { start = 11 * MIN; count = 1; vsize = es[2].vsize },
          { start = 12 * MIN; count = 1; vsize = es[3].vsize },
        ];
        // 30 minutes on, minute 10 has left the window, 12 is its first.
        assert s.pool.summary(41 * MIN).incoming == [{ start = 12 * MIN; count = 1; vsize = es[3].vsize }];
        // Minute 40 takes minute 10's slot, which starts over: its window
        // is minutes 11 to 40.
        let e = pay([inOf(s.coins[4])], 1_000);
        expectOutcomes(uploadAt(s, [e.full], 40 * MIN), ["admitted"]);
        assert s.pool.summary(40 * MIN).incoming == [
          { start = 11 * MIN; count = 1; vsize = es[2].vsize },
          { start = 12 * MIN; count = 1; vsize = es[3].vsize },
          { start = 40 * MIN; count = 1; vsize = entryOf(s, e.txid).vsize },
        ];
        // The oldest is still A.
        assert s.pool.summary(40 * MIN).oldest == ?(10 * MIN + 5_000_000_000);
      },
    );
    test(
      "the pages: by first seen, fee rate and vsize, both ways, from an offset",
      func() {
        let s = setup(4);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 300);
        let c = pay([inOf(s.coins[2]), inOf(s.coins[3])], 20_000);
        let d = pay([out0(a, AMOUNT - 1_000)], 50);
        expectOutcomes(uploadAt(s, [a.full, b.full], MIN), ["admitted", "admitted"]);
        expectOutcomes(uploadAt(s, [c.full, d.full], 2 * MIN), ["admitted", "admitted"]);
        let page = func(sort : Mempool.Sort, descending : Bool, offset : Nat, limit : Nat) : [Blob] = txidsOf(s.pool.page(s.w.chain, sort, descending, offset, limit));
        // First seen: admission order, a batch's in its order.
        assert page(#first_seen, true, 0, 10) == [d.txid, c.txid, b.txid, a.txid];
        assert page(#first_seen, false, 0, 10) == [a.txid, b.txid, c.txid, d.txid];
        // Fee rate: C, A, B, D.
        assert page(#fee_rate, true, 0, 10) == [c.txid, a.txid, b.txid, d.txid];
        assert page(#fee_rate, false, 0, 10) == [d.txid, b.txid, a.txid, c.txid];
        // vsize: C's two inputs; the rest are alike, in admission order.
        assert page(#vsize, true, 0, 10) == [c.txid, d.txid, b.txid, a.txid];
        assert page(#vsize, false, 0, 10) == [a.txid, b.txid, d.txid, c.txid];
        // From an offset, a limit; past the end, nothing.
        let p = s.pool.page(s.w.chain, #first_seen, true, 1, 2);
        assert p.total == 4 and p.offset == 1 and txidsOf(p) == [c.txid, b.txid];
        assert page(#first_seen, true, 4, 10) == [] and page(#fee_rate, true, 0, 0) == [];
        // A row's fields.
        let ra = s.pool.page(s.w.chain, #first_seen, false, 0, 1).rows[0];
        let ea = entryOf(s, a.txid);
        assert ra == { txid = a.txid; first_seen = MIN; fee = 1_000; vsize = ea.vsize; value = AMOUNT - 1_000; block = null };
        // A block holding A, its txids complete: A's row names it until
        // it's applied, then A leaves the pages and the summary.
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(50), true);
        assert s.pool.page(s.w.chain, #first_seen, false, 0, 1).rows[0].block == ?blk.height;
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert page(#first_seen, true, 0, 10) == [d.txid, c.txid, b.txid];
        assert page(#fee_rate, true, 0, 10) == [c.txid, b.txid, d.txid];
        assert page(#vsize, false, 0, 10) == [b.txid, d.txid, c.txid];
        let sum = s.pool.summary(2 * MIN);
        assert sum.count == 3 and sum.oldest == ?MIN and sum.bands[Mempool.bandOf(Mempool.rateOf(1_000, ea.vsize))].count == 0;
        var n = 0;
        for (band in sum.bands.values()) n += band.count;
        assert n == 3;
        // The admissions per minute stay: they were admitted.
        assert sum.incoming[0].count == 2;
      },
    );
  },
);

// --- Conflicts kept (step 2d) --------------------------------------------

let OTHER = Sign.p2wpkh(0x5eed_9999);
let SEC : Int = 1_000_000_000;

// A version spending `ins` to OTHER, `fee` left over: a double-spend of
// one that pays SCRIPT.
func payOther(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, OTHER)]);
};

func conflictsOf(s : Setup, txid : Blob) : ?Esplora.Conflicts = s.pool.conflicts(s.w.chain, txid, s.clock.ns);

func statusOf(s : Setup, txid : Blob) : ?Esplora.ConflictStatus = do ? { conflictsOf(s, txid)!.status };

func entryOf2(s : Setup, txid : Blob) : Mempool.Entry = switch (s.pool.get(txid)) {
  case (?e) e;
  case null Runtime.trap("not in the mempool");
};

func outs(l : [(Nat, Blob)]) : [BitcoinTx.Output] = l.map<(Nat, Blob), BitcoinTx.Output>(func((v, script)) = { value = v.toNat64(); script });

// The block engine's pause in a block of `txs` (with a last transaction
// `fan`, to pause in): stored, then applied up to `fan`'s input.
func pauseIn(s : Setup, txs : [W.Paid], steps : Nat, applied : Nat) : B.Blk {
  let blk = s.w.blockOf(txs, W.p2wpkh(60 + txs.size()), true);
  B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
  ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
  assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(steps)) == null;
  switch (BlockEngine.status(s.w.eng()).in_progress) {
    case (?p) assert p.applied == applied;
    case null Runtime.trap("nothing in progress");
  };
  blk;
};

// Two headers on `parent`: the block in progress is undone.
func undoBy(s : Setup, parent : (Blob, Nat), seed : Nat) {
  var prev = parent.0;
  for (i in Nat.range(0, 2)) {
    let h = B.mkBlock(SHA, prev, parent.1 + 1 + i, [(1 + i, W.p2wpkh(seed + i))], [], false);
    B.addHeader(SHA, s.w.chain, h);
    s.w.raw.syncSet(s.w.chain, ?s.w.eng());
    prev := h.hash;
  };
  ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
  assert BlockEngine.status(s.w.eng()).in_progress == null;
};

suite(
  "conflicts kept",
  func() {
    test(
      "a fee bump: kept beside the version it replaces, which is outranked",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], 10 * SEC), ["admitted", "admitted"]);
        // Not a conflict yet: nothing to tell.
        assert conflictsOf(s, a.txid) == null;
        expectOutcomes(uploadAt(s, [a2.full], 70 * SEC), ["admitted"]);
        assert has(s, a.txid) and has(s, a2.txid) and s.pool.status().count == 3;
        // The mempool's spender of the coin: the version ranked first.
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a2.txid, 0);
        let e2 = entryOf2(s, a2.txid);
        assert e2.replaces == [a.txid] and not e2.coreRefuses;
        let ea = entryOf2(s, a.txid);
        switch (conflictsOf(s, a.txid)) {
          case (?c) {
            assert c.status == #replaced { by = a2.txid; height = null; via = null };
            assert c.replaced_by == ?a2.txid and c.replaces == [] and not c.core_would_refuse;
            assert c.versions == [{ txid = a2.txid; first_seen = 70 * SEC; fee = 2_000; vsize = e2.vsize; value = AMOUNT - 2_000; relation = #fee_bump; state = #pending }];
          };
          case null assert false;
        };
        switch (conflictsOf(s, a2.txid)) {
          case (?c) {
            assert c.status == #pending and c.replaces == [a.txid] and c.replaced_by == null;
            assert c.versions == [{ txid = a.txid; first_seen = 10 * SEC; fee = 1_000; vsize = ea.vsize; value = AMOUNT - 1_000; relation = #fee_bump; state = #outranked }];
          };
          case null assert false;
        };
        // The routes.
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"replaced\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":null,\"via\":null");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"status\":\"pending\"");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"replaces\":[\"" # hex(a.txid) # "\"]");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"relation\":\"fee-bump\",\"status\":\"outranked\"");
        // A mempool transaction without conflicts, a confirmed one, an
        // unknown one.
        expectRoute(s, "/api/tx/" # hex(b.txid) # "/conflicts", 200, "\"status\":\"pending\",\"by\":null");
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/conflicts", 200, "\"status\":\"confirmed\"");
        expectRoute(s, "/api/tx/" # hex(Sha256.fromBlob(#sha256, "nothing")) # "/conflicts", 404, "");
        // mempool.space's: the tree from the latest version, and the list.
        let tree = "{\"replacements\":{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\",\"fee\":2000";
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, tree);
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"replaces\":null}");
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, tree);
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"interval\":60,");
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"replaces\":[\"" # hex(a.txid) # "\"]}");
        expectRoute(s, "/api/v1/tx/" # hex(b.txid) # "/rbf", 200, "{\"replacements\":null,\"replaces\":null}");
        expectRoute(s, "/api/v1/replacements", 200, "[{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\"");
        expectRoute(s, "/api/mempool/replacements", 200, "[{\"txid\":\"" # hex(a2.txid) # "\",\"replaces\":[\"" # hex(a.txid) # "\"],\"double_spend\":false,\"core_would_refuse\":false,\"first_seen\":70,");
        // Both are in the routes' view; /mempool/txids lists both.
        expectRoute(s, "/api/tx/" # hex(a.txid), 200, "\"confirmed\":false");
        let (_, txids) = route(s, "/api/mempool/txids");
        assert occurrences(txids, hex(a.txid)) == 1 and occurrences(txids, hex(a2.txid)) == 1;
        // The typed query.
        switch (Query.tx(reads(s, Query.REPLY_BYTES), a.txid).conflicts) {
          case (?c) assert c.status == #replaced { by = a2.txid; height = null; via = null };
          case null assert false;
        };
        assert Query.tx(reads(s, Query.REPLY_BYTES), b.txid).conflicts == null;
      },
    );
    test(
      "a double-spend, told by its outputs; one at a lower fee rate is outranked, labeled",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let d = payOther([inOf(s.coins[0])], 3_000);
        let low = payOther([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        expectOutcomes(upload(s, [low.full]), ["admitted"]);
        assert statusOf(s, a.txid) == ?#double_spent { by = d.txid; height = null; via = null };
        assert statusOf(s, d.txid) == ?#pending;
        // Low pays OTHER, as D does, more: D is a fee bump of it, as the
        // outputs tell it.
        assert statusOf(s, low.txid) == ?#replaced { by = d.txid; height = null; via = null };
        let el = entryOf2(s, low.txid);
        assert el.replaces == [] and el.coreRefuses;
        assert entryOf2(s, d.txid).replaces == [a.txid];
        switch (conflictsOf(s, d.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.Relation, Esplora.VersionState)>(func v = (v.txid, v.relation, v.state)) == [(a.txid, #double_spend, #outranked), (low.txid, #fee_bump, #outranked)];
          case null assert false;
        };
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"double-spent\"");
        expectRoute(s, "/api/tx/" # hex(low.txid) # "/conflicts", 200, "\"core_would_refuse\":true");
        expectRoute(s, "/api/mempool/replacements", 200, "\"double_spend\":true");
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"doubleSpend\":true");
      },
    );
    test(
      "Core's rules, as a label: a higher fee rate that doesn't pay for the descendants",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 1_500);
        expectOutcomes(upload(s, [a.full, ac.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        // It replaces A (its own rate is higher), and Core, which would
        // evict A's child with it, would refuse it (rule 3).
        let e2 = entryOf2(s, a2.txid);
        assert e2.replaces == [a.txid] and e2.coreRefuses;
        // A's child loses with A.
        assert statusOf(s, ac.txid) == ?#replaced { by = a2.txid; height = null; via = ?a.txid };
        assert has(s, ac.txid);
      },
    );
    test(
      "the group keeps 25 versions: a 26th ranked last is refused; ranked first, it evicts the last with its descendants",
      func() {
        let s = setup(1);
        let vs = Array.tabulate<B.Tx>(25, func i = pay([inOf(s.coins[0])], 1_000 * (i + 1)));
        for (v in vs.values()) expectOutcomes(upload(s, [v.full]), ["admitted"]);
        let child = pay([out0(vs[0], AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [child.full]), ["admitted"]);
        assert s.pool.status().count == 26;
        // Each replaced the one before.
        assert entryOf2(s, vs[24].txid).replaces == [vs[23].txid];
        let low = pay([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [low.full]), ["its conflict group keeps 25 versions"]);
        assert not inspect(s, [low.full]);
        let high = pay([inOf(s.coins[0])], 30_000);
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        assert not has(s, vs[0].txid) and not has(s, child.txid) and has(s, vs[1].txid);
        let st = s.pool.status();
        assert st.count == 25 and st.evicted == 2;
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(high.txid, 0);
        // Evicted: out of every view, its outpoint released.
        assert conflictsOf(s, vs[0].txid) == null;
        assert s.pool.spender(s.w.chain, vs[0].txid, 0) == null;
        // The list keeps the 25 latest, newest first.
        let rs = s.pool.replacements(s.clock.ns);
        assert rs.size() == 25 and rs[0].txid == high.txid and rs[0].replaces == [vs[24].txid];
      },
    );
    test(
      "conflicts refused: with a block's transaction, with an ancestor",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        // A block whose txids are complete holds A: its input is spent.
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(62), true);
        expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 5_000).full]), ["a transaction a block holds spends an input"]);
        // X spends C's output and C's input: it conflicts with its parent.
        let x = pay([out0(c, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [x.full]), ["bad-txns-spends-conflicting-tx"]);
      },
    );
    test(
      "a block mines one version: the others are lost with their descendants, kept 24 hours",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let d = payOther([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [a.full, ac.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        let t0 = 1_000 * SEC;
        s.clock.ns := t0;
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(63), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().count == 0;
        let st = s.pool.status();
        assert st.removed == 1 and st.dropped == 3 and st.gone == 4 and st.bytes == 0;
        assert st.gone_bytes == a.full.size() + ac.full.size() + a2.full.size() + d.full.size();
        // Each lost version's status: to A2, at its height; A's child
        // through A.
        let h = ?blk.height;
        assert statusOf(s, a.txid) == ?#replaced { by = a2.txid; height = h; via = null };
        assert statusOf(s, d.txid) == ?#double_spent { by = a2.txid; height = h; via = null };
        assert statusOf(s, ac.txid) == ?#replaced { by = a2.txid; height = h; via = ?a.txid };
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a2.txid, #confirmed { height = blk.height }), (d.txid, #lost)];
          case null assert false;
        };
        // A2, mined: confirmed, with the versions it beat.
        switch (conflictsOf(s, a2.txid)) {
          case (?c) {
            assert c.status == #confirmed { height = blk.height } and c.replaces == [a.txid];
            assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a.txid, #lost), (d.txid, #lost)];
          };
          case null assert false;
        };
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"replaced\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":" # blk.height.toText());
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"mined\":true");
        // Not in the routes' view of the mempool: it never was mined.
        expectRoute(s, "/api/tx/" # hex(a.txid), 404, "");
        // The typed query: its body and prevouts, its outputs never made.
        let q = Query.tx(reads(s, Query.REPLY_BYTES), a.txid);
        assert q.fee == ?1_000 and bodyOf(q).inputs[0].prevout != null and q.mempool != null;
        switch (q.spent_missing, q.conflicts) {
          case (?#not_found _, ?c) assert c.status == #replaced { by = a2.txid; height = h; via = null };
          case _ assert false;
        };
        // 24 hours on, they go (with A2's record).
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [b.full], t0 + Mempool.LOST_KEPT - 1), ["admitted"]);
        assert s.pool.status().gone == 4;
        // At 24 hours, with no write to sweep them: the reads don't see them.
        s.clock.ns := t0 + Mempool.LOST_KEPT;
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, a2.txid) == null and s.pool.status().gone == 4;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "{\"replacements\":null,\"replaces\":null}");
        assert Query.tx(reads(s, Query.REPLY_BYTES), a.txid).mempool == null;
        expectOutcomes(uploadAt(s, [pay([out0(b, AMOUNT - 1_000)], 1_000).full], t0 + Mempool.LOST_KEPT), ["admitted"]);
        assert s.pool.status().gone == 0 and s.pool.status().expired == 4 and s.pool.status().gone_bytes == 0;
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, a2.txid) == null;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
      },
    );
    test(
      "a version a block double-spends is kept past 24 hours, and for a new mempool over the log; a fee bump's loss and a descendant aren't (2d.1)",
      func() {
        let s = setup(3);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let d = payOther([inOf(s.coins[0])], 500);
        let e = pay([inOf(s.coins[1])], 1_000);
        let ec = pay([out0(e, AMOUNT - 1_000)], 1_000);
        // X, never in the mempool, double-spends E.
        let x = payOther([inOf(s.coins[1])], 3_000);
        expectOutcomes(uploadAt(s, [a.full, ac.full, e.full, ec.full], 5 * SEC), ["admitted", "admitted", "admitted", "admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [d.full], 7 * SEC), ["admitted"]);
        let t0 = 1_000 * SEC;
        s.clock.ns := t0;
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000), (x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(63), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        // D and E kept; A, which a fee bump replaced, and the children of A
        // and E aren't.
        let st = s.pool.status();
        func listed(m : Mempool.State, lastSeen : ?Blob) : ?[Blob] = do ? { m.doubleSpends(s.w.chain, lastSeen)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        func recordOf(t : Blob) : Nat = switch (s.pool.log.txs.get(t)) { case (?r) Mempool.recordBytes(r); case null 0 };
        assert st.dropped == 5 and st.double_spends == 2 and st.double_spends_dropped == 0;
        assert st.double_spends_bytes == recordOf(d.txid) + recordOf(e.txid) and recordOf(d.txid) > d.full.size();
        assert listed(s.pool, null) == ?[e.txid, d.txid];
        // Past 24 hours, the kept versions swept: D and E from the log.
        let later = t0 + Mempool.LOST_KEPT;
        expectOutcomes(uploadAt(s, [pay([inOf(s.coins[2])], 1_000).full], later), ["admitted"]);
        s.clock.ns := later;
        assert s.pool.status().gone == 0 and s.pool.status().double_spends == 2;
        let h = ?blk.height;
        assert statusOf(s, d.txid) == ?#double_spent { by = a2.txid; height = h; via = null };
        switch (conflictsOf(s, d.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.Relation, Esplora.VersionState, Nat, Int)>(func v = (v.txid, v.relation, v.state, v.fee, v.first_seen)) == [(a2.txid, #double_spend, #confirmed { height = blk.height }, 2_000, 6 * SEC)];
          case null assert false;
        };
        switch (conflictsOf(s, e.txid)) {
          case (?c) assert c.status == #double_spent { by = x.txid; height = h; via = null } and c.versions == [];
          case null assert false;
        };
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, ac.txid) == null and conflictsOf(s, ec.txid) == null;
        expectRoute(s, "/api/tx/" # hex(d.txid) # "/conflicts", 200, "\"status\":\"double-spent\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":" # blk.height.toText());
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
        // The typed query: D's body, prevouts and fee, its outputs never made.
        let q = Query.tx(reads(s, Query.REPLY_BYTES), d.txid);
        assert q.fee == ?500 and bodyOf(q).inputs[0].prevout != null and (do ? { q.mempool!.first_seen }) == ?(7 * SEC);
        switch (q.spent_missing, q.conflicts) {
          case (?#not_found _, ?c) assert c.status == #double_spent { by = a2.txid; height = h; via = null };
          case _ assert false;
        };
        // The list, newest first, a page after a txid of it.
        expectRoute(s, "/api/mempool/double-spends", 200, "[{\"txid\":\"" # hex(e.txid) # "\",\"by\":\"" # hex(x.txid) # "\",\"block_height\":" # blk.height.toText() # ",\"status\":\"double-spent\",\"first_seen\":5,\"fee\":1000,");
        expectRoute(s, "/api/mempool/double-spends/" # hex(e.txid), 200, "[{\"txid\":\"" # hex(d.txid) # "\",\"by\":\"" # hex(a2.txid) # "\"");
        assert route(s, "/api/mempool/double-spends/" # hex(d.txid)) == (200, "[]");
        expectRoute(s, "/api/mempool/double-spends/" # hex(a.txid), 400, "is not a double-spend the explorer keeps");
        expectRoute(s, "/api/mempool/double-spends/xyz", 400, "");
        // An upgrade: a new mempool over the same log answers the same.
        let m2 = Mempool.keeping(s.pool.log);
        assert m2.status().double_spends == 2 and listed(m2, null) == ?[e.txid, d.txid];
        assert do ? { m2.conflicts(s.w.chain, d.txid, later)!.status } == ?#double_spent { by = a2.txid; height = h; via = null };
        assert m2.pool(s.w.chain, s.w.raw, ?s.w.eng(), later, func() = false).gone(e.txid) != null;
      },
    );
    test(
      "a double-spend kept isn't shown while it's in the mempool again, nor once a block holds it; the list says pending, then confirmed (2d.1)",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert statusOf(s, a.txid) == ?#double_spent { by = x.txid; height = ?blk.height; via = null };
        assert s.pool.status().double_spends == 1;
        // A branch without X: its block undone whole. A comes again: the
        // mempool's copy answers, and the list leaves it out.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"pending\"");
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":null,\"status\":\"pending\"");
        // A block mines A: confirmed, the log's record not shown (still kept).
        let b = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(67), true);
        ignore s.w.upload(b, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and statusOf(s, a.txid) == null;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"confirmed\"");
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":null,\"status\":\"confirmed\"");
        assert s.pool.status().double_spends == 1;
      },
    );
    test(
      "a double-spend kept whose winner's block is undone isn't shown till a block holds the winner again, at that one's height (2d.1)",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        // A branch without X, past 24 hours: no block holds X, so A isn't
        // shown as double-spent; the list says pending.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        s.clock.ns := Mempool.LOST_KEPT;
        assert statusOf(s, a.txid) == null and s.pool.status().double_spends == 1;
        expectRoute(s, "/api/mempool/double-spends", 200, "\"by\":\"" # hex(x.txid) # "\",\"block_height\":null,\"status\":\"pending\"");
        // X mined again, higher: A double-spent at that block's height.
        let again = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(67), true);
        ignore s.w.upload(again, 10, 10_000_000);
        s.w.notHalted();
        assert again.height > blk.height;
        assert statusOf(s, a.txid) == ?#double_spent { by = x.txid; height = ?again.height; via = null };
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":" # again.height.toText() # ",\"status\":\"double-spent\"");
      },
    );
    test(
      "a double-spend kept again keeps its place in the list, so a page's cursor stays where it was (2d.1)",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        let y = payOther([inOf(s.coins[1])], 3_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], 5 * SEC), ["admitted", "admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(63), true), 10, 10_000_000);
        ignore s.w.upload(s.w.blockOf([(y, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true), 10, 10_000_000);
        s.w.notHalted();
        func listed(lastSeen : ?Blob) : ?[Blob] = do ? { s.pool.doubleSpends(s.w.chain, lastSeen)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        assert listed(null) == ?[b.txid, a.txid];
        // A branch without X and Y; A comes again, and X, mined again,
        // beats it again: A keeps its place, after B.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        let e3 = s.w.blockOf([], W.p2wpkh(67), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        ignore s.w.upload(e3, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        let again = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(68), true);
        ignore s.w.upload(again, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().double_spends == 2;
        assert listed(null) == ?[b.txid, a.txid] and listed(?b.txid) == ?[a.txid];
        expectRoute(s, "/api/mempool/double-spends/" # hex(b.txid), 200, "[{\"txid\":\"" # hex(a.txid) # "\",\"by\":\"" # hex(x.txid) # "\",\"block_height\":" # again.height.toText() # ",\"status\":\"double-spent\"");
      },
    );
    test(
      "the log keeps to its ceiling: past it, the oldest double-spends go, never the one just kept (2d.1)",
      func() {
        let s = setup(4);
        let a = Array.tabulate<B.Tx>(4, func i = pay([inOf(s.coins[i])], 1_000));
        let x = Array.tabulate<B.Tx>(4, func i = payOther([inOf(s.coins[i])], 3_000));
        expectOutcomes(uploadAt(s, a.map<B.Tx, Blob>(func t = t.full), 5 * SEC), ["admitted", "admitted", "admitted", "admitted"]);
        func mine(i : Nat, n : Nat) {
          ignore s.w.upload(s.w.blockOf([(x[i], [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(n), true), 10, 10_000_000);
          s.w.notHalted();
        };
        func listed() : ?[Blob] = do ? { s.pool.doubleSpends(s.w.chain, null)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        mine(0, 63);
        mine(1, 64);
        let two = s.pool.status().double_spends_bytes;
        // Room for two and a half records: A0's goes for A2's.
        s.pool.logCap := two + two / 4;
        mine(2, 65);
        let st = s.pool.status();
        assert st.double_spends == 2 and st.double_spends_dropped == 1 and st.double_spends_bytes <= s.pool.logCap;
        assert listed() == ?[a[2].txid, a[1].txid];
        // Past 24 hours, nothing answers for A0, and it's no cursor.
        s.clock.ns := Mempool.LOST_KEPT;
        assert statusOf(s, a[0].txid) == null and statusOf(s, a[1].txid) != null;
        expectRoute(s, "/api/mempool/double-spends/" # hex(a[0].txid), 400, "");
        // A ceiling below one record: the one just kept stays alone.
        s.pool.logCap := 1;
        mine(3, 66);
        assert listed() == ?[a[3].txid] and s.pool.status().double_spends_dropped == 3;
      },
    );
    test(
      "a lost version comes again: admitted in its first-seen place; its winner's block undone, pending",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(64), true), 10, 10_000_000);
        s.w.notHalted();
        // A branch without A2: the block undone whole, A2's input free.
        // A is still lost (a documented limit), till it comes again.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // Kept: A, lost, and A2, mined. A2's block left the chain: it's
        // pending again, not confirmed, nor mined in A's tree.
        assert not has(s, a.txid) and s.pool.status().gone == 2;
        assert statusOf(s, a2.txid) == ?#pending;
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, Esplora.VersionState>(func v = v.state) == [#pending];
          case null assert false;
        };
        let (code, tree) = route(s, "/api/v1/tx/" # hex(a.txid) # "/rbf");
        assert code == 200 and tree.startsWith(#text("{\"replacements\":{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\""));
        assert tree.contains(#text("\"replaces\":[{\"tx\":{\"txid\":\"" # hex(a.txid) # "\"")) and not tree.contains(#text "\"mined\":true");
        // B, admitted meanwhile, and R, a version of A's coin at a lower
        // fee rate; then A again: A keeps its first-seen time and its place
        // before them, and replaces R a second after R came.
        let b = pay([inOf(s.coins[1])], 1_000);
        let r = pay([inOf(s.coins[0])], 900);
        expectOutcomes(uploadAt(s, [b.full], 7 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [r.full], 8 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        assert entryOf2(s, a.txid).time == 5 * SEC and s.pool.status().gone == 1;
        assert s.pool.summary(10 * SEC).oldest == ?(5 * SEC);
        assert s.pool.page(s.w.chain, #first_seen, false, 0, 10).rows.map<Mempool.Row, Blob>(func r = r.txid) == [a.txid, b.txid, r.txid];
        assert entryOf2(s, a.txid).replaces == [r.txid];
        // And what replaced it when it came, A2.
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.replaced_by == ?a2.txid and c.replaces == [r.txid];
          case null assert false;
        };
        expectRoute(s, "/api/v1/tx/" # hex(r.txid) # "/rbf", 200, "\"time\":8,\"interval\":1,");
      },
    );
    test(
      "a winner that comes again after its block's undo: its lost versions list it",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(69), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(70), false);
        let e2 = s.w.blockOf([], W.p2wpkh(71), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a2.full], 7 * SEC), ["admitted"]);
        assert has(s, a2.txid) and s.pool.status().gone == 1;
        // It keeps its history: it replaced A when it came.
        assert entryOf2(s, a2.txid).replaces == [a.txid];
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"replaces\":[{\"tx\":{\"txid\":\"" # hex(a.txid) # "\"");
        switch (conflictsOf(s, a.txid)) {
          case (?c) {
            assert c.status == #replaced { by = a2.txid; height = ?blk.height; via = null };
            assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a2.txid, #pending)];
          };
          case null assert false;
        };
      },
    );
    test(
      "a child of two versions of one coin is refused; of two compatible parents, admitted",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let p = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        // C spends an output of each version: they can't both be mined.
        let c = pay([out0(a, AMOUNT - 1_000), out0(a2, AMOUNT - 2_000)], 1_000);
        assert not inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["bad-txns-spends-conflicting-tx"]);
        // D spends A's and P's: admitted.
        let d = pay([out0(a, AMOUNT - 1_000), out0(p, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        assert not has(s, c.txid) and has(s, d.txid);
      },
    );
    test(
      "a parent back after an undo evicts a waiting descendant that spends its input",
      func() {
        let s = setup(2);
        // A spends X and Y, mined; B spends A's output.
        let a = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(2 * AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(72), true), 10, 10_000_000);
        s.w.notHalted();
        let b = pay([out0(a, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        // A's block undone: B waits for A, and Y is free.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(73), false);
        let e2 = s.w.blockOf([], W.p2wpkh(74), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        assert has(s, b.txid);
        // C spends B's output and Y: admitted while A is away.
        let c = pay([out0(b, 2 * AMOUNT - 2_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        // A comes back: C, its descendant spending its input, goes.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert has(s, a.txid) and has(s, b.txid) and not has(s, c.txid) and s.pool.status().evicted == 1;
        assert conflictsOf(s, a.txid) == null;
        assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(a.txid, 1);
      },
    );
    test(
      "a parent back after an undo evicts a waiting descendant whose other ancestor spends its input",
      func() {
        let s = setup(1);
        // A spends X, mined; B spends A's output.
        let a = pay([inOf(s.coins[0])], 1_000);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(75), true), 10, 10_000_000);
        s.w.notHalted();
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        // A's block undone: B waits for A, and X is free.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(76), false);
        let e2 = s.w.blockOf([], W.p2wpkh(77), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // P spends X; D spends B's output and P's: admitted while A is
        // away.
        let p = pay([inOf(s.coins[0])], 2_000);
        let d = pay([out0(b, AMOUNT - 2_000), out0(p, AMOUNT - 2_000)], 1_000);
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        // A comes back, a version of P: D needs both, and goes; B stays.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert has(s, a.txid) and has(s, b.txid) and has(s, p.txid) and not has(s, d.txid) and s.pool.status().evicted == 1;
      },
    );
    test(
      "a conflict with a journaled ancestor is refused",
      func() {
        let s = setup(3);
        // A spends X and Y; its child B, A's output.
        let a = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        let b = pay([out0(a, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        // A block holding A pauses after spending X: A goes into the
        // journal, B stays, Y is still A's.
        let parent = (s.w.tip, s.w.height);
        ignore pauseIn(s, [(a, [(2 * AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 3, 1);
        assert not has(s, a.txid) and has(s, b.txid);
        // C spends B's output and Y: it conflicts with A, its ancestor.
        let c = pay([out0(b, 2 * AMOUNT - 2_000), inOf(s.coins[1])], 5_000);
        assert not inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["bad-txns-spends-conflicting-tx"]);
        // A version of Y alone is admitted beside A.
        expectOutcomes(upload(s, [payOther([inOf(s.coins[1])], 5_000).full]), ["admitted"]);
        undoBy(s, parent, 950);
        assert has(s, a.txid) and has(s, b.txid) and not has(s, c.txid);
      },
    );
    test(
      "a batch's transaction that the cap evicts for a later one of it isn't admitted",
      func() {
        let s = setup(2);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // 23 versions of X, and a bridge spending X and Y: 24.
        for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([x], 2_000 + 1_000 * i).full]), ["admitted"]);
        expectOutcomes(upload(s, [pay([x, y], 40_000).full]), ["admitted"]);
        // A, a version of Y at the lowest fee rate, is the 25th; N, of X,
        // the 26th, which evicts A.
        let a = pay([y], 1_000);
        let n = pay([x], 60_000);
        expectOutcomes(upload(s, [a.full, n.full]), ["evicted it for a later transaction of the batch", "admitted"]);
        assert not has(s, a.txid) and has(s, n.txid) and s.pool.status().evicted == 1 and s.pool.status().count == 25;
      },
    );
    test(
      "an undo keeps its groups within 25 versions",
      func() {
        let s = setup(3);
        // C spends coins 0 and 1; a block's C2 spends coin 0: C goes into
        // the journal.
        let c = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        let parent = (s.w.tip, s.w.height);
        let c2 = payOther([inOf(s.coins[0])], 5_000);
        let fan = pay([inOf(s.coins[2])], 1_000);
        ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
        // 25 versions of coin 1 meanwhile, V0 at a lower fee rate than C.
        let v0 = pay([inOf(s.coins[1])], 300);
        expectOutcomes(upload(s, [v0.full]), ["admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([inOf(s.coins[1])], 9_000 + 1_000 * i).full]), ["admitted"]);
        assert s.pool.status().count == 25 and s.pool.status().evicted == 0;
        // Undone: C is back, and the group of 26 keeps 25: V0 is evicted.
        undoBy(s, parent, 960);
        assert has(s, c.txid) and not has(s, v0.txid) and s.pool.status().count == 25 and s.pool.status().evicted == 1;
        switch (conflictsOf(s, c.txid)) {
          case (?k) assert k.versions.size() == 24;
          case null assert false;
        };
      },
    );
    test(
      "the cap never evicts the version admitted: one whose ancestor it would evict is refused",
      func() {
        let s = setup(2);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // L and 23 more spend X; the bridge B spends X and Y: 25 versions.
        let l = pay([x], 1_000);
        expectOutcomes(upload(s, [l.full]), ["admitted"]);
        for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([x], 2_000 + 1_000 * i).full]), ["admitted"]);
        let bridge = pay([x, y], 40_000);
        expectOutcomes(upload(s, [bridge.full]), ["admitted"]);
        assert s.pool.status().count == 25;
        // N spends L's output and Y: it conflicts with B only, and its
        // group reaches L through B. Ranked first, it would evict L, its
        // parent, ranked 26th.
        let n = pay([out0(l, AMOUNT - 1_000), y], 90_000);
        assert not inspect(s, [n.full]);
        expectOutcomes(upload(s, [n.full]), ["would evict one of its ancestors"]);
        assert has(s, l.txid) and not has(s, n.txid) and s.pool.status().evicted == 0;
      },
    );
    test(
      "an evicted version takes its journaled descendants: an undo doesn't put them back",
      func() {
        let s = setup(3);
        // A spends X; its child C spends A's output and Y. 24 more
        // versions of X outrank A.
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([out0(a, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 2_000 + 1_000 * i).full]), ["admitted"]);
        // A block in progress spends Y otherwise: C goes into the journal.
        let parent = (s.w.tip, s.w.height);
        let c2 = payOther([inOf(s.coins[1])], 5_000);
        let fan = pay([inOf(s.coins[2])], 1_000);
        ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
        assert not has(s, c.txid) and has(s, a.txid);
        // A 26th version evicts A, and C with it.
        let high = pay([inOf(s.coins[0])], 30_000);
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        assert not has(s, a.txid) and s.pool.status().evicted == 2 and s.pool.status().dropped == 0;
        // Undone: C stays out, its outpoints free.
        undoBy(s, parent, 940);
        assert not has(s, c.txid) and not has(s, a.txid) and s.pool.status().count == 25;
        assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == null;
        assert s.pool.spender(s.w.chain, a.txid, 0) == null;
      },
    );
    test(
      "the spender of an outpoint is the version a block holds, before a higher fee rate",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a2.txid, 0);
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(68), true);
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a.txid, 0);
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/outspend/" # s.coins[0].vout.toText(), 200, "\"txid\":\"" # hex(a.txid) # "\"");
      },
    );
    test(
      "lost versions keep only the cap's slack",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(67), true), 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().gone == 2;
        // A transaction that fills the cap: the kept ones make room.
        let b = pay([inOf(s.coins[1])], 1_000);
        s.pool.cap := b.full.size();
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        assert s.pool.status().gone == 0 and s.pool.status().expired == 2;
      },
    );
    test(
      "a version that comes while its conflict waits in the journal",
      func() {
        for (finish in [false, true].values()) {
          let s = setup(3);
          // C spends coins 0 and 1; a block's C2 spends coin 0, to OTHER.
          let c = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
          expectOutcomes(upload(s, [c.full]), ["admitted"]);
          let parent = (s.w.tip, s.w.height);
          let c2 = payOther([inOf(s.coins[0])], 5_000);
          let fan = pay([inOf(s.coins[2])], 1_000);
          ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
          assert not has(s, c.txid);
          // Z spends coin 1, which C reserves: admitted.
          let z = pay([inOf(s.coins[1])], 9_000);
          expectOutcomes(upload(s, [z.full]), ["admitted"]);
          assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(z.txid, 0);
          if (finish) {
            // Applied whole: C is lost to C2, read from the raw buffer.
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            assert not has(s, c.txid) and has(s, z.txid);
            assert statusOf(s, c.txid) == ?#double_spent { by = c2.txid; height = ?(parent.1 + 1); via = null };
            assert conflictsOf(s, z.txid) == null;
          } else {
            // Undone: C is back, beside Z, which outranks it.
            undoBy(s, parent, 930);
            assert has(s, c.txid) and has(s, z.txid) and s.pool.status().count == 2;
            assert statusOf(s, c.txid) == ?#replaced { by = z.txid; height = null; via = null };
            assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(c.txid, 0);
            assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(z.txid, 0);
          };
        };
      },
    );
    test(
      "relation: a fee bump pays every script as much, but one, still paid",
      func() {
        let (p, q, ch) : (Blob, Blob, Blob) = ("\01", "\02", "\03");
        assert Mempool.relation(outs([(1_000, p)]), outs([(900, p)])) == #fee_bump;
        assert Mempool.relation(outs([(1_000, p)]), outs([(900, q)])) == #double_spend;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(500, p), (400, ch)])) == #fee_bump;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(500, p), (300, ch), (100, q)])) == #fee_bump;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(400, p), (400, ch)])) == #double_spend;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(1_000, ch)])) == #double_spend;
        // Two outputs to one script count as one.
        assert Mempool.relation(outs([(300, p), (300, p)]), outs([(550, p)])) == #fee_bump;
        // Nothing paid: nothing to keep.
        assert Mempool.relation(outs([(0, p)]), outs([(900, q)])) == #fee_bump;
      },
    );
    test(
      "coreRefuses: rules 3 and 4, and the fee rate",
      func() {
        assert not Mempool.coreRefuses(2_000, 110, [], 0);
        assert not Mempool.coreRefuses(2_000, 110, [(1_000, 110)], 0);
        // Rule 4: 1_000 + 11 at 100 sat/kvB.
        assert not Mempool.coreRefuses(1_011, 110, [(1_000, 110)], 0);
        assert Mempool.coreRefuses(1_010, 110, [(1_000, 110)], 0);
        // Rule 3: the descendants' fees too.
        assert Mempool.coreRefuses(2_000, 110, [(1_000, 110)], 1_000);
        assert not Mempool.coreRefuses(2_100, 110, [(1_000, 110)], 1_000);
        // A lower fee rate than one displaced, though it pays more.
        assert Mempool.coreRefuses(5_000, 600, [(1_000, 110)], 0);
        // Two displaced: their sum.
        assert Mempool.coreRefuses(2_000, 110, [(1_000, 110), (1_000, 110)], 0);
        assert not Mempool.coreRefuses(2_011, 110, [(1_000, 110), (1_000, 110)], 0);
      },
    );
  },
);

// --- The mempool view (step 2e) ------------------------------------------

func poolOf(s : Setup) : Esplora.Pool = poolOfStopping(s, func() = false);

func poolOfStopping(s : Setup, stop : () -> Bool) : Esplora.Pool = s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), s.clock.ns, stop);

func viewIn(p : Esplora.Pool, txid : Blob) : Esplora.TxView = switch (p.view(txid)) {
  case (?v) v;
  case null Runtime.trap("no view of " # hex(txid));
};

// A rate in sat/kvB, as the view answers it: the package's, rounded down
// to RATE_SCALE.
func kvb(fee : Nat, vsize : Nat) : Nat = Mempool.perKvb(Mempool.rateKey(fee, vsize));

func scripthashHex(script : Blob) : Text {
  SHA.reset();
  SHA.writeBlob(script);
  Header.bytesToHex(SHA.sum());
};

suite(
  "the mempool view",
  func() {
    test(
      "packages: a child pays for its parent; in front, projected together",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 200);
        let b = pay([out0(a, AMOUNT - 200)], 20_000);
        let c = pay([inOf(s.coins[1])], 5_000);
        expectOutcomes(upload(s, [a.full, b.full, c.full]), ["admitted", "admitted", "admitted"]);
        let (va, vb, vc) = (entryOf(s, a.txid).vsize, entryOf(s, b.txid).vsize, entryOf(s, c.txid).vsize);
        let p = poolOf(s);
        let (xa, xb, xc) = (viewIn(p, a.txid), viewIn(p, b.txid), viewIn(p, c.txid));
        assert xa.package_fee == 200 and xa.package_vsize == va and xa.counted;
        assert xb.package_fee == 20_200 and xb.package_vsize == va + vb and xb.counted;
        assert xc.package_fee == 5_000 and xc.package_vsize == vc and xc.counted;
        // Ahead of each, the counted at a higher package rate: B's, then
        // C's, then A's own.
        assert xb.in_front == ?0 and xc.in_front == ?vb and xa.in_front == ?(vb + vc);
        // One block takes all three, B's package first.
        let bs = p.blocks();
        assert bs.size() == 1 and bs[0].count == 3 and bs[0].vsize == va + vb + vc and bs[0].fees == 25_200;
        assert not bs[0].full and bs[0].dropped == null;
        assert bs[0].max_rate == kvb(20_200, va + vb) and bs[0].min_rate == kvb(5_000, vc);
        assert xa.projected == ?1 and xb.projected == ?1 and xc.projected == ?1;
        // Not full: the fee advice is the min relay fee, for every target.
        let es = p.estimates();
        assert es.size() == 28 and es.all(func(e : Esplora.Estimate) : Bool = e.rate == Mempool.MIN_RELAY_FEE);
        expectRoute(s, "/api/fee-estimates", 200, "{\"1\":0.1,\"2\":0.1,");
        expectRoute(s, "/api/fee-estimates", 200, ",\"144\":0.1,\"504\":0.1,\"1008\":0.1}");
        // /mempool: one bin, from the lowest rate.
        expectRoute(s, "/api/mempool", 200, "{\"count\":3,\"vsize\":" # (va + vb + vc).toText() # ",\"total_fee\":25200,\"fee_histogram\":[[" # Esplora.decimal(kvb(200, va), 1000, 3) # "," # (va + vb + vc).toText() # "]]}");
        // The typed query: a mempool transaction's place.
        switch (Query.tx(reads(s, Query.REPLY_BYTES), b.txid).mempool) {
          case (?m) assert m.view == ?xb;
          case null assert false;
        };
        switch (s.pool.info(s.w.chain, s.w.raw, a.txid, func() = false)) {
          case (?i) assert i.view == ?xa;
          case null assert false;
        };
      },
    );
    test(
      "projected blocks: filled to the template by package rate; the fee advice and the estimates",
      func() {
        let s = setup(9);
        let ts = Array.tabulate<B.Tx>(9, func(i) = pay([inOf(s.coins[i])], 10_000 - 1_000 * i));
        expectOutcomes(upload(s, ts.map<B.Tx, Blob>(func t = t.full)), Array.tabulate<Text>(9, func _ = "admitted"));
        let v = entryOf(s, ts[0].txid).vsize;
        for (t in ts.values()) assert entryOf(s, t.txid).vsize == v;
        // Two transactions a block.
        s.pool.template := 4 * 2 * v + 100;
        s.pool.blockVsize := 2 * v;
        func rate(i : Nat) : Nat = kvb(10_000 - 1_000 * i, v);
        let p = poolOf(s);
        let bs = p.blocks();
        assert bs.size() == 3;
        for (k in Nat.range(0, 3)) {
          assert bs[k].count == 2 and bs[k].vsize == 2 * v and bs[k].full;
          assert bs[k].max_rate == rate(2 * k) and bs[k].min_rate == rate(2 * k + 1) and bs[k].dropped == ?rate(2 * k + 2);
        };
        // Each one's block, and what's ahead of it.
        for (i in Nat.range(0, 9)) {
          let x = viewIn(p, ts[i].txid);
          assert x.projected == (if (i < 6) ?(i / 2 + 1) else null);
          assert x.in_front == ?(i * v);
        };
        // 1 to 3: the projected blocks' lowest; 4: where 4 blocks' worth
        // ends (the 8th); past the mempool's depth, the min relay fee.
        let es = p.estimates();
        assert not p.stopped();
        assert es[0] == { target = 1; rate = rate(1) } and es[1].rate == rate(3) and es[2].rate == rate(5);
        assert es[3] == { target = 4; rate = rate(7) };
        assert es[4] == { target = 5; rate = Mempool.MIN_RELAY_FEE };
        // No walk within a band: the band's lowest rate (each transaction
        // has a band of its own; the 8th's is 20 to 30 sat/vB).
        s.pool.estimateWalk := 0;
        let es0 = poolOf(s).estimates();
        assert Mempool.bandOf(rate(7)) == Mempool.bandOf(20_000) and rate(7) > 20_000;
        assert es0[3] == { target = 4; rate = 20_000 } and es0[4].rate == Mempool.MIN_RELAY_FEE;
        assert es0[0] == es[0] and es0[2] == es[2];
        s.pool.estimateWalk := Mempool.ESTIMATE_WALK;
        assert es[27] == { target = 1008; rate = Mempool.MIN_RELAY_FEE };
        expectRoute(s, "/api/fee-estimates", 200, "{\"1\":" # Esplora.decimal(rate(1), 1000, 3) # ",\"2\":" # Esplora.decimal(rate(3), 1000, 3) # ",");
        switch (Query.mempoolBlocks(reads(s, Query.REPLY_BYTES))) {
          case (?m) assert m.blocks == bs and m.estimates == es;
          case null assert false;
        };
      },
    );
    test(
      "a block takes a parent: its child's package is what's left",
      func() {
        let s = setup(3);
        // P, its child Q; R between Q's package rate and Q's own.
        let pp = pay([inOf(s.coins[0])], 4_000);
        let q = pay([out0(pp, AMOUNT - 4_000)], 100);
        let r = pay([inOf(s.coins[1])], 1_000);
        let x = pay([inOf(s.coins[2])], 2_000);
        expectOutcomes(upload(s, [pp.full, q.full, r.full, x.full]), ["admitted", "admitted", "admitted", "admitted"]);
        let v = entryOf(s, pp.txid).vsize;
        s.pool.template := 4 * 2 * v + 100;
        let bs = poolOf(s).blocks();
        // P and X fill the first; Q, alone now, ranks below R.
        assert bs.size() == 2 and bs[0].count == 2 and bs[0].fees == 6_000;
        assert bs[1].count == 2 and bs[1].max_rate == kvb(1_000, v) and bs[1].min_rate == kvb(100, v);
      },
    );
    test(
      "the global cap evicts the lowest package rates, each with its descendants; not a parent its child pays for",
      func() {
        let s = setup(6);
        let a = pay([inOf(s.coins[0])], 200);
        let ac = pay([out0(a, AMOUNT - 200)], 1_000);
        let pp = pay([inOf(s.coins[1])], 100);
        let pc = pay([out0(pp, AMOUNT - 100)], 10_000);
        let b = pay([inOf(s.coins[2])], 3_000);
        expectOutcomes(upload(s, [a.full, ac.full, pp.full, pc.full, b.full]), ["admitted", "admitted", "admitted", "admitted", "admitted"]);
        let before = s.pool.status();
        s.pool.cap := before.bytes;
        // C ranks above A and its child: they go, for it. P ranks lowest,
        // but its child ranks above C: it stays.
        let c = pay([inOf(s.coins[3])], 2_000);
        assert inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        assert has(s, c.txid) and not has(s, a.txid) and not has(s, ac.txid);
        assert has(s, pp.txid) and has(s, pc.txid) and has(s, b.txid);
        let st = s.pool.status();
        assert st.trimmed == 2 and st.evicted == before.evicted and st.bytes <= s.pool.cap;
        assert s.pool.countedN == 4;
        // One ranked below all that could go: refused.
        s.pool.cap := st.bytes;
        let d = pay([inOf(s.coins[4])], 150);
        assert not inspect(s, [d.full]);
        expectOutcomes(upload(s, [d.full]), ["mempool full"]);
        // Above C: C goes.
        let e = pay([inOf(s.coins[5])], 2_500);
        expectOutcomes(upload(s, [e.full]), ["admitted"]);
        assert not has(s, c.txid) and s.pool.status().trimmed == 3;
      },
    );
    test(
      "the global cap in a batch: room planned for each; one whose parent is planned out",
      func() {
        let s = setup(4);
        let a = pay([inOf(s.coins[0])], 300);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        s.pool.cap := s.pool.status().bytes + a.full.size();
        // B fits; C needs room and ranks above A, which goes.
        let b = pay([inOf(s.coins[1])], 500);
        let c = pay([inOf(s.coins[2])], 9_000);
        // A, the lowest, goes for C: enough room.
        expectOutcomes(upload(s, [b.full, c.full]), ["admitted", "admitted"]);
        assert not has(s, a.txid) and has(s, b.txid) and has(s, c.txid);
        // A child of B in a batch where B is planned out for another: the
        // filter refuses it.
        s.pool.cap := s.pool.status().bytes;
        let d = pay([inOf(s.coins[3])], 8_000);
        let bc = pay([out0(b, AMOUNT - 500)], 200);
        expectOutcomes(upload(s, [d.full, bc.full]), ["admitted", "evicts one of its ancestors"]);
        assert not has(s, b.txid);
      },
    );
    test(
      "the global cap keeps a transaction a block holds: its inputs stay taken",
      func() {
        let s = setup(3);
        let a = pay([inOf(s.coins[0])], 200);
        let b = pay([inOf(s.coins[1])], 300);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        // A block whose txids are complete holds A, the lowest.
        ignore s.w.blockOf([(a, [(AMOUNT - 200 : Nat, SCRIPT)], 200)], W.p2wpkh(90), true);
        s.pool.cap := s.pool.status().bytes + 10;
        let c = pay([inOf(s.coins[2])], 5_000);
        assert inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        assert has(s, a.txid) and not has(s, b.txid) and has(s, c.txid);
        expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 9_000).full]), ["a transaction a block holds spends an input"]);
      },
    );
    test(
      "at the cap, a newcomer counts as its group would: a conflict that loses to another doesn't hold it back",
      func() {
        let s = setup(3);
        // A spends X; B spends X and Y; C, the newcomer, Y. A > B > C by
        // rate: A counts, B doesn't, so C does.
        let a = pay([inOf(s.coins[0])], 5_000);
        let b = pay([inOf(s.coins[0]), inOf(s.coins[1])], 4_000);
        let l = pay([inOf(s.coins[2])], 200);
        expectOutcomes(upload(s, [a.full, l.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        assert not viewIn(poolOf(s), b.txid).counted;
        s.pool.cap := s.pool.status().bytes + 10;
        let c = pay([inOf(s.coins[1])], 1_500);
        assert inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        // B, not counted, ranks lowest: it goes, not L.
        assert has(s, a.txid) and not has(s, b.txid) and has(s, l.txid);
        assert viewIn(poolOf(s), c.txid).counted;
      },
    );
    test(
      "the global cap in a batch: a parent whose child is in the batch stays, as admission keeps it",
      func() {
        let s = setup(3);
        let pp = pay([inOf(s.coins[0])], 200);
        let q = pay([inOf(s.coins[1])], 300);
        expectOutcomes(upload(s, [pp.full, q.full]), ["admitted", "admitted"]);
        s.pool.cap := s.pool.status().bytes + 10;
        // C, P's child, pays for it: Q goes for C. H ranks above P alone
        // and below C's package: C keeps P, in the filter as in admission.
        let c = pay([out0(pp, AMOUNT - 200)], 20_000);
        let h = pay([inOf(s.coins[2])], 5_000);
        assert not inspect(s, [c.full, h.full]);
        expectOutcomes(upload(s, [c.full, h.full]), ["admitted", "mempool full"]);
        assert has(s, pp.txid) and has(s, c.txid) and not has(s, q.txid);
      },
    );
    test(
      "projected blocks: a package that waited goes on at its rate now, once a block took its parent",
      func() {
        let s = setup(7);
        let x1 = pay([inOf(s.coins[0])], 10_000);
        let x2 = pay([inOf(s.coins[1])], 9_000);
        let a = pay([inOf(s.coins[2]), inOf(s.coins[3])], 2_700);
        let d = pay([inOf(s.coins[4]), inOf(s.coins[5])], 2_150);
        let pp = pay([inOf(s.coins[6])], 100);
        let c = pay([out0(pp, AMOUNT - 100)], 2_000);
        expectOutcomes(upload(s, [x1.full, x2.full, a.full, d.full, pp.full, c.full]), Array.tabulate<Text>(6, func _ = "admitted"));
        let (va, vd, vp, vc) = (entryOf(s, a.txid).vsize, entryOf(s, d.txid).vsize, entryOf(s, pp.txid).vsize, entryOf(s, c.txid).vsize);
        // C alone ranks above A, A above D, D above C's package (with P).
        assert kvb(2_000, vc) > kvb(2_700, va) and kvb(2_700, va) > kvb(2_150, vd) and kvb(2_150, vd) > kvb(2_100, vp + vc);
        // A and D fill a template. The first block takes X1 and X2; A, D
        // and C's package don't fit, P alone does.
        s.pool.template := 4 * (va + vd);
        let p = poolOf(s);
        assert p.blocks().size() == 3;
        // The second takes C, alone now, then A; D waits again.
        for ((t, n) in [(x1, 1), (x2, 1), (pp, 1), (c, 2), (a, 2), (d, 3)].values()) assert viewIn(p, t.txid).projected == ?n;
      },
    );
    test(
      "a conflict group ranks by package rate: a low-fee parent holds its child's version back",
      func() {
        let s = setup(2);
        let pp = pay([inOf(s.coins[0])], 100);
        let x1 = pay([inOf(s.coins[1])], 1_500);
        let x2 = pay([inOf(s.coins[1]), out0(pp, AMOUNT - 100)], 2_500);
        expectOutcomes(upload(s, [pp.full, x1.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [x2.full]), ["admitted"]);
        let (e1, e2) = (entryOf(s, x1.txid), entryOf(s, x2.txid));
        // X2's own rate is the higher, its package's the lower.
        assert 2_500 * e1.vsize > 1_500 * e2.vsize;
        let p = poolOf(s);
        assert viewIn(p, x1.txid).counted and viewIn(p, pp.txid).counted and not viewIn(p, x2.txid).counted;
        assert viewIn(p, x2.txid).in_front == null and viewIn(p, x2.txid).projected == null;
        assert statusOf(s, x1.txid) == ?#pending;
        assert p.info().count == 2;
        // A block mines P: X2's package is its own now, and it outranks X1.
        ignore s.w.upload(s.w.blockOf([(pp, [(AMOUNT - 100 : Nat, SCRIPT)], 100)], W.p2wpkh(71), true), 10, 10_000_000);
        s.w.notHalted();
        let p2 = poolOf(s);
        assert viewIn(p2, x2.txid).counted and not viewIn(p2, x1.txid).counted;
        assert viewIn(p2, x2.txid).package_fee == 2_500 and viewIn(p2, x2.txid).package_vsize == e2.vsize;
        assert statusOf(s, x2.txid) == ?#pending;
        assert s.pool.countedN == 1 and s.pool.countedVsize == e2.vsize and s.pool.countedFees == 2_500;
      },
    );
    test(
      "the address index: a script's mempool stats, its /txs/mempool, the typed query",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let h = scripthashHex(SCRIPT);
        expectRoute(s, "/api/scripthash/" # h, 200, "\"mempool_stats\":{\"funded_txo_count\":2,\"funded_txo_sum\":" # (2 * AMOUNT - 3_000 : Nat).toText() # ",\"spent_txo_count\":2,\"spent_txo_sum\":" # (2 * AMOUNT - 1_000 : Nat).toText() # ",\"tx_count\":2}");
        // Newest first.
        expectRoute(s, "/api/scripthash/" # h # "/txs/mempool", 200, "[{\"txid\":\"" # hex(b.txid) # "\"");
        let (_, txs) = route(s, "/api/scripthash/" # h # "/txs/mempool");
        assert occurrences(txs, "\"status\":{\"confirmed\":false}") == 2 and occurrences(txs, "\"txid\":\"" # hex(a.txid)) == 2;
        expectRoute(s, "/api/scripthash/" # h # "/txs", 404, "/txs/mempool");
        expectRoute(s, "/api/scripthash/" # h # "/txs/chain", 404, "/txs/mempool");
        expectRoute(s, "/api/scripthash/" # scripthashHex(OTHER) # "/txs/mempool", 200, "[]");
        expectRoute(s, "/api/scripthash/" # scripthashHex(OTHER), 200, "\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":0}");
        switch (Query.utxos(reads(s, Query.REPLY_BYTES), SHA, SCRIPT, null, 10)) {
          case (#ok u) assert u.mempool == ?{ funded_count = 2; funded_sum = 2 * AMOUNT - 3_000 : Nat; spent_count = 2; spent_sum = 2 * AMOUNT - 1_000 : Nat; tx_count = 2; txids = [b.txid, a.txid] };
          case (#err e) Runtime.trap(debug_show e);
        };
        // A mined and applied: B stays, spending A's output.
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(72), true), 10, 10_000_000);
        s.w.notHalted();
        expectRoute(s, "/api/scripthash/" # h, 200, "\"mempool_stats\":{\"funded_txo_count\":1,\"funded_txo_sum\":" # (AMOUNT - 2_000 : Nat).toText() # ",\"spent_txo_count\":1,\"spent_txo_sum\":" # (AMOUNT - 1_000 : Nat).toText() # ",\"tx_count\":1}");
        assert s.pool.byScript.size == 1;
      },
    );
    test(
      "a block whose txids are complete holds a transaction: the view leaves it out",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(73), true);
        let p = poolOf(s);
        let vb = entryOf(s, b.txid).vsize;
        let xb = viewIn(p, b.txid);
        assert xb.counted and xb.in_front == ?0 and xb.projected == ?1;
        let xa = viewIn(p, a.txid);
        assert not xa.counted and xa.in_front == null and xa.projected == null;
        let bs = p.blocks();
        assert bs.size() == 1 and bs[0].count == 1 and bs[0].vsize == vb and bs[0].fees == 1_000;
        expectRoute(s, "/api/mempool", 200, "{\"count\":1,\"vsize\":" # vb.toText() # ",\"total_fee\":1000,");
        let h = scripthashHex(SCRIPT);
        expectRoute(s, "/api/scripthash/" # h, 200, "\"tx_count\":1}");
      },
    );
    test(
      "more than two blocks to apply: a transaction's place has no vsize ahead",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert viewIn(poolOf(s), a.txid).in_front == ?0;
        for (i in Nat.range(0, 3)) ignore s.w.blockOf([], W.p2wpkh(91 + i), true);
        let x = viewIn(poolOf(s), a.txid);
        assert x.counted and x.in_front == null and x.projected == ?1;
      },
    );
    test(
      "in front: the walk of its band is bounded",
      func() {
        let s = setup(3);
        // Three in one band (9 sat/vB), C ranked first.
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_001);
        let c = pay([inOf(s.coins[2])], 1_002);
        expectOutcomes(upload(s, [a.full, b.full, c.full]), ["admitted", "admitted", "admitted"]);
        let p = poolOf(s);
        assert viewIn(p, a.txid).in_front == ?(entryOf(s, b.txid).vsize + entryOf(s, c.txid).vsize);
        // A walk of one: B's is answered, A's (two ahead in its band) isn't.
        s.pool.frontWalk := 1;
        assert viewIn(p, c.txid).in_front == ?0;
        assert viewIn(p, b.txid).in_front == ?entryOf(s, c.txid).vsize;
        let xa = viewIn(p, a.txid);
        assert xa.counted and xa.in_front == null and xa.projected == ?1;
      },
    );
    test(
      "projected blocks: a held parent's child starts at the rate of what's left",
      func() {
        let s = setup(4);
        // P (1 sat/vB), which a block holds; its child C (19 sat/vB alone,
        // 10 with P); R (15).
        let pp = pay([inOf(s.coins[0])], 110);
        let c = pay([out0(pp, AMOUNT - 110)], 2_090);
        let r = pay([inOf(s.coins[1])], 1_650);
        expectOutcomes(upload(s, [pp.full, c.full, r.full]), ["admitted", "admitted", "admitted"]);
        ignore s.w.blockOf([(pp, [(AMOUNT - 110 : Nat, SCRIPT)], 110)], W.p2wpkh(95), true);
        let v = entryOf(s, r.txid).vsize;
        // One transaction a block: C first, at its own rate.
        s.pool.template := 4 * v + 100;
        let p = poolOf(s);
        assert viewIn(p, c.txid).projected == ?1 and viewIn(p, r.txid).projected == ?2;
        assert p.blocks()[0].max_rate == kvb(2_090, entryOf(s, c.txid).vsize);
      },
    );
    test(
      "projected blocks: a block closes after maxMisses packages didn't fit, however full",
      func() {
        let s = setup(4);
        // X; A, two inputs, too large for what X leaves; Y, which fits.
        let x = pay([inOf(s.coins[0])], 9_000);
        let a = pay([inOf(s.coins[1]), inOf(s.coins[2])], 8_000);
        let y = pay([inOf(s.coins[3])], 1_000);
        expectOutcomes(upload(s, [x.full, a.full, y.full]), ["admitted", "admitted", "admitted"]);
        let v = entryOf(s, x.txid).vsize;
        s.pool.template := 4 * (2 * v + 10);
        assert viewIn(poolOf(s), y.txid).projected == ?1;
        s.pool.maxMisses := 1;
        let p = poolOf(s);
        // A misses in the first block, which closes; Y in the second.
        assert viewIn(p, x.txid).projected == ?1 and viewIn(p, a.txid).projected == ?2 and viewIn(p, y.txid).projected == ?3;
      },
    );
    test(
      "the typed query's budget: the view's reads stop where it runs out, and answer nothing",
      func() {
        let s = setup(9);
        let ts = Array.tabulate<B.Tx>(9, func(i) = pay([inOf(s.coins[i])], 10_000 - 1_000 * i));
        expectOutcomes(upload(s, ts.map<B.Tx, Blob>(func t = t.full)), Array.tabulate<Text>(9, func _ = "admitted"));
        let v = entryOf(s, ts[0].txid).vsize;
        s.pool.template := 4 * 2 * v + 100;
        s.pool.stopEvery := 1;
        // Never: every part answered, as the routes read it.
        let r = reads(s, Query.REPLY_BYTES);
        assert Query.mempoolBlocks(r) != null;
        assert (do ? { Query.tx(r, ts[8].txid).mempool!.view! }) != null;
        // Out at once: nothing of the view, the rest as it was.
        let none = readsStopping(s, Query.REPLY_BYTES, func() = true);
        assert Query.mempoolBlocks(none) == null;
        switch (Query.tx(none, ts[8].txid).mempool) {
          case (?m) assert m.view == null and m.vsize == v;
          case null assert false;
        };
        switch (Query.utxos(none, SHA, SCRIPT, null, 10)) {
          case (#ok u) assert u.mempool == null;
          case _ assert false;
        };
        switch (s.pool.info(s.w.chain, s.w.raw, ts[8].txid, func() = true)) {
          case (?i) assert i.view == null and i.fee == 2_000;
          case null assert false;
        };
        // Several transactions: every body is read before any place, so a
        // place that spends the budget leaves the others' bodies whole.
        // (Here a place spends it all, the moment it's asked.)
        var spentAll = false;
        let order = readsCounting(s, Query.REPLY_BYTES, func() = if (spentAll) Query.INSTRUCTIONS else 0, func() { spentAll := true; true });
        switch (Query.txs(order, [ts[8].txid, ts[7].txid])) {
          case (#ok xs) {
            assert xs.size() == 2;
            let (x, y) = (xs[0], xs[1]);
            assert bodyOf(x).inputs.size() == 1 and bodyOf(y).inputs.size() == 1;
            assert (do ? { x.mempool!.view! }) == null and (do ? { y.mempool!.view! }) == null;
            assert spentAll;
          };
          case _ assert false;
        };
        // Out in the middle of the projection (after 5 asks): stopped, and
        // so every read after it.
        var asked = 0;
        let mid = poolOfStopping(s, func() { asked += 1; asked > 5 });
        ignore mid.blocks();
        assert mid.stopped() and asked == 6;
        let r2 = readsStopping(s, Query.REPLY_BYTES, func() { asked += 1; asked > 12 });
        assert Query.mempoolBlocks(r2) == null;
        s.pool.stopEvery := Mempool.STOP_EVERY;
      },
    );
    test(
      "the typed query's budget: an ancestor walk asks it for each input it reads",
      func() {
        // P, and its child C spending P and `more` confirmed coins: how
        // many times the projection asks the budget.
        func asks(more : Nat) : Nat {
          let s = setup(1 + more);
          let pp = pay([inOf(s.coins[0])], 1_000);
          let c = pay([out0(pp, AMOUNT - 1_000)].concat(Array.tabulate<(Blob, Nat, Nat)>(more, func(i) = inOf(s.coins[1 + i]))), 50_000);
          expectOutcomes(upload(s, [pp.full, c.full]), ["admitted", "admitted"]);
          s.pool.stopEvery := 1;
          var asked = 0;
          let p = poolOfStopping(s, func() { asked += 1; false });
          assert p.blocks()[0].count == 2 and not p.stopped();
          asked;
        };
        assert asks(4) >= asks(1) + 3;
      },
    );
    test(
      "an empty mempool: /mempool and /fee-estimates",
      func() {
        let s = setup(1);
        expectRoute(s, "/api/mempool", 200, "{\"count\":0,\"vsize\":0,\"total_fee\":0,\"fee_histogram\":[]}");
        expectRoute(s, "/api/fee-estimates", 200, "\"25\":0.1,\"144\":0.1,");
        assert poolOf(s).blocks() == [];
      },
    );
  },
);
