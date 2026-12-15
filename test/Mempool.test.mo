// @testmode wasi
// Tests for the mempool (Mempool.mo) on synthetic worlds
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
//   - the routes: /tx/:txid, /hex, /raw, outspends, /mempool/txids,
//     /mempool/recent;
//   - the Mempool page: the summary (count, vsize, fees, the oldest, the
//     fee-rate bands, the admissions per minute) and the sorted pages, as
//     admission, a block applied and an undo leave them..
//
// The mempool's tests are five files (Mempool, MempoolSync, MempoolConflicts,
// MempoolView, MempoolSettle.test.mo) sharing support/MempoolHarness, so that no one
// wasmtime process holds them all: see the harness for why.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Check "mo:bitcoin-primitives/Check";
import Header "mo:bitcoin-primitives/Header";
import Script "mo:bitcoin-primitives/Script";
import RawBlocks "../src/block_explorer/RawBlocks";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  base;
  uploadAt;
  upload;
  expectOutcomes;
  inspect;
  hex;
  route;
  expectRoute;
  reads;
  bodyOf;
  recentOf;
  entryOf;
} = H.Harness();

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
    test(
      "a transaction of more than INSPECT_INPUTS inputs alone: only its first INSPECT_INPUTS coins are looked up",
      func() {
        // Taproot coins, spent with a 64-byte witness item each: neither
        // inspect nor the precheck's filter verifies a signature.
        let n = Mempool.INSPECT_INPUTS + 20;
        let w = W.World(12, 0);
        ignore w.fund(W.p2wpkh(1));
        let seed = w.take(0);
        let taproot = Script.witness(1, B.fill(32, 7));
        let fan = w.pay([seed], Array.tabulate<B.Out>(n + 1, func(_) = (100_000, taproot)), null, 0);
        ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
        w.notHalted();
        let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, n + 1);
        let pool = Mempool.new();
        let b = base(w);
        // `m` of the coins (the k-th replaced by `swap` when given) to one
        // output of `out`, with a witness item each or none.
        func spend(m : Nat, swap : ?(Nat, B.In), out : Nat, witness : ?Nat) : Blob {
          let ins = Array.tabulate<B.In>(
            m,
            func(k) = switch swap {
              case (?(j, x)) if (j == k) x else (cs[k].txid, cs[k].vout);
              case null (cs[k].txid, cs[k].vout);
            },
          );
          B.tx(SHA, ins, [(out, SCRIPT)], witness, 0).full;
        };
        let missing : B.In = (B.fill(32, 99), 0);
        let paid = n * 100_000 - n * 300 : Nat;
        func passes(raws : [Blob]) : Bool = pool.inspect(b, SHA, raws);
        func precheck(raw : Blob) : ?Text = switch (pool.filter(b, SHA, [raw], true, func() = false)[0].outcome) {
          case (#rejected r) ?r;
          case _ null;
        };
        // Every coin there: both pass.
        let good = spend(n, null, paid, ?64);
        assert passes([good]);
        assert precheck(good) == null;
        // A missing coin past the first INSPECT_INPUTS: inspect passes it,
        // the precheck (and the update) don't.
        let late = spend(n, ?(n - 1 : Nat, missing), paid, ?64);
        assert passes([late]);
        assert precheck(late) == ?"bad-txns-inputs-missingorspent";
        // Among the first INSPECT_INPUTS: inspect doesn't pass it.
        assert not passes([spend(n, ?(50, missing), paid, ?64)]);
        assert not passes([spend(n, ?(Mempool.INSPECT_INPUTS - 1 : Nat, missing), paid, ?64)]);
        // Without witnesses too: the input count is read from both forms.
        assert passes([spend(n, ?(n - 1 : Nat, missing), paid, null)]);
        assert not passes([spend(n, ?(50, missing), paid, null)]);
        // Checks that need every coin are the update's: paying out more
        // than the coins hold passes inspect.
        let over = spend(n, null, n * 100_000 + 1, ?64);
        assert passes([over]);
        assert precheck(over) == ?"bad-txns-in-belowout";
        // Those that read no coin aren't: a duplicate input among the last.
        assert not passes([spend(n, ?(n - 1 : Nat, (cs[0].txid, cs[0].vout)), paid, ?64)]);
        // At INSPECT_INPUTS inputs exactly, every check: paying out too
        // much is refused; one more input and it's sampled.
        let k = Mempool.INSPECT_INPUTS;
        assert not passes([spend(k, null, k * 100_000 + 1, ?64)]);
        assert passes([spend(k + 1, null, (k + 1) * 100_000 + 1, ?64)]);
        // Not in a batch: with another transaction, every coin is looked
        // up.
        let other = B.tx(SHA, [(cs[n].txid, cs[n].vout)], [(99_000, SCRIPT)], ?64, 0).full;
        assert passes([other]);
        assert passes([good, other]);
        assert not passes([late, other]);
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
