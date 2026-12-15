// @testmode wasi
// Tests for the double-spends of transactions a reorg unconfirmed (step
// 2d.2, Mempool.mo): a transaction of an undone block that the new branch
// double-spends goes into the log with the confirmations it had,
//   - whether the re-entry brought it back first, rejected it (too many
//     children), or was held till after, with the same record each time;
//   - at any depth, seen in the mempool before its block or not;
//   - not when the new branch holds it too, or a fee bump of it;
//   - for good only: not by a block in progress that's undone;
//   - again after a second reorg, the other way round;
// the list of them alone; and the log's ceiling, an upgrade, and the
// notes' end after LOST_KEPT.
//
// Worlds: one a test, three in the first (see support/MempoolHarness for
// why few).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Queue "mo:core/Queue";
import Runtime "mo:core/Runtime";
import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import Esplora "../src/block_explorer/Esplora";
import HashIndex "../src/block_explorer/HashIndex";
import HeaderValue "../src/block_explorer/HeaderValue";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import RawBlocks "../src/block_explorer/RawBlocks";
import TxRecords "../src/block_explorer/TxRecords";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  OTHER;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  uploadAt;
  expectOutcomes;
  expectRoute;
  has;
  hex;
  reads;
  bodyOf;
  statusOf;
  conflictsOf;
} = H.Harness();

let SEC : Int = 1_000_000_000;

func sumOf(ins : [(Blob, Nat, Nat)]) : Nat {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  sum;
};

// A version spending `ins` to OTHER: a double-spend of one that pays
// SCRIPT.
func payOther(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx = Sign.spendP2wpkh(SHA, KEY, ins, [(sumOf(ins) - fee : Nat, OTHER)]);

// `t` as a block's transaction: it pays `script` all of `ins` but `fee`.
func paid(t : B.Tx, ins : [(Blob, Nat, Nat)], fee : Nat, script : Blob) : W.Paid = (t, [(sumOf(ins) - fee : Nat, script)], fee);

func mine(s : H.Setup, b : B.Blk) {
  ignore s.w.upload(b, 10, 10_000_000);
  s.w.notHalted();
};

// The undo of what left the best chain.
func undo(s : H.Setup) = ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);

// The re-entry, as main.mo runs it.
func reenter(s : H.Setup, now : Int) : [Mempool.Verdict] {
  let batch = s.pool.reentryBatch(s.w.chain, s.w.raw, 100, 1_900_000, s.clock.ns);
  if (batch.size() == 0) return [];
  let verdicts = uploadAt(s, batch.map<(Blob, Blob), Blob>(func((_, t)) = t), now);
  s.pool.reentryTried(s.w.chain, batch.map<(Blob, Blob), Blob>(func((t, _)) = t));
  verdicts;
};

func logOf(s : H.Setup, txid : Blob) : Mempool.DoubleSpent = switch (s.pool.log.txs.get(txid)) {
  case (?d) d;
  case null Runtime.trap("not in the log");
};

func isLogged(s : H.Setup, txid : Blob) : Bool = s.pool.log.txs.containsKey(txid);

func list(s : H.Setup) : [Esplora.DoubleSpend] = switch (s.pool.doubleSpends(s.w.chain, null, false)) {
  case (?l) l;
  case null Runtime.trap("no list");
};

// What the log's records count for, added up again.
func expectBytes(s : H.Setup) {
  var n = 0;
  for ((t, d) in s.pool.log.txs.entries()) n += Mempool.recordBytes(d) + (if (s.pool.reorged.txs.containsKey(t)) Mempool.REORGED_BYTES else 0);
  if (n != s.pool.log.bytes) Runtime.trap("the log counts " # s.pool.log.bytes.toText() # " bytes, its records have " # n.toText());
};

func blockSeen(s : H.Setup, hash : Blob) : Nat = switch (s.w.chain.byHashInternal(hash)) {
  case (?b) HeaderValue.firstSeenOf(b.value).toNat();
  case null Runtime.trap("no such block");
};

suite(
  "the double-spend of a transaction a reorg unconfirmed (2d.2)",
  func() {
    test(
      "is logged with its confirmation, the same whether it re-entered, was refused, or was held",
      func() {
        var records : [Mempool.DoubleSpent] = [];
        for (kind in ["re-entered", "refused", "held"].values()) {
          let s = setup(1);
          let ins = [inOf(s.coins[0])];
          // P pays 25 outputs, each spent in the mempool where it's to be
          // refused: more children than one in the mempool may have.
          let outs = Array.repeat<B.Out>((39_000, SCRIPT), 25);
          let fee = AMOUNT - 25 * 39_000 : Nat;
          let p = Sign.spendP2wpkh(SHA, KEY, ins, outs);
          s.clock.ns := 1_000 * SEC;
          expectOutcomes(uploadAt(s, [p.full], 900 * SEC), ["admitted"]);
          let m = s.w.mark();
          // The block that has P was first seen after P was.
          let x1 = s.w.blockOf([(p, outs, fee)], W.p2wpkh(90), true);
          mine(s, x1);
          let kids = if (kind == "refused") Array.tabulate<B.Tx>(25, func i = pay([(p.txid, i, 39_000)], 1_000)) else [];
          for (v in uploadAt(s, kids.map<B.Tx, Blob>(func t = t.full), 1_000 * SEC).values()) assert v.outcome == #admitted;
          s.w.back(m);
          let p2 = payOther(ins, 5_000);
          let y1 = s.w.blockOf([paid(p2, ins, 5_000, OTHER)], W.p2wpkh(91), true);
          let y2 = s.w.blockOf([], W.p2wpkh(92), false);
          undo(s);
          switch kind {
            case "re-entered" expectOutcomes(reenter(s, 1_000 * SEC), ["admitted"]);
            case "refused" expectOutcomes(reenter(s, 1_000 * SEC), ["too many descendants"]);
            case _ {};
          };
          assert has(s, p.txid) == (kind == "re-entered");
          mine(s, y1);
          mine(s, y2);
          if (kind == "held") expectOutcomes(reenter(s, 1_000 * SEC), ["bad-txns-inputs-missingorspent"]);
          // In the log, with the block that had held it.
          let d = logOf(s, p.txid);
          assert d.by == p2.txid and d.height == y1.height and d.raw == p.full and d.fee == fee and d.value == 25 * 39_000;
          assert d.prevouts == [{ value = AMOUNT; script = SCRIPT }];
          assert s.pool.status().double_spends == 1 and s.pool.status().double_spends_reorged == 1;
          records := records.concat([{ d with first_seen = 0 }]);
          let was = ?{ hash = x1.hash; height = x1.height; confirmations = 1 };
          assert list(s).map<Esplora.DoubleSpend, (Blob, ?Esplora.Confirmed)>(func r = (r.txid, r.was_confirmed)) == [(p.txid, was)];
          expectBytes(s);
          // The reads, at once and past 24 hours.
          for (later in [0, Mempool.LOST_KEPT].values()) {
            s.clock.ns := 1_000 * SEC + later;
            assert statusOf(s, p.txid) == ?#double_spent { by = p2.txid; height = ?y1.height; via = null };
            assert (do ? { conflictsOf(s, p.txid)!.was_confirmed! }) == was;
            let q = Query.tx(reads(s, Query.REPLY_BYTES), p.txid);
            assert q.fee == ?fee and bodyOf(q).inputs[0].prevout != null and q.mempool != null;
          };
          let json = "\"was_confirmed\":{\"block_hash\":\"" # hex(x1.hash) # "\",\"block_height\":" # x1.height.toText() # ",\"confirmations\":1}";
          expectRoute(s, "/api/mempool/double-spends", 200, json);
          expectRoute(s, "/api/tx/" # hex(p.txid) # "/conflicts", 200, json);
          // Its winner's record says it double-spent one.
          switch (do ? { TxRecords.get(s.pool.records, s.w.chain.txIndexOf(p2.txid)!.0)! }) {
            case (?r) assert r.double_spend and r.replaced == 1;
            case null assert false;
          };
        };
        assert records[0] == records[1] and records[1] == records[2];
      },
    );
    test(
      "at depth: each with the confirmations it had; one never in the mempool; its inputs' outputs in order",
      func() {
        let s = setup(4);
        let seen = blockSeen(s, s.w.tip);
        // P (two inputs, one an output of Q in the same block, of another
        // amount) in X1, R in X2, X3 above: 3 and 2 confirmations.
        let q = pay([inOf(s.coins[0])], 7_000);
        let pIns = [inOf(s.coins[1]), out0(q, AMOUNT - 7_000), inOf(s.coins[2])];
        let p = pay(pIns, 2_000);
        let r = pay([inOf(s.coins[3])], 3_000);
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(q, [inOf(s.coins[0])], 7_000, SCRIPT), paid(p, pIns, 2_000, SCRIPT)], W.p2wpkh(1), true);
        mine(s, x1);
        let x2 = s.w.blockOf([paid(r, [inOf(s.coins[3])], 3_000, SCRIPT)], W.p2wpkh(2), true);
        mine(s, x2);
        mine(s, s.w.blockOf([], W.p2wpkh(3), false));
        s.w.back(m);
        // The new branch spends P's last input in Y1, Q's in Y2 and R's in
        // Y3.
        let p2 = payOther([inOf(s.coins[2])], 9_000);
        let q2 = payOther([inOf(s.coins[0])], 9_000);
        let r2 = payOther([inOf(s.coins[3])], 9_000);
        let ys = [
          s.w.blockOf([paid(p2, [inOf(s.coins[2])], 9_000, OTHER)], W.p2wpkh(4), true),
          s.w.blockOf([paid(q2, [inOf(s.coins[0])], 9_000, OTHER)], W.p2wpkh(5), true),
          s.w.blockOf([paid(r2, [inOf(s.coins[3])], 9_000, OTHER)], W.p2wpkh(6), true),
          s.w.blockOf([], W.p2wpkh(7), false),
        ];
        undo(s);
        assert s.pool.undone.size() == 3 and s.pool.undoneSpends.size() == 5;
        for (y in ys.values()) mine(s, y);
        assert list(s).map<Esplora.DoubleSpend, (Blob, Blob, ?Esplora.Confirmed)>(func d = (d.txid, d.by, d.was_confirmed)) == [
          (r.txid, r2.txid, ?{ hash = x2.hash; height = x2.height; confirmations = 2 }),
          (q.txid, q2.txid, ?{ hash = x1.hash; height = x1.height; confirmations = 3 }),
          (p.txid, p2.txid, ?{ hash = x1.hash; height = x1.height; confirmations = 3 }),
        ];
        let d = logOf(s, p.txid);
        assert d.prevouts.map<{ value : Nat; script : Blob }, Nat>(func o = o.value) == [AMOUNT, AMOUNT - 7_000, AMOUNT];
        assert d.fee == 2_000 and d.value == 3 * AMOUNT - 9_000 and d.raw == p.full and d.replaces == [];
        // Not seen before its block: the block's time.
        assert d.first_seen >= seen * SEC and d.first_seen == blockSeen(s, x1.hash) * SEC;
        assert s.pool.status().double_spends_reorged == 3;
        expectBytes(s);
      },
    );
    test(
      "isn't one when the new branch holds it too, or a fee bump of it; the notes end",
      func() {
        let s = setup(4);
        let t = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000));
        let m = s.w.mark();
        mine(s, s.w.blockOf(Array.tabulate<W.Paid>(3, func i = paid(t[i], [inOf(s.coins[i])], 1_000, SCRIPT)), W.p2wpkh(10), true));
        s.w.back(m);
        // Y1 holds T0 itself, and T1's fee bump; nothing spends T2's input.
        let bump = pay([inOf(s.coins[1])], 2_000);
        let y1 = s.w.blockOf([paid(t[0], [inOf(s.coins[0])], 1_000, SCRIPT), paid(bump, [inOf(s.coins[1])], 2_000, SCRIPT)], W.p2wpkh(11), true);
        let y2 = s.w.blockOf([], W.p2wpkh(12), false);
        s.clock.ns := 50 * SEC;
        undo(s);
        assert s.pool.undone.size() == 3;
        mine(s, y1);
        mine(s, y2);
        assert list(s) == [] and s.pool.status().double_spends_reorged == 0;
        // T0's note went with its block; the others wait a day.
        assert s.pool.undone.size() == 2 and not s.pool.undone.containsKey(t[0].txid) and s.pool.undoneSpends.size() == 2;
        s.clock.ns := 50 * SEC + Mempool.LOST_KEPT - 1;
        mine(s, s.w.blockOf([], W.p2wpkh(13), false));
        assert s.pool.undone.size() == 2;
        s.clock.ns += 1;
        mine(s, s.w.blockOf([], W.p2wpkh(14), false));
        assert s.pool.undone.size() == 0 and s.pool.undoneSpends.size() == 0 and s.pool.undoneBlocks.size() == 0;
        // T2, double-spent after that, isn't in the mempool: not logged.
        let late = payOther([inOf(s.coins[2])], 4_000);
        mine(s, s.w.blockOf([paid(late, [inOf(s.coins[2])], 4_000, OTHER)], W.p2wpkh(15), true));
        assert list(s) == [];
      },
    );
    test(
      "is logged by a new branch that comes over a day later, the raw buffer without its bytes",
      func() {
        let s = setup(2);
        let t = Array.tabulate<B.Tx>(2, func i = pay([inOf(s.coins[i])], 1_000));
        let m = s.w.mark();
        let x1 = s.w.blockOf(Array.tabulate<W.Paid>(2, func i = paid(t[i], [inOf(s.coins[i])], 1_000, SCRIPT)), W.p2wpkh(60), true);
        mine(s, x1);
        s.w.back(m);
        let other = payOther([inOf(s.coins[0])], 5_000);
        let bump = pay([inOf(s.coins[1])], 5_000);
        let y1 = s.w.blockOf([paid(other, [inOf(s.coins[0])], 5_000, OTHER), paid(bump, [inOf(s.coins[1])], 5_000, SCRIPT)], W.p2wpkh(61), true);
        ignore s.w.blockOf([], W.p2wpkh(62), false);
        s.clock.ns := 50 * SEC;
        undo(s);
        // What the ring does once other blocks' bytes are over X1's.
        s.w.raw.entries.remove(Blob.compare, x1.hash);
        assert s.w.raw.txBytes(x1.hash, 1) == null;
        s.clock.ns += Mempool.LOST_KEPT + 3_600 * SEC;
        mine(s, y1);
        // T0 double-spent; T1 bumped, as its bytes still tell.
        assert list(s).map<Esplora.DoubleSpend, (Blob, Blob, ?Esplora.Confirmed)>(func d = (d.txid, d.by, d.was_confirmed)) == [(t[0].txid, other.txid, ?{ hash = x1.hash; height = x1.height; confirmations = 1 })];
        assert logOf(s, t[0].txid).raw == t[0].full and logOf(s, t[0].txid).fee == 1_000;
        // The notes went with that block.
        assert s.pool.undone.size() == 0 and s.pool.undoneSpends.size() == 0;
      },
    );
    test(
      "an upgrade between two blocks' undos doesn't lower its confirmations",
      func() {
        let s = setup(2);
        let t = Array.tabulate<B.Tx>(2, func i = pay([inOf(s.coins[i])], 1_000));
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(t[0], [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(70), true);
        mine(s, x1);
        mine(s, s.w.blockOf([paid(t[1], [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(71), true));
        mine(s, s.w.blockOf([], W.p2wpkh(72), false));
        s.w.back(m);
        let spends = Array.tabulate<B.Tx>(2, func i = payOther([inOf(s.coins[i])], 5_000));
        let y1 = s.w.blockOf(Array.tabulate<W.Paid>(2, func i = paid(spends[i], [inOf(s.coins[i])], 5_000, OTHER)), W.p2wpkh(73), true);
        for (i in Nat.range(0, 3)) ignore s.w.blockOf([], W.p2wpkh(74 + i), false);
        // X3 and X2 undone; the upgrade, then X1.
        while (s.pool.undoneBlocks.size() < 2) ignore s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(1));
        assert s.pool.undone.size() == 1;
        let pool = Mempool.keeping(s.pool.log, s.pool.reorged, s.pool.records);
        let after = { s with pool };
        s.w.onApply := func(a) = pool.applied(s.w.chain, s.w.raw, a, s.clock.ns);
        undo(after);
        assert pool.undone.size() == 1;
        mine(after, y1);
        // T1's note was lost; T0 had 3 confirmations, not 1.
        assert list(after).map<Esplora.DoubleSpend, (Blob, ?Esplora.Confirmed)>(func d = (d.txid, d.was_confirmed)) == [(t[0].txid, ?{ hash = x1.hash; height = x1.height; confirmations = 3 })];
        // Counted afresh from the next reorg.
        assert pool.reorged.top == null;
      },
    );
    test(
      "one that had lost before: its conflicts name what it lost to last",
      func() {
        for (bumped in [false, true].values()) {
          let s = setup(1);
          let ins = [inOf(s.coins[0])];
          // P, in the mempool, loses to A in X1.
          let p = pay(ins, 1_000);
          expectOutcomes(uploadAt(s, [p.full], 0), ["admitted"]);
          let a = payOther(ins, 5_000);
          let m = s.w.mark();
          mine(s, s.w.blockOf([paid(a, ins, 5_000, OTHER)], W.p2wpkh(80), true));
          assert statusOf(s, p.txid) == ?#double_spent { by = a.txid; height = ?(s.w.height); via = null };
          // Another branch holds P itself.
          s.w.back(m);
          let y1 = s.w.blockOf([paid(p, ins, 1_000, SCRIPT)], W.p2wpkh(81), true);
          let y2 = s.w.blockOf([], W.p2wpkh(82), false);
          undo(s);
          mine(s, y1);
          mine(s, y2);
          // A third, in which B beats both.
          s.w.back(m);
          let b = if bumped pay(ins, 7_000) else payOther(ins, 7_000);
          let zs = [s.w.blockOf([paid(b, ins, 7_000, if bumped SCRIPT else OTHER)], W.p2wpkh(83), true), s.w.blockOf([], W.p2wpkh(84), false), s.w.blockOf([], W.p2wpkh(85), false)];
          undo(s);
          for (z in zs.values()) mine(s, z);
          let loss = { by = b.txid; height = ?(zs[0].height); via = null };
          assert statusOf(s, p.txid) == ?(if bumped #replaced loss else #double_spent loss);
          assert (do ? { conflictsOf(s, p.txid)!.was_confirmed! }) == ?{ hash = y1.hash; height = y1.height; confirmations = 2 };
          if (not bumped) assert logOf(s, p.txid).by == b.txid;
        };
      },
    );
    test(
      "a second reorg back to the first branch: each is logged with what it lost, and shown as what it is now",
      func() {
        let s = setup(1);
        let ins = [inOf(s.coins[0])];
        let p = pay(ins, 1_000);
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(p, ins, 1_000, SCRIPT)], W.p2wpkh(20), true);
        mine(s, x1);
        s.w.back(m);
        let p2 = payOther(ins, 5_000);
        let y1 = s.w.blockOf([paid(p2, ins, 5_000, OTHER)], W.p2wpkh(21), true);
        let y2 = s.w.blockOf([], W.p2wpkh(22), false);
        undo(s);
        mine(s, y1);
        mine(s, y2);
        assert list(s).size() == 1 and list(s)[0].status == #double_spent;
        // Z1 to Z3 hold P again: P2, which had 2 confirmations, lost to P.
        s.w.back(m);
        let z1 = s.w.blockOf([paid(p, ins, 1_000, SCRIPT)], W.p2wpkh(23), true);
        let z2 = s.w.blockOf([], W.p2wpkh(24), false);
        let z3 = s.w.blockOf([], W.p2wpkh(25), false);
        undo(s);
        mine(s, z1);
        mine(s, z2);
        mine(s, z3);
        assert list(s).map<Esplora.DoubleSpend, (Blob, Blob, { #double_spent; #confirmed; #pending }, ?Esplora.Confirmed)>(func d = (d.txid, d.by, d.status, d.was_confirmed)) == [
          (p2.txid, p.txid, #double_spent, ?{ hash = y1.hash; height = y1.height; confirmations = 2 }),
          (p.txid, p2.txid, #confirmed, ?{ hash = x1.hash; height = x1.height; confirmations = 1 }),
        ];
        expectBytes(s);
      },
    );
    test(
      "a block in progress that double-spends it, undone: not logged; the next that does is what it lost to",
      func() {
        let s = setup(1);
        let ins = [inOf(s.coins[0])];
        let p = pay(ins, 1_000);
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(p, ins, 1_000, SCRIPT)], W.p2wpkh(30), true);
        mine(s, x1);
        s.w.back(m);
        // Y1 double-spends P, its coinbase one satoshi too many.
        let p2 = payOther(ins, 5_000);
        let y1 = s.w.block([(BlockEngine.subsidy(s.w.height + 1) + 5_000 + 1, W.p2wpkh(31))], [p2], true);
        ignore s.w.blockOf([], W.p2wpkh(32), false);
        undo(s);
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), y1);
        ignore B.get(B.pushBoth(SHA, s.w.raw, s.w.chain, s.w.eng(), y1.hash, 0, [#whole(y1.txs[0].full), #whole(y1.txs[1].full)]));
        var struck = 0;
        var failed : ?Text = null;
        label run while (s.w.raw.workPending(s.w.chain, s.w.eng())) {
          switch (s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(1))) {
            case (?why) failed := ?why;
            case null {};
          };
          struck := Nat.max(struck, s.pool.struck.size());
          if (failed != null and s.pool.struck.size() == 0) break run;
        };
        assert failed != null and struck == 1;
        assert list(s) == [] and s.pool.undone.size() == 1 and s.pool.struck.size() == 0;
        // The failed block's own transactions are no loss: P2 isn't noted.
        assert not s.pool.undone.containsKey(p2.txid);
        // A longer branch, whose first block double-spends P too.
        s.w.back(m);
        let p3 = payOther(ins, 6_000);
        let zs = [s.w.blockOf([paid(p3, ins, 6_000, OTHER)], W.p2wpkh(33), true), s.w.blockOf([], W.p2wpkh(34), false), s.w.blockOf([], W.p2wpkh(35), false)];
        undo(s);
        for (z in zs.values()) mine(s, z);
        assert list(s).map<Esplora.DoubleSpend, (Blob, Blob, ?Esplora.Confirmed)>(func d = (d.txid, d.by, d.was_confirmed)) == [(p.txid, p3.txid, ?{ hash = x1.hash; height = x1.height; confirmations = 1 })];
      },
    );
    test(
      "listed alone, beside one double-spent in the mempool only",
      func() {
        let s = setup(3);
        let t = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000));
        // T1 in the mempool only; a block holds T0 and T2.
        expectOutcomes(uploadAt(s, [t[1].full], 0), ["admitted"]);
        let m = s.w.mark();
        mine(s, s.w.blockOf([paid(t[0], [inOf(s.coins[0])], 1_000, SCRIPT), paid(t[2], [inOf(s.coins[2])], 1_000, SCRIPT)], W.p2wpkh(50), true));
        s.w.back(m);
        let ys = Array.tabulate<B.Blk>(3, func i = s.w.blockOf([paid(payOther([inOf(s.coins[i])], 5_000), [inOf(s.coins[i])], 5_000, OTHER)], W.p2wpkh(51 + i), true));
        undo(s);
        for (y in ys.values()) mine(s, y);
        func txids(after : ?Blob, reorged : Bool) : ?[Blob] = switch (Query.doubleSpends(reads(s, Query.REPLY_BYTES), after, reorged)) {
          case (?#ok l) ?l.map<Esplora.DoubleSpend, Blob>(func d = d.txid);
          case _ null;
        };
        assert txids(null, false) == ?[t[2].txid, t[1].txid, t[0].txid];
        assert txids(null, true) == ?[t[2].txid, t[0].txid];
        assert txids(?t[2].txid, true) == ?[t[0].txid] and txids(?t[0].txid, true) == ?[];
        // A cursor of the whole list that this one doesn't hold.
        assert txids(?t[1].txid, false) == ?[t[0].txid] and txids(?t[1].txid, true) == null;
        assert list(s).map<Esplora.DoubleSpend, Bool>(func d = d.was_confirmed != null) == [true, false, true];
        let base = "/api/mempool/double-spends";
        expectRoute(s, base # "/reorged", 200, "[{\"txid\":\"" # hex(t[2].txid) # "\"");
        expectRoute(s, base # "/reorged/" # hex(t[2].txid), 200, "[{\"txid\":\"" # hex(t[0].txid) # "\"");
        expectRoute(s, base # "/reorged/" # hex(t[1].txid), 400, "of those a block had confirmed");
        expectRoute(s, base # "/" # hex(t[2].txid), 200, "\"was_confirmed\":null}");
        expectRoute(s, base # "/reorged/xyz", 400, "");
        expectRoute(s, base # "/" # hex(t[2].txid) # "/" # hex(t[2].txid), 404, "");
      },
    );
    test(
      "the ceiling drops its confirmations with it; an upgrade keeps them",
      func() {
        let s = setup(3);
        let t = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000));
        let m = s.w.mark();
        mine(s, s.w.blockOf(Array.tabulate<W.Paid>(3, func i = paid(t[i], [inOf(s.coins[i])], 1_000, SCRIPT)), W.p2wpkh(40), true));
        s.w.back(m);
        let spends = Array.tabulate<B.Tx>(3, func i = payOther([inOf(s.coins[i])], 5_000));
        let ys = Array.tabulate<B.Blk>(3, func i = s.w.blockOf([paid(spends[i], [inOf(s.coins[i])], 5_000, OTHER)], W.p2wpkh(41 + i), true));
        undo(s);
        mine(s, ys[0]);
        // Room for two.
        s.pool.logCap := 2 * s.pool.log.bytes + 10;
        mine(s, ys[1]);
        assert list(s).size() == 2;
        expectBytes(s);
        mine(s, ys[2]);
        assert list(s).map<Esplora.DoubleSpend, Blob>(func d = d.txid) == [t[2].txid, t[1].txid];
        assert s.pool.status().double_spends_dropped == 1 and s.pool.status().double_spends_reorged == 2 and not s.pool.reorged.txs.containsKey(t[0].txid);
        expectBytes(s);
        let after = Mempool.keeping(s.pool.log, s.pool.reorged, s.pool.records);
        let was = do ? { after.conflicts(s.w.chain, t[1].txid, s.clock.ns)!.was_confirmed!.confirmations };
        assert was == ?1 and after.status().double_spends_reorged == 2;
      },
    );
  },
);
