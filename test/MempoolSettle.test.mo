// @testmode wasi
// The mempool's ranking settled once a block and once a step of the chain
// that applies (Mempool.applied's #finish and #rest), against the ranking
// settled after every spend, as before (`settleEachInput`): two mempools
// on one world, which the raw upload's spends reach both, compared after
// every step (in main.mo, a message of its own, after which the queries
// read the views): each transaction's view (package fee and vsize, `own`,
// `counted`, key), the ranking, the counted totals, the bands, the status,
// and the reads (the projected blocks, a transaction's place,
// `/api/mempool`, `/api/fee-estimates`, the double-spends). Each case
// pauses at several budgets, down to one input or output a step:
//   - a block that confirms a chain link by link, its descendants left
//     in the mempool, where a conflict group's ranking turns once the
//     last link is confirmed;
//   - a block that pauses mid-chain, an upload admitted between its steps;
//   - a double-spend the block beats, mid-chain, and a conflict group it
//     beats;
//   - an undo of a block in progress, mid-chain, then a branch that
//     confirms part of the chain;
//   - a block that fails the check at its end, undone.
//
// The mempool's tests are five files (Mempool, MempoolSync, MempoolConflicts,
// MempoolView, MempoolSettle.test.mo) sharing support/MempoolHarness, so
// that no one wasmtime process holds them all: see the harness for why.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";
import BlockEngine "../src/block_explorer/BlockEngine";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import RawBlocks "../src/block_explorer/RawBlocks";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  OTHER;
  setup;
  inOf;
  pay;
  out0;
  upload;
  expectOutcomes;
  has;
  hex;
  route;
} = H.Harness();

// --- Two mempools -----------------------------------------------------------

// The world of `s` with its mempool, which settles once a block and once
// a step, and `ref`, which settles after every spend. `marked`: the
// spends after which `s.pool` had marks left to settle, so that a case
// knows it put off something.
type Twin = { s : H.Setup; ref : Mempool.State; var marked : Nat };

func twin(n : Nat) : Twin {
  let s = setup(n);
  let ref = Mempool.new();
  ref.settleEachInput := true;
  let t : Twin = { s; ref; var marked = 0 };
  s.w.onApply := func(a : BlockEngine.Apply) {
    s.pool.applied(s.w.chain, s.w.raw, a, s.clock.ns);
    switch a {
      case (#spend _) if (s.pool.dirty.size() + s.pool.regroup.size() > 0) t.marked += 1;
      case _ {};
    };
    ref.applied(s.w.chain, s.w.raw, a, s.clock.ns);
  };
  t;
};

func refSetup(t : Twin) : H.Setup = { t.s with pool = t.ref };

// An upload into both, each with the outcomes `expected`.
func admitBoth(t : Twin, raws : [Blob], expected : [Text]) {
  expectOutcomes(upload(t.s, raws), expected);
  expectOutcomes(upload(refSetup(t), raws), expected);
};

func admitted(n : Nat) : [Text] = Array.tabulate<Text>(n, func _ = "admitted");

// The two the same, as the reads see them after a step (`at`).
func same(t : Twin, at : Text) {
  let a = t.s.pool;
  let b = t.ref;
  let w = t.s.w;
  func fail(what : Text) : None = Runtime.trap(at # ": " # what);
  if (a.dirty.size() + a.regroup.size() > 0) fail("marks left to settle");
  if (b.dirty.size() + b.regroup.size() > 0) fail("marks left in the reference");
  if (a.txs.size() != b.txs.size()) fail("the stores differ");
  for ((txid, e) in a.txs.entries()) {
    let ?r = b.txs.get(txid) else fail("not in the reference: " # hex(txid));
    let (x, y) = (e.view, r.view);
    if (x.own != y.own or x.fee != y.fee or x.vsize != y.vsize or x.counted != y.counted or x.key != y.key) {
      fail("the view of " # hex(txid) # ": " # debug_show ((x.own, x.fee, x.vsize, x.counted, x.key), (y.own, y.fee, y.vsize, y.counted, y.key)));
    };
  };
  if (a.ranking.entries().toArray() != b.ranking.entries().toArray()) fail("the rankings");
  if ((a.countedN, a.countedVsize, a.countedFees) != (b.countedN, b.countedVsize, b.countedFees)) fail("the counted totals");
  if (a.rankCount.toArray() != b.rankCount.toArray() or a.rankVsize.toArray() != b.rankVsize.toArray()) fail("the ranking's bands");
  if (a.bandCount.toArray() != b.bandCount.toArray() or a.bandVsize.toArray() != b.bandVsize.toArray()) fail("the bands");
  if (a.status() != b.status()) fail("the status: " # debug_show (a.status(), b.status()));
  if (a.summary(0) != b.summary(0)) fail("the summary");
  let va = a.viewer(w.chain, w.raw, func() = false);
  let vb = b.viewer(w.chain, w.raw, func() = false);
  if (debug_show (va.projection().blocks) != debug_show (vb.projection().blocks)) fail("the projected blocks");
  if (debug_show (va.info()) != debug_show (vb.info())) fail("the info");
  if (debug_show (va.estimates()) != debug_show (vb.estimates())) fail("the estimates");
  for (txid in a.txs.keys()) if (debug_show (va.view(txid)) != debug_show (vb.view(txid))) fail("the place of " # hex(txid));
  for (url in ["/api/mempool", "/api/fee-estimates", "/api/mempool/double-spends"].values()) {
    if (route(t.s, url) != route(refSetup(t), url)) fail(url);
  };
};

// Steps of the chain that applies while work is pending, `perCall`
// inputs and outputs each (undo steps too), the two compared after each;
// `between(i)` after step i. The steps, and the checks that failed.
func drainBy(t : Twin, perCall : Nat, what : Text, between : Nat -> ()) : (Nat, [Text]) {
  let w = t.s.w;
  let failed = List.empty<Text>();
  var n = 0;
  while (w.raw.workPending(w.chain, w.eng())) {
    switch (w.raw.step(w.chain, SHA, w.eng(), B.steps(perCall))) {
      case (?why) failed.add(why);
      case null {};
    };
    n += 1;
    same(t, what # ", step " # n.toText());
    between(n);
  };
  (n, failed.toArray());
};

func nothing(_ : Nat) {};

// Block `blk` stored with a `#mempool` placeholder for each transaction
// `t.s.pool` holds (RawBlocks.heldBitmap), the rest whole, then applied
// by `drainBy`. The bitmap.
func applyHeldBy(t : Twin, blk : B.Blk, perCall : Nat) : Blob {
  let w = t.s.w;
  B.uploadWtxids(SHA, w.raw, w.chain, w.eng(), blk);
  let held = func(txid : Blob) : ?RawBlocks.Held = t.s.pool.held(txid);
  let bits = switch (w.raw.heldBitmap(w.chain, blk.hash, ?w.eng(), held)) { case (?b) b; case null Runtime.trap("no bitmap") };
  let entries = Array.tabulate<RawBlocks.Entry>(blk.txs.size(), func i = if (isSet(bits, i)) #mempool else #whole(blk.txs[i].full));
  ignore B.get(B.pushBothHeld(SHA, w.raw, w.chain, w.eng(), blk.hash, 0, entries, held));
  // Stored whole, not yet applied: no bitmap.
  assert w.raw.heldBitmap(w.chain, blk.hash, ?w.eng(), held) == null;
  let (_, failed) = drainBy(t, perCall, "block " # blk.height.toText() # " from the mempool by " # perCall.toText(), nothing);
  if (failed.size() > 0) Runtime.trap(debug_show failed);
  w.notHalted();
  bits;
};

func isSet(bits : Blob, i : Nat) : Bool = (bits[i / 8] >> (i % 8).toNat8()) & 1 == 1;

// Block `blk` stored whole, then applied by `drainBy`. The steps.
func applyBy(t : Twin, blk : B.Blk, perCall : Nat, between : Nat -> ()) : Nat {
  let w = t.s.w;
  B.uploadWtxids(SHA, w.raw, w.chain, w.eng(), blk);
  ignore B.get(B.pushBoth(SHA, w.raw, w.chain, w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func x = #whole(x.full))));
  let (n, failed) = drainBy(t, perCall, "block " # blk.height.toText() # " by " # perCall.toText(), between);
  if (failed.size() > 0) Runtime.trap(debug_show failed);
  w.notHalted();
  n;
};

// --- Transactions -----------------------------------------------------------

// A transaction spending `ins` to SCRIPT, `fee` left over: as a block
// holds it (W.Paid), and its output.
type Link = { tx : B.Tx; paid : W.Paid; out : (Blob, Nat, Nat) };

func spend(ins : [(Blob, Nat, Nat)], fee : Nat) : Link {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  let tx = pay(ins, fee);
  { tx; paid = (tx, [(sum - fee : Nat, SCRIPT)], fee); out = out0(tx, sum - fee : Nat) };
};

// The same, paying OTHER: in a block, it double-spends a version that
// pays SCRIPT (not a fee bump of it).
func spendTo(ins : [(Blob, Nat, Nat)], fee : Nat) : Link {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  let tx = Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, OTHER)]);
  { tx; paid = (tx, [(sum - fee : Nat, OTHER)], fee); out = out0(tx, sum - fee : Nat) };
};

// A chain of `n` transactions from `from`, each paying `fee`.
func chainFrom(from : (Blob, Nat, Nat), n : Nat, fee : Nat) : [Link] {
  let out = List.empty<Link>();
  var prev = from;
  for (_ in Nat.range(0, n)) {
    let l = spend([prev], fee);
    out.add(l);
    prev := l.out;
  };
  out.toArray();
};

// A chain of `n` links of 3,000 from coin 0; after its tip, two versions:
// D (1,000), and D2 (2,000), which spends coin 1 too, so is larger; E
// and F after D, G after D2. While the chain's links are in the store,
// D's package outranks D2's; alone, D2 outranks D. Admitted to both.
type Family = { links : [Link]; d : Link; d2 : Link; e : Link; f : Link; g : Link };

func family(t : Twin, n : Nat) : Family {
  let links = chainFrom(inOf(t.s.coins[0]), n, 3_000);
  let tip = links[n - 1 : Nat].out;
  let d = spend([tip], 1_000);
  let d2 = spend([tip, inOf(t.s.coins[1])], 2_000);
  let e = spend([d.out], 1_000);
  let f = spend([e.out], 1_000);
  let g = spend([d2.out], 1_000);
  // D2, D's conflict, in a batch of its own.
  let raws = links.map<Link, Blob>(func l = l.tx.full).concat([d.tx.full, e.tx.full, f.tx.full]);
  admitBoth(t, raws, admitted(raws.size()));
  admitBoth(t, [d2.tx.full, g.tx.full], ["admitted", "admitted"]);
  same(t, "admitted");
  { links; d; d2; e; f; g };
};

func viewOf(t : Twin, l : Link) : Mempool.View = switch (t.s.pool.get(l.tx.txid)) {
  case (?e) e.view;
  case null Runtime.trap("not in the store: " # hex(l.tx.txid));
};

// D wins its group, and its descendants count; D2 and G don't.
func dWins(t : Twin, fam : Family) : Bool = viewOf(t, fam.d).own and not viewOf(t, fam.d2).own and viewOf(t, fam.f).counted and not viewOf(t, fam.g).counted;

// D2 wins, and G counts; D, E and F don't.
func d2Wins(t : Twin, fam : Family) : Bool = viewOf(t, fam.d2).own and not viewOf(t, fam.d).own and viewOf(t, fam.g).counted and not viewOf(t, fam.f).counted;

func paids(ls : [Link]) : [W.Paid] = ls.map<Link, W.Paid>(func l = l.paid);

// --- The cases --------------------------------------------------------------

suite(
  "settled once a block and once a step",
  func() {
    test(
      "a block confirms a chain link by link; its descendants stay, and their group's ranking turns",
      func() {
        for (perCall in [1_000_000, 4, 1].values()) {
          let t = twin(3);
          let fam = family(t, 3);
          assert dWins(t, fam);
          let other = spend([inOf(t.s.coins[2])], 1_000);
          let blk = t.s.w.blockOf(paids(fam.links).concat([other.paid]), W.p2wpkh(50), true);
          let steps = applyBy(t, blk, perCall, nothing);
          // The coinbase's output, and each transaction's input and output.
          assert perCall != 1 or steps >= 9;
          assert t.marked > 0;
          for (l in fam.links.values()) assert not has(t.s, l.tx.txid);
          assert t.s.pool.status().count == 5 and t.s.pool.status().removed == 3;
          // The packages are their own now: D2 wins.
          assert viewOf(t, fam.d).fee == 1_000 and viewOf(t, fam.d2).fee == 2_000;
          assert d2Wins(t, fam);
        };
      },
    );
    test(
      "placeholders from the mempool: the same block stored, the same record, the same mempool",
      func() {
        for (perCall in [3, 1_000_000].values()) {
          // The same world twice: the block stored whole, and with the
          // mempool's transactions as placeholders.
          let runs = [false, true].map<Bool, (Twin, B.Blk, Blob)>(
            func(fromMempool) {
              let t = twin(4);
              let fam = family(t, 20);
              // Never admitted: it comes whole.
              let other = spend([inOf(t.s.coins[2])], 1_500);
              let blk = t.s.w.blockOf(paids(fam.links.sliceToArray(0, 14)).concat([other.paid]), W.p2wpkh(52), true);
              let bits : Blob = if (fromMempool) applyHeldBy(t, blk, perCall) else { ignore applyBy(t, blk, perCall, nothing); "" };
              (t, blk, bits);
            }
          );
          let (whole, blk, _) = runs[0];
          let (fromPool, blk2, bits) = runs[1];
          assert blk.hash == blk2.hash;
          // The 14 links, not the coinbase or the one never admitted.
          for (i in blk.txs.keys()) assert isSet(bits, i) == (i >= 1 and i <= 14);
          let (a, b) = (whole.s.w.raw, fromPool.s.w.raw);
          assert b.blockBytes(blk.hash) != null and a.blockBytes(blk.hash) == b.blockBytes(blk.hash);
          assert a.recordAt(blk.height) != null and debug_show (a.recordAt(blk.height)) == debug_show (b.recordAt(blk.height));
          assert debug_show (whole.s.pool.status()) == debug_show (fromPool.s.pool.status());
          assert fromPool.s.pool.status().removed == 14;
          for (i in Nat.range(1, 15)) assert not has(fromPool.s, blk.txids[i]);
        };
      },
    );
    test(
      "a block pauses mid-chain; an upload between its steps",
      func() {
        for (perCall in [2, 3, 7, 1_000_000].values()) {
          let t = twin(4);
          let fam = family(t, 20);
          assert dWins(t, fam);
          // The block confirms 14 of the 20 links: 6 stay, with D, D2 and
          // their descendants.
          let blk = t.s.w.blockOf(paids(fam.links.sliceToArray(0, 14)), W.p2wpkh(51), true);
          // An upload after the fifth step (mid-chain, for the smaller
          // budgets), or after the block.
          let late = spend([inOf(t.s.coins[2])], 1_500);
          let steps = applyBy(
            t,
            blk,
            perCall,
            func(i) {
              if (i == 5) {
                admitBoth(t, [late.tx.full], ["admitted"]);
                same(t, "after the upload");
              };
            },
          );
          assert perCall != 2 or steps >= 14;
          assert t.marked > 0;
          if (not has(t.s, late.tx.txid)) admitBoth(t, [late.tx.full], ["admitted"]);
          assert t.s.pool.status().count == 6 + 5 + 1 and t.s.pool.status().removed == 14;
          assert dWins(t, fam);
          // D's package: itself and the six links left.
          assert viewOf(t, fam.d).fee == 1_000 + 6 * 3_000;
        };
      },
    );
    test(
      "a double-spend the block beats: mid-chain, and a conflict group",
      func() {
        for (perCall in [1_000_000, 3, 1].values()) {
          let t = twin(6);
          let fam = family(t, 4);
          // V1 and V2, two versions of coin 3; Q, of coin 2, stays.
          let v1 = spend([inOf(t.s.coins[3])], 4_000);
          let v2 = spend([inOf(t.s.coins[3])], 2_000);
          let q = spend([inOf(t.s.coins[2])], 1_000);
          admitBoth(t, [v1.tx.full, q.tx.full], ["admitted", "admitted"]);
          admitBoth(t, [v2.tx.full], ["admitted"]);
          same(t, "the versions admitted");
          // The block: the chain's first link, then X, which spends its
          // output (not the second link): the rest of the chain, D, D2
          // and theirs are lost; V3 beats V1 and V2; and a chain of its
          // own. X and V3 pay OTHER: double-spends, which the log keeps
          // (not their descendants).
          let x = spendTo([fam.links[0].out], 5_000);
          let v3 = spendTo([inOf(t.s.coins[3])], 1_000);
          let own = chainFrom(inOf(t.s.coins[4]), 3, 1_000);
          let blk = t.s.w.blockOf([fam.links[0].paid, x.paid, v3.paid].concat(paids(own)), W.p2wpkh(52), true);
          ignore applyBy(t, blk, perCall, nothing);
          assert t.marked > 0;
          let st = t.s.pool.status();
          assert st.count == 1 and has(t.s, q.tx.txid);
          assert st.removed == 1 and st.dropped == 3 + 5 + 2;
          assert st.double_spends == 3;
        };
      },
    );
    test(
      "a block in progress undone mid-chain; a branch confirms part of the chain",
      func() {
        for (perCall in [3, 1].values()) {
          let t = twin(3);
          let fam = family(t, 20);
          let m = t.s.w.mark();
          let x = t.s.w.blockOf(paids(fam.links.sliceToArray(0, 14)), W.p2wpkh(53), true);
          let w = t.s.w;
          B.uploadWtxids(SHA, w.raw, w.chain, w.eng(), x);
          ignore B.get(B.pushBoth(SHA, w.raw, w.chain, w.eng(), x.hash, 0, x.txs.map<B.Tx, RawBlocks.Entry>(func y = #whole(y.full))));
          // Five steps: the block in progress, mid-chain.
          for (i in Nat.range(0, 5)) {
            assert w.raw.step(w.chain, SHA, w.eng(), B.steps(perCall)) == null;
            same(t, "x, step " # (i + 1).toText());
          };
          switch (BlockEngine.status(w.eng()).in_progress) {
            case (?p) assert p.applied >= 2 and p.applied < 15;
            case null Runtime.trap("nothing in progress");
          };
          assert t.marked > 0;
          let mid = t.s.pool.status().count;
          assert mid < 25;
          // A longer branch: the block is undone, by steps too.
          w.back(m);
          let y1 = w.blockOf([], W.p2wpkh(54), false);
          let y2 = w.blockOf(paids(fam.links.sliceToArray(0, 5)), W.p2wpkh(55), true);
          let (undoSteps, failed) = drainBy(t, perCall, "the undo by " # perCall.toText(), nothing);
          assert failed.size() == 0 and undoSteps >= 2;
          assert BlockEngine.status(w.eng()).in_progress == null;
          assert t.s.pool.status().count == 25;
          assert dWins(t, fam);
          ignore applyBy(t, y1, perCall, nothing);
          ignore applyBy(t, y2, perCall, nothing);
          assert t.s.pool.status().count == 20;
          assert dWins(t, fam);
        };
      },
    );
    test(
      "a block that fails the check at its end, undone",
      func() {
        for (perCall in [1_000_000, 2].values()) {
          let t = twin(3);
          let fam = family(t, 3);
          // The coinbase pays one satoshi too many: the chain's links are
          // applied, and the block is undone.
          let fees = 3 * 3_000;
          let x = t.s.w.block([(BlockEngine.subsidy(t.s.w.height + 1) + fees + 1, W.p2wpkh(56))], fam.links.map<Link, B.Tx>(func l = l.tx), true);
          let w = t.s.w;
          B.uploadWtxids(SHA, w.raw, w.chain, w.eng(), x);
          ignore B.get(B.pushBoth(SHA, w.raw, w.chain, w.eng(), x.hash, 0, x.txs.map<B.Tx, RawBlocks.Entry>(func y = #whole(y.full))));
          let (_, failed) = drainBy(t, perCall, "the failed block by " # perCall.toText(), nothing);
          assert failed.size() == 1 and failed[0].contains(#text "the coinbase pays");
          assert t.marked > 0;
          assert t.s.pool.status().count == 8;
          assert dWins(t, fam);
        };
      },
    );
  },
);
