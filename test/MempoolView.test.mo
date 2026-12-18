// @testmode wasi
// Tests for the mempool (Mempool.mo) on synthetic worlds
// (support/World) whose coins are P2WPKH outputs of one key, spent by
// transactions signed for real (support/Sign), so that the checks the
// interpreter collects pass or fail as a verifier would say (Check.verify,
// the Motoko verification, stands in for the verifier canister):
//   - the mempool view (2e): packages and what's in front, the projected
//     blocks and the estimates, the global cap's eviction (in a batch
//     too), a conflict group ranked by package, the address index,
//     what a block holds left out, `/mempool` and `/fee-estimates`..
//
// The mempool's tests are five files (Mempool, MempoolSync, MempoolConflicts,
// MempoolView, MempoolSettle.test.mo) sharing support/MempoolHarness, so that no one
// wasmtime process holds them all: see the harness for why.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Sha256 "mo:sha2/Sha256";
import Header "mo:bitcoin-primitives/Header";
import Esplora "../src/block_explorer/Esplora";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

type Setup = H.Setup;
let {
  SHA;
  KEY;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  upload;
  uploadAt;
  expectOutcomes;
  has;
  inspect;
  hex;
  occurrences;
  route;
  routeStopping;
  expectRoute;
  reads;
  readsStopping;
  readsCounting;
  bodyOf;
  entryOf;
  OTHER;
  statusOf;
} = H.Harness();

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
      "txids (mempool_txids): every transaction once, page by page, in first-seen order",
      func() {
        let s = setup(5);
        let ts = Array.tabulate<B.Tx>(5, func i = pay([inOf(s.coins[i])], 1_000 + i));
        // Admitted one at a time, a nanosecond apart: first seen in order.
        for (i in ts.keys()) expectOutcomes(uploadAt(s, [ts[4 - i].full], i), ["admitted"]);
        let want = Array.tabulate<Blob>(5, func i = ts[4 - i].txid);
        var got : [Blob] = [];
        var start : ?Blob = null;
        var pages = 0;
        label paging loop {
          let p = s.pool.txids(start, 2);
          got := got.concat(p.txids);
          pages += 1;
          switch (p.next) {
            case (?n) { assert n.size() == 16; start := ?n };
            case null break paging;
          };
        };
        assert pages == 3 and got == want;
        // One page holds them all; a start that isn't a cursor (a txid, as
        // the cursor was before) starts from the first.
        assert s.pool.txids(null, 10) == { txids = want; next = null };
        assert s.pool.txids(?ts[0].txid, 10).txids == want;
        // The Esplora list stays in txid order.
        let sorted = want.sort(Blob.compare);
        assert poolOf(s).txids() == ?sorted;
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
      "the global cap in a batch: admission doesn't evict what it admitted of the batch for a later one of it",
      func() {
        let s = setup(5);
        // P and Q in the store, room for one more of their size. L ranks
        // below P, H between P and Q, L and its child C above Q.
        let pp = pay([inOf(s.coins[0])], 2_000);
        let q = pay([inOf(s.coins[1])], 6_000);
        expectOutcomes(upload(s, [pp.full, q.full]), ["admitted", "admitted"]);
        let l = pay([inOf(s.coins[2])], 1_000);
        let h = pay([inOf(s.coins[3])], 4_000);
        let c = pay([out0(l, AMOUNT - 1_000)], 20_000);
        // (A signature's length varies by a byte: 2 bytes of slack.)
        s.pool.cap := s.pool.status().bytes + l.full.size() + 2;
        // The plan: L fits, H evicts P, C evicts Q. Admission keeps it:
        // H doesn't evict L, the lowest once it's in.
        assert inspect(s, [l.full, h.full, c.full]);
        expectOutcomes(upload(s, [l.full, h.full, c.full]), ["admitted", "admitted", "admitted"]);
        assert has(s, l.txid) and has(s, h.txid) and has(s, c.txid) and not has(s, pp.txid) and not has(s, q.txid);
      },
    );
    test(
      "the global cap in a batch: a parent of the batch ranks as it will once it's in",
      func() {
        let s = setup(3);
        // S spends X; R, the lowest counted.
        let sx = pay([inOf(s.coins[0])], 5_000);
        let r = pay([inOf(s.coins[1])], 300);
        expectOutcomes(upload(s, [sx.full, r.full]), ["admitted", "admitted"]);
        // L, a version of S at a lower rate, won't count: nor will its
        // child C, however much C pays, so C can't evict R.
        let l = pay([inOf(s.coins[0])], 1_000);
        let c = pay([out0(l, AMOUNT - 1_000)], 50_000);
        s.pool.cap := s.pool.status().bytes + l.full.size() + 10;
        assert not inspect(s, [l.full, c.full]);
        expectOutcomes(upload(s, [l.full, c.full]), ["admitted", "mempool full"]);
        assert has(s, r.txid) and has(s, l.txid) and not viewIn(poolOf(s), l.txid).counted;
      },
    );
    test(
      "the global cap in a batch: a parent of the batch ranks in its group with the batch's earlier ones",
      func() {
        let s = setup(4);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // S spends X and Y; R, the lowest counted.
        let sxy = pay([x, y], 1_780);
        let r = pay([inOf(s.coins[2])], 300);
        expectOutcomes(upload(s, [sxy.full, r.full]), ["admitted", "admitted"]);
        // B (Y) outranks S, so S won't count, and P (X), below S, will:
        // its child C plans room as counted (the filter, R for it), and
        // is admitted (where S, uncounted once B is in, goes first).
        let b = pay([y], 2_200);
        let p = pay([x], 550);
        let c = pay([out0(p, AMOUNT - 550)], 50_000);
        s.pool.cap := s.pool.status().bytes + b.full.size() + p.full.size() + 2;
        assert inspect(s, [b.full, p.full, c.full]);
        expectOutcomes(upload(s, [b.full, p.full, c.full]), ["admitted", "admitted", "admitted"]);
        assert has(s, c.txid) and not has(s, sxy.txid) and has(s, r.txid) and viewIn(poolOf(s), p.txid).counted;
      },
    );
    test(
      "the global cap in a batch: a later one of the batch in a parent's group ranks the parent again",
      func() {
        let s = setup(5);
        let (x, y, z) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        // S spends X and Y; V outranks U, which doesn't count; R counts.
        let sxy = pay([x, y], 1_780);
        let v = pay([z], 3_000);
        let u = pay([z, inOf(s.coins[3])], 400);
        let r = pay([inOf(s.coins[4])], 300);
        expectOutcomes(upload(s, [sxy.full, v.full, r.full]), ["admitted", "admitted", "admitted"]);
        expectOutcomes(upload(s, [u.full]), ["admitted"]);
        assert not viewIn(poolOf(s), u.txid).counted and viewIn(poolOf(s), r.txid).counted;
        // P (X) is below S: C1, its child, doesn't count, and U goes for
        // it. B (Y) outranks S, so P counts once B is in: C2, C1's child,
        // counts, and R goes for it.
        let p = pay([x], 550);
        let c1 = pay([out0(p, AMOUNT - 550)], 20_000);
        let b = pay([y], 2_200);
        let c2 = pay([out0(c1, AMOUNT - 20_550)], 20_000);
        s.pool.cap := s.pool.status().bytes + p.full.size() + c1.full.size() + b.full.size() + 2 - u.full.size();
        let batch = [p.full, c1.full, b.full, c2.full];
        assert inspect(s, batch);
        expectOutcomes(upload(s, batch), ["admitted", "admitted", "admitted", "admitted"]);
        assert has(s, c2.txid) and not has(s, u.txid) and viewIn(poolOf(s), c2.txid).counted;
      },
    );
    test(
      "the global cap in a batch: one of the batch in a stored parent's group ranks the parent again",
      func() {
        let s = setup(3);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // S spends X and Y; P, below S on X, doesn't count; R counts.
        let sxy = pay([x, y], 1_780);
        let r = pay([inOf(s.coins[2])], 300);
        expectOutcomes(upload(s, [sxy.full, r.full]), ["admitted", "admitted"]);
        let p = pay([x], 550);
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        assert not viewIn(poolOf(s), p.txid).counted;
        // B (Y) outranks S, so P counts once B is in: C, P's child, counts
        // and has room.
        let b = pay([y], 2_200);
        let c = pay([out0(p, AMOUNT - 550)], 20_000);
        s.pool.cap := s.pool.status().bytes + b.full.size() + 2;
        assert inspect(s, [b.full, c.full]);
        expectOutcomes(upload(s, [b.full, c.full]), ["admitted", "admitted"]);
        assert has(s, c.txid) and viewIn(poolOf(s), c.txid).counted;
      },
    );
    test(
      "the global cap in a batch: admission's walk doesn't count what it admitted of the batch",
      func() {
        let s = setup(4);
        // K, the lowest, a block holds (kept); P above it.
        let k = pay([inOf(s.coins[0])], 200);
        let pp = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [k.full, pp.full]), ["admitted", "admitted"]);
        ignore s.w.blockOf([(k, [(AMOUNT - 200 : Nat, SCRIPT)], 200)], W.p2wpkh(91), true);
        // A walk of 2: the filter sees K and P, and evicts P for H.
        // Admission sees K, L (admitted, not counted) and P, as planned.
        s.pool.roomWalk := 2;
        let l = pay([inOf(s.coins[2])], 500);
        let h = pay([inOf(s.coins[3])], 4_000);
        s.pool.cap := s.pool.status().bytes + l.full.size() + 2;
        assert inspect(s, [l.full, h.full]);
        expectOutcomes(upload(s, [l.full, h.full]), ["admitted", "admitted"]);
        assert has(s, k.txid) and has(s, l.txid) and not has(s, pp.txid);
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
          case (#ok u) assert u.mempool == ?{ funded_count = 2; funded_sum = 2 * AMOUNT - 3_000 : Nat; spent_count = 2; spent_sum = 2 * AMOUNT - 1_000 : Nat; tx_count = 2; txids = [b.txid, a.txid]; utxos = [{ txid = b.txid; vout = 0 : Nat32; value = (AMOUNT - 2_000 : Nat).toNat64(); height = null }]; more = false };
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
      "projected blocks: a child whose parent another child's package took moves up at once",
      func() {
        let s = setup(2);
        // P (100 sat) with two children: A pays for it (20,000), B less
        // (5,000: 45 sat/vB alone, 20 with P); X (30 sat/vB) between B's
        // rates.
        let half = AMOUNT / 2;
        let pp = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (AMOUNT - half - 100 : Nat, SCRIPT)]);
        let a = pay([out0(pp, half)], 20_000);
        let b = pay([(pp.txid, 1, AMOUNT - half - 100 : Nat)], 5_000);
        expectOutcomes(upload(s, [pp.full, a.full, b.full]), ["admitted", "admitted", "admitted"]);
        let (vp, va, vb) = (entryOf(s, pp.txid).vsize, entryOf(s, a.txid).vsize, entryOf(s, b.txid).vsize);
        let x = pay([inOf(s.coins[1])], 30 * vb);
        expectOutcomes(upload(s, [x.full]), ["admitted"]);
        assert entryOf(s, x.txid).vsize == vb;
        assert kvb(5_000, vb) > kvb(30 * vb, vb) and kvb(30 * vb, vb) > kvb(5_100, vp + vb);
        // Room for P, A and one more: B, at its own rate now, not X.
        s.pool.template := 4 * (vp + va + vb + 10);
        let p = poolOf(s);
        for ((t, n) in [(pp, 1), (a, 1), (b, 1), (x, 2)].values()) assert viewIn(p, t.txid).projected == ?n;
        assert p.blocks()[0].min_rate == kvb(5_000, vb);
      },
    );
    test(
      "projected blocks: a long chain costs its links, not their ancestors again at each link",
      func() {
        // A chain of `n` links, each paying a little less (so taken link
        // by link): how many times the projection asks the budget, which
        // it does for each input it reads.
        func asks(n : Nat) : Nat {
          let s = setup(1);
          var prev = inOf(s.coins[0]);
          let raws = Array.tabulate<Blob>(n, func i {
            let fee = 3_000 - 50 * i : Nat;
            let t = pay([prev], fee);
            prev := out0(t, prev.2 - fee : Nat);
            t.full;
          });
          expectOutcomes(upload(s, raws), Array.tabulate<Text>(n, func _ = "admitted"));
          s.pool.stopEvery := 1;
          var asked = 0;
          let p = poolOfStopping(s, func() { asked += 1; false });
          assert p.blocks()[0].count == n and not p.stopped();
          asked;
        };
        let (a5, a25) = (asks(5), asks(25));
        // Linear: 165 for 25 links, 25 for 5 (7 a link past the first
        // few). Each link's ancestors walked again at each take above it
        // was 5,875 and 75; a walk to the chain's head for each link,
        // some 25 times as many for 25 as for 5.
        if (a25 > 9 * a5) Runtime.trap("asks: " # a5.toText() # " for 5 links, " # a25.toText() # " for 25");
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
        // The routes (main.mo stops them at the same budget): a 503, not
        // what the read had so far.
        let sh = scripthashHex(SCRIPT);
        for (url in ["/api/mempool", "/api/fee-estimates", "/api/scripthash/" # sh, "/api/scripthash/" # sh # "/txs/mempool"].values()) {
          let (code, body) = routeStopping(s, url, func() = true);
          if (code != 503 or not body.contains(#text "Unavailable: the mempool view took more instructions")) Runtime.trap(url # ": " # Nat16.toText(code) # " " # body);
          assert route(s, url).0 == 200;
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
