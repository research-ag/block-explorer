// @testmode wasi
// The mempool's cap lowered under what it holds (main.mo's
// `set_mempool_cap`, which sets Mempool.State.cap): nothing goes for it
// then. An upload needs room as when the mempool is full, from the
// ROOM_WALK lowest ranked below it (Mempool.roomCheck), else it's "mempool
// full"; an undo's trim (Mempool.trimToCap) is bounded the same way; and
// blocks take the mempool down under the cap. Gate's case `capLowered`
// (#151, experiments/gate-a/src/ClusterTest.mo) is the first test here;
// the last sets the cap to 0, 1 and 2^64 (the setter has no bounds).
//
// On synthetic worlds (support/World) whose coins are P2WPKH outputs of
// one key, spent by transactions signed for real (support/Sign); seven
// worlds, see support/MempoolHarness for why the mempool's tests are
// files of a few.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import BlockEngine "../src/block_explorer/BlockEngine";
import RawBlocks "../src/block_explorer/RawBlocks";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import W "support/World";
import H "support/MempoolHarness";

type Setup = H.Setup;
let {
  SHA;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  upload;
  expectOutcomes;
  has;
  inspect;
  expectRoute;
} = H.Harness();

func raws(ts : [B.Tx]) : [Blob] = ts.map<B.Tx, Blob>(func t = t.full);

func admitted(n : Nat) : [Text] = Array.repeat("admitted", n);

// `t`, which pays `fee` from one coin, as a block's transaction.
func paid(t : B.Tx, fee : Nat) : W.Paid = (t, [(AMOUNT - fee : Nat, SCRIPT)], fee);

// The block engine's pause in a block of `txs` (with a last transaction,
// to pause in): stored, then applied up to its input
// (MempoolConflicts.test.mo's).
func pauseIn(s : Setup, txs : [W.Paid], steps : Nat, applied : Nat) {
  let blk = s.w.blockOf(txs, W.p2wpkh(60 + txs.size()), true);
  B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
  ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
  assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(steps)) == null;
  switch (BlockEngine.status(s.w.eng()).in_progress) {
    case (?p) assert p.applied == applied;
    case null Runtime.trap("nothing in progress");
  };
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
  "the cap lowered under what the mempool holds",
  func() {
    test(
      "nothing goes for it; an upload the lowest can't make room for is refused, whatever it pays; a block takes the mempool down",
      func() {
        let s = setup(14);
        let fee = func(i : Nat) : Nat = 1_000 + 100 * i;
        let old = Array.tabulate<B.Tx>(12, func i = pay([inOf(s.coins[i])], fee(i)));
        expectOutcomes(upload(s, raws(old)), admitted(12));
        let held = s.pool.status().bytes;
        // Half of what it holds, and three of the lowest looked at.
        s.pool.roomWalk := 3;
        s.pool.cap := held / 2;
        assert s.pool.status().count == 12 and s.pool.status().bytes == held;
        let high = pay([inOf(s.coins[12])], 90_000);
        assert not inspect(s, [high.full]);
        expectOutcomes(upload(s, [high.full]), ["mempool full"]);
        let st = s.pool.status();
        assert st.count == 12 and st.bytes == held and st.trimmed == 0 and st.evicted == 0;
        // A block takes ten of the twelve: under the cap, it comes in.
        ignore s.w.upload(s.w.blockOf(Array.tabulate<W.Paid>(10, func i = paid(old[i], fee(i))), W.p2wpkh(70), true), 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().count == 2 and s.pool.status().bytes < s.pool.cap;
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        // At the cap, one that ranks below all is refused; it comes in once
        // the cap is raised.
        s.pool.cap := s.pool.status().bytes;
        let low = pay([inOf(s.coins[13])], 200);
        expectOutcomes(upload(s, [low.full]), ["mempool full"]);
        s.pool.cap := Mempool.CAP_BYTES;
        expectOutcomes(upload(s, [low.full]), ["admitted"]);
        assert s.pool.status().count == 4 and s.pool.status().trimmed == 0;
      },
    );
    test(
      "lowered a little: an upload evicts the lowest for it, as when the mempool is full",
      func() {
        let s = setup(5);
        let ts = Array.tabulate<B.Tx>(4, func i = pay([inOf(s.coins[i])], 1_000 + 100 * i));
        expectOutcomes(upload(s, raws(ts)), admitted(4));
        let held = s.pool.status().bytes;
        // About one transaction under what it holds (a signature's length
        // varies by a byte: 2 bytes of slack). Nothing goes for it.
        s.pool.cap := held - ts[0].full.size() + 2 : Nat;
        assert s.pool.status().count == 4 and s.pool.status().trimmed == 0;
        // One above all needs about two transactions' room: the two lowest go.
        let high = pay([inOf(s.coins[4])], 9_000);
        assert inspect(s, [high.full]);
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        assert not has(s, ts[0].txid) and not has(s, ts[1].txid) and has(s, ts[2].txid) and has(s, ts[3].txid);
        let st = s.pool.status();
        assert st.count == 3 and st.trimmed == 2 and st.bytes <= s.pool.cap;
      },
    );
    test(
      "an undo's trim: the walk's lowest, if they free enough, else nothing",
      func() {
        // The three lowest free just what the cap asks: with a walk of 2
        // nothing goes, with 3 they do.
        for ((walk, goes) in [(2, false), (3, true)].values()) {
          let s = setup(7);
          let low = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000 + 100 * i));
          let mined = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[3 + i])], 5_000 + 100 * i));
          expectOutcomes(upload(s, raws(low.concat(mined))), admitted(6));
          let held = s.pool.status().bytes;
          // A block of the three that pay more, and one more transaction
          // to pause in: the coinbase (2 outputs) and the three applied
          // (9 steps), so they are out of the store, in the journal.
          let parent = (s.w.tip, s.w.height);
          let fan = pay([inOf(s.coins[6])], 1_000);
          pauseIn(s, Array.tabulate<W.Paid>(3, func i = paid(mined[i], 5_000 + 100 * i)).concat([paid(fan, 1_000)]), 9, 4);
          assert s.pool.status().count == 3;
          for (t in mined.values()) assert not has(s, t.txid);
          // Lowered under what the store and the journal hold, by the
          // three lowest's bytes.
          s.pool.cap := held - (low[0].full.size() + low[1].full.size() + low[2].full.size()) : Nat;
          s.pool.roomWalk := walk;
          // Undone: the three are back, and the cap is over by the three
          // lowest.
          undoBy(s, parent, 950);
          for (t in mined.values()) assert has(s, t.txid);
          let st = s.pool.status();
          if (goes) {
            for (t in low.values()) assert not has(s, t.txid);
            assert st.count == 3 and st.trimmed == 3 and st.bytes <= s.pool.cap;
          } else {
            for (t in low.values()) assert has(s, t.txid);
            assert st.count == 6 and st.trimmed == 0 and st.bytes == held;
          };
        };
      },
    );
    test(
      "any value (`set_mempool_cap` has no bounds): at 0 or 1 nothing comes in, at 2^64 everything does; blocks, undos and the routes go on",
      func() {
        for ((cap, open) in [(0, false), (1, false), (2 ** 64, true)].values()) {
          let s = setup(5);
          let ts = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000 + 100 * i));
          expectOutcomes(upload(s, raws(ts)), admitted(3));
          s.pool.cap := cap;
          let st0 = s.pool.status();
          assert st0.cap == cap and st0.count == 3 and st0.trimmed == 0;
          // One that pays more than all: under a transaction's size it
          // can't find room, whatever the others free; nothing goes for it.
          let high = pay([inOf(s.coins[3])], 90_000);
          assert inspect(s, [high.full]) == open;
          expectOutcomes(upload(s, [high.full]), [if open "admitted" else "mempool full"]);
          let n : Nat = if open 4 else 3;
          assert s.pool.status().count == n and s.pool.status().trimmed == 0;
          expectRoute(s, "/api/mempool", 200, "{\"count\":" # n.toText() # ",");
          // A block of the lowest, paused before its end, then undone:
          // the lowest comes back. Under 0 or 1 the undo's trim then takes
          // what the walk finds (all three here); under 2^64 nothing.
          let parent = (s.w.tip, s.w.height);
          let fan = pay([inOf(s.coins[4])], 1_000);
          pauseIn(s, [paid(ts[0], 1_000), paid(fan, 1_000)], 5, 2);
          assert not has(s, ts[0].txid);
          undoBy(s, parent, 960);
          let st = s.pool.status();
          if (open) assert st.count == 4 and st.trimmed == 0 and has(s, ts[0].txid) else assert st.count == 0 and st.trimmed == 3;
          expectRoute(s, "/api/mempool", 200, "{\"count\":" # st.count.toText() # ",");
        };
      },
    );
  },
);
