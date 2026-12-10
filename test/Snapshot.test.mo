// @testmode wasi
// Tests for the snapshot loader (step 1c.4 of docs/utxo-set-spec.md): the
// chunk format, the RFC 6962 tree and its proofs, and loading: the pinned
// root and count, chunks in index order, the proof checked in the update,
// each txid against the txid trie at its F and height, (F, vout) order
// across the load; then blocks replayed on the loaded set.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";
import Header "mo:bitcoin-primitives/Header";

import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import RawBlocks "../src/block_explorer/RawBlocks";
import Snapshot "../src/block_explorer/Snapshot";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import M "support/SetModel";
import W "support/World";

let D = Sha256.new(#sha256);

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);

// ---------------------------------------------------------------------------
// The tree, computed level by level (an odd node carried up): another way
// to RFC 6962's MTH.
// ---------------------------------------------------------------------------

func levelRoot(leaves : [Blob]) : Blob {
  var level = leaves;
  while (level.size() > 1) {
    let n = level.size();
    let cur = level;
    level := Array.tabulate<Blob>((n + 1) / 2, func(i) = if (2 * i + 1 < n) Snapshot.nodeHash(D, cur[2 * i], cur[2 * i + 1]) else cur[2 * i]);
  };
  level[0];
};

func leavesOf(n : Nat) : [Blob] = Array.tabulate<Blob>(n, func(i) = Snapshot.leafHash(D, B.le(i, 4)));

// ---------------------------------------------------------------------------
// Snapshots of a world's model.
// ---------------------------------------------------------------------------

// The model's coins as chunks of at most `perChunk` coins, each
// transaction's txid from the chain. `edit` may change each group.
func chunksOf(w : W.World, perChunk : Nat, edit : Snapshot.Group -> Snapshot.Group) : [Blob] {
  let chunks = List.empty<Blob>();
  let groups = List.empty<Snapshot.Group>();
  let coins = List.empty<Snapshot.Coin>();
  var cur : ?Nat = null;
  var n = 0;
  func txidOf(f : Nat) : Blob = switch (w.chain.txidAtIndex(f)) {
    case (?(t, _)) t;
    case null Runtime.trap("no txid at " # f.toText());
  };
  func flushGroup() {
    switch cur {
      case (?f) if (coins.size() > 0) {
        groups.add(edit({ f; txid = txidOf(f); coins = coins.toArray() }));
        coins.clear();
      };
      case null {};
    };
  };
  func flushChunk() {
    flushGroup();
    if (groups.size() > 0) chunks.add(Snapshot.encodeChunk(groups.toArray()));
    groups.clear();
    n := 0;
  };
  for (((f, v), c) in w.model.coins.entries()) {
    if (cur != ?f) { flushGroup(); cur := ?f };
    coins.add({ vout = v; amount = c.amount; script = c.script });
    n += 1;
    if (n == perChunk) flushChunk();
  };
  flushChunk();
  chunks.toArray();
};

func pinOf(w : W.World, chunks : [Blob]) : Snapshot.Pin {
  let leaves = chunks.map<Blob, Blob>(func(c) = Snapshot.leafHash(D, c));
  { root = Snapshot.rootOf(D, leaves); count = chunks.size(); height = w.height; hash = w.tip };
};

// The world's engine and raw upload, anew, for a snapshot `pin` at the
// world's height.
func seat(w : W.World, pin : Snapshot.Pin) {
  w.seat(BlockEngine.new(UtxoSet.testConfig(12), pin), pin.height, pin.hash);
  w.raw := RawBlocks.newState(pin.height);
};

// Chunk `i` as the checks before any hash, a check without `full`, and
// then the update see it: precheckChunk refuses only what the update
// refuses, with the same error; the check without `full` answers as the
// update does; nothing changes on #err.
func load(w : W.World, chunks : [Blob], i : Nat, chunk : Blob, proof : [Blob]) : Result.Result<BlockEngine.LoadOk, Text> {
  ignore chunks;
  let e = w.engine;
  let before = (e.loaded, e.lastKey, e.loadedCoins, e.set.stats());
  let admitted = e.precheckChunk(w.chain, i, chunk, proof);
  let a = e.loadChunk(w.chain, D, i, chunk, proof, false);
  assert (e.loaded, e.lastKey, e.loadedCoins, e.set.stats()) == before;
  let b = e.loadChunk(w.chain, D, i, chunk, proof, true);
  assert a == b;
  switch admitted {
    case (#err m) assert b == #err m;
    case (#ok) {};
  };
  switch b {
    case (#err _) assert (e.loaded, e.lastKey, e.loadedCoins, e.set.stats()) == before;
    case (#ok _) {};
  };
  b;
};

func proofOf(chunks : [Blob], i : Nat) : [Blob] = Snapshot.pathOf(D, chunks.map<Blob, Blob>(func(c) = Snapshot.leafHash(D, c)), i);

func loadAll(w : W.World, chunks : [Blob]) {
  for (i in chunks.keys()) {
    assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #loading { chunk = i; count = chunks.size() };
    let ok = B.get(load(w, chunks, i, chunks[i], proofOf(chunks, i)));
    assert ok.next == i + 1 and ok.count == chunks.size() and ok.complete == (i + 1 == chunks.size());
  };
};

// The first error loading a snapshot of `chunks`, pinned as `pin`, in
// order (each chunk's error the same in inspect and the update).
func firstErr(w : W.World, pin : Snapshot.Pin, chunks : [Blob]) : Text {
  seat(w, pin);
  for (i in chunks.keys()) switch (load(w, chunks, i, chunks[i], proofOf(chunks, i))) {
    case (#err e) return e;
    case (#ok _) {};
  };
  Runtime.trap("every chunk loads");
};

// The next `blocks` blocks in the chain only (headers and txids, not
// applied), spending at random: the model is the set at the tip. Each block
// with its fees.
func historyBlocks(w : W.World, rng : M.Rng, pool : [Blob], blocks : Nat) : [(B.Blk, Nat)] {
  let out = List.empty<(B.Blk, Nat)>();
  for (_ in Nat.range(0, blocks)) {
    let txs = List.empty<W.Paid>();
    var k = 0;
    var fees = 0;
    while (k < 4 and w.wallet.size() > 0) {
      let c = w.take(rng.below(w.wallet.size()));
      let n = 1 + rng.below(5);
      let outs = Array.tabulate<B.Out>(n, func(i) = (c.amount / (n + 1), pool[rng.below(pool.size())]));
      let t = w.pay([c], outs, null, k);
      fees += t.2;
      txs.add(t);
      k += 1;
    };
    // Spend outputs of the block's own transactions in later blocks only.
    out.add((w.blockOf(txs.toArray(), pool[rng.below(pool.size())], false), fees));
  };
  out.toArray();
};

func history(w : W.World, rng : M.Rng, pool : [Blob], blocks : Nat) = ignore historyBlocks(w, rng, pool, blocks);

// Block `b` through the raw upload alone, as in step 1b (no set).
func pushPlain(w : W.World, b : B.Blk) {
  let entries = b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
  ignore B.get(w.raw.pushRaw(w.chain, D, b.hash, 0, entries, false));
  ignore B.get(w.raw.pushRaw(w.chain, D, b.hash, 0, entries, true));
};

// Blocks applied on the loaded set, spending at random.
func replay(w : W.World, rng : M.Rng, pool : [Blob], blocks : Nat) {
  for (_ in Nat.range(0, blocks)) {
    let txs = List.empty<W.Paid>();
    var k = 0;
    while (k < 6 and w.wallet.size() > 0) {
      let c = w.take(rng.below(w.wallet.size()));
      let n = 1 + rng.below(3);
      let outs = Array.tabulate<B.Out>(n, func(i) = (c.amount / (n + 1), pool[rng.below(pool.size())]));
      txs.add(w.pay([c], outs, null, k));
      k += 1;
    };
    let b = w.blockOf(txs.toArray(), pool[rng.below(pool.size())], false);
    ignore w.upload(b, 1 + rng.below(4), 1 + rng.below(10));
    w.notHalted();
  };
};

// ---------------------------------------------------------------------------

suite(
  "snapshot: format and tree",
  func() {
    test(
      "chunks round-trip",
      func() {
        let groups : [Snapshot.Group] = [
          { f = 0; txid = B.fill(32, 1); coins = [{ vout = 0; amount = 0; script = "" }] },
          {
            f = 0xffff_ffff;
            txid = B.fill(32, 2);
            coins = [
              { vout = 1; amount = 0xffff_ffff_ffff_ffff; script = "\51" },
              { vout = 0xff_ffff; amount = 5; script = B.fill(10_000, 3) },
            ];
          },
        ];
        let chunk = Snapshot.encodeChunk(groups);
        assert chunk.size() == 2 * 39 + 3 * 13 + 1 + 10_000;
        assert Snapshot.decodeChunk(chunk) == #ok(groups);
        assert Snapshot.cost(2_250, 1_000_000) == 2_250 * 780_000 + 130_000_000;
      },
    );

    test(
      "the converter's fixed snapshot (scripts/utxo-snapshot.py selftest)",
      func() {
        let p2pkh = Header.hexToBlob("76a914" # Text.join(Array.repeat<Text>("11", 20).values(), "") # "88ac");
        let g1 : Snapshot.Group = { f = 1; txid = Array.tabulate<Nat8>(32, func(i) = i.toNat8()).toBlob(); coins = [{ vout = 0; amount = 5_000_000_000; script = p2pkh }] };
        let g2 : Snapshot.Group = {
          f = 7;
          txid = Array.tabulate<Nat8>(32, func(i) = (32 + i).toNat8()).toBlob();
          coins = [
            { vout = 0; amount = 1; script = "" },
            { vout = 2; amount = 2 ** 47; script = "\51" },
            { vout = 0xff_ffff; amount = 0; script = Array.repeat<Nat8>(0, 10_000).toBlob() },
          ];
        };
        let chunks = [Snapshot.encodeChunk([g1]), Snapshot.encodeChunk([g2]), Snapshot.encodeChunk([g1, g2])];
        let root = Snapshot.rootOf(D, chunks.map<Blob, Blob>(func(c) = Snapshot.leafHash(D, c)));
        assert Header.bytesToHex(root) == "f16da504e5a9d6a457cc798a43e15209a8fc4afdb303e4f112fd7d7cea2804ec";
      },
    );

    test(
      "malformed chunks",
      func() {
        func err(b : Blob) : Text = switch (Snapshot.decodeChunk(b)) {
          case (#err e) e;
          case (#ok _) Runtime.trap("decoded");
        };
        let head = B.join([B.le(7, 4), B.fill(32, 1)]);
        assert err(B.fill(38, 1)) == "truncated group header at byte 0";
        assert err(B.join([head, B.le(0, 3)])) == "a group without coins";
        assert err(B.join([head, B.le(1, 3), B.le(0, 12)])) == "a group of 1 coins in 12 bytes";
        assert err(B.join([head, B.le(0xFF_FFFF, 3)])) == "a group of 16777215 coins in 0 bytes";
        // A count the bytes allow, the second coin cut short.
        // 26 bytes allow two coins: the first takes 16 with its script.
        assert err(B.join([head, B.le(2, 3), B.le(0, 3), B.le(1, 8), B.le(3, 2), "\51\51\51", B.le(0, 10)])) == "truncated coin at byte 55";
        assert err(B.join([head, B.le(1, 3), B.le(0, 3), B.le(1, 8), B.le(10_001, 2)])) == "a script of 10001 bytes";
        assert err(B.join([head, B.le(1, 3), B.le(0, 3), B.le(1, 8), B.le(3, 2), "\51\51"])) == "truncated script at byte 52";
        assert Snapshot.decodeChunk("") == #ok([]);
      },
    );

    test(
      "the root, against a level-by-level tree",
      func() {
        for (n in Nat.range(1, 34)) {
          let leaves = leavesOf(n);
          assert Snapshot.rootOf(D, leaves) == levelRoot(leaves);
        };
      },
    );

    test(
      "proofs: only the right path of the right length verifies",
      func() {
        for (n in Nat.range(1, 21)) {
          let chunks = Array.tabulate<Blob>(n, func(i) = B.le(i, 4));
          let leaves = chunks.map<Blob, Blob>(func(c) = Snapshot.leafHash(D, c));
          let root = Snapshot.rootOf(D, leaves);
          for (m in Nat.range(0, n)) {
            let p = Snapshot.pathOf(D, leaves, m);
            assert Snapshot.proofLength(m, n) == p.size();
            assert Snapshot.verify(D, root, n, m, chunks[m], p);
            for (x in Nat.range(0, n + 2)) if (x != m) assert not Snapshot.verify(D, root, n, x, chunks[m], p);
            // (Under another count of the same shape for leaf m, the path
            // verifies too: the count is pinned with the root.)
            assert not Snapshot.verify(D, root, n, m, chunks[m], Array.tabulate<Blob>(p.size() + 1, func(i) = if (i < p.size()) p[i] else root));
            if (p.size() > 0) {
              assert not Snapshot.verify(D, root, n, m, chunks[m], Array.tabulate<Blob>(p.size() - 1 : Nat, func(i) = p[i]));
              let short = Array.tabulate<Blob>(p.size(), func(i) = if (i == 0) B.fill(31, 1) else p[i]);
              assert not Snapshot.verify(D, root, n, m, chunks[m], short);
            };
          };
        };
        // A "chunk" of two leaf hashes doesn't verify as their parent.
        let leaves = leavesOf(4);
        let root = Snapshot.rootOf(D, leaves);
        let fake = B.join([leaves[0], leaves[1]]);
        assert not Snapshot.verify(D, root, 2, 0, fake, [Snapshot.nodeHash(D, leaves[2], leaves[3])]);
        assert not Snapshot.verify(D, root, 4, 0, fake, [Snapshot.nodeHash(D, leaves[2], leaves[3])]);
        // About 72,000 chunks: 17 hashes for the first.
        let many = leavesOf(72_000);
        let r = Snapshot.rootOf(D, many);
        let p0 = Snapshot.pathOf(D, many, 0);
        assert p0.size() == 17 and Snapshot.verify(D, r, 72_000, 0, B.le(0, 4), p0);
        let pl = Snapshot.pathOf(D, many, 71_999);
        assert pl.size() == 10 and Snapshot.verify(D, r, 72_000, 71_999, B.le(71_999, 4), pl);
        assert Snapshot.proofLength(0, 72_000) == 17 and Snapshot.proofLength(71_999, 72_000) == 10;
        // Step 1d's snapshot, 5,687 chunks: 13 hashes or fewer; the lengths
        // `proofLength` gives are the paths' at a sample of indexes.
        let pinned = leavesOf(5_687);
        var most = 0;
        for (m in Nat.range(0, 5_687)) most := Nat.max(most, Snapshot.proofLength(m, 5_687));
        assert most == 13 and Snapshot.proofLength(5_687, 5_687) == 0;
        for (m in [0, 1, 2_047, 4_095, 4_096, 5_119, 5_631, 5_663, 5_679, 5_686].values()) {
          assert Snapshot.proofLength(m, 5_687) == Snapshot.pathOf(D, pinned, m).size();
        };
      },
    );
  },
);

suite(
  "snapshot: loading",
  func() {
    test(
      "load, then replay blocks on the loaded set",
      func() {
        let rng = M.Rng(7);
        let pool = M.scriptPool(2);
        let w = W.World(12, 0);
        history(w, rng, pool, 8);
        let chunks = chunksOf(w, 3, func(g) = g);
        assert chunks.size() > 5;
        let pin = pinOf(w, chunks);
        seat(w, pin);

        // Rejected, with nothing changed.
        assert B.errText(load(w, chunks, 1, chunks[1], proofOf(chunks, 1))) == "expects chunk 0 of " # chunks.size().toText();
        assert B.errText(load(w, chunks, 0, chunks[0], proofOf(chunks, 1))) == "the proof doesn't verify against the pinned root";
        let tampered = Array.tabulate<Nat8>(chunks[0].size(), func(i) = if (i == 45) chunks[0][i] ^ 1 else chunks[0][i]).toBlob();
        assert B.errText(load(w, chunks, 0, tampered, proofOf(chunks, 0))) == "the proof doesn't verify against the pinned root";
        // A tampered chunk passes the checks before the hash; the proof
        // refuses it, before the chunk is decoded.
        assert w.engine.precheckChunk(w.chain, 0, tampered, proofOf(chunks, 0)) == #ok;
        assert B.errText(load(w, chunks, 0, "", proofOf(chunks, 0))) == "a chunk is 1 to 2000000 bytes";
        // A proof of the wrong length, or with a hash of the wrong size, is
        // refused before anything is hashed.
        let p0 = proofOf(chunks, 0);
        let n0 = p0.size();
        assert B.errText(load(w, chunks, 0, chunks[0], Array.tabulate<Blob>(n0 + 1, func(i) = if (i < n0) p0[i] else p0[0]))) == "chunk 0's proof has " # n0.toText() # " hashes, not " # (n0 + 1).toText();
        assert B.errText(load(w, chunks, 0, chunks[0], [])) == "chunk 0's proof has " # n0.toText() # " hashes, not 0";
        assert B.errText(load(w, chunks, 0, chunks[0], Array.tabulate<Blob>(n0, func(i) = if (i == 0) B.fill(31, 1) else p0[i]))) == "a proof's hash is 32 bytes";

        loadAll(w, chunks);
        assert B.errText(load(w, chunks, chunks.size(), chunks[0], [])) == "the snapshot is loaded";
        assert w.engine.loadedCoins == w.model.size();
        w.checkSet();
        switch (w.raw.expectedSet(w.chain, ?w.eng()).raw) { case (#waiting { reason = #txids }) {}; case (x) Runtime.trap(debug_show x) };

        replay(w, rng, pool, 10);
        w.checkSet();
        assert w.engine.blocks == 10;
      },
    );

    test(
      "a reorg displacing the snapshot's block halts: loading, loaded, anchored or not",
      func() {
        // 0: one chunk loaded; 1: loaded with no sync in between, so the
        // raw upload has no anchor yet; 2: loaded and anchored.
        for (mode in Nat.range(0, 3)) {
          let rng = M.Rng(8);
          let pool = M.scriptPool(2);
          let w = W.World(12, 0);
          history(w, rng, pool, 4);
          let chunks = chunksOf(w, 3, func(g) = g);
          assert chunks.size() > 1;
          let pin = pinOf(w, chunks);
          seat(w, pin);
          let n = if (mode == 0) 1 else chunks.size();
          for (i in Nat.range(0, n)) ignore B.get(load(w, chunks, i, chunks[i], proofOf(chunks, i)));
          if (mode == 2) {
            w.raw.syncSet(w.chain, ?w.eng());
            assert w.raw.newest != null;
          } else assert w.raw.newest == null;
          let parent = switch (w.chain.canonicalAt(pin.height - 1 : Nat)) {
            case (?b) b.hash;
            case null Runtime.trap("no parent");
          };
          let x = B.mkBlock(D, parent, pin.height, [(1, p2wpkh(9))], [], false);
          let y = B.mkBlock(D, x.hash, pin.height + 1, [(1, p2wpkh(9))], [], false);
          B.addHeader(D, w.chain, x);
          B.addHeader(D, w.chain, y);
          assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #halted;
          assert w.engine.halted == ?"a reorg displaced the snapshot's block";
          if (mode == 0) assert B.errText(load(w, chunks, 1, chunks[1], proofOf(chunks, 1))) == "halted";
        };
      },
    );

    test(
      "a transaction's coins across chunks",
      func() {
        let w = W.World(12, 0);
        ignore w.blockOf([], p2wpkh(1), false);
        let c = w.take(0);
        ignore w.blockOf([w.pay([c], Array.tabulate<B.Out>(10, func(i) = (1_000 + i, p2wpkh(10 + i))), null, 0)], p2wpkh(2), false);
        let chunks = chunksOf(w, 4, func(g) = g); // 1 + 10 + 1 coins: the 10 in 3 chunks
        assert chunks.size() == 3;
        seat(w, pinOf(w, chunks));
        loadAll(w, chunks);
        w.checkSet();
      },
    );

    test(
      "the loader's checks",
      func() {
        let rng = M.Rng(8);
        let pool = M.scriptPool(1);
        let w = W.World(12, 0);
        history(w, rng, pool, 4);
        let good = chunksOf(w, 3, func(g) = g);
        let pin = pinOf(w, good);

        // Each txid is the txid trie's at its F.
        var n = 0;
        let badTxid = chunksOf(w, 3, func(g) { n += 1; if (n == 4) ({ g with txid = B.fill(32, 9) }) else g });
        assert firstErr(w, pinOf(w, badTxid), badTxid).contains(#text "the txid isn't the txid trie's");
        var lastF = 0;
        for (((f, _), _) in w.model.coins.entries()) lastF := f;
        let noIndex = chunksOf(w, 3, func(g) = if (g.f == lastF) ({ g with f = 1_000_000 }) else g);
        assert firstErr(w, pinOf(w, noIndex), noIndex) == "F 1000000: no such index";

        // A transaction above the snapshot's height.
        let below = w.height - 1 : Nat;
        let belowHash : Blob = switch (w.chain.canonicalAt(below)) { case (?b) b.hash; case null "" };
        let low = { pin with height = below; hash = belowHash };
        assert firstErr(w, low, good).contains(#text "above the snapshot's height");

        // (F, vout) order, across chunks and inside one.
        let swapped = [good[1], good[0]];
        assert firstErr(w, pinOf(w, swapped), swapped).contains(#text "not in (F, vout) order");
        let again = [good[0], good[0]];
        assert firstErr(w, pinOf(w, again), again).contains(#text "not in (F, vout) order");
        let rev = chunksOf(w, 1_000, func(g) = if (g.coins.size() > 1) ({ g with coins = g.coins.reverse() }) else g);
        assert firstErr(w, pinOf(w, rev), rev).contains(#text "not in (F, vout) order");

        // An unspendable script.
        let opReturn = chunksOf(w, 3, func(g) = ({ g with coins = g.coins.map<Snapshot.Coin, Snapshot.Coin>(func(c) = ({ c with script = "\6a" })) }));
        assert firstErr(w, pinOf(w, opReturn), opReturn).contains(#text "an unspendable script");

        // The chain: another block at the height, or none yet.
        assert firstErr(w, { pin with hash = B.fill(32, 3) }, good) == "the header chain has another block at the snapshot's height";
        assert firstErr(w, { pin with height = 100 }, good) == "the header chain hasn't reached the snapshot's height";
        // Only waiting: no halt while the headers are short of the height.
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #loading { chunk = 0; count = good.size() };
        assert w.engine.halted == null;

        // Halted.
        seat(w, pin);
        w.engine.halt("a test");
        assert B.errText(load(w, good, 0, good[0], proofOf(good, 0))) == "halted";

        // The txid upload hasn't reached the height: a header without its body.
        w.height += 1;
        let b = B.mkBlock(D, w.tip, w.height, [(1, p2wpkh(1))], [], false);
        B.addHeader(D, w.chain, b);
        assert firstErr(w, { pin with height = w.height; hash = b.hash }, good) == "the txid upload hasn't reached the snapshot's height";
      },
    );
  },
);

suite(
  "snapshot: step 1d's upgrade",
  func() {
    test(
      "the raw upload restarts at S, the load, and the catch-up with fees, 'lag' blocks deep",
      func() {
        let rng = M.Rng(11);
        let pool = M.scriptPool(2);
        let w = W.World(12, 0);
        let below = historyBlocks(w, rng, pool, 6);
        // The snapshot at S = 6, made before the blocks above it.
        let chunks = chunksOf(w, 3, func(g) = g);
        let pin = pinOf(w, chunks);
        assert pin.height == 6;
        let above = historyBlocks(w, rng, pool, 4); // 7 to 10

        // As deployed in step 1b: the raw upload from H0 = 2 to the tip,
        // records without fee fields.
        w.raw := RawBlocks.newState(2);
        for ((b, _) in below.values()) if (b.height > 2) pushPlain(w, b);
        for ((b, _) in above.values()) pushPlain(w, b);
        assert w.raw.newest == ?(w.tip, 10);
        assert w.record(8).fees == 0;
        assert w.raw.status(w.chain).records == 8;

        // Rejected, with nothing changed.
        func errOf(r : Result.Result<(), Text>) : Text = switch r { case (#err e) e; case (#ok) Runtime.trap("accepted") };
        assert errOf(w.raw.restartAt(w.chain, 1, below[0].0.hash)) == "the height 1 is below the start height 2";
        assert errOf(w.raw.restartAt(w.chain, 6, B.fill(32, 1))) == "the canonical block at 6 has another hash";
        assert errOf(w.raw.restartAt(w.chain, 11, B.fill(32, 1))) == "the raw upload is at 10, below 11";
        assert w.raw.newest == ?(w.tip, 10);
        assert w.raw.status(w.chain).records == 8;

        // The upgrade: the records above S dropped, those up to S kept.
        switch (w.raw.restartAt(w.chain, pin.height, pin.hash)) { case (#ok) {}; case (#err e) Runtime.trap(e) };
        assert w.raw.newest == ?(pin.hash, 6);
        assert w.raw.status(w.chain).records == 4;
        assert w.raw.recordAt(7) == null;
        assert w.record(6).fees == 0;
        w.seat(BlockEngine.new(UtxoSet.testConfig(12), pin), pin.height, pin.hash);
        w.engine.lag := 4;

        loadAll(w, chunks);
        // Block 7 needs 4 headers above it; the tip, 10, is one short.
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #waiting { reason = #depth };
        let b7 = above[0].0;
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b7.hash, 0, b7.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(1_000))) == "the raw upload is waiting: #depth";
        let more = historyBlocks(w, rng, pool, 1); // 11
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #raw { hash = b7.hash; pos = 0; piece = null };
        ignore w.upload(b7, 3, 5);
        w.notHalted();
        // And block 8 waits for 12.
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #waiting { reason = #depth };

        // The rest without a lag; each record has its fees now.
        w.engine.lag := 0;
        for ((b, _) in above.values()) if (b.height > 7) ignore w.upload(b, 3, 5);
        for ((b, _) in more.values()) ignore w.upload(b, 3, 5);
        w.notHalted();
        for ((b, fees) in above.values()) assert w.record(b.height).fees == fees;
        assert w.record(11).fees == more[0].1;
        assert w.raw.status(w.chain).records == 9;
        let st = BlockEngine.status(w.eng());
        assert st.lag == 0 and st.pin == pin and st.blocks_applied == 5;
        w.checkSet();
      },
    );
  },
);
