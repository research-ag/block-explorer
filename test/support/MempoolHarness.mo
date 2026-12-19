// The harness shared by the mempool's tests (Mempool, MempoolCluster and
// the files after it, MempoolSync, MempoolConflicts, MempoolView,
// MempoolUtxo and MempoolSettle.test.mo): a world with coins and a mempool,
// transactions signed for real, the update's and the routes' paths, the
// typed query's reads.
//
// Why so many files: under wasi a test file runs as one program, so its
// heap is never collected, and each World reserves about 126 MB of stable
// memory (15 regions, each a block of 128 pages at least) that's never
// freed. Past 4 GiB wasmtime moves a memory, and the copy makes every
// reserved page resident: one file of all 77 tests (some 79 worlds, 9.9
// GB of stable memory and 5.4 GB of heap) peaked at 21.6 GB, past CI's
// 16 GB runner. Keep each file under some 25 worlds (3.2 GB), fewer where
// it admits hundreds of transactions: MempoolCluster's tests, 22 worlds in
// one file, peaked at 8.5 GB.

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
import BlockEngine "../../src/block_explorer/BlockEngine";
import Esplora "../../src/block_explorer/Esplora";
import HashIndex "../../src/block_explorer/HashIndex";
import RawBlocks "../../src/block_explorer/RawBlocks";
import Mempool "../../src/block_explorer/Mempool";
import Query "../../src/block_explorer/Query";
import B "Blocks";
import Sign "Sign";
import W "World";

module {
  // `clock`: the time the block engine's applies are reported at (ns).
  public type Setup = { w : W.World; pool : Mempool.State; coins : [W.Coin]; clock : { var ns : Int } };

  // Whether each transaction's package is itself and its ancestors in the
  // store, each once, and none counts on a parent that doesn't.
  public func packaged(m : Mempool.State) : Bool {
    for (e in m.txs.values()) {
      let up = Map.empty<Blob, ()>();
      var fee = 0;
      var vsize = 0;
      func climb(x : Mempool.Entry) = if (not up.containsKey(Blob.compare, x.txid)) {
        up.add(Blob.compare, x.txid, ());
        fee += x.fee;
        vsize += x.vsize;
        for (p in x.prevTxids.values()) switch (m.get(p)) { case (?pe) climb(pe); case null {} };
      };
      climb(e);
      if (e.view.fee != fee or e.view.vsize != vsize) return false;
      let parents = e.prevTxids.all(func(p : Blob) : Bool = switch (m.get(p)) { case (?pe) pe.view.counted; case null true });
      if (e.view.counted != (e.view.own and parents)) return false;
    };
    true;
  };

  public class Harness() {
    public let SHA = Sha256.new(#sha256);
    public let KEY = 0x5eed_1234_5678;
    public let SCRIPT = Sign.p2wpkh(KEY);
    public let AMOUNT = 1_000_000;


    // A world with `n` coins of AMOUNT paid to SCRIPT (not a coinbase's), and
    // an empty mempool that the raw upload's spends reach.
    public func setup(n : Nat) : Setup {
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

    public func inOf(c : W.Coin) : (Blob, Nat, Nat) = (c.txid, c.vout, c.amount);

    // A transaction spending `ins` to SCRIPT, `fee` left over.
    public func pay(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
      var sum = 0;
      for ((_, _, a) in ins.values()) sum += a;
      Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, SCRIPT)]);
    };

    // Output 0 of `t`, which pays `amount`.
    public func out0(t : B.Tx, amount : Nat) : (Blob, Nat, Nat) = (t.txid, 0, amount);

    public func base(w : W.World) : Mempool.Base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };

    // The update's path, the verifier played by Check.verify, admitting at
    // `now` (ns).
    public func uploadAt(s : Setup, raws : [Blob], now : Int) : [Mempool.Verdict] = uploadChecking(s, raws, now, true).verdicts;

    // The update's path with the signature checks `on` or off (main.mo's
    // `set_signature_checks`, by Mempool.verification): the verifier,
    // played by Check.verify, gets the groups it makes. `calls`: the
    // verifier calls; `trusted`: the checks taken to pass without one.
    public func uploadChecking(s : Setup, raws : [Blob], now : Int, on : Bool) : { verdicts : [Mempool.Verdict]; calls : Nat; trusted : Nat } {
      let b = base(s.w);
      let items = s.pool.filter(b, SHA, raws, true, func() = false);
      let col = Mempool.collect(items);
      let v = Mempool.verification(col.checks, on);
      let verdicts = List.fromArray<Bool>(v.trusted);
      for (g in v.groups.values()) for (c in g.values()) verdicts.add(Check.verify(c));
      {
        verdicts = s.pool.admit(b, base(s.w), SHA, items, col, verdicts.toArray(), now, func() = false);
        calls = v.groups.size();
        trusted = v.trusted.size();
      };
    };

    public func upload(s : Setup, raws : [Blob]) : [Mempool.Verdict] = uploadAt(s, raws, 0);

    public func outcomes(vs : [Mempool.Verdict]) : Text = debug_show (vs.map<Mempool.Verdict, { #ok : Nat; #admitted; #known; #rejected : Text }>(func v = v.outcome));

    public func expectOutcomes(vs : [Mempool.Verdict], expected : [Text]) {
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

    public func has(s : Setup, txid : Blob) : Bool = switch (s.pool.get(txid)) { case (?_) true; case null false };

    public func inspect(s : Setup, raws : [Blob]) : Bool = s.pool.inspect(base(s.w), SHA, raws);

    public func hex(txid : Blob) : Text = Header.bytesToHex(Header.reverse32(txid));

    public func occurrences(t : Text, part : Text) : Nat {
      var n = 0;
      for (_ in t.split(#text part)) n += 1;
      n - 1 : Nat;
    };

    public func route(s : Setup, url : Text) : (Nat16, Text) = routeStopping(s, url, func() = false);

    // The same, the view's reads stopping where `stop` says (main.mo: at
    // the routes' budget).
    public func routeStopping(s : Setup, url : Text, stop : () -> Bool) : (Nat16, Text) {
      let set = ?s.w.eng();
      let r = Esplora.handleWith(s.w.chain, s.w.raw, set, ?s.pool.pool(s.w.chain, s.w.raw, set, s.clock.ns, stop), SHA, func() = "", { method = "GET"; url; headers = []; body = "" });
      (r.status_code, switch (r.body.decodeUtf8()) { case (?t) t; case null "<bytes>" });
    };

    public func expectRoute(s : Setup, url : Text, status : Nat16, part : Text) {
      let (code, body) = route(s, url);
      if (code != status or not body.contains(#text part)) Runtime.trap(url # ": " # code.toText() # " " # body);
    };

    // The typed query's reads with the mempool, as main.mo's `get` makes
    // them, with `bytes` of reply left.
    public func reads(s : Setup, bytes : Nat) : Query.Reads = readsStopping(s, bytes, func() = false);

    // The same, with the view's reads stopping where `stop` says (main.mo:
    // where the budget runs out).
    public func readsStopping(s : Setup, bytes : Nat, stop : () -> Bool) : Query.Reads = readsCounting(s, bytes, func() = 0, stop);

    // The same, the budget's instructions counted by `counter`.
    public func readsCounting(s : Setup, bytes : Nat, counter : () -> Nat64, stop : () -> Bool) : Query.Reads {
      let set = ?s.w.eng();
      Query.Reads(s.w.chain, s.w.raw, set, Query.Budget(bytes, Query.INSTRUCTIONS, counter), ?s.pool.pool(s.w.chain, s.w.raw, set, s.clock.ns, stop));
    };

    public func bodyOf(t : Query.Tx) : Query.TxBody = switch (t.body) {
      case (#ok b) b;
      case (#err e) Runtime.trap(debug_show e);
    };

    public func recentOf(s : Setup) : [Query.Recent] = s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), s.clock.ns, func() = false).recent();

    // A transaction of the store (the Mempool page, the view).
    public func entryOf(s : Setup, txid : Blob) : Mempool.Entry = switch (s.pool.get(txid)) {
      case (?e) e;
      case null Runtime.trap("not in the store");
    };

    // OTHER, a second payee: a double-spend's (the conflicts, the view).
    public let OTHER = Sign.p2wpkh(0x5eed_9999);

    // A transaction's conflicts, and its status (the conflicts, the view).
    public func conflictsOf(s : Setup, txid : Blob) : ?Esplora.Conflicts = s.pool.conflicts(s.w.chain, txid, s.clock.ns);
    public func statusOf(s : Setup, txid : Blob) : ?Esplora.ConflictStatus = do ? { conflictsOf(s, txid)!.status };
  };
};
