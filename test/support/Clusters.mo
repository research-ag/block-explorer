// What the tests of Core's cluster limits share (MempoolCluster.test.mo, and
// Bumps, Batch, Family and Rebuilt after it; five files for the memory they
// take, see MempoolHarness): chains, large transactions and
// fans, uploads, and the whole store checked the slow way (`check`), its
// address index too.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Chain "../../src/block_explorer/Chain";
import HashIndex "../../src/block_explorer/HashIndex";
import Mempool "../../src/block_explorer/Mempool";
import B "Blocks";
import H "MempoolHarness";
import Sign "Sign";

module {
  public type Out = (Blob, Nat, Nat);

  public class Clusters() {
    let { SHA; KEY; SCRIPT; pay; out0; upload; has; entryOf } = H.Harness();

    // `n` transactions, each spending the last one's output, from `from`, each
    // paying `fee`; and the last one's output.
    public func chainFrom(from : Out, n : Nat, fee : Nat) : ([B.Tx], Out) {
      let out = List.empty<B.Tx>();
      var prev = from;
      for (_ in Nat.range(0, n)) {
        let t = pay([prev], fee);
        out.add(t);
        prev := out0(t, prev.2 - fee);
      };
      (out.toArray(), prev);
    };

    // A transaction with a data output of `n` bytes.
    public func big(from : Out, n : Nat, fee : Nat) : B.Tx {
      let data = B.join(["\6a\4e", [(n % 256).toNat8(), (n / 256 % 256).toNat8(), (n / 65_536).toNat8(), 0 : Nat8].toBlob(), B.fill(n, 1)]);
      Sign.spendP2wpkh(SHA, KEY, [from], [(from.2 - fee : Nat, SCRIPT), (0, data)]);
    };

    // One with `n` outputs alike, and each one's amount.
    public func fan(from : Out, n : Nat) : (B.Tx, Nat) {
      let share = (from.2 - 20_000 : Nat) / n;
      (Sign.spendP2wpkh(SHA, KEY, [from], Array.tabulate<B.Out>(n, func(_) = (share, SCRIPT))), share);
    };

    public func raws(ts : [B.Tx]) : [Blob] = ts.map<B.Tx, Blob>(func t = t.full);

    public func admitAll(s : H.Setup, ts : [B.Tx]) {
      for (v in upload(s, raws(ts)).values()) if (v.outcome != #admitted) Runtime.trap(debug_show v.outcome);
      check(s);
    };

    public func counted(s : H.Setup, t : B.Tx) : Bool = entryOf(s, t.txid).view.counted;

    // The store, checked without its indexes: each transaction's parents are
    // there or confirmed; those the ranking counts conflict with none other
    // counted, and are linked 64 at most; and each has 100 descendants at most,
    // and its own package. And the address index holds and answers what a
    // walk of the store finds (Mempool.checkScripts).
    public func check(s : H.Setup) {
      switch (s.pool.checkScripts(s.w.chain, s.w.raw)) {
        case (?what) Runtime.trap("the address index: " # what);
        case null {};
      };
      if (not H.packaged(s.pool)) Runtime.trap("a package that isn't its ancestors'");
      let all = List.empty<Mempool.Entry>();
      for (e in s.pool.txs.values()) all.add(e);
      let kids = Map.empty<Blob, List.List<Blob>>();
      let spent = Map.empty<Blob, ()>();
      func link(a : Blob, b : Blob) = switch (kids.get(Blob.compare, a)) {
        case (?l) l.add(b);
        case null kids.add(Blob.compare, a, List.singleton<Blob>(b));
      };
      for (e in all.values()) {
        for (p in e.prevTxids.values()) {
          if (has(s, p)) link(p, e.txid) else if (s.w.chain.txIndexOf(p) == null) Runtime.trap("a transaction without its parent");
          if (e.view.counted and has(s, p) and not entryOf(s, p).view.counted) Runtime.trap("counted on one that isn't");
        };
        if (e.view.counted) for (k in e.prevouts.values()) {
          if (spent.containsKey(Blob.compare, k)) Runtime.trap("two counted spend one output");
          spent.add(Blob.compare, k, ());
        };
      };
      func reach(from : Blob, up : Bool, only : Bool) : Nat {
        let seen = Map.singleton<Blob, ()>(from, ());
        let queue = List.singleton<Blob>(from);
        var i = 0;
        func go(t : Blob) = if (has(s, t) and not seen.containsKey(Blob.compare, t) and (not only or entryOf(s, t).view.counted)) {
          seen.add(Blob.compare, t, ());
          queue.add(t);
        };
        while (i < queue.size()) {
          let t = queue.at(i);
          i += 1;
          switch (kids.get(Blob.compare, t)) { case (?l) for (c in l.values()) go(c); case null {} };
          if (up) for (p in entryOf(s, t).prevTxids.values()) go(p);
        };
        queue.size();
      };
      for (e in all.values()) {
        if (e.view.counted and reach(e.txid, true, true) > 64) Runtime.trap("a cluster over 64");
        if (reach(e.txid, false, false) > 101) Runtime.trap("over 100 descendants");
      };
    };
  };
};
