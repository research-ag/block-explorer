// Gate A: Core's cluster limits in Gate's copy of the mempool
// (mempool/Mempool.mo, ported from PR #139). The cases are those of
// block_explorer's tests (test/MempoolCluster*.test.mo), which build on its
// own chain and engine, over the prototype's shims; then Gate's own: a
// block settled once at its end, and an undo that evicts what spent the
// block's outputs. harness/cluster_test.py runs them, each in messages of
// its own (`tick`), so that the heap is collected in between.
//
// The transactions are Taproot key-path spends with a 64-byte witness item
// that isn't a signature: every check is taken to pass.
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import Prim "mo:⛔";

import Chain "mempool/Chain";
import HashIndex "mempool/HashIndex";
import Mempool "mempool/Mempool";
import RawBlocks "mempool/RawBlocks";
import TxRecords "mempool/TxRecords";

persistent actor {
  // ------------------------------------------------------------------
  // Transactions.
  // ------------------------------------------------------------------

  type Out = (Blob, Nat, Nat); // txid, output index, amount
  type Tx = { full : Blob; stripped : Blob; txid : Blob; ins : [Out]; outs : [(Nat, Blob)] };

  transient let sha = Sha256.new(#sha256);
  transient let AMOUNT : Nat = 1_000_000;

  func join(parts : [Blob]) : Blob {
    var n = 0;
    for (p in parts.values()) n += p.size();
    let all = Prim.Array_init<Nat8>(n, 0);
    var i = 0;
    for (p in parts.values()) for (b in p.values()) { all[i] := b; i += 1 };
    all.toBlob();
  };
  func le(n : Nat, k : Nat) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(k, func i = Prim.natToNat8((n / (256 ** i)) % 256)));
  func cs(n : Nat) : Blob = if (n < 0xfd) le(n, 1) else if (n < 0x1_0000) join(["\fd", le(n, 2)]) else join(["\fe", le(n, 4)]);
  func fill(n : Nat, b : Nat8) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func _ = b));
  func dsha(b : Blob) : Blob {
    sha.reset();
    sha.writeBlob(b);
    let once = sha.sum();
    sha.reset();
    sha.writeBlob(once);
    sha.sum();
  };
  transient let SCRIPT : Blob = join(["\51\20", fill(32, 7)]);

  func make(ins : [Out], outs : [(Nat, Blob)]) : Tx {
    let parts = List.empty<Blob>();
    parts.add(cs(ins.size()));
    for ((t, v, _) in ins.values()) parts.add(join([t, le(v, 4), "\00", le(0xffff_ffff, 4)]));
    parts.add(cs(outs.size()));
    for ((a, s) in outs.values()) parts.add(join([le(a, 8), cs(s.size()), s]));
    let body = join(parts.toArray());
    let stripped = join([le(2, 4), body, le(0, 4)]);
    let witness = join(Array.repeat<Blob>(join(["\01\40", fill(64, 9)]), ins.size()));
    { full = join([le(2, 4), "\00\01", body, witness, le(0, 4)]); stripped; txid = dsha(stripped); ins; outs };
  };

  // A transaction spending `ins` to one output, `fee` left over.
  func pay(ins : [Out], fee : Nat) : Tx {
    var sum = 0;
    for ((_, _, a) in ins.values()) sum += a;
    make(ins, [(sum - fee : Nat, SCRIPT)]);
  };
  func split(from : Out, outs : [Nat]) : Tx = make([from], outs.map<Nat, (Nat, Blob)>(func v = (v, SCRIPT)));
  func out(t : Tx, v : Nat) : Out = (t.txid, v, t.outs[v].0);

  // `n` transactions, each spending the last one's output, from `from`, each
  // paying `fee`; and the last one's output.
  func chainFrom(from : Out, n : Nat, fee : Nat) : ([Tx], Out) {
    let ts = List.empty<Tx>();
    var prev = from;
    for (_ in Nat.range(0, n)) {
      let t = pay([prev], fee);
      ts.add(t);
      prev := out(t, 0);
    };
    (ts.toArray(), prev);
  };
  // One with a data output of `n` bytes.
  func big(from : Out, n : Nat, fee : Nat) : Tx = make([from], [(from.2 - fee : Nat, SCRIPT), (0, join(["\6a\4e", le(n, 4), fill(n, 1)]))]);
  // One with `n` outputs alike.
  func fan(from : Out, n : Nat) : Tx = split(from, Array.repeat<Nat>((from.2 - 20_000 : Nat) / n, n));
  func raws(ts : [Tx]) : [Blob] = ts.map<Tx, Blob>(func t = t.full);

  // ------------------------------------------------------------------
  // A chain, its coins and a mempool, driven as Gate.mo drives them.
  // ------------------------------------------------------------------

  func outpoint(txid : Blob, vout : Nat) : Blob = join([txid, le(vout, 4)]);

  // One for every mempool here (each has a Region, which is never freed).
  transient let records = TxRecords.new();

  type World = {
    chain : Chain.State;
    raw : RawBlocks.State;
    pool : Mempool.State;
    coin : Nat -> Out;
    base : () -> Mempool.Base;
    mine : [Tx] -> ();
    undo : (() -> Bool) -> ?Nat;
  };

  func World(n : Nat) : World = object {
    let coins = Map.empty<Blob, Mempool.SetCoin>();
    let hashes = Map.empty<Nat, Blob>();
    let unspent = Map.empty<Blob, Nat>(); // by txid, its unspent outputs
    let undos = List.empty<[(Tx, [(Blob, Mempool.SetCoin)])]>();
    var height = 100;
    var forks = 0;
    var f = 1_000;
    var version = (0, 0, 0);
    public let raw = RawBlocks.new();
    public let chain = Chain.new(func h = hashes.get(Nat.compare, h), func _ = ?1_700_000_000, func _ = ?1_700_000_000, func t = if (unspent.containsKey(Blob.compare, t)) ?height else null);
    public let pool = Mempool.keeping(Mempool.newLog(), records);

    func put(key : Blob, txid : Blob, c : Mempool.SetCoin) {
      coins.add(Blob.compare, key, c);
      unspent.add(Blob.compare, txid, 1 + (switch (unspent.get(Blob.compare, txid)) { case (?k) k; case null 0 }));
    };
    func take(key : Blob, txid : Blob) : Mempool.SetCoin {
      let ?c = coins.get(Blob.compare, key) else Runtime.trap("a spent output isn't in the set");
      coins.remove(Blob.compare, key);
      switch (unspent.get(Blob.compare, txid)) {
        case (?k) if (k > 1) unspent.add(Blob.compare, txid, k - 1 : Nat) else unspent.remove(Blob.compare, txid);
        case null {};
      };
      c;
    };
    func sync() {
      let ?tip = hashes.get(Nat.compare, height) else Runtime.trap("no tip");
      raw.newest := ?(tip, height);
      chain.bodiesNextHeight := height + 1;
    };

    let funding = fill(32, 0xaa);
    for (v in Nat.range(0, n)) put(outpoint(funding, v), funding, { value = Prim.natToNat64(AMOUNT); script = SCRIPT; height = 50; coinbase = false });
    hashes.add(Nat.compare, height, dsha("genesis"));
    sync();
    public func coin(i : Nat) : Out = (funding, i, AMOUNT);

    public func base() : Mempool.Base = switch (Mempool.base(chain, raw, func(t, v) = coins.get(Blob.compare, outpoint(t, Prim.nat32ToNat(v))), 1_700_000_000, version)) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };

    // Block of `txs` after its coinbase, applied as Gate.push_block does.
    public func mine(txs : [Tx]) {
      forks += 1;
      let coinbase = make([(fill(32, 0), 0xffff_ffff, 0)], [(forks, SCRIPT)]);
      let all = [coinbase].concat(txs);
      let hash = dsha(join(["block", le(forks, 4)]));
      let h = height + 1;
      chain.applying := ?{ hash; height = h; first = f; txids = all.map<Tx, Blob>(func t = t.txid); seen = 1_700_000_000 };
      raw.applying := ?{ hash; raws = all.map<Tx, Blob>(func t = t.stripped) };
      let undo = List.empty<(Tx, [(Blob, Mempool.SetCoin)])>();
      for (k in all.keys()) {
        let t = all[k];
        let spent = List.empty<(Blob, Mempool.SetCoin)>();
        if (k > 0) for ((txid, v, _) in t.ins.values()) {
          let key = outpoint(txid, v);
          spent.add((key, take(key, txid)));
          pool.applied(chain, raw, #spend(f + k, txid, v), 0);
        };
        for (v in t.outs.keys()) if (t.outs[v].0 > 0) put(outpoint(t.txid, v), t.txid, { value = Prim.natToNat64(t.outs[v].0); script = t.outs[v].1; height = h; coinbase = k == 0 });
        pool.applied(chain, raw, #tx { f = f + k; pos = k; hash; height = h; rbf = false }, 0);
        undo.add((t, spent.toArray()));
      };
      pool.applied(chain, raw, #finish, 0);
      undos.add(undo.toArray());
      height := h;
      hashes.add(Nat.compare, h, hash);
      f += all.size();
      version := (version.0 + 1, version.1 + 1, version.2);
      chain.applying := null;
      raw.applying := null;
      sync();
    };

    // The newest block undone, as Gate.undo_block does: the transactions
    // evicted, or null where `stop` said so.
    public func undo(stop : () -> Bool) : ?Nat {
      let ?all = undos.removeLast() else Runtime.trap("nothing to undo");
      let ?hash = hashes.get(Nat.compare, height) else Runtime.trap("no tip");
      let txids = all.map<(Tx, [(Blob, Mempool.SetCoin)]), Blob>(func x = x.0.txid);
      chain.applying := ?{ hash; height; first = f - all.size() : Nat; txids; seen = 0 };
      pool.applied(chain, raw, #undo, 0);
      for (k in all.keys()) {
        let (t, spent) = all[all.size() - 1 - k : Nat];
        for (v in t.outs.keys()) if (t.outs[v].0 > 0) ignore take(outpoint(t.txid, v), t.txid);
        for (i in spent.keys()) put(spent[i].0, t.ins[i].0, spent[i].1);
      };
      pool.applied(chain, raw, #undone { hash; height; txCount = all.size(); inProgress = null }, 0);
      let evicted = pool.orphaned(txids, stop);
      chain.applying := null;
      hashes.remove(Nat.compare, height);
      f -= all.size();
      height -= 1;
      version := (version.0, version.1, version.2 + 1);
      sync();
      evicted;
    };
  };

  func never() : Bool = false;

  func uploadTo(w : World, m : Mempool.State, ts : [Tx]) : [Mempool.Verdict] {
    let b = w.base();
    let items = m.filter(b, sha, raws(ts), true, never);
    let col = Mempool.collect(items);
    m.admit(b, b, sha, items, col, Array.repeat(true, col.checks.size()), 0, never);
  };
  func upload(w : World, ts : [Tx]) : [Mempool.Verdict] = uploadTo(w, w.pool, ts);
  func filtered(w : World, ts : [Tx]) : [Mempool.Item] = w.pool.filter(w.base(), sha, raws(ts), true, never);
  func passes(it : Mempool.Item) : Bool = switch (it.outcome) { case (#ok _) true; case _ false };

  // `expected`: "admitted", or the reason of the rejection.
  func expect(w : World, ts : [Tx], expected : [Text]) {
    let vs = upload(w, ts);
    for (i in vs.keys()) switch (vs[i].outcome) {
      case (#admitted) if (expected[i] != "admitted") Runtime.trap(i.toText() # " admitted, not " # expected[i]);
      case (#rejected r) if (r != expected[i]) Runtime.trap(i.toText() # " rejected: " # r # ", not " # expected[i]);
      case _ Runtime.trap(i.toText() # " known");
    };
    assert vs.size() == expected.size();
  };
  func put(w : World, ts : [Tx]) {
    expect(w, ts, Array.repeat<Text>("admitted", ts.size()));
    check(w.pool, w.chain);
  };

  func entry(m : Mempool.State, t : Tx) : Mempool.Entry = switch (m.get(t.txid)) { case (?e) e; case null Runtime.trap("not in the mempool") };
  func holds(m : Mempool.State, txid : Blob) : Bool = switch (m.get(txid)) { case (?_) true; case null false };
  func has(w : World, t : Tx) : Bool = holds(w.pool, t.txid);
  func counted(w : World, t : Tx) : Bool = entry(w.pool, t).view.counted;
  func count(w : World) : Nat = Mempool.status(w.pool).count;
  func evicted(w : World) : Nat = Mempool.status(w.pool).evicted;

  // The store, checked without its indexes: each transaction's parents are
  // there or confirmed, its package is itself and its ancestors, and it
  // counts if it and they all win; those that count conflict with none
  // other that does, and are linked 64 at most, 404,000 in weight; and each
  // has 100 descendants at most.
  func check(m : Mempool.State, chain : Chain.State) {
    let es = List.empty<Mempool.Entry>();
    let at = Map.empty<Blob, Nat>();
    for (e in m.txs.values()) { at.add(Blob.compare, e.txid, es.size()); es.add(e) };
    let n = es.size();
    let ups = Array.tabulate<[Nat]>(
      n,
      func i {
        let l = List.empty<Nat>();
        for (p in es.at(i).prevTxids.values()) switch (at.get(Blob.compare, p)) {
          case (?j) if (l.all(func(x : Nat) : Bool = x != j)) l.add(j);
          case null if (Chain.txIndexOf(chain, p) == null) Runtime.trap("a transaction without its parent");
        };
        l.toArray();
      },
    );
    let downs = Array.tabulate<List.List<Nat>>(n, func _ = List.empty<Nat>());
    for (i in ups.keys()) for (p in ups[i].values()) downs[p].add(i);
    // What is linked to `i`, with it: up, down or both, those that count only
    // or not.
    func reach(i : Nat, up : Bool, down : Bool, only : Bool) : [Nat] {
      let seen = Prim.Array_init<Bool>(n, false);
      let queue = List.singleton<Nat>(i);
      seen[i] := true;
      func go(j : Nat) = if (not seen[j] and (not only or es.at(j).view.counted)) { seen[j] := true; queue.add(j) };
      var k = 0;
      while (k < queue.size()) {
        let j = queue.at(k);
        if up for (p in ups[j].values()) go(p);
        if down for (c in downs[j].values()) go(c);
        k += 1;
      };
      queue.toArray();
    };
    let spent = Map.empty<Blob, ()>();
    for (i in Nat.range(0, n)) {
      let e = es.at(i);
      var fee = 0;
      var vsize = 0;
      var wins = true;
      for (j in reach(i, true, false, false).values()) {
        fee += es.at(j).fee;
        vsize += es.at(j).vsize;
        wins := wins and es.at(j).view.own;
      };
      if (e.view.fee != fee or e.view.vsize != vsize) Runtime.trap("a package that isn't its ancestors'");
      if (e.view.counted != wins) Runtime.trap("counted, and an ancestor loses, or the other way round");
      if (e.view.counted) {
        for (k in e.prevouts.values()) {
          if (spent.containsKey(Blob.compare, k)) Runtime.trap("two that count spend one output");
          spent.add(Blob.compare, k, ());
        };
        var weight = 0;
        let linked = reach(i, true, true, true);
        for (j in linked.values()) weight += es.at(j).weight;
        if (linked.size() > 64 or weight > 404_000) Runtime.trap("a cluster over the limits");
      };
      if (reach(i, false, true, false).size() > 101) Runtime.trap("over 100 descendants");
    };
  };

  // Ends the message: the next has its own instructions, and the collector
  // runs in between.
  func tick() : async () {};

  // ------------------------------------------------------------------
  // block_explorer's cases.
  // ------------------------------------------------------------------

  // A fee bump of the last of a full chain: however often, whatever its rank.
  func bumpLast() : async* () {
    let w = World(1);
    let (chain, last) = chainFrom(w.coin(0), 64, 1_000);
    put(w, chain);
    let before = out(chain[62], 0);
    expect(w, [pay([last], 1_000)], [Mempool.CLUSTER_COUNT]);
    let bump = pay([before], 2_000);
    put(w, [bump]);
    assert counted(w, bump) and not counted(w, chain[63]) and entry(w.pool, bump).replaces == [chain[63].txid];
    let low = pay([before], 1_500);
    put(w, [low]);
    assert not counted(w, low) and counted(w, bump);
    for (i in Nat.range(0, 21)) { await tick(); put(w, [pay([before], 3_000 + 1_000 * i)]) };
    assert count(w) == 63 + 24 and evicted(w) == 0;
    let top = pay([before], 23_000);
    assert counted(w, top);
    expect(w, [pay([out(top, 0)], 1_000)], [Mempool.CLUSTER_COUNT]);
    expect(w, [pay([last], 90_000)], [Mempool.CLUSTER_COUNT]);
    let next = pay([before], 40_000);
    expect(w, [next, pay([out(next, 0)], 1_000)], ["admitted", Mempool.CLUSTER_COUNT]);
    check(w.pool, w.chain);
  };

  // A bump further up, and the chain built again on it.
  func bumpMiddle() : async* () {
    for (batch in [true, false].values()) {
      let w = World(1);
      let (chain, _) = chainFrom(w.coin(0), 64, 1_000);
      put(w, chain);
      let first = pay([out(chain[38], 0)], 5_000);
      let (rest, end) = chainFrom(out(first, 0), 24, 1_000);
      let again = [first].concat(rest);
      if batch put(w, again) else for (t in again.values()) { await tick(); put(w, [t]) };
      assert count(w) == 64 + 25 and evicted(w) == 0;
      for (t in again.values()) assert counted(w, t);
      for (i in Nat.range(39, 64)) assert not counted(w, chain[i]);
      expect(w, [pay([end], 1_000)], [Mempool.CLUSTER_COUNT]);
      await tick();
    };
  };

  // A losing version and what builds on it count for themselves.
  func losers() : async* () {
    let w = World(1);
    let (trunk, fork) = chainFrom(w.coin(0), 10, 1_000);
    let first = pay([fork], 5_000);
    let (rest, _) = chainFrom(out(first, 0), 53, 1_000);
    put(w, trunk.concat([first]).concat(rest));
    let loses = pay([fork], 500);
    let child = pay([out(loses, 0)], 200);
    put(w, [loses, child]);
    assert not counted(w, loses) and not counted(w, child) and counted(w, rest[52]);
    await tick();
    let w2 = World(1);
    put(w2, trunk.concat([loses, child]));
    assert filtered(w2, [first].concat(rest)).all(passes);
    put(w2, [first].concat(rest));
    assert not counted(w2, child);
  };

  // A transaction that joins two chains counts both, unless it loses.
  func joins() : async* () {
    let w = World(2);
    let (a, aEnd) = chainFrom(w.coin(0), 32, 1_000);
    let (b, bEnd) = chainFrom(w.coin(1), 31, 1_000);
    put(w, a.concat(b));
    let both = pay([aEnd, bEnd], 1_000);
    put(w, [both]);
    expect(w, [pay([out(both, 0)], 1_000)], [Mempool.CLUSTER_COUNT]);
    let alone = pay([aEnd], 50_000);
    put(w, [alone]);
    assert counted(w, alone) and not counted(w, both);
    await tick();
    let (more, end) = chainFrom(out(alone, 0), 31, 1_000);
    put(w, more);
    expect(w, [pay([end], 1_000)], [Mempool.CLUSTER_COUNT]);
    let other = pay([bEnd], 60_000);
    let (tail, tailEnd) = chainFrom(out(other, 0), 32, 1_000);
    put(w, [other].concat(tail));
    expect(w, [pay([tailEnd], 1_000)], [Mempool.CLUSTER_COUNT]);
    expect(w, [pay([end, tailEnd], 1_000)], [Mempool.CLUSTER_COUNT]);
  };

  // 101,000 virtual bytes, in weight.
  func size() : async* () {
    let w = World(1);
    let one = big(w.coin(0), 50_000, 20_000);
    put(w, [one]);
    let probe = big(out(one, 0), 40_000, 10_000);
    put(w, [probe]);
    await tick();
    let w1 = entry(w.pool, one).weight;
    let room = (404_000 - w1 - entry(w.pool, probe).weight : Nat) / 4 + 40_000;
    expect(w, [big(out(one, 0), room + 1, 30_000)], [Mempool.CLUSTER_SIZE]);
    let fits = big(out(one, 0), room, 30_000);
    put(w, [fits]);
    let total = w1 + entry(w.pool, fits).weight;
    assert total <= 404_000 and total > 403_992;
    expect(w, [pay([out(fits, 0)], 1_000)], [Mempool.CLUSTER_SIZE]);
  };

  // Two clusters joined in a batch, and what then joins either side of it.
  func batchJoins() : async* () {
    for (stored in [true, false].values()) {
      let w = World(2);
      let a = fan(w.coin(0), 40);
      let b = fan(w.coin(1), 40);
      let both = pay([out(a, 0), out(b, 0)], 1_000);
      func kids(t : Tx, from : Nat, n : Nat) : [Tx] = Array.tabulate<Tx>(n, func i = pay([out(t, from + i)], 1_000));
      let batch = [both].concat(kids(a, 1, 30)).concat(kids(b, 1, 31));
      let more = [pay([out(a, 35)], 1_000), pay([out(b, 35)], 1_000), pay([out(both, 0)], 1_000)];
      if stored put(w, [a, b]);
      let sent = (if stored [] else [a, b]).concat(batch).concat(more);
      let expected = Array.tabulate<Text>(sent.size(), func i = if (i + 3 < sent.size()) "admitted" else Mempool.CLUSTER_COUNT);
      let items = filtered(w, sent);
      for (i in items.keys()) assert (switch (items[i].outcome) { case (#ok _) expected[i] == "admitted"; case (#rejected r) expected[i] == r; case _ false });
      expect(w, sent, expected);
      check(w.pool, w.chain);
      await tick();
    };
  };

  // The size of clusters that grow and join in a batch.
  func batchSizes() : async* () {
    let w = World(3);
    let one = big(w.coin(0), 33_000, 10_000);
    let two = big(out(one, 0), 33_000, 10_000);
    let three = big(out(two, 0), 33_000, 10_000);
    let over = big(out(three, 0), 2_000, 10_000);
    expect(w, [one, two, three, over], ["admitted", "admitted", "admitted", Mempool.CLUSTER_SIZE]);
    await tick();
    let small = pay([w.coin(1)], 1_000);
    let large = big(w.coin(2), 60_000, 20_000);
    let both = pay([out(small, 0), out(large, 0)], 1_000);
    let after = big(out(both, 0), 45_000, 20_000);
    expect(w, [small, large, both, after], ["admitted", "admitted", "admitted", Mempool.CLUSTER_SIZE]);
    check(w.pool, w.chain);
  };

  // An upload admitted between another's filter and its admission, as while
  // the verifier is asked.
  func between() : async* () {
    for (crowd in [60, 0].values()) {
      let w = World(1);
      let p = fan(w.coin(0), 40);
      let kids = Array.tabulate<Tx>(40, func i = pay([out(p, i)], 2_000));
      let low = Array.tabulate<Tx>(crowd, func i = pay([out(p, i % 40)], 100 + 10 * i));
      put(w, [p].concat(kids));
      if (crowd > 0) {
        put(w, low.sliceToArray(0, 40));
        put(w, low.sliceToArray(40, crowd));
      };
      await tick();
      let after = Array.tabulate<Tx>(24, func i = pay([out(kids[i], 0)], 2_000));
      let b = w.base();
      let items = filtered(w, after.sliceToArray(0, 23));
      assert items.all(passes);
      put(w, [after[23]]);
      let col = Mempool.collect(items);
      let vs = w.pool.admit(b, b, sha, items, col, Array.repeat(true, col.checks.size()), 0, never);
      for (i in vs.keys()) assert vs[i].outcome == (if (i < 22) #admitted else #rejected(Mempool.CLUSTER_COUNT));
      check(w.pool, w.chain);
      assert evicted(w) == (if (crowd > 0) 23 else 0);
      await tick();
    };
  };

  // An ancestor with 100 descendants: the lowest that loses goes, or the
  // newcomer.
  func family() : async* () {
    let w = World(1);
    let share = AMOUNT / 80;
    let p = split(w.coin(0), Array.repeat<Nat>(share, 70));
    let kids = Array.tabulate<Tx>(63, func i = pay([out(p, i)], 2_000));
    let low = Array.tabulate<Tx>(37, func i = pay([out(p, i)], 100 + 10 * i));
    put(w, [p].concat(kids));
    put(w, low);
    await tick();
    assert count(w) == 101;
    expect(w, [pay([out(p, 65)], 5_000)], [Mempool.CLUSTER_COUNT]);
    expect(w, [pay([out(p, 50)], 90)], [Mempool.FAMILY_FULL]);
    let mid = pay([out(p, 50)], 300);
    put(w, [mid]);
    assert has(w, mid) and not has(w, low[0]) and has(w, low[1]);
    await tick();
    let bump = pay([out(p, 51)], 3_000);
    put(w, [bump]);
    assert counted(w, bump) and has(w, kids[51]) and not counted(w, kids[51]) and not has(w, low[1]);
    assert entry(w.pool, bump).replaces == [kids[51].txid];
    let two = [pay([out(p, 52)], 3_000), pay([out(p, 53)], 3_000)];
    put(w, two);
    assert not has(w, low[2]) and not has(w, low[3]) and has(w, low[4]);
    assert count(w) == 101 and evicted(w) == 4;
  };

  // An ancestor's descendants reach 100 within a batch.
  func familyInBatch() : async* () {
    for (joined in [false, true].values()) {
      let w = World(2);
      let p = fan(w.coin(0), 45);
      let kids = Array.tabulate<Tx>(40, func i = pay([out(p, i)], 2_000));
      let low = Array.tabulate<Tx>(58, func i = pay([out(p, i % 40)], 100 + 10 * i));
      let q = fan(w.coin(1), 2);
      put(w, [p, q].concat(kids));
      put(w, low.sliceToArray(0, 40));
      put(w, low.sliceToArray(40, 58));
      await tick();
      let first = pay(if joined [out(q, 0), out(kids[0], 0)] else [out(kids[0], 0)], 2_000);
      let batch = [first, pay([out(kids[1], 0)], 2_000), pay([out(kids[2], 0)], 2_000)];
      let surplus = filtered(w, batch).map<Mempool.Item, [Blob]>(func it = switch (it.outcome) { case (#ok ok) ok.surplus; case _ Runtime.trap("refused") });
      assert surplus == [[], [], [low[0].txid]];
      put(w, batch);
      assert not has(w, low[0]) and has(w, low[1]) and evicted(w) == 1;
      await tick();
    };
  };

  // A full chain built again twice from its second: the first keeps 100
  // descendants at most, the old ones go.
  func rebuilt() : async* () {
    for (batch in [true, false].values()) {
      let w = World(1);
      let (chain, _) = chainFrom(w.coin(0), 64, 200);
      put(w, chain);
      var fee = 50_000;
      for (_ in Nat.range(0, 2)) {
        let first = pay([out(chain[0], 0)], fee);
        let (rest, end) = chainFrom(out(first, 0), 62, 200);
        let again = [first].concat(rest);
        if batch put(w, again) else for (t in again.values()) { await tick(); put(w, [t]) };
        for (t in again.values()) assert counted(w, t);
        expect(w, [pay([end], 1_000)], [Mempool.CLUSTER_COUNT]);
        fee += 100_000;
        await tick();
      };
      assert count(w) <= 101 and evicted(w) > 0;
    };
  };

  // Several ancestors: each one's descendants count apart. And what Core
  // would say of a replacement of two with 102 descendants.
  func wide() : async* () {
    let w = World(5);
    let share = 190_000;
    let roots = Array.tabulate<Tx>(5, func i = split(w.coin(i), Array.repeat<Nat>(share, 5)));
    put(w, roots);
    for (v in Nat.range(0, 21)) {
      await tick();
      let batch = List.empty<Tx>();
      for (r in roots.values()) for (k in Nat.range(0, 4)) batch.add(pay([out(r, k)], 5_000 - 100 * v : Nat));
      expect(w, batch.toArray(), Array.repeat<Text>("admitted", 20));
    };
    assert count(w) == 425 and evicted(w) == 0;
    await tick();
    let all = pay(roots.map<Tx, Out>(func r = out(r, 4)), 10_000);
    expect(w, [all], ["admitted"]);
    assert counted(w, all) and count(w) == 426 and evicted(w) == 0;
    await tick();
    check(w.pool, w.chain);
    for ((more, refused) in [(0, true), (500, false)].values()) {
      await tick();
      let w = World(2);
      let part = 10_000;
      let a = split(w.coin(0), Array.tabulate<Nat>(62, func i = if (i == 0) AMOUNT - 61 * part - 1_000 else part));
      let b = split(w.coin(1), Array.tabulate<Nat>(40, func i = if (i == 0) AMOUNT - 39 * part - 1_000 else part));
      func kids(t : Tx) : [Tx] = Array.tabulate<Tx>(t.outs.size(), func i = pay([out(t, i)], 1_000));
      put(w, [a, b]);
      put(w, kids(a));
      put(w, kids(b));
      put(w, [pay([out(a, 5)], 900)]);
      assert count(w) == 105;
      let both = pay([w.coin(0), w.coin(1)], 104_000 + more);
      put(w, [both]);
      let e = entry(w.pool, both);
      assert e.replaces.size() == 2 and e.view.counted and e.coreRefuses == refused;
    };
  };

  // ------------------------------------------------------------------
  // Gate's own: blocks settled once, undos that evict.
  // ------------------------------------------------------------------

  // A block confirms the first 10 of a full chain: there's room for 10 more.
  // Undone, the rest of the chain goes, and the whole comes back.
  func blocks() : async* () {
    let w = World(1);
    let (chain, last) = chainFrom(w.coin(0), 64, 1_000);
    put(w, chain);
    w.mine(chain.sliceToArray(0, 10));
    check(w.pool, w.chain);
    assert count(w) == 54 and entry(w.pool, chain[63]).view.fee == 54_000;
    await tick();
    let (more, end) = chainFrom(last, 11, 1_000);
    expect(w, more, Array.tabulate<Text>(11, func i = if (i < 10) "admitted" else Mempool.CLUSTER_COUNT));
    check(w.pool, w.chain);
    ignore end;
    await tick();
    assert w.undo(never) == ?64 and count(w) == 0;
    check(w.pool, w.chain);
    put(w, chain);
    expect(w, [more[0]], [Mempool.CLUSTER_COUNT]);
  };

  // A block takes a version that lost: what won goes with all on it, and
  // what's on the other counts again, in a cluster of its own.
  func blockTakesLoser() : async* () {
    let w = World(1);
    let (chain, last) = chainFrom(w.coin(0), 64, 1_000);
    put(w, chain);
    let first = pay([out(chain[38], 0)], 5_000);
    let (rest, _) = chainFrom(out(first, 0), 24, 1_000);
    put(w, [first].concat(rest));
    assert not counted(w, chain[63]) and counted(w, rest[23]);
    await tick();
    w.mine(chain.sliceToArray(0, 40));
    check(w.pool, w.chain);
    assert count(w) == 24 and not has(w, first) and not has(w, rest[23]) and counted(w, chain[63]);
    assert entry(w.pool, chain[63]).view.fee == 24_000;
    await tick();
    let (more, _) = chainFrom(last, 41, 1_000);
    expect(w, more, Array.tabulate<Text>(41, func i = if (i < 40) "admitted" else Mempool.CLUSTER_COUNT));
    check(w.pool, w.chain);
    await tick();
    // A block that takes another version altogether: nothing is left.
    let w2 = World(1);
    put(w2, chain);
    w2.mine(chain.sliceToArray(0, 39).concat([pay([out(chain[38], 0)], 7_000)]));
    assert count(w2) == 0;
    check(w2.pool, w2.chain);
  };

  // An undo evicts the version that won, and the one that lost counts again
  // with the 30 on it. Where `stop` ends it, in the evictions or the
  // ranking's settling, it says so (null), and never otherwise.
  func undoStops() : async* () {
    var stops = 0;
    var k = 0;
    label sizes loop {
      let w = World(2);
      let p = pay([w.coin(0)], 1_000);
      w.mine([p]);
      let loses = pay([w.coin(1)], 500);
      let (rest, _) = chainFrom(out(loses, 0), 30, 1_000);
      put(w, [loses].concat(rest));
      let wins = pay([w.coin(1), out(p, 0)], 90_000);
      put(w, [wins]);
      assert counted(w, wins) and not counted(w, rest[29]);
      var calls = 0;
      switch (w.undo(func() : Bool { calls += 1; calls > k })) {
        case null stops += 1;
        case (?n) {
          assert n == 1 and calls <= k and count(w) == 31 and counted(w, rest[29]);
          check(w.pool, w.chain);
          break sizes;
        };
      };
      k += 1;
      await tick();
    };
    // One in the evictions, and one at least for each of the 31.
    assert k > 32 and stops == k;
  };

  // ------------------------------------------------------------------
  // Random transactions: trees, joins and replacements grown from a few
  // coins past the limits (test/support/ClusterRandom.mo). Each goes to two
  // mempools, alone in one and in a batch in the other, and what each says
  // is compared with the other and with the limits worked out the slow way
  // (`coreFits`). No block comes: `blocks` and `blockTakesLoser` have those.
  // ------------------------------------------------------------------

  type New = { t : Tx; spends : [Out]; outs : [Out] };

  // Whether Core's mempool would take `n` by its cluster limits, from what
  // the ranking of `m` counts: `n` in, with its ancestors; out, what spends
  // an outpoint one of those does, and what descends from it; then those
  // linked to `n`. Null if its ancestors themselves conflict.
  func coreFits(m : Mempool.State, n : New) : ?Bool {
    let all = Map.empty<Blob, Mempool.Entry>();
    for (e in m.txs.values()) all.add(Blob.compare, e.txid, e);
    let up = Map.empty<Blob, ()>();
    let spends = Map.empty<Blob, ()>();
    for (o in n.spends.values()) spends.add(Blob.compare, outpoint(o.0, o.1), ());
    func climb(t : Blob) : Bool {
      let ?e = all.get(Blob.compare, t) else return true;
      if (up.containsKey(Blob.compare, t)) return true;
      up.add(Blob.compare, t, ());
      for (k in e.prevouts.values()) {
        if (spends.containsKey(Blob.compare, k)) return false;
        spends.add(Blob.compare, k, ());
      };
      for (p in e.prevTxids.values()) if (not climb(p)) return false;
      true;
    };
    for (o in n.spends.values()) if (not climb(o.0)) return null;
    let memo = Map.empty<Blob, Bool>();
    func inside(t : Blob) : Bool {
      if (up.containsKey(Blob.compare, t)) return true;
      let ?e = all.get(Blob.compare, t) else return true;
      switch (memo.get(Blob.compare, t)) { case (?k) return k; case null {} };
      let k = e.view.counted and not e.prevouts.any(func(p : Blob) : Bool = spends.containsKey(Blob.compare, p)) and e.prevTxids.all(inside);
      memo.add(Blob.compare, t, k);
      k;
    };
    let links = Map.empty<Blob, List.List<Blob>>();
    func link(a : Blob, b : Blob) = switch (links.get(Blob.compare, a)) {
      case (?l) l.add(b);
      case null links.add(Blob.compare, a, List.singleton<Blob>(b));
    };
    for (e in all.values()) if (inside(e.txid)) for (p in e.prevTxids.values()) if (all.containsKey(Blob.compare, p)) { link(p, e.txid); link(e.txid, p) };
    let seen = Map.empty<Blob, ()>();
    let queue = List.empty<Blob>();
    func reach(t : Blob) = if (all.containsKey(Blob.compare, t) and not seen.containsKey(Blob.compare, t)) { seen.add(Blob.compare, t, ()); queue.add(t) };
    for (o in n.spends.values()) reach(o.0);
    var i = 0;
    while (i < queue.size()) {
      switch (links.get(Blob.compare, queue.at(i))) { case (?l) for (t in l.values()) reach(t); case null {} };
      i += 1;
    };
    ?(queue.size() + 1 <= 64);
  };

  // How many were admitted, over the cluster limit, over the family's 100,
  // refused otherwise, left at the end, evicted, and 1 if it ended early
  // (below).
  public func random(seed : Nat) : async [Nat] {
    let w = World(3);
    let one = Mempool.keeping(Mempool.newLog(), records);
    let many = w.pool;
    let tally = Prim.Array_init<Nat>(7, 0);
    func done() : [Nat] {
      tally[4] += Mempool.status(one).count;
      tally[5] += Mempool.status(one).evicted;
      tally.toArray();
    };
    var r = seed * 1_000_003 + 17;
    func rand(n : Nat) : Nat {
      r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
      (r / 0x1_0000_0000) % n;
    };
    var outs = List.empty<Out>();
    for (i in Nat.range(0, 3)) outs.add(w.coin(i));
    let again = [4, 8, 20][seed % 3];
    let spentEver = Map.empty<Blob, ()>();
    for (round in Nat.range(0, 70)) {
      await tick();
      let inBatch = Map.empty<Blob, ()>();
      let batch = List.empty<New>();
      for (_ in Nat.range(0, 1 + rand(8))) {
        let ins = List.empty<Out>();
        let want = if (rand(4) == 0) 2 + rand(2) else 1;
        var tries = 0;
        while (ins.size() < want and tries < 30) {
          tries += 1;
          let o = outs.at(if (rand(2) == 0) rand(outs.size()) else outs.size() - 1 - rand(Nat.min(outs.size(), 6)) : Nat);
          let k = outpoint(o.0, o.1);
          if (not inBatch.containsKey(Blob.compare, k) and (not spentEver.containsKey(Blob.compare, k) or rand(again) == 0) and ins.all(func(x : Out) : Bool = outpoint(x.0, x.1) != k)) ins.add(o);
        };
        if (ins.size() > 0) {
          let spends = ins.toArray();
          var sum = 0;
          for (o in spends.values()) { sum += o.2; inBatch.add(Blob.compare, outpoint(o.0, o.1), ()); spentEver.add(Blob.compare, outpoint(o.0, o.1), ()) };
          // Fees a hundredth of the original's, whose coins are 50 times ours.
          let fee = 100 + rand(400);
          let parts = 1 + rand(3);
          if (sum > fee + 2_000) {
            let each = (sum - fee : Nat) / parts;
            let t = make(spends, Array.tabulate<(Nat, Blob)>(parts, func(_) = (each, SCRIPT)));
            let made = Array.tabulate<Out>(parts, func v = (t.txid, v, each));
            batch.add({ t; spends; outs = made });
            for (o in made.values()) outs.add(o);
          };
        };
      };
      let news = batch.toArray();
      if (news.size() > 0) {
        let together = uploadTo(w, many, news.map<New, Tx>(func n = n.t));
        let gone = List.empty<Blob>();
        for (i in news.keys()) {
          let fits = coreFits(one, news[i]);
          let v = uploadTo(w, one, [news[i].t])[0].outcome;
          func say(what : Text) { Runtime.trap(what # ": seed " # seed.toText() # ", round " # round.toText() # ", " # i.toText() # ": " # debug_show (v, together[i].outcome, fits)) };
          switch (v, fits) {
            case (#rejected x, ?true) if (x == Mempool.CLUSTER_COUNT) say("refused, though it fits");
            case (#admitted, ?false) say("admitted over the limit");
            case _ {};
          };
          switch (v, together[i].outcome) {
            case (#admitted, #admitted) tally[0] += 1;
            // The filter may name another reason where an earlier one of the
            // batch will have evicted its parent; not the limits'.
            case (#rejected x, #rejected y) if (x == y or (x != Mempool.CLUSTER_COUNT and y != Mempool.CLUSTER_COUNT) or x == "bad-txns-inputs-missingorspent") {
              let k = if (x == Mempool.CLUSTER_COUNT) 1 else if (x == Mempool.FAMILY_FULL) 2 else 3;
              tally[k] += 1;
            } else say("another reason");
            case (#admitted, #rejected y) if (y == Mempool.EVICTED_IN_BATCH) gone.add(news[i].t.txid) else if (y == Mempool.FAMILY_FULL) {
              // The filter doesn't know what the batch's earlier ones will
              // evict: it may find a family full for one that loses, not for
              // one that counts. The seed ends here, the two no longer alike.
              if (entry(one, news[i].t).view.counted) say("a family full for one that counts");
              tally[6] += 1;
              return done();
            } else say("another verdict");
            case _ say("another verdict");
          };
        };
        // What was refused has no outputs to spend.
        outs := outs.filter(func(o : Out) : Bool = holds(one, o.0) or Chain.txIndexOf(w.chain, o.0) != null);
        assert Mempool.status(one).count == Mempool.status(many).count;
        for (t in gone.values()) assert not holds(one, t);
        for (e in one.txs.values()) {
          let ?x = many.get(e.txid) else Runtime.trap("in one only");
          assert e.view.counted == x.view.counted and e.view.fee == x.view.fee and e.view.vsize == x.view.vsize;
        };
        check(one, w.chain);
      };
    };
    done();
  };

  // ------------------------------------------------------------------
  // What a chain costs: `n` links in one batch, then each of 8 fee bumps
  // of the last: the filter's and the admission's instructions.
  // ------------------------------------------------------------------

  public func cost(n : Nat) : async { filter : Nat64; admit : Nat64; bumps : Nat64 } {
    let w = World(1);
    let (chain, _) = chainFrom(w.coin(0), n, 1_000);
    let bumps = Array.tabulate<Tx>(8, func i = pay([out(chain[n - 2 : Nat], 0)], 2_000 + 1_000 * i));
    await tick();
    let b = w.base();
    let c0 = Prim.performanceCounter(0);
    let items = filtered(w, chain);
    let c1 = Prim.performanceCounter(0);
    let col = Mempool.collect(items);
    let vs = w.pool.admit(b, b, sha, items, col, Array.repeat(true, col.checks.size()), 0, never);
    let c2 = Prim.performanceCounter(0);
    assert vs.all(func(v : Mempool.Verdict) : Bool = v.outcome == #admitted);
    let c3 = Prim.performanceCounter(0);
    for (t in bumps.values()) expect(w, [t], ["admitted"]);
    { filter = c1 - c0; admit = c2 - c1; bumps = Prim.performanceCounter(0) - c3 };
  };

  // The memory it has grown to, and all it has allocated, in MB.
  public query func memory() : async (Nat, Nat) = async (Prim.rts_memory_size() / 1_000_000, Prim.rts_total_allocation() / 1_000_000);

  public query func tests() : async [Text] {
    ["bumpLast", "bumpMiddle", "losers", "joins", "size", "batchJoins", "batchSizes", "between", "family", "familyInBatch", "rebuilt", "wide", "blocks", "blockTakesLoser", "undoStops"];
  };

  public func run(name : Text) : async () {
    switch name {
      case "bumpLast" await* bumpLast();
      case "bumpMiddle" await* bumpMiddle();
      case "losers" await* losers();
      case "joins" await* joins();
      case "size" await* size();
      case "batchJoins" await* batchJoins();
      case "batchSizes" await* batchSizes();
      case "between" await* between();
      case "family" await* family();
      case "familyInBatch" await* familyInBatch();
      case "rebuilt" await* rebuilt();
      case "wide" await* wide();
      case "blocks" await* blocks();
      case "blockTakesLoser" await* blockTakesLoser();
      case "undoStops" await* undoStops();
      case _ Runtime.trap("no such test: " # name);
    };
  };
};
