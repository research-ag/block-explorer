// Gate A: Core's cluster limits (ported from PR #139) and the parent its
// child pays for (PR #143) in Gate's copy of the mempool
// (mempool/Mempool.mo). The cases are those of block_explorer's tests
// (test/MempoolCluster*.test.mo, test/MempoolPairs.test.mo), which build on
// its own chain and engine, over the prototype's shims; then Gate's own: a
// block settled once at its end, an undo that evicts what spent the
// block's outputs, and a cap lowered under what the mempool holds.
// harness/cluster_test.py runs them, each in messages of its own
// (`tick`), so that the heap is collected in between.
//
// The transactions are Taproot key-path spends with a 64-byte witness item
// that isn't a signature: a check is taken to pass, unless the case says it
// fails (`uploadBad`).
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Sha256 "mo:sha2/Sha256";
import Prim "mo:⛔";

import Chain "mempool/Chain";
import HashIndex "mempool/HashIndex";
import Mempool "mempool/Mempool";
import Policy "mempool/Policy";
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

  func make(ins : [Out], outs : [(Nat, Blob)]) : Tx = makeWith(ins, outs, false);

  // A pay-to-anchor output's script, which anyone can spend, without a
  // witness.
  transient let ANCHOR : Blob = "\51\02\4e\73";

  // `anchor`: the first of `ins` is such an output.
  func makeWith(ins : [Out], outs : [(Nat, Blob)], anchor : Bool) : Tx {
    let parts = List.empty<Blob>();
    parts.add(cs(ins.size()));
    for ((t, v, _) in ins.values()) parts.add(join([t, le(v, 4), "\00", le(0xffff_ffff, 4)]));
    parts.add(cs(outs.size()));
    for ((a, s) in outs.values()) parts.add(join([le(a, 8), cs(s.size()), s]));
    let body = join(parts.toArray());
    let stripped = join([le(2, 4), body, le(0, 4)]);
    let signed = join(["\01\40", fill(64, 9)]);
    let witness = join(Array.tabulate<Blob>(ins.size(), func i = if (anchor and i == 0) "\00" else signed));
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
  // As `upload`, the signatures of those at `bad` failing.
  func uploadBad(w : World, ts : [Tx], bad : [Nat]) : [Mempool.Verdict] {
    let b = w.base();
    let items = filtered(w, ts);
    let col = Mempool.collect(items);
    func fails(k : Nat) : Bool = bad.any(func(i : Nat) : Bool = switch (col.ranges[i]) { case (?(from, to)) k >= from and k < to; case null false });
    w.pool.admit(b, b, sha, items, col, Array.tabulate<Bool>(col.checks.size(), func k = not fails(k)), 0, never);
  };
  func filtered(w : World, ts : [Tx]) : [Mempool.Item] = w.pool.filter(w.base(), sha, raws(ts), true, never);
  func passes(it : Mempool.Item) : Bool = switch (it.outcome) { case (#ok _) true; case _ false };

  // `expected`: "admitted" (the filter's #ok too), "known", or the reason of
  // the rejection.
  func expect(w : World, ts : [Tx], expected : [Text]) = expectOf(upload(w, ts), expected);
  func expectOf(vs : [Mempool.Verdict], expected : [Text]) {
    for (i in vs.keys()) switch (vs[i].outcome) {
      case (#admitted or #ok _) if (expected[i] != "admitted") Runtime.trap(i.toText() # " admitted, not " # expected[i]);
      case (#rejected r) if (r != expected[i]) Runtime.trap(i.toText() # " rejected: " # r # ", not " # expected[i]);
      case (#known) if (expected[i] != "known") Runtime.trap(i.toText() # " known, not " # expected[i]);
    };
    assert vs.size() == expected.size();
  };
  func put(w : World, ts : [Tx]) {
    expect(w, ts, Array.repeat<Text>("admitted", ts.size()));
    check(w.pool, w.chain, w.raw);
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
  // has 100 descendants at most. And the address index holds and answers
  // what a walk of the store finds (Mempool.checkScripts).
  func check(m : Mempool.State, chain : Chain.State, raw : RawBlocks.State) {
    switch (Mempool.checkScripts(m, chain, raw)) {
      case (?what) Runtime.trap("the address index: " # what);
      case null {};
    };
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
    check(w.pool, w.chain, w.raw);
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
      check(w.pool, w.chain, w.raw);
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
    check(w.pool, w.chain, w.raw);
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
      check(w.pool, w.chain, w.raw);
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
    check(w.pool, w.chain, w.raw);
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
    check(w.pool, w.chain, w.raw);
    assert count(w) == 54 and entry(w.pool, chain[63]).view.fee == 54_000;
    await tick();
    let (more, end) = chainFrom(last, 11, 1_000);
    expect(w, more, Array.tabulate<Text>(11, func i = if (i < 10) "admitted" else Mempool.CLUSTER_COUNT));
    check(w.pool, w.chain, w.raw);
    ignore end;
    await tick();
    assert w.undo(never) == ?64 and count(w) == 0;
    check(w.pool, w.chain, w.raw);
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
    check(w.pool, w.chain, w.raw);
    assert count(w) == 24 and not has(w, first) and not has(w, rest[23]) and counted(w, chain[63]);
    assert entry(w.pool, chain[63]).view.fee == 24_000;
    await tick();
    let (more, _) = chainFrom(last, 41, 1_000);
    expect(w, more, Array.tabulate<Text>(41, func i = if (i < 40) "admitted" else Mempool.CLUSTER_COUNT));
    check(w.pool, w.chain, w.raw);
    await tick();
    // A block that takes another version altogether: nothing is left.
    let w2 = World(1);
    put(w2, chain);
    w2.mine(chain.sliceToArray(0, 39).concat([pay([out(chain[38], 0)], 7_000)]));
    assert count(w2) == 0;
    check(w2.pool, w2.chain, w2.raw);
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
          check(w.pool, w.chain, w.raw);
          break sizes;
        };
      };
      k += 1;
      await tick();
    };
    // One in the evictions, and one at least for each of the 31.
    assert k > 32 and stops == k;
  };

  // Gate's cap lowered under what the mempool holds (`set_mempool_cap`):
  // nothing goes for it. An upload that the lowest ranked can't make room
  // for (ROOM_WALK of them; 3 here) is refused, whatever it pays; a block
  // takes the mempool down under the cap, and uploads come in again. At
  // the cap, one that ranks below all is refused, and comes in once the
  // cap is raised.
  func capLowered() : async* () {
    let w = World(14);
    let old = Array.tabulate<Tx>(12, func i = pay([w.coin(i)], 1_000 + 100 * i));
    put(w, old);
    let held = w.pool.bytes;
    w.pool.roomWalk := 3;
    w.pool.cap := held / 2;
    let high = pay([w.coin(12)], 90_000);
    refused(w, [high], [Mempool.MEMPOOL_FULL]);
    assert count(w) == 12 and w.pool.bytes == held and Mempool.status(w.pool).trimmed == 0;
    w.mine(old.sliceToArray(0, 10));
    assert count(w) == 2 and w.pool.bytes < w.pool.cap;
    put(w, [high]);
    w.pool.cap := w.pool.bytes;
    let low = pay([w.coin(13)], 200);
    refused(w, [low], [Mempool.MEMPOOL_FULL]);
    w.pool.cap := Mempool.CAP_BYTES;
    put(w, [low]);
    assert count(w) == 4 and Mempool.status(w.pool).trimmed == 0;
  };

  // Any cap a controller sets (`set_mempool_cap` has no bounds). At 0 and
  // at 1 nothing comes in, whatever it pays, and nothing goes for it; a
  // block still goes in, and its undo trims the mempool to the cap (all
  // of it, within ROOM_WALK). Far past any mempool, all come in.
  func capAny() : async* () {
    let w = World(8);
    let old = Array.tabulate<Tx>(4, func i = pay([w.coin(i)], 1_000 + 100 * i));
    put(w, old);
    let held = w.pool.bytes;
    for (cap in [0, 1].values()) {
      w.pool.cap := cap;
      refused(w, [pay([w.coin(4)], 90_000)], [Mempool.MEMPOOL_FULL]);
      assert count(w) == 4 and w.pool.bytes == held;
    };
    w.pool.cap := 0;
    w.mine(old.sliceToArray(0, 2));
    assert count(w) == 2;
    check(w.pool, w.chain, w.raw);
    let trimmed = Mempool.status(w.pool).trimmed;
    ignore w.undo(never);
    check(w.pool, w.chain, w.raw);
    assert count(w) == 0 and w.pool.bytes == 0 and Mempool.status(w.pool).trimmed == trimmed + 2;
    w.pool.cap := 2 ** 80;
    put(w, [pay([w.coin(4)], 90_000), pay([w.coin(5)], 2_000), pay([w.coin(6)], 1_000)]);
    assert count(w) == 3 and Mempool.status(w.pool).cap == 2 ** 80;
  };

  // ------------------------------------------------------------------
  // A parent that pays less than the min relay fee, and the child right
  // after it that pays for both (`Ok.waits`): both come in or neither does.
  // ------------------------------------------------------------------

  transient let MISSING = "bad-txns-inputs-missingorspent";
  transient let BAD_SIGNATURE = "mandatory-script-verify-flag-failed (a signature check failed)";

  func vsizeOf(t : Tx) : Nat = switch (BitcoinTx.parse(t.full)) {
    case (#ok tx) Policy.sigopVsize(tx.weight, 0);
    case (#err e) Runtime.trap e;
  };
  // What `mempool_precheck` answers, and `inspect`.
  func precheck(w : World, ts : [Tx]) : [Mempool.Verdict] = Mempool.verdicts(filtered(w, ts));
  func inspects(w : World, ts : [Tx]) : Bool = w.pool.inspect(w.base(), sha, raws(ts));

  // Refused by the update as `expected` says, by `inspect`, and by the
  // precheck, and nothing of it is left.
  func refused(w : World, ts : [Tx], expected : [Text]) {
    let (n, bytes) = (count(w), w.pool.bytes);
    assert not inspects(w, ts);
    expectOf(precheck(w, ts), expected);
    expect(w, ts, expected);
    if (expected.all(func(e : Text) : Bool = e != "admitted")) assert count(w) == n and w.pool.bytes == bytes;
    check(w.pool, w.chain, w.raw);
  };

  // A parent of `c` that pays nothing, with a second output of `extra`, and
  // the child that spends the first output, or both, paying `fee`.
  func parentOf(c : Out, extra : Nat) : Tx = split(c, [c.2 - extra : Nat, extra]);
  func childOf(p : Tx, both : Bool, fee : Nat) : Tx = pay(if both [out(p, 0), out(p, 1)] else [out(p, 0)], fee);

  // It comes in with the child right after it, ranked as a package.
  func pairIn() : async* () {
    let w = World(2);
    let x = pay([w.coin(1)], 2_000);
    let p = parentOf(w.coin(0), 10_000);
    let c = childOf(p, false, 5_000);
    assert inspects(w, [x, p, c]);
    expectOf(precheck(w, [x, p, c]), ["admitted", "admitted", "admitted"]);
    put(w, [x, p, c]);
    assert counted(w, p) and counted(w, c);
    let (pe, ce) = (entry(w.pool, p), entry(w.pool, c));
    assert pe.fee == 0 and ce.view.fee == 5_000 and ce.view.vsize == pe.vsize + ce.vsize;
    // Projected together, before X by the rate of the two.
    w.pool.template := 4 * (pe.vsize + ce.vsize) + 100;
    let pool = w.pool.pool(w.chain, w.raw, 0, never);
    for ((t, n) in [(p, 1), (c, 1), (x, 2)].values()) switch (pool.view(t.txid)) {
      case (?v) assert v.counted and v.projected == ?n;
      case null assert false;
    };
    // By every order, a transaction without a fee too.
    for (sort in [#first_seen, #fee_rate, #vsize].values()) {
      let (byMaps, byScan) = (w.pool.page(w.chain, sort, true, 0, 10), w.pool.pageScan(w.chain, sort, true, 0, 10));
      assert byMaps.rows.size() == 3 and byScan.rows.map<Mempool.Row, Blob>(func r = r.txid) == byMaps.rows.map<Mempool.Row, Blob>(func r = r.txid);
    };
    // There, it has children like any other: a fee bump of its child alone,
    // and the pair again.
    let bump = childOf(p, false, 9_000);
    put(w, [bump]);
    assert counted(w, bump) and not counted(w, c);
    expect(w, [p, c], ["known", "known"]);
  };

  // Alone, apart from its child, after it, or before another's: refused.
  func pairApart() : async* () {
    let w = World(2);
    let p = parentOf(w.coin(0), 10_000);
    let c = childOf(p, false, 5_000);
    let x = pay([w.coin(1)], 2_000);
    refused(w, [p], [Mempool.NEEDS_CHILD]);
    refused(w, [c, p], [MISSING, Mempool.NEEDS_CHILD]);
    let junk = filtered(w, [p, { p with full = "\00" : Blob }, c]).map<Mempool.Item, Bool>(passes);
    assert junk == [false, false, false];
    refused(w, [p, x, c], [Mempool.NEEDS_CHILD, "admitted", MISSING]);
    // A chain: the child is to pay itself, not the one after it.
    let low = childOf(p, false, 5);
    refused(w, [p, low, pay([out(low, 0)], 5_000)], [Mempool.WITHOUT_CHILD, Mempool.PAIR_UNDERPAYS, MISSING]);
    assert count(w) == 1;
    // Twice: the one right before the child.
    refused(w, [p, p, c], [Mempool.NEEDS_CHILD, "admitted", "admitted"]);
  };

  // The fee the two must pay together, to the sat.
  func pairFee() : async* () {
    let w = World(2);
    for ((i, own) in [(0, 0), (1, 7)].values()) {
      let p = pay([w.coin(i)], own);
      let child = func(fee : Nat) : Tx = pay([out(p, 0)], fee);
      let least = Policy.feeAt(Mempool.MIN_RELAY_FEE, vsizeOf(p) + vsizeOf(child 100)) - own : Nat;
      assert least > Policy.feeAt(Mempool.MIN_RELAY_FEE, vsizeOf(child least));
      refused(w, [p, child(least - 1)], [Mempool.WITHOUT_CHILD, Mempool.PAIR_UNDERPAYS]);
      put(w, [p, child least]);
    };
  };

  // Its child pushed out of a full conflict group later: the parent stays,
  // in one call as in two.
  func pairChildLeaves() : async* () {
    for (together in [true, false].values()) {
      let w = World(3);
      // 23 versions spend X; the bridge B spends X and Y: 24, and the pair's
      // child, spending X too, is the 25th, ranked last.
      for (i in Nat.range(0, 23)) { put(w, [pay([w.coin(0)], 10_000 + 1_000 * i)]); await tick() };
      put(w, [pay([w.coin(0), w.coin(1)], 60_000)]);
      let p = pay([w.coin(2)], 0);
      let c = pay([out(p, 0), w.coin(0)], 1_000);
      // D spends Y: in the group through B, and no conflict of C's.
      let d = pay([w.coin(1)], 50_000);
      if together expect(w, [p, c, d], ["admitted", Mempool.EVICTED_IN_BATCH, "admitted"]) else {
        put(w, [p, c]);
        put(w, [d]);
      };
      check(w.pool, w.chain, w.raw);
      assert has(w, p) and not has(w, c) and has(w, d);
      // Another child pays for it, alone in its call.
      let again = pay([out(p, 0)], 3_000);
      put(w, [again]);
      assert counted(w, p) and counted(w, again);
      await tick();
    };
  };

  // A signature of the child or of the parent fails: neither comes in.
  func pairSignatures() : async* () {
    let w = World(3);
    let p = parentOf(w.coin(0), 10_000);
    let batch = [p, childOf(p, false, 10_000), pay([out(p, 1)], 1_000), pay([w.coin(1)], 2_000)];
    expectOf(uploadBad(w, batch, [1]), [Mempool.WITHOUT_CHILD, BAD_SIGNATURE, MISSING, "admitted"]);
    check(w.pool, w.chain, w.raw);
    assert count(w) == 1 and evicted(w) == 0 and not has(w, p);
    let q = pay([w.coin(2)], 0);
    expectOf(uploadBad(w, [q, pay([out(q, 0)], 1_000)], [0]), [BAD_SIGNATURE, MISSING]);
    assert count(w) == 1;
    // The coins are free.
    put(w, [pay([w.coin(0)], 1_000), q, pay([out(q, 0)], 1_000)]);
    assert count(w) == 4;
  };

  // The filter refuses the child: the parent leaves nothing in the batch.
  func pairRefused() : async* () {
    let w = World(2);
    let p = parentOf(w.coin(0), 10_000);
    // It spends a coin that isn't there too.
    let c = pay([out(p, 0), (w.coin(0).0, 99, 1_000)], 3_000);
    // Another spending the parent's coin, which would be a conflict in the
    // batch.
    let y = pay([w.coin(0), w.coin(1)], 1_000);
    refused(w, [p, c, y], [Mempool.WITHOUT_CHILD, MISSING, "admitted"]);
    assert has(w, y) and not has(w, p);
    let g = pay([out(y, 0)], 0);
    let h = pay([out(g, 0)], 2);
    let z = pay([out(y, 0)], 1_000);
    refused(w, [g, h, z], [Mempool.WITHOUT_CHILD, Mempool.PAIR_UNDERPAYS, "admitted"]);
  };

  // Nor in what the filter counts: the cap's bytes, who wins a group, the
  // cluster.
  func pairCounts() : async* () {
    let w = World(5);
    let a = pay([w.coin(0)], 1_000);
    // Q, which a later version of it would outrank, with D, which pays for
    // it and spends a coin of its own.
    let q = pay([w.coin(1)], 0);
    let d = pay([out(q, 0), w.coin(2)], 9_000);
    put(w, [a, q, d]);
    // Room for one more: the two don't take it.
    let p = pay([w.coin(3)], 0);
    let x = pay([w.coin(4)], 500);
    w.pool.cap := w.pool.bytes + x.full.size();
    expectOf(precheck(w, [p, pay([out(p, 0)], 5), x]), [Mempool.WITHOUT_CHILD, Mempool.PAIR_UNDERPAYS, "admitted"]);
    // P outranks Q till its child, D's conflict, finds no room: then D
    // counts again, and its child has A's room.
    w.pool.cap := w.pool.bytes + 10;
    let p2 = pay([w.coin(1)], 4);
    let c2 = pay([out(p2, 0), w.coin(2)], 500);
    let e = pay([out(d, 0)], 20_000);
    assert counted(w, d);
    refused(w, [p2, c2, e], [Mempool.WITHOUT_CHILD, Mempool.MEMPOOL_FULL, "admitted"]);
    assert counted(w, e) and not has(w, a);
    w.pool.cap := Mempool.CAP_BYTES;
    await tick();
    // A cluster of 63: the 64th comes in after a pair that doesn't.
    let fan70 = split(w.coin(0), Array.repeat<Nat>(AMOUNT / 80, 70));
    put(w, [fan70]);
    put(w, Array.tabulate<Tx>(62, func i = pay([out(fan70, i)], 1_000)));
    let r = pay([out(fan70, 62)], 0);
    let batch = [r, pay([out(r, 0)], 5), pay([out(fan70, 63)], 1_000), pay([out(fan70, 64)], 1_000)];
    expectOf(precheck(w, batch), [Mempool.WITHOUT_CHILD, Mempool.PAIR_UNDERPAYS, "admitted", Mempool.CLUSTER_COUNT]);
    // A pair whose child is one too many: neither.
    refused(w, [r, pay([out(r, 0)], 1_000)], [Mempool.WITHOUT_CHILD, Mempool.CLUSTER_COUNT]);
  };

  // What `admit` says of `ts`, filtered with room for all and admitted with
  // `cap`: over the set as it was (`same`), or over another.
  func admitAt(w : World, ts : [Tx], same : Bool, cap : Nat) : [Mempool.Verdict] {
    let b = w.base();
    let items = filtered(w, ts);
    assert items.all(passes);
    let col = Mempool.collect(items);
    w.pool.cap := cap;
    let vs = w.pool.admit(if same b else ({ b with next = b.next + 1 }), b, sha, items, col, Array.repeat(true, col.checks.size()), 0, never);
    w.pool.cap := Mempool.CAP_BYTES;
    check(w.pool, w.chain, w.raw);
    vs;
  };

  // Refused since the filter ran: neither comes in.
  func pairCallback() : async* () {
    let w = World(3);
    let p = parentOf(w.coin(0), 10_000);
    let c = childOf(p, false, 5_000);
    let both = p.full.size() + c.full.size();
    // The room for both is gone meanwhile: the parent doesn't ask.
    for (same in [true, false].values()) {
      expectOf(admitAt(w, [p, c], same, both - 1), [Mempool.WITHOUT_CHILD, Mempool.MEMPOOL_FULL]);
      assert count(w) == 0 and w.pool.bytes == 0 and w.pool.ranking.size() == 0 and w.pool.spentBy.size() == 0;
    };
    assert w.pool.admitted == 0 and w.pool.evicted == 0;
    // Room only in place of one of the same batch, which stays.
    let ts = [pay([w.coin(1)], 100), p, c, pay([w.coin(2)], 100)];
    expectOf(admitAt(w, ts, true, both + 10), ["admitted", Mempool.WITHOUT_CHILD, Mempool.MEMPOOL_FULL, "admitted"]);
    assert w.pool.admitted == 2 and w.pool.evicted == 0 and count(w) == 2;
    // The same with the room still there: both.
    expectOf(admitAt(w, [p, c], false, Mempool.CAP_BYTES), ["admitted", "admitted"]);
  };

  // And what the parent would have evicted stays.
  func pairEvictsNothing() : async* () {
    // 25 versions of one group: 24 that spend both coins, and X, which
    // spends the first and pays nothing (XC pays for it). P spends the
    // second, and ranks above X by its own rate: in, it takes X's place.
    let w = World(2);
    let (a, b) = (w.coin(0), w.coin(1));
    let x = parentOf(a, 10_000);
    let xc = childOf(x, false, 5_000);
    put(w, [x, xc]);
    for (i in Nat.range(0, 24)) { put(w, [pay([a, b], 2_000 + 10 * i)]); await tick() };
    let p = split(b, [AMOUNT - 10_005, 5_000, 5_000]);
    let c = pay([out(p, 0)], 60);
    // As it was: the store, and what `status` counts.
    func now_() : [Nat] = [count(w), w.pool.bytes, w.pool.admitted, w.pool.evicted, w.pool.recent.size()];
    let before = now_();
    func stays(child : Tx, expected : [Text], cap : Nat) = for (same in [true, false].values()) {
      expectOf(admitAt(w, [p, child], same, cap), expected);
      assert has(w, x) and has(w, xc) and not has(w, p) and not has(w, child) and now_() == before;
    };
    stays(c, [Mempool.WITHOUT_CHILD, Mempool.MEMPOOL_FULL], w.pool.bytes);
    await tick();
    // A child of X too, which P's coming in would take.
    stays(pay([out(p, 0), out(x, 1)], 5_000), [Mempool.WITHOUT_CHILD, Mempool.CHILD_OF_EVICTED], Mempool.CAP_BYTES);
    // With room: in, and X goes.
    put(w, [p, c]);
    assert has(w, p) and has(w, c) and not has(w, x) and not has(w, xc);
  };

  // The child in the conflict group of what its parent conflicts with.
  func pairOneGroup() : async* () {
    // As above, the versions spending a third coin too, which C spends.
    for (versions in [24, 23, 2].values()) {
      let w = World(3);
      let coins = [w.coin(0), w.coin(1), w.coin(2)];
      let x = parentOf(coins[0], 10_000);
      let xc = childOf(x, false, 5_000);
      put(w, [x, xc]);
      for (i in Nat.range(0, versions)) { put(w, [pay(coins, 2_000 + 10 * i)]); await tick() };
      let p = split(coins[1], [AMOUNT - 10_005, 5_000, 5_000]);
      let c = pay([out(p, 0), coins[2]], 5_000);
      let before = (count(w), w.pool.bytes, w.pool.admitted, w.pool.evicted);
      if (versions == 24) {
        // P takes X's place, the last of 25, and C would take P's: neither,
        // and X stays.
        for (same in [true, false].values()) {
          expectOf(admitAt(w, [p, c], same, Mempool.CAP_BYTES), [Mempool.WITHOUT_CHILD, Mempool.EVICTS_ANCESTOR]);
          assert has(w, x) and has(w, xc) and (count(w), w.pool.bytes, w.pool.admitted, w.pool.evicted) == before;
        };
      } else {
        // P is the 25th, and C takes X's place; or there is room for all.
        expectOf(admitAt(w, [p, c], true, Mempool.CAP_BYTES), ["admitted", "admitted"]);
        assert has(w, p) and has(w, c) and has(w, x) == (versions == 2) and has(w, xc) == (versions == 2);
      };
      await tick();
    };
  };

  // What a block's spends took is kept for a day, as far as the cap leaves
  // room: the room both leave once they're in, not the parent alone.
  func pairKeepsLost() : async* () {
    for (same in [true, false].values()) {
      let w = World(3);
      let lost = pay([w.coin(0)], 1_000);
      put(w, [lost]);
      w.mine([pay([w.coin(0)], 2_000)]);
      let kept = Mempool.status(w.pool).gone_bytes;
      assert count(w) == 0 and kept == lost.full.size();
      let old = big(w.coin(1), 5_000, 1_000);
      put(w, [old]);
      let p = parentOf(w.coin(2), 10_000);
      let c = childOf(p, false, 5_000);
      assert p.full.size() + c.full.size() > kept + 10;
      expectOf(admitAt(w, [p, c], same, w.pool.bytes + kept + 10), ["admitted", "admitted"]);
      assert count(w) == 2 and not has(w, old) and Mempool.status(w.pool).gone_bytes == kept;
      await tick();
    };
    // Nor before what the parent takes the place of went: X, a large one,
    // the last of 25 versions. Till then there's room for the two, but not
    // for the kept one too.
    for (same in [true, false].values()) {
      let w = World(3);
      put(w, [pay([w.coin(0)], 1_000)]);
      w.mine([pay([w.coin(0)], 2_000)]);
      let kept = Mempool.status(w.pool).gone_bytes;
      let (a, b) = (w.coin(1), w.coin(2));
      let x = big(a, 5_000, 0);
      put(w, [x, childOf(x, false, 5_000)]);
      for (i in Nat.range(0, 24)) { put(w, [pay([a, b], 2_000 + 10 * i)]); await tick() };
      let p = split(b, [AMOUNT - 10_014, 10_000]);
      let c = childOf(p, false, 5_000);
      expectOf(admitAt(w, [p, c], same, w.pool.bytes + p.full.size() + c.full.size() + 10), ["admitted", "admitted"]);
      assert has(w, p) and has(w, c) and not has(w, x) and Mempool.status(w.pool).gone_bytes == kept;
      await tick();
    };
  };

  // The global cap: the room for both, by the rank of the two.
  func pairCap() : async* () {
    let w = World(5);
    let old = Array.tabulate<Tx>(3, func i = pay([w.coin(i)], 1_000 + 100 * i));
    put(w, old);
    // All about one size: room for three.
    w.pool.cap := w.pool.bytes + 10;
    let p = pay([w.coin(3)], 0);
    // Below all of them together, though the child alone isn't.
    refused(w, [p, pay([out(p, 0)], 1_500)], [Mempool.WITHOUT_CHILD, Mempool.MEMPOOL_FULL]);
    // Above: the lowest two go for the two.
    let high = pay([out(p, 0)], 9_000);
    assert inspects(w, [p, high]);
    put(w, [p, high]);
    assert has(w, p) and has(w, high) and not has(w, old[0]) and not has(w, old[1]) and has(w, old[2]);
    assert w.pool.bytes <= w.pool.cap;
    // The parent, the lowest by its own rate, stays as long as its child
    // ranks above what comes.
    put(w, [pay([w.coin(4)], 2_000)]);
    assert has(w, p) and has(w, high) and not has(w, old[2]);
  };

  // The stops don't come between the two.
  func pairStops() : async* () {
    let w = World(2);
    let p = parentOf(w.coin(0), 10_000);
    let ts = [pay([w.coin(1)], 2_000), p, childOf(p, false, 5_000)];
    // The filter's, at the child: the parent too is to come again.
    for (n in Nat.range(1, 8)) {
      var calls = 0;
      let items = w.pool.filter(w.base(), sha, raws(ts), true, func() { calls += 1; calls > n });
      let over = items.map<Mempool.Item, Bool>(func it = it.outcome == #rejected(Mempool.OVER_UPDATE));
      assert over[1] == over[2] or (n < 3 and over[1]);
      if (not over[1]) assert n >= 6;
    };
    // The callback's: asked before the parent, not before the child.
    let b = w.base();
    let items = filtered(w, ts);
    let col = Mempool.collect(items);
    var calls = 0;
    let vs = w.pool.admit(b, b, sha, items, col, Array.repeat(true, col.checks.size()), 0, func() { calls += 1; calls > 2 });
    expectOf(vs, ["admitted", "admitted", "admitted"]);
    assert calls == 2;
  };

  // A dust output: its transaction pays no fee, and what spends it spends
  // that output too.
  func pairDust() : async* () {
    let w = World(4);
    let p = parentOf(w.coin(0), 1);
    let c = childOf(p, true, 5_000);
    refused(w, [p], [Mempool.NEEDS_CHILD]);
    refused(w, [p, childOf(p, false, 5_000)], [Mempool.WITHOUT_CHILD, Mempool.LEAVES_DUST]);
    // With a fee, or two of them: dust, whatever comes after.
    let paying = split(w.coin(0), [AMOUNT - 1_000, 1]);
    refused(w, [paying, childOf(paying, true, 1_000)], ["dust", MISSING]);
    let two = split(w.coin(0), [AMOUNT - 2, 1, 1]);
    refused(w, [two, childOf(two, true, 1_000)], ["dust", MISSING]);
    assert inspects(w, [p, c]);
    put(w, [p, c]);
    // Its later children too must spend it.
    refused(w, [childOf(p, false, 9_000)], [Mempool.LEAVES_DUST]);
    let bump = childOf(p, true, 9_000);
    put(w, [bump]);
    assert counted(w, p) and counted(w, bump) and not counted(w, c);
    // A pay-to-anchor output of 0 sats, the child's fee from a coin of its
    // own.
    let q = make([w.coin(2)], [(0, ANCHOR), (AMOUNT, SCRIPT)]);
    let cpfp = makeWith([out(q, 0), w.coin(3)], [(AMOUNT - 5_000, SCRIPT)], true);
    refused(w, [q], [Mempool.NEEDS_CHILD]);
    assert inspects(w, [q, cpfp]);
    put(w, [q, cpfp]);
    assert entry(w.pool, cpfp).view.fee == 5_000 and counted(w, q) and counted(w, cpfp);
  };

  // Gate's own: a block takes both, or the parent alone; undone, what spent
  // its outputs goes, and the pair comes in again as it did.
  func pairBlocks() : async* () {
    for (alone in [false, true].values()) {
      let w = World(2);
      let p = parentOf(w.coin(0), 1);
      let c = childOf(p, true, 5_000);
      let x = pay([w.coin(1)], 2_000);
      put(w, [x, p, c]);
      w.mine(if alone [p] else [p, c]);
      check(w.pool, w.chain, w.raw);
      assert count(w) == (if alone 2 else 1) and has(w, c) == alone;
      if alone assert entry(w.pool, c).view.vsize == vsizeOf(c);
      let next = pay([out(c, 0)], 1_000);
      put(w, [next]);
      assert w.undo(never) == ?(if alone 2 else 1) and count(w) == 1 and has(w, x);
      refused(w, [c], [MISSING]);
      put(w, [p, c, next]);
      assert count(w) == 4 and counted(w, next);
      await tick();
    };
  };

  // Random batches: pairs that can't come in leave no trace in what the
  // filter makes of the others, and admission agrees with the filter. How
  // many pairs could, and couldn't.
  public func randomPairs(seed : Nat) : async (Nat, Nat) {
    let w = World(40);
    var r = seed * 1_000_003 + 17;
    func rand(n : Nat) : Nat {
      r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
      (r / 0x1_0000_0000) % n;
    };
    var pairs = 0;
    var failed = 0;
    let outs = List.empty<Out>();
    for (i in Nat.range(0, 40)) outs.add(w.coin(i));
    for (_ in Nat.range(0, 12)) {
      await tick();
      let ts = List.empty<Tx>();
      // Which of them belong to a pair that can't come in.
      let doomed = List.empty<Bool>();
      func push(t : Tx, bad : Bool) { ts.add(t); doomed.add(bad); if (not bad) outs.add(out(t, 0)) };
      for (_ in Nat.range(0, 6)) {
        let from = outs.at(rand(outs.size()));
        if (from.2 > 20_000) {
          let p = pay([from], rand 5);
          switch (rand 4) {
            case 0 push(pay([from], 500 + rand 4_000), false);
            case 1 {
              push(p, false);
              push(pay([out(p, 0)], 500 + rand 4_000), false);
              pairs += 1;
            };
            // Paying too little, or with an input that isn't there.
            case k {
              push(p, true);
              push(if (k == 2) pay([out(p, 0)], rand 10) else pay([out(p, 0), (p.txid, 7, 5_000)], 2_000), true);
              failed += 1;
            };
          };
        };
      };
      let all = precheck(w, ts.toArray());
      let kept = List.empty<Tx>();
      let seen = List.empty<Mempool.Verdict>();
      for (i in all.keys()) if (doomed.at(i)) switch (all[i].outcome) {
        // Known: the same parent came in with another child before.
        case (#rejected _ or #known) {};
        case _ Runtime.trap("passed, though it can't pay: seed " # seed.toText());
      } else { kept.add(ts.at(i)); seen.add(all[i]) };
      assert precheck(w, kept.toArray()) == seen.toArray();
      let vs = upload(w, ts.toArray());
      for (i in vs.keys()) switch (all[i].outcome, vs[i].outcome) {
        case (#ok _, #admitted) {};
        case (#known, #known) {};
        case (#rejected x, #rejected y) if (x != y) Runtime.trap(x # " / " # y);
        case (x, y) Runtime.trap(debug_show (x, y));
      };
      check(w.pool, w.chain, w.raw);
    };
    (pairs, failed);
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
        check(one, w.chain, w.raw);
      };
    };
    done();
  };

  // Random pairs among the versions of a few coins, so that the conflict
  // groups are full and linked: one that is refused leaves the store as it
  // was. How many came in, came in for others, and didn't; and how many of
  // these the look at the child didn't foresee.
  public func randomGroups(seed : Nat) : async (Nat, Nat, Nat, Nat) {
    let w = World(5);
    var r = seed * 1_000_003 + 29;
    func rand(n : Nat) : Nat {
      r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
      (r / 0x1_0000_0000) % n;
    };
    func some() : [Out] = Array.tabulate<Nat>(5, func i = i).filter(func _ = rand 5 < 2).map<Nat, Out>(w.coin);
    func txids() : [Blob] {
      let l = List.empty<Blob>();
      for (e in w.pool.txs.values()) l.add(e.txid);
      l.toArray().sort(Blob.compare);
    };
    var both = 0;
    var took = 0;
    var refused = 0;
    var late = 0;
    // The parents of the pairs so far: more children of theirs.
    let ps = List.empty<Tx>();
    for (_ in Nat.range(0, 120)) {
      await tick();
      let ins = some();
      if (ins.size() > 0) if (rand 3 == 0) ignore upload(w, [pay(ins, 100 + rand 3_000)]) else {
        var sum = 0;
        for ((_, _, a) in ins.values()) sum += a;
        let p = make(ins, [(sum - 20_000 - rand 12 : Nat, SCRIPT), (10_000, SCRIPT), (10_000, SCRIPT)]);
        // The child: of the parent, of another, and of coins of its own.
        let other : [Out] = if (ps.size() > 0 and rand 3 == 0) [out(ps.at(rand(ps.size())), 1 + rand 2)] else [];
        let c = pay([out(p, 0)].concat(other).concat(if (rand 2 == 0) some() else []), 60 + rand 3_000);
        let before = txids();
        let evicted = w.pool.evicted;
        let passed = precheck(w, [p, c]).all(func(v : Mempool.Verdict) : Bool = switch (v.outcome) { case (#ok _) true; case _ false });
        let vs = upload(w, [p, c]);
        switch (vs[0].outcome, vs[1].outcome) {
          case (#admitted, #admitted) {
            assert passed and has(w, p) and has(w, c);
            both += 1;
            if (w.pool.evicted > evicted) took += 1;
            ps.add(p);
          };
          case (#rejected _, #rejected _) {
            if (txids() != before) Runtime.trap("a refused pair changed the store: seed " # seed.toText() # ": " # debug_show (vs[0].outcome, vs[1].outcome));
            refused += 1;
            if (w.pool.evicted != evicted) late += 1;
          };
          // The same parent came in before.
          case (#known, _) {};
          case (x, y) Runtime.trap("not both or neither: " # debug_show (x, y));
        };
      };
      check(w.pool, w.chain, w.raw);
    };
    (both, took, refused, late);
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

  // ------------------------------------------------------------------
  // The address index (Mempool.ScriptTxs): a scripthash's set as it grows
  // past Mempool.FEW and shrinks to Mempool.FEW_BACK, through blocks, an
  // undo (versions back under their old admission numbers) and a
  // replacement. `check` holds the index and its answers to a walk of the
  // store after each step.
  // ------------------------------------------------------------------

  func hashOf(script : Blob) : Blob {
    sha.reset();
    sha.writeBlob(script);
    sha.sum();
  };

  // `script`'s set: a #many (`many`) or #few of `n`; none if `n` is 0.
  func heldAs(w : World, script : Blob, many : Bool, n : Nat) = switch (w.pool.byScript.get(hashOf(script))) {
    case (? #few ts) if (many or ts.size() != n) Runtime.trap("a #few of " # ts.size().toText());
    case (? #many m) if (not many or m.size() != n) Runtime.trap("a #many of " # m.size().toText());
    case null if (n > 0) Runtime.trap("no set");
  };

  func addresses() : async* () {
    let w = World(12);
    let a = join(["\51\20", fill(32, 0x11)]);
    let b = join(["\51\20", fill(32, 0x22)]);
    let ts = Array.tabulate<Tx>(12, func i = make([w.coin(i)], [(AMOUNT - 1_000 - i : Nat, a)]));
    for (i in Nat.range(0, 8)) put(w, [ts[i]]);
    heldAs(w, a, false, 8);
    put(w, [ts[8]]);
    heldAs(w, a, true, 9);
    // A child that spends from A and pays A and B: once in A's set.
    let c = make([out(ts[0], 0)], [(10_000, a), (AMOUNT - 21_000 : Nat, b)]);
    put(w, [c]);
    heldAs(w, a, true, 10);
    heldAs(w, b, false, 1);
    // A block takes 4 out: a #many of 6.
    w.mine([ts[1], ts[2], ts[3], ts[4]]);
    check(w.pool, w.chain, w.raw);
    heldAs(w, a, true, 6);
    // 8 replaced by one that pays B: kept, not counted, still in A's set.
    let r = make([w.coin(8)], [(AMOUNT - 5_000 : Nat, b)]);
    put(w, [r]);
    assert not counted(w, ts[8]);
    heldAs(w, a, true, 6);
    heldAs(w, b, false, 2);
    // A block with 5, 6 and the replacement: 8 loses for good. Down to
    // FEW_BACK the map turns into a #few, which then loses 8.
    w.mine([ts[5], ts[6], r]);
    check(w.pool, w.chain, w.raw);
    heldAs(w, a, false, 3);
    heldAs(w, b, false, 1);
    // Undone (Gate A's re-entry is the uploader's: nothing comes back by
    // itself), then 5 and 6 sent again, under new numbers, and 8, kept
    // as lost, under its own: older than c and 5, after them in the array.
    ignore w.undo(never);
    check(w.pool, w.chain, w.raw);
    heldAs(w, a, false, 3);
    put(w, [ts[5], ts[6], ts[8]]);
    assert entry(w.pool, ts[8]).seq < entry(w.pool, c).seq and entry(w.pool, c).seq < entry(w.pool, ts[5]).seq;
    heldAs(w, a, false, 6);
    // The replacement again, under its own number (kept, as it replaced).
    put(w, [r]);
    assert not counted(w, ts[8]);
    heldAs(w, b, false, 2);
    // Past FEW again, with 8 in the set: into a map by their numbers.
    put(w, [ts[9], ts[10]]);
    heldAs(w, a, false, 8);
    put(w, [ts[11]]);
    heldAs(w, a, true, 9);
    // A block with all that count: the sets go.
    w.mine([ts[0], c, ts[5], ts[6], ts[7], ts[9], ts[10], ts[11], r]);
    check(w.pool, w.chain, w.raw);
    heldAs(w, a, false, 0);
    heldAs(w, b, false, 0);
    assert count(w) == 0 and w.pool.byScript.size() == 0;
  };

  // And what `n` parents cost with the children that pay for them, in one
  // batch of 2n: the admission's instructions over the set as it was
  // (`same`), or over another, next to the batch's estimate for all of the
  // update (`batchCost`).
  public func costPairs(n : Nat, same : Bool) : async { filter : Nat64; admit : Nat64; estimate : Nat } {
    let w = World(n);
    let ts = List.empty<Tx>();
    for (i in Nat.range(0, n)) {
      let p = parentOf(w.coin(i), 10_000);
      ts.add(p);
      ts.add(childOf(p, false, 5_000));
    };
    let pairs = ts.toArray();
    await tick();
    let b = w.base();
    let c0 = Prim.performanceCounter(0);
    let items = filtered(w, pairs);
    let c1 = Prim.performanceCounter(0);
    let col = Mempool.collect(items);
    let c2 = Prim.performanceCounter(0);
    let vs = w.pool.admit(if same b else ({ b with next = b.next + 1 }), b, sha, items, col, Array.repeat(true, col.checks.size()), 0, never);
    let c3 = Prim.performanceCounter(0);
    assert vs.all(func(v : Mempool.Verdict) : Bool = v.outcome == #admitted);
    { filter = c1 - c0; admit = c3 - c2; estimate = Mempool.batchCost(items).0 };
  };

  // The memory it has grown to, and all it has allocated, in MB.
  public query func memory() : async (Nat, Nat) = async (Prim.rts_memory_size() / 1_000_000, Prim.rts_total_allocation() / 1_000_000);

  public query func tests() : async [Text] {
    ["bumpLast", "bumpMiddle", "losers", "joins", "size", "batchJoins", "batchSizes", "between", "family", "familyInBatch", "rebuilt", "wide", "blocks", "blockTakesLoser", "undoStops", "capLowered", "capAny"].concat(["pairIn", "pairApart", "pairFee", "pairChildLeaves", "pairSignatures", "pairRefused", "pairCounts", "pairCallback", "pairEvictsNothing", "pairOneGroup", "pairKeepsLost", "pairCap", "pairStops", "pairDust", "pairBlocks", "addresses"]);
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
      case "capLowered" await* capLowered();
      case "capAny" await* capAny();
      case "pairIn" await* pairIn();
      case "pairApart" await* pairApart();
      case "pairFee" await* pairFee();
      case "pairChildLeaves" await* pairChildLeaves();
      case "pairSignatures" await* pairSignatures();
      case "pairRefused" await* pairRefused();
      case "pairCounts" await* pairCounts();
      case "pairCallback" await* pairCallback();
      case "pairEvictsNothing" await* pairEvictsNothing();
      case "pairOneGroup" await* pairOneGroup();
      case "pairKeepsLost" await* pairKeepsLost();
      case "pairCap" await* pairCap();
      case "pairStops" await* pairStops();
      case "pairDust" await* pairDust();
      case "pairBlocks" await* pairBlocks();
      case "addresses" await* addresses();
      case _ Runtime.trap("no such test: " # name);
    };
  };
};
