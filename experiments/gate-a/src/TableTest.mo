// Gate A: UtxoPages against a reference map, with random operations on a
// table of few buckets, so that pages overflow and compact: creations of
// up to 130 outputs (3 groups), spends, restores, deletions of groups,
// blocks undone whole (their spends restored in reverse, their creations
// deleted), groups kept apart (as on a fingerprint collision), all script
// types (long ones to the arena), amounts from 0 to 21M BTC. `scenarios`
// runs the cases of full groups one by one. Both audit the pages
// (UtxoPages.audit) as they go.
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

import Prof "Prof";
import UtxoPages "UtxoPages";

persistent actor {
  type Coin = UtxoPages.Coin;

  func keyOf(txid : Blob, vout : Nat32) : Blob {
    let v = Prim.nat32ToNat(vout);
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(36, func i = if (i < 32) txid[i] else Prim.natToNat8((v / (256 ** (i - 32 : Nat))) % 256)));
  };

  func same(a : ?Coin, b : ?Coin) : Bool = switch (a, b) {
    case (null, null) true;
    case (?x, ?y) x.value == y.value and x.script == y.script and x.height == y.height and x.coinbase == y.coinbase;
    case _ false;
  };

  // Random numbers, bytes, scripts and amounts from a seed.
  class Gen(seed : Nat64) {
    var x = (seed << 1) | 1;
    public func rnd() : Nat64 {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      x;
    };
    public func below(n : Nat) : Nat = Prim.nat64ToNat(rnd() % Prim.natToNat64(n));
    public func bytes(n : Nat) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func _ = Prim.natToNat8(below(256))));
    public func cat(parts : [Blob]) : Blob {
      let l = List.empty<Nat8>();
      for (p in parts.values()) for (b in p.values()) l.add(b);
      Blob.fromArray(l.toArray());
    };
    public func script() : Blob = switch (below(10)) {
      case 0 cat(["\76\a9\14", bytes(20), "\88\ac"]);
      case 1 cat(["\a9\14", bytes(20), "\87"]);
      case 2 cat(["\00\14", bytes(20)]);
      case 3 cat(["\00\20", bytes(32)]);
      case 4 cat(["\51\20", bytes(32)]);
      case 5 cat(["\21\02", bytes(32), "\ac"]);
      case 6 bytes(below(129));
      case 7 bytes(129 + below(400));
      case 8 cat(["\00\14", bytes(19)]); // not quite P2WPKH
      case _ cat(["\51\20", bytes(32)]);
    };
    // The scripts of full groups: P2TR, 128 bytes (the longest inline),
    // 1-of-3 bare multisig with uncompressed keys (201 bytes, the arena),
    // empty, P2PKH, compressed P2PK, and any of the above.
    public func fullScript(k : Nat) : Blob = switch (k % 7) {
      case 0 cat(["\51\20", bytes(32)]);
      case 1 bytes(128);
      case 2 cat(["\51\41\04", bytes(64), "\41\04", bytes(64), "\41\04", bytes(64), "\53\ae"]);
      case 3 "";
      case 4 cat(["\76\a9\14", bytes(20), "\88\ac"]);
      case 5 cat(["\21\03", bytes(32), "\ac"]);
      case _ script();
    };
    public func amount() : Nat64 = switch (below(4)) {
      case 0 0;
      case 1 Prim.natToNat64(below(10)) * 100_000_000;
      case 2 2_100_000_000_000_000;
      case _ rnd() % 2_100_000_000_000_000;
    };
  };

  func audit(t : UtxoPages.Table, at : Text) {
    switch (UtxoPages.audit(t)) {
      case (?fault) Runtime.trap("audit " # at # ": " # fault);
      case null {};
    };
  };

  func counters(t : UtxoPages.Table) : Text = "outputs " # t.outputs.toText() # ", groups " # t.groups.toText() # ", pages " # Prim.nat64ToNat(t.pages).toText() # ", overflow " # t.overflowPages.toText() # ", compactions " # t.compactions.toText() # ", collisions " # t.collisions.toText() # ", arena " # Prim.nat64ToNat(t.arenaEnd).toText();

  type Step = {
    #spend : (Blob, Nat32, Coin);
    #create : (Blob, Nat);
  };

  // `ops` random operations on a table of `buckets` buckets; the table's
  // counters at the end.
  public func run(seed : Nat64, ops : Nat, buckets : Nat) : async Text {
    let r = Gen(seed);
    let salt = r.bytes(16);
    let t = UtxoPages.new(salt, buckets, Prof.off());
    let ref = Map.empty<Blob, Coin>();
    let live = List.empty<(Blob, Nat32)>();
    let txs = List.empty<(Blob, Nat, Nat)>(); // created: txid, outputs, height
    // The block under way and the blocks before it, the latest last.
    var block = List.empty<Step>();
    let blocks = List.empty<List.List<Step>>();
    var checks = 0;
    var undone = 0;

    func pick() : ?(Blob, Nat32) {
      if (live.size() == 0) return null;
      let i = r.below(live.size());
      let k = live.at(i);
      live.put(i, live.at(live.size() - 1 : Nat));
      ignore live.removeLast();
      ?k;
    };

    func check(txid : Blob, vout : Nat32) {
      checks += 1;
      let want = ref.get(Blob.compare, keyOf(txid, vout));
      if (not same(UtxoPages.get(t, txid, vout), want)) Runtime.trap("get differs after " # checks.toText() # " checks");
    };

    // hasTx: the height while an output of `txid`'s first 64 is unspent.
    func checkTx(txid : Blob, n : Nat, height : Nat) {
      var any = false;
      var v = 0;
      while (v < n and v < 64) {
        if (ref.get(Blob.compare, keyOf(txid, Prim.natToNat32(v))) != null) any := true;
        v += 1;
      };
      let want = if any ?height else null;
      if (UtxoPages.hasTx(t, txid) != want) Runtime.trap("hasTx differs after " # checks.toText() # " checks");
    };

    func deleteTx(txid : Blob, n : Nat) {
      var chunk = 0;
      while (chunk * 64 < n) { UtxoPages.removeGroup(t, txid, Prim.natToNat32(chunk)); chunk += 1 };
      var v = 0;
      while (v < n) {
        ref.remove(Blob.compare, keyOf(txid, Prim.natToNat32(v)));
        check(txid, Prim.natToNat32(v));
        v += 1;
      };
      live.retain(func(k : (Blob, Nat32)) : Bool = k.0 != txid);
      txs.retain(func(k : (Blob, Nat, Nat)) : Bool = k.0 != txid);
    };

    var op = 0;
    while (op < ops) {
      op += 1;
      let x = r.below(100);
      if (x < 40 or live.size() == 0) {
        // A transaction: its outputs by chunk, a chunk kept apart now
        // and then.
        let txid = r.bytes(32);
        let n = if (r.below(20) == 0) 65 + r.below(66) else 1 + r.below(4);
        let height = r.below(1_000_000);
        let coinbase = r.below(30) == 0;
        var chunk = 0;
        while (chunk * 64 < n) {
          let outs = List.empty<UtxoPages.Out>();
          var v = chunk * 64;
          while (v < n and v < (chunk + 1) * 64) {
            let c = { value = r.amount(); script = r.script(); height; coinbase };
            outs.add((Prim.natToNat8(v % 64), c.value, c.script));
            ref.add(Blob.compare, keyOf(txid, Prim.natToNat32(v)), c);
            live.add((txid, Prim.natToNat32(v)));
            v += 1;
          };
          if (r.below(25) == 0) UtxoPages.createApart(t, txid, Prim.natToNat32(chunk), height, coinbase, outs.toArray()) else UtxoPages.create(t, txid, Prim.natToNat32(chunk), height, coinbase, outs.toArray());
          chunk += 1;
        };
        txs.add((txid, n, height));
        block.add(#create(txid, n));
      } else if (x < 75) {
        // A spend, in the block.
        let ?(txid, vout) = pick() else Runtime.unreachable();
        let want = ref.get(Blob.compare, keyOf(txid, vout));
        let got = UtxoPages.spend(t, txid, vout);
        if (not same(got, want)) Runtime.trap("spend differs at op " # op.toText());
        let ?c = got else Runtime.unreachable();
        ref.remove(Blob.compare, keyOf(txid, vout));
        if (UtxoPages.spend(t, txid, vout) != null) Runtime.trap("spent twice at op " # op.toText());
        block.add(#spend(txid, vout, c));
      } else if (x < 82) {
        // A spend, then its restore.
        let ?(txid, vout) = pick() else Runtime.unreachable();
        let ?c = UtxoPages.spend(t, txid, vout) else Runtime.trap("no coin to spend at op " # op.toText());
        UtxoPages.restore(t, txid, vout, c);
        live.add((txid, vout));
        check(txid, vout);
      } else if (x < 87) {
        // The block ends; the last 8 can be undone.
        blocks.add(block);
        if (blocks.size() > 8) {
          // The oldest stays.
          let keep = List.empty<List.List<Step>>();
          var i = 1;
          while (i < blocks.size()) { keep.add(blocks.at(i)); i += 1 };
          blocks.clear();
          for (b in keep.values()) blocks.add(b);
        };
        block := List.empty<Step>();
      } else if (x < 90) {
        // The latest block undone, its steps in reverse.
        let steps = block;
        block := switch (blocks.removeLast()) { case (?b) b; case null List.empty<Step>() };
        var i = steps.size();
        while (i > 0) {
          i -= 1;
          switch (steps.at(i)) {
            case (#spend(txid, vout, c)) {
              UtxoPages.restore(t, txid, vout, c);
              ref.add(Blob.compare, keyOf(txid, vout), c);
              live.add((txid, vout));
              check(txid, vout);
            };
            case (#create(txid, n)) deleteTx(txid, n);
          };
        };
        undone += 1;
      } else if (x < 92 and txs.size() > 0) {
        // A transaction's groups deleted, outside any undo.
        let (txid, n, _) = txs.at(r.below(txs.size()));
        deleteTx(txid, n);
      } else {
        // Lookups: a live one and a missing one; a transaction.
        let i = r.below(live.size());
        let (txid, vout) = live.at(i);
        check(txid, vout);
        check(r.bytes(32), Prim.natToNat32(r.below(3)));
        check(txid, vout + 200);
        if (txs.size() > 0) {
          let (tx, n, height) = txs.at(r.below(txs.size()));
          checkTx(tx, n, height);
        };
      };
      if (op % 2500 == 0) audit(t, "at op " # op.toText());
      // A message ends: the collector frees the garbage so far.
      if (op % 500 == 0) ignore await ignoreNat(op);
    };
    for ((txid, vout) in live.values()) check(txid, vout);
    for ((txid, n, height) in txs.values()) checkTx(txid, n, height);
    audit(t, "at the end");
    if (t.outputs != ref.size()) Runtime.trap("outputs " # t.outputs.toText() # " != " # ref.size().toText());
    "ok: " # ops.toText() # " ops, " # checks.toText() # " checks, " # undone.toText() # " blocks undone, " # counters(t);
  };

  // The cases of full groups: groups of 64 outputs of mixed scripts spent
  // whole and restored (in a page, and kept apart); restores after a
  // compaction took their records; the page's newest group spent whole
  // (removed at once); a dropped group's transaction created again and an
  // output put back at another height; an `add` over a spent record; one
  // output spent and added again, and spent and restored, hundreds of
  // times in one group.
  public func scenarios(seed : Nat64) : async Text {
    let r = Gen(seed);
    let t = UtxoPages.new(r.bytes(16), 1, Prof.off());
    let ref = Map.empty<Blob, Coin>();
    var checks = 0;

    func check(txid : Blob, vout : Nat32, what : Text) {
      checks += 1;
      if (not same(UtxoPages.get(t, txid, vout), ref.get(Blob.compare, keyOf(txid, vout)))) Runtime.trap(what # ": get differs at output " # vout.toText());
    };

    // A transaction of `n` outputs of the full groups' scripts, its first
    // group kept apart if `apart`.
    func tx(n : Nat, apart : Bool) : (Blob, [Coin]) {
      let txid = r.bytes(32);
      let height = r.below(1_000_000);
      let coinbase = r.below(10) == 0;
      let coins = Prim.Array_tabulate<Coin>(n, func k = { value = r.amount(); script = r.fullScript(k + Prim.nat64ToNat(r.rnd() % 7)); height; coinbase });
      var chunk = 0;
      while (chunk * 64 < n) {
        let outs = List.empty<UtxoPages.Out>();
        var v = chunk * 64;
        while (v < n and v < (chunk + 1) * 64) {
          outs.add((Prim.natToNat8(v % 64), coins[v].value, coins[v].script));
          ref.add(Blob.compare, keyOf(txid, Prim.natToNat32(v)), coins[v]);
          v += 1;
        };
        if (apart and chunk == 0) UtxoPages.createApart(t, txid, 0, height, coinbase, outs.toArray()) else UtxoPages.create(t, txid, Prim.natToNat32(chunk), height, coinbase, outs.toArray());
        chunk += 1;
      };
      (txid, coins);
    };

    // A random order of 0 ..< n.
    func shuffled(n : Nat) : [var Nat] {
      let a = Prim.Array_tabulate<Nat>(n, func i = i);
      let m = Prim.Array_init<Nat>(n, 0);
      var i = 0;
      while (i < n) { m[i] := a[i]; i += 1 };
      i := n;
      while (i > 1) {
        let j = r.below(i);
        i -= 1;
        let s = m[i];
        m[i] := m[j];
        m[j] := s;
      };
      m;
    };

    // Outputs `order` of `txid` spent, each checked; the coins taken.
    func spendAll(txid : Blob, order : [var Nat], what : Text) : [Coin] {
      Prim.Array_tabulate<Coin>(order.size(), func k {
        let v = Prim.natToNat32(order[k]);
        let want = ref.get(Blob.compare, keyOf(txid, v));
        let got = UtxoPages.spend(t, txid, v);
        if (not same(got, want)) Runtime.trap(what # ": spend differs at output " # v.toText());
        ref.remove(Blob.compare, keyOf(txid, v));
        if (UtxoPages.spend(t, txid, v) != null) Runtime.trap(what # ": output " # v.toText() # " spent twice");
        check(txid, v, what);
        let ?c = got else Runtime.unreachable();
        c;
      });
    };

    // The spends undone, the last first.
    func restoreAll(txid : Blob, order : [var Nat], coins : [Coin], what : Text) {
      var k = order.size();
      while (k > 0) {
        k -= 1;
        let v = Prim.natToNat32(order[k]);
        UtxoPages.restore(t, txid, v, coins[k]);
        ref.add(Blob.compare, keyOf(txid, v), coins[k]);
        check(txid, v, what);
      };
    };

    func hasTx(txid : Blob, want : ?Nat, what : Text) {
      if (UtxoPages.hasTx(t, txid) != want) Runtime.trap(what # ": hasTx differs");
    };

    // Groups made until the table has compacted once more.
    func compaction() {
      let goal = t.compactions + 1;
      var made = 0;
      while (t.compactions < goal) {
        ignore tx(1 + r.below(64), false);
        made += 1;
        if (made > 300) {
          var d = "";
          var q : Nat64 = 0;
          while (q < t.pages) {
            let (n, dropped, start, dead) = UtxoPages.pageHeader(t, q);
            d #= " [" # n.toText() # " " # dropped.toText() # " " # start.toText() # " " # dead.toText() # "]";
            q += 1;
          };
          Runtime.trap("no compaction after 300 groups; pages (groups dropped start dead):" # d);
        };
      };
    };

    // Background: groups in the page and its overflow pages.
    var i = 0;
    while (i < 60) { ignore tx(1 + r.below(64), false); i += 1 };
    audit(t, "after the background");
    // Between the cases, a message ends: the collector frees the garbage.
    ignore await ignoreNat(0);

    // 1. Full groups of mixed scripts spent whole in a random order, then
    // restored, the last spend first: in the page, and kept apart.
    for (apart in [false, true].values()) {
      let what = if apart "full group kept apart" else "full group";
      var g = 0;
      while (g < 6) {
        let (txid, coins) = tx(64, apart);
        let order = shuffled(64);
        let taken = spendAll(txid, order, what);
        hasTx(txid, null, what);
        audit(t, what # " spent");
        restoreAll(txid, order, taken, what);
        hasTx(txid, ?coins[0].height, what);
        audit(t, what # " restored");
        // And spent whole again, for good.
        ignore spendAll(txid, shuffled(64), what);
        hasTx(txid, null, what);
        g += 1;
      };
      ignore await ignoreNat(1);
    };

    // 2. Restores after a compaction took the spent records: groups spent
    // in part and whole, the pages compacted, the spends undone.
    var round = 0;
    while (round < 4) {
      let what = "undo after a compaction";
      let spent = List.empty<(Blob, [var Nat], [Coin])>();
      var g = 0;
      while (g < 8) {
        let (txid, _) = tx(64, false);
        let order = shuffled(64);
        // Half of them in part, half whole.
        let n = if (g % 2 == 0) 1 + r.below(63) else 64;
        let part = Prim.Array_init<Nat>(n, 0);
        var k = 0;
        while (k < n) { part[k] := order[k]; k += 1 };
        spent.add((txid, part, spendAll(txid, part, what)));
        g += 1;
      };
      // A compaction as the creations make them, then every page's.
      compaction();
      audit(t, what # ", compacted");
      UtxoPages.compactAll(t);
      audit(t, what # ", all compacted");
      var s = spent.size();
      while (s > 0) {
        s -= 1;
        let (txid, part, coins) = spent.at(s);
        restoreAll(txid, part, coins, what);
      };
      audit(t, what # ", restored");
      round += 1;
      ignore await ignoreNat(2);
    };

    // 3. The page's newest group spent whole: removed at once (no entry
    // left), its bytes free; its restores make it anew.
    round := 0;
    while (round < 6) {
      let what = "newest group";
      let (txid, coins) = tx(64, false);
      let order = shuffled(64);
      let taken = spendAll(txid, order, what);
      hasTx(txid, null, what);
      if (UtxoPages.groupLength(t, txid, 0) != null) Runtime.trap(what # ": left as a dropped group");
      audit(t, what # " spent");
      restoreAll(txid, order, taken, what);
      hasTx(txid, ?coins[0].height, what);
      audit(t, what # " restored");
      round += 1;
    };

    // 4. A dropped group's transaction created again, and an output put
    // back at another height: each takes the dropped group's place, in two
    // rounds each. Each round makes its dropped group: a group and one
    // behind it, the first spent whole, again until the second landed in
    // its page (it keeps the first from being the newest, so the first
    // stays, dropped).
    round := 0;
    while (round < 4) {
      let what = "dropped group replaced";
      var txid : Blob = "";
      var coins : [Coin] = [];
      var tries = 0;
      label setup loop {
        if (tries == 20) Runtime.trap(what # ": no dropped group in 20 tries");
        tries += 1;
        let (x, cs) = tx(1 + r.below(64), false);
        ignore tx(1 + r.below(64), false);
        ignore spendAll(x, shuffled(cs.size()), what);
        hasTx(x, null, what);
        audit(t, what # ", spent");
        if (UtxoPages.groupLength(t, x, 0) != null) {
          txid := x;
          coins := cs;
          break setup;
        };
      };
      if (round % 2 == 0) {
        let n = 1 + r.below(64);
        let height = r.below(1_000_000);
        let outs = Prim.Array_tabulate<UtxoPages.Out>(n, func v {
          let c = { value = r.amount(); script = r.fullScript(v); height; coinbase = false };
          ref.add(Blob.compare, keyOf(txid, Prim.natToNat32(v)), c);
          (Prim.natToNat8(v), c.value, c.script);
        });
        let before = t.collisions;
        UtxoPages.create(t, txid, 0, height, false, outs);
        if (t.collisions != before) Runtime.trap(what # ": kept apart");
        var v = 0;
        while (v < 64) { check(txid, Prim.natToNat32(v), what); v += 1 };
        hasTx(txid, ?height, what);
      } else {
        let c = { value = r.amount(); script = r.fullScript(r.below(7)); height = coins[0].height + 1; coinbase = false };
        let before = t.collisions;
        UtxoPages.restore(t, txid, 5, c);
        if (t.collisions != before) Runtime.trap(what # ": kept apart");
        ref.add(Blob.compare, keyOf(txid, 5), c);
        check(txid, 5, what);
        hasTx(txid, ?c.height, what);
      };
      audit(t, what);
      round += 1;
    };

    // 5. An `add` of an output whose record is marked spent: the coin
    // added, the record left behind; its next spend and undo find the coin.
    round := 0;
    while (round < 4) {
      let what = "add over a spent record";
      let (txid, coins) = tx(64, false);
      ignore tx(1, false);
      let v : Nat32 = Prim.natToNat32(r.below(64));
      ignore spendAll(txid, [var Prim.nat32ToNat(v)], what);
      let c = { value = r.amount(); script = r.fullScript(r.below(7)); height = coins[0].height; coinbase = coins[0].coinbase };
      UtxoPages.add(t, txid, v, c);
      ref.add(Blob.compare, keyOf(txid, v), c);
      check(txid, v, what);
      audit(t, what # ", added");
      let taken = spendAll(txid, [var Prim.nat32ToNat(v)], what);
      if (not same(?taken[0], ?c)) Runtime.trap(what # ": spent the old coin");
      UtxoPages.restore(t, txid, v, c);
      ref.add(Blob.compare, keyOf(txid, v), c);
      check(txid, v, what);
      audit(t, what # ", restored");
      round += 1;
    };
    ignore await ignoreNat(5);

    // 6. One output of a two-output group spent and added again 300 times,
    // then spent and restored 300 times (every third time after a
    // compaction took its record): the group's length stays what it was,
    // as the same coin goes back each time.
    do {
      let (txid, _) = tx(2, false);
      ignore tx(1, false);
      let len0 = UtxoPages.groupLength(t, txid, 0);
      var k = 0;
      while (k < 600) {
        let what = if (k < 300) "spent and added again" else "spent and restored";
        let taken = spendAll(txid, [var 0], what);
        if (k < 300) UtxoPages.add(t, txid, 0, taken[0]) else {
          if (k % 3 == 0) UtxoPages.compactAll(t);
          UtxoPages.restore(t, txid, 0, taken[0]);
        };
        ref.add(Blob.compare, keyOf(txid, 0), taken[0]);
        check(txid, 0, what);
        check(txid, 1, what);
        let len = UtxoPages.groupLength(t, txid, 0);
        if (len != len0) Runtime.trap(what # ": the group's length " # debug_show len # ", not " # debug_show len0 # ", after " # (k + 1).toText() # " cycles");
        if (k % 100 == 99) audit(t, what # ", " # (k + 1).toText() # " cycles");
        k += 1;
      };
    };

    for ((key, _) in ref.entries()) {
      let txid = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(32, func i = key[i]));
      let v = Prim.natToNat32(Prim.nat8ToNat(key[32]) + 256 * Prim.nat8ToNat(key[33]));
      check(txid, v, "at the end");
    };
    audit(t, "at the end");
    if (t.outputs != ref.size()) Runtime.trap("outputs " # t.outputs.toText() # " != " # ref.size().toText());
    "ok: " # checks.toText() # " checks, " # counters(t);
  };

  public func ignoreNat(n : Nat) : async Nat = async Nat.min(n, n);
  public func ignoreNat32(n : Nat32) : async Nat32 = async Nat32.min(n, n);
};
