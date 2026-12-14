// Gate A: UtxoPages against a reference map, with random operations on a
// table of few buckets, so that pages overflow and compact: creations of
// up to 130 outputs (3 groups), spends, restores, deletions of groups,
// all script types (long ones to the arena), amounts from 0 to 21M BTC.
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

  // `ops` random operations on a table of `buckets` buckets; the table's
  // counters at the end.
  public func run(seed : Nat64, ops : Nat, buckets : Nat) : async Text {
    var x = seed | 1;
    func rnd() : Nat64 {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      x;
    };
    func below(n : Nat) : Nat = Prim.nat64ToNat(rnd() % Prim.natToNat64(n));
    func bytes(n : Nat) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func _ = Prim.natToNat8(below(256))));
    func cat(parts : [Blob]) : Blob {
      let l = List.empty<Nat8>();
      for (p in parts.values()) for (b in p.values()) l.add(b);
      Blob.fromArray(l.toArray());
    };
    func script() : Blob = switch (below(10)) {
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
    func amount() : Nat64 = switch (below(4)) {
      case 0 0;
      case 1 Prim.natToNat64(below(10)) * 100_000_000;
      case 2 2_100_000_000_000_000;
      case _ rnd() % 2_100_000_000_000_000;
    };

    let salt = bytes(16);
    let t = UtxoPages.new(salt, buckets, Prof.off());
    let ref = Map.empty<Blob, Coin>();
    let live = List.empty<(Blob, Nat32)>();
    let txs = List.empty<(Blob, Nat)>(); // created: txid, outputs
    var checks = 0;

    func pick() : ?(Blob, Nat32) {
      if (live.size() == 0) return null;
      let i = below(live.size());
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

    var op = 0;
    while (op < ops) {
      op += 1;
      let r = below(100);
      if (r < 45 or live.size() == 0) {
        // A transaction: its outputs by chunk.
        let txid = bytes(32);
        let n = if (below(20) == 0) 65 + below(66) else 1 + below(4);
        let height = below(1_000_000);
        let coinbase = below(30) == 0;
        var chunk = 0;
        while (chunk * 64 < n) {
          let outs = List.empty<UtxoPages.Out>();
          var v = chunk * 64;
          while (v < n and v < (chunk + 1) * 64) {
            let c = { value = amount(); script = script(); height; coinbase };
            outs.add((Prim.natToNat8(v % 64), c.value, c.script));
            ref.add(Blob.compare, keyOf(txid, Prim.natToNat32(v)), c);
            live.add((txid, Prim.natToNat32(v)));
            v += 1;
          };
          UtxoPages.create(t, txid, Prim.natToNat32(chunk), height, coinbase, outs.toArray());
          chunk += 1;
        };
        txs.add((txid, n));
      } else if (r < 80) {
        // A spend.
        let ?(txid, vout) = pick() else Runtime.unreachable();
        let want = ref.get(Blob.compare, keyOf(txid, vout));
        let got = UtxoPages.spend(t, txid, vout);
        if (not same(got, want)) Runtime.trap("spend differs at op " # op.toText());
        ref.remove(Blob.compare, keyOf(txid, vout));
        if (UtxoPages.spend(t, txid, vout) != null) Runtime.trap("spent twice at op " # op.toText());
      } else if (r < 90) {
        // A spend, then its restore.
        let ?(txid, vout) = pick() else Runtime.unreachable();
        let ?c = UtxoPages.spend(t, txid, vout) else Runtime.trap("no coin to spend at op " # op.toText());
        UtxoPages.restore(t, txid, vout, c);
        live.add((txid, vout));
        check(txid, vout);
      } else if (r < 93 and txs.size() > 0) {
        // A transaction's groups deleted (a block's creations undone).
        let i = below(txs.size());
        let (txid, n) = txs.at(i);
        txs.put(i, txs.at(txs.size() - 1 : Nat));
        ignore txs.removeLast();
        var chunk = 0;
        while (chunk * 64 < n) { UtxoPages.removeGroup(t, txid, Prim.natToNat32(chunk)); chunk += 1 };
        var v = 0;
        while (v < n) {
          ref.remove(Blob.compare, keyOf(txid, Prim.natToNat32(v)));
          check(txid, Prim.natToNat32(v));
          v += 1;
        };
        live.retain(func(k : (Blob, Nat32)) : Bool = k.0 != txid);
      } else {
        // Lookups: a live one and a missing one.
        let i = below(live.size());
        let (txid, vout) = live.at(i);
        check(txid, vout);
        check(bytes(32), Prim.natToNat32(below(3)));
        check(txid, vout + 200);
      };
    };
    for ((txid, vout) in live.values()) check(txid, vout);
    if (t.outputs != ref.size()) Runtime.trap("outputs " # t.outputs.toText() # " != " # ref.size().toText());
    "ok: " # ops.toText() # " ops, " # checks.toText() # " checks, outputs " # t.outputs.toText() # ", groups " # t.groups.toText() # ", pages " # Prim.nat64ToNat(t.pages).toText() # ", overflow " # t.overflowPages.toText() # ", compactions " # t.compactions.toText() # ", collisions " # t.collisions.toText() # ", arena " # Prim.nat64ToNat(t.arenaEnd).toText();
  };

  public func ignoreNat(n : Nat) : async Nat = async Nat.min(n, n);
  public func ignoreNat32(n : Nat32) : async Nat32 = async Nat32.min(n, n);
};
