// Test support for the UTXO set: a deterministic generator, a pool of
// output scripts of every class, and the reference model the set is
// checked against: a plain map of outpoint -> (amount, script).

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Order "mo:core/Order";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Header "mo:bitcoin-primitives/Header";
import Script "mo:bitcoin-primitives/Script";

import UtxoSet "../../src/block_explorer/UtxoSet";

module {

  // A 64-bit LCG (Knuth's MMIX constants), high bits out.
  public class Rng(seed : Nat64) {
    var s : Nat64 = seed;
    public func next() : Nat {
      s := s *% 6364136223846793005 +% 1442695040888963407;
      (s >> 33).toNat();
    };
    // Uniform in [0, n).
    public func below(n : Nat) : Nat = if (n == 0) 0 else next() % n;
    public func chance(percent : Nat) : Bool = below(100) < percent;
  };

  // `n` bytes from `seed`.
  public func bytes(n : Nat, seed : Nat) : Blob = Array.tabulate<Nat8>(n, func(i) = ((seed * 131 + i * 17 + seed / 7 + 3) % 256).toNat8()).toBlob();

  public func cat(parts : [Blob]) : Blob {
    let out = List.empty<Nat8>();
    for (p in parts.values()) for (b in p.values()) out.add(b);
    out.toArray().toBlob();
  };

  // A bare multisig of `n` keys of `keyLen` bytes (33 or 65), m = 1.
  public func multisig(n : Nat, keyLen : Nat, seed : Nat) : Blob {
    let parts = List.empty<Blob>();
    parts.add(("\51" : Blob));
    var i = 0;
    while (i < n) {
      parts.add(Blob.fromArray([keyLen.toNat8()]));
      let prefix : Nat8 = if (keyLen == 33) 0x02 else 0x04;
      parts.add(cat([Blob.fromArray([prefix]), bytes(keyLen - 1 : Nat, seed + i)]));
      i += 1;
    };
    parts.add(Blob.fromArray([(0x50 + n).toNat8(), 0xae]));
    cat(parts.toArray());
  };

  // Output scripts of every class: the templates, short scripts without
  // one, long scripts (multisig, uncompressed P2PK, a 33-byte push that
  // isn't a compressed key, 10,000 bytes), and unspendable ones.
  // `perKind` of each varying kind.
  public func scriptPool(perKind : Nat) : [Blob] {
    let out = List.empty<Blob>();
    var i = 0;
    while (i < perKind) {
      let s = 1000 + i * 10;
      out.add(Script.p2pkh(bytes(20, s)));
      out.add(Script.p2sh(bytes(20, s + 1)));
      out.add(Script.witness(0, bytes(20, s + 2)));
      out.add(Script.witness(0, bytes(32, s + 3)));
      out.add(Script.witness(1, bytes(32, s + 4)));
      out.add(Script.p2pk(cat(["\02", bytes(32, s + 5)])));
      out.add(Script.p2pk(cat(["\03", bytes(32, s + 6)])));
      out.add(multisig(1 + i % 3, 33, s + 7));
      i += 1;
    };
    // Short scripts without a template, 0 to 32 bytes.
    out.add(("" : Blob));
    out.add(("\51" : Blob));
    out.add(("\73\63\72\69\70\74" : Blob));
    out.add(cat(["\5c\14", bytes(20, 7)])); // OP_12 <20>
    out.add(cat(["\5c\1e", bytes(30, 8)])); // 32 bytes
    out.add(cat(["\76\a9\14", bytes(20, 9), "\88"])); // a P2PKH lookalike, 24 bytes
    // Long scripts.
    out.add(Script.p2pk(cat(["\04", bytes(64, 10)]))); // uncompressed P2PK, 67 bytes
    out.add(cat(["\21\04", bytes(32, 11), "\ac"])); // 33-byte push, not 02/03: long
    out.add(multisig(3, 65, 12)); // 201 bytes
    out.add(cat(["\5c\21", bytes(33, 13)])); // 35 bytes
    out.add(bytes(10_000, 14)); // the longest stored script (first byte 0x?? not 6a)
    out.add(bytes(5_000, 15));
    // Unspendable.
    out.add(cat(["\6a\04", bytes(4, 16)]));
    out.add(("\6a" : Blob));
    out.add(bytes(10_001, 17));
    out.toArray();
  };

  public type Outpoint = (Nat, Nat);

  public func compareOutpoint(a : Outpoint, b : Outpoint) : Order.Order {
    switch (Nat.compare(a.0, b.0)) {
      case (#equal) Nat.compare(a.1, b.1);
      case o o;
    };
  };

  // The reference model.
  public class Model() {
    public let coins = Map.empty<Outpoint, UtxoSet.Coin>();

    public func add(f : Nat, vout : Nat, amount : Nat, script : Blob) {
      if (Script.isUnspendable(script)) return;
      coins.add(compareOutpoint, (f, vout), { amount; script });
    };

    public func spend(f : Nat, vout : Nat) : ?UtxoSet.Coin = coins.take(compareOutpoint, (f, vout));

    public func get(f : Nat, vout : Nat) : ?UtxoSet.Coin = coins.get(compareOutpoint, (f, vout));

    public func size() : Nat = coins.size();

    // A random present outpoint.
    public func pick(rng : Rng) : ?Outpoint {
      let n = coins.size();
      if (n == 0) return null;
      var k = rng.below(n);
      for ((o, _) in coins.entries()) {
        if (k == 0) return ?o;
        k -= 1;
      };
      null;
    };

    // The outpoints and the sum paid to `script`, in (F, vout) order.
    public func of(script : Blob) : ([Outpoint], Nat) {
      let out = List.empty<Outpoint>();
      var sum = 0;
      for ((o, c) in coins.entries()) if (c.script == script) { out.add(o); sum += c.amount };
      (out.toArray(), sum);
    };
  };

  func hex(b : Blob) : Text = Header.bytesToHex(b);

  func show(e : UtxoSet.DumpEntry) : Text = e.f.toText() # ":" # e.vout.toText() # " " # e.amount.toText() # " " # (if (e.script.size() > 40) hex(Blob.fromArray(Array.tabulate<Nat8>(40, func(i) = e.script[i]))) # "…" else hex(e.script));

  // The set's full dump against the model's: by outpoint, amount and
  // script. The first difference, or null.
  public func diff(set : UtxoSet.State, model : Model) : ?Text {
    let got = Map.empty<Outpoint, UtxoSet.Coin>();
    for (e in set.entries()) {
      if (got.containsKey(compareOutpoint, (e.f, e.vout))) return ?("listed twice: " # show(e));
      got.add(compareOutpoint, (e.f, e.vout), { amount = e.amount; script = e.script });
    };
    for ((o, c) in model.coins.entries()) {
      switch (got.get(compareOutpoint, o)) {
        case null return ?("missing: " # show({ f = o.0; vout = o.1; amount = c.amount; script = c.script }));
        case (?g) if (g.amount != c.amount or g.script != c.script) return ?("differs: " # show({ f = o.0; vout = o.1; amount = g.amount; script = g.script }) # ", expected " # show({ f = o.0; vout = o.1; amount = c.amount; script = c.script }));
      };
    };
    if (got.size() != model.size()) return ?("the set holds " # got.size().toText() # ", the model " # model.size().toText());
    null;
  };

  // The set as a full dump (spec "Undo log", Exactness): every address
  // record of both maps in key order, with its type, script, probed flag,
  // balance and count, and its UTXOs oldest first with their amounts; then
  // the maps' sizes. Links are resolved to outpoints and long scripts to
  // their bytes, so sets that differ only in leaf indexes or the
  // allocator's layout dump alike, and every list's order counts.
  public func fullDump(set : UtxoSet.State) : [Text] {
    let out = List.empty<Text>();
    for (r in set.records()) {
      let utxos = List.empty<Text>();
      for ((f, v) in set.outpointsOf(r).values()) {
        let amount = switch (set.get(f, v)) { case (?c) c.amount.toText(); case null "missing" };
        utxos.add(f.toText() # ":" # v.toText() # "=" # amount);
      };
      out.add(
        hex(r.key) # (if (r.other) " other" else "") # " type " # r.typ.toText() # (if (r.probed) " probed" else "") # " script " # hex(set.scriptOf(r)) # " balance " # r.balance.toText() # " count " # r.count.toText() # " [" # Text.join(utxos.values(), ", ") # "]"
      );
    };
    let st = set.stats();
    out.add("utxos " # st.utxos.toText() # ", high " # st.high.toText() # ", large " # st.large.toText() # ", addr20 " # st.addresses20.toText() # ", other " # st.addressesOther.toText());
    out.toArray();
  };

  // Two full dumps are equal; else the first line that differs.
  public func expectSameDump(got : [Text], want : [Text]) {
    var i = 0;
    while (i < got.size() and i < want.size()) {
      if (got[i] != want[i]) Runtime.trap("dumps differ at line " # i.toText() # ": " # got[i] # ", expected " # want[i]);
      i += 1;
    };
    if (got.size() != want.size()) Runtime.trap("dumps of " # got.size().toText() # " and " # want.size().toText() # " lines");
  };

  public func expectNone(what : ?Text) = switch what {
    case null {};
    case (?t) Runtime.trap(t);
  };

  public func expectClean(errs : [Text]) {
    if (errs.size() > 0) Runtime.trap("invariants: " # Text.join(errs.values(), "; "));
  };
};
