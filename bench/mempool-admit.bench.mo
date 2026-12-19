// A large legacy transaction pushed alone, with the signature checks off
// and on (main.mo's `set_signature_checks`): its scripts take more than
// Mempool.ADMIT_LIMIT before admission, so admission must count only its
// own instructions (Mempool.admitStop, main.mo's checkAndAdmit's stop).
// Each cell is an update message of its own, with the IC's instruction
// counter, as the canister's messages are:
//   - off, the push: the filter, the scripts (collect), and admission in
//     the same message, since no verifier is called;
//   - on, the push: the filter and the scripts, up to the verifier call,
//     which here is one group (Mempool.verification);
//   - on, the reply: admission, in the verifier's reply, a message of its
//     own; the verifier is played by a `true` for each check.
// A cell traps unless the transaction is admitted, with no verifier call
// off and one on, and unless more than ADMIT_LIMIT came before admission
// (else it shows nothing). So a stop counted from the message's start
// (`performanceCounter(0) > ADMIT_LIMIT`, before #159) fails the off cell
// of each size: "over the instructions the update can spend on a batch".
//
// The transaction: version 1, N P2PKH inputs (a coin of 100,000 sat each)
// to one P2PKH output, 2 sat/B of fee. Each input's legacy sighash covers
// every input, so the scripts grow with the square of the size. Every
// input carries the same signature, of key 1 and a valid encoding (DER,
// low S), for no particular hash: the interpreter checks the encoding,
// the key and its hash, and computes each sighash, the cost under test;
// nothing here verifies a signature. 675 inputs come to 99,946 bytes, the
// most a standard transaction may be (400,000 weight), some 4.8B before
// admission; 405 to 59,986, some 1.82B, just past ADMIT_LIMIT (391, 1.70B,
// and 420, 1.95B, measured on PocketIC 15.0.0, 2026-12-19).
//
//   mops toolchain use pocket-ic 15.0.0   # leave it out of the commit
//   mops bench mempool-admit
//
// PocketIC isn't pinned in mops.toml, so CI doesn't fetch it.
//
// The work only, as bench/mempool.bench.mo: the world's stable memory is a
// few pages, while on mainnet each input's coin lookup reads pages of its
// own (about 0.27M each: spec, Appendix A, "Calibration, a large
// transaction"). Also printed (Debug.print, in the replica's log): each
// push's instructions before admission and admission's own.

import Array "mo:core/Array";
import Debug "mo:core/Debug";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Prim "mo:⛔";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Interpreter "mo:bitcoin-primitives/Interpreter";

import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import Sign "../test/support/Sign";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("A large legacy transaction's admission");
    bench.description("One transaction of N P2PKH inputs pushed alone, the signature checks off and on: past ADMIT_LIMIT before admission, admitted both ways");

    let SIZES = [405, 675];
    let rows = List.empty<Text>();
    for (n in SIZES.values()) {
      rows.add(n.toText() # " inputs, off: the push");
      rows.add(n.toText() # " inputs, on: the push");
      rows.add(n.toText() # " inputs, on: the reply");
    };
    bench.rows(rows.toArray());
    bench.cols(["instructions"]);

    let d = Sha256.new(#sha256);
    let VALUE = 100_000;
    let pub = Sign.publicKey(1);
    let p2pkh = B.join(["\76\a9\14", Interpreter.hash160(pub), "\88\ac"]);
    // A signature of key 1 (DER, low S, SIGHASH_ALL), and the scriptSig
    // every input carries.
    let sig = Sign.sign(1, B.fill(32, 9), 1);
    let scriptSig = B.join([B.cs(sig.size()), sig, B.cs(pub.size()), pub]);

    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    let seed = w.take(0);
    let most = SIZES[SIZES.size() - 1];
    let fan = w.pay([seed], Array.tabulate<B.Out>(most, func(_) = (VALUE, p2pkh)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, most);

    // N inputs to one P2PKH output: version 1, no witness.
    func legacy(n : Nat) : Blob {
      let ins = List.empty<Blob>();
      for (k in Nat.range(0, n)) ins.add(B.join([cs[k].txid, B.le(cs[k].vout, 4), B.cs(scriptSig.size()), scriptSig, B.le(0xffff_ffff, 4)]));
      let insBytes = B.join(ins.toArray());
      let size = 4 + B.cs(n).size() + insBytes.size() + 1 + 8 + 1 + p2pkh.size() + 4;
      let out = B.join([B.le(n * VALUE - 2 * size : Nat, 8), B.cs(p2pkh.size()), p2pkh]);
      let raw = B.join([B.le(1, 4), B.cs(n), insBytes, "\01", out, B.le(0, 4)]);
      if (raw.size() != size or size > 100_000) Runtime.trap("a transaction of " # raw.size().toText() # " bytes");
      raw;
    };
    let raws = SIZES.map<Nat, Blob>(legacy);
    for (i in SIZES.keys()) Debug.print(SIZES[i].toText() # " inputs: " # raws[i].size().toText() # " bytes");

    func base() : Mempool.Base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };
    func counter() : Nat64 = Prim.performanceCounter(0);

    // A mempool of its own for each size and mode; what the push leaves the
    // reply, on.
    let pools = Map.empty<Text, Mempool.State>();
    func pool(key : Text) : Mempool.State = switch (pools.get(Text.compare, key)) {
      case (?p) p;
      case null { let p = Mempool.new(); pools.add(Text.compare, key, p); p };
    };
    let pending = Map.empty<Text, (Mempool.Base, [Mempool.Item], Mempool.Collected, Nat)>();

    // The push's first message, as main.mo's push_mempool and
    // checkAndAdmit run it: the filter (with its stop), the batch's size
    // check, the scripts, then the verifier's groups (on) or the checks
    // taken to pass (off, and admission right after).
    func push(i : Nat, on : Bool) {
      let key = SIZES[i].toText() # (if on " on" else " off");
      let m = pool(key);
      let b = base();
      let items = m.filter(b, d, [raws[i]], true, func() = counter() > Mempool.FILTER_LIMIT.toNat64());
      switch (Mempool.sizeError(items, counter().toNat())) { case (?e) Runtime.trap(key # ": " # e); case null {} };
      let col = Mempool.collect(items);
      for (f in col.failed.values()) switch f { case (?why) Runtime.trap(key # ": " # why); case null {} };
      let v = Mempool.verification(col.checks, on);
      // Before admission off, before the verifier call on.
      let first = counter().toNat();
      if (first <= Mempool.ADMIT_LIMIT) Runtime.trap(key # ": only " # first.toText() # " instructions before admission");
      if (on) {
        if (v.groups.size() != 1 or v.trusted.size() != 0) Runtime.trap(key # ": " # v.groups.size().toText() # " verifier calls");
        pending.add(Text.compare, key, (b, items, col, col.checks.size()));
        Debug.print(key # ": " # first.toText() # " instructions up to the verifier call");
        return;
      };
      if (v.groups.size() != 0 or v.trusted.size() != SIZES[i]) Runtime.trap(key # ": " # v.groups.size().toText() # " verifier calls");
      admit(key, m, b, items, col, v.trusted);
    };

    // Admission, as checkAndAdmit's end: the set read again, the stop
    // counted from here (Mempool.admitStop), then Mempool.admit.
    func admit(key : Text, m : Mempool.State, b : Mempool.Base, items : [Mempool.Item], col : Mempool.Collected, verdicts : [Bool]) {
      let b2 = base();
      let before = counter();
      let out = m.admit(b, b2, d, items, col, verdicts, 0, Mempool.admitStop(counter));
      let own = counter() - before;
      switch (out[0].outcome) {
        case (#admitted) {};
        case o Runtime.trap(key # ": not admitted, " # debug_show o # ", after " # before.toNat().toText() # " instructions");
      };
      if (m.status().count != 1) Runtime.trap(key # ": " # m.status().count.toText() # " in the mempool");
      Debug.print(key # ": " # before.toNat().toText() # " instructions before admission, " # own.toNat().toText() # " in it");
    };

    // The verifier's reply: a `true` for each check, and admission.
    func reply(i : Nat) {
      let key = SIZES[i].toText() # " on";
      let ?(b, items, col, n) = pending.get(Text.compare, key) else Runtime.trap(key # ": no push before the reply");
      admit(key, pool(key), b, items, col, Array.repeat(true, n));
    };

    bench.runner(
      func(row, _col) {
        for (i in SIZES.keys()) {
          let n = SIZES[i].toText() # " inputs";
          if (row == n # ", off: the push") return push(i, false);
          if (row == n # ", on: the push") return push(i, true);
          if (row == n # ", on: the reply") return reply(i);
        };
        Runtime.trap("no row " # row);
      }
    );

    bench;
  };

};
