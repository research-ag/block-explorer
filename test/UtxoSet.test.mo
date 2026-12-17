// @testmode wasi
// Tests for UtxoSet (step 1c of docs/utxo-set-spec.md): the UTXO maps and
// the large-amount map, the address maps and their lists, probing, and long
// scripts in buddy-alloc.
//
// Checked against a reference model (a plain map of outpoint -> (amount,
// script)), with the invariant checker after every batch, and with
// collisions forced by cutting the address key to 1 or 2 bytes.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Set "mo:core/Set";

import Sha256 "mo:sha2/Sha256";
import Script "mo:bitcoin-primitives/Script";

import UtxoSet "../src/block_explorer/UtxoSet";
import M "support/SetModel";

let D = Sha256.new(#sha256);

func expectCoin(got : ?UtxoSet.Coin, want : ?UtxoSet.Coin, what : Text) {
  switch (got, want) {
    case (null, null) {};
    case (?g, ?w) if (g.amount != w.amount or g.script != w.script) Runtime.trap(what # ": coin differs");
    case _ Runtime.trap(what # ": presence differs");
  };
};

// Every address of the pool: its record's count, balance and list against
// the model.
func checkAddresses(set : UtxoSet.State, model : M.Model, pool : [Blob]) {
  for (s in pool.values()) {
    let (outs, sum) = model.of(s);
    switch (set.addressOf(D, s)) {
      case null if (outs.size() > 0) Runtime.trap("no record for a script with UTXOs");
      case (?r) {
        if (r.count != outs.size()) Runtime.trap("count " # r.count.toText() # ", expected " # outs.size().toText());
        if (r.balance != sum) Runtime.trap("balance " # r.balance.toText() # ", expected " # sum.toText());
        let listed = set.outpointsOf(r);
        if (listed.size() != outs.size()) Runtime.trap("list length");
        for (i in outs.keys()) if (listed[i] != outs[i]) Runtime.trap("list order");
      };
    };
  };
};

// A random run: transactions with increasing F create outputs to scripts of
// the pool; spends take random present outpoints. Every `batch` steps, the
// full comparison and the invariants.
func run(keyBytes : Nat, seed : Nat64, steps : Nat, batch : Nat, perKind : Nat) : UtxoSet.Stats {
  let rng = M.Rng(seed);
  let pool = M.scriptPool(perKind);
  let set = UtxoSet.new(UtxoSet.testConfig(keyBytes));
  let model = M.Model();
  var f = 0;
  var step = 0;
  while (step < steps) {
    if (model.size() > 0 and rng.chance(45)) {
      // Spend one to three outputs.
      var k = 1 + rng.below(3);
      while (k > 0) {
        switch (model.pick(rng)) {
          case (?(pf, pv)) {
            let want = model.spend(pf, pv);
            let got = set.spend(pf, pv);
            switch (got, want) {
              case (?g, ?w) if (g.amount != w.amount) Runtime.trap("spent amount");
              case _ Runtime.trap("spend presence");
            };
          };
          case null {};
        };
        k -= 1;
      };
    } else {
      // A transaction with one to five outputs; now and then sparse vouts
      // at 65,536 and above, and amounts of 2^47 and above.
      f += 1 + rng.below(3);
      let n = 1 + rng.below(5);
      var vout = 0;
      var j = 0;
      while (j < n) {
        let script = pool[rng.below(pool.size())];
        let amount = if (rng.chance(5)) UtxoSet.MAX_SMALL_AMOUNT + rng.below(2_000_000_000_000_000) else rng.below(5_000_000_000);
        switch (set.add(D, f, vout, amount, script)) {
          case (#unspendable) assert Script.isUnspendable(script);
          case (#added _) assert not Script.isUnspendable(script);
        };
        model.add(f, vout, amount, script);
        vout += if (rng.chance(4)) 65_536 + rng.below(1000) else 1 + rng.below(2);
        j += 1;
      };
    };
    step += 1;
    if (step % batch == 0 or step == steps) {
      M.expectNone(M.diff(set, model));
      M.expectClean(set.check(D));
      checkAddresses(set, model, pool);
      // A few lookups, present and absent.
      var q = 0;
      while (q < 10) {
        let qf = rng.below(f + 2);
        let qv = rng.below(3);
        expectCoin(set.get(qf, qv), model.get(qf, qv), "get " # qf.toText() # ":" # qv.toText());
        q += 1;
      };
    };
  };
  set.stats();
};

suite(
  "UtxoSet against the model",
  func() {
    test(
      "full 12-byte keys",
      func() {
        let s = run(12, 1, 3000, 250, 6);
        assert s.utxos > 100;
        assert s.high > 0;
        assert s.large > 0;
      },
    );
    test("1-byte keys: collisions everywhere", func() { ignore run(1, 2, 3000, 200, 4) });
    test("2-byte keys", func() { ignore run(2, 3, 2000, 200, 6) });
    test(
      "spend everything: every record goes, unless probed",
      func() {
        let rng = M.Rng(9);
        let pool = M.scriptPool(4);
        let set = UtxoSet.new(UtxoSet.testConfig(1));
        let model = M.Model();
        var f = 0;
        while (f < 400) {
          ignore set.add(D, f, 0, 1 + rng.below(1000), pool[rng.below(pool.size())]);
          model.add(f, 0, 1, pool[0]);
          f += 1;
        };
        f := 0;
        while (f < 400) { ignore set.spend(f, 0); f += 1 };
        M.expectClean(set.check(D));
        let st = set.stats();
        assert st.utxos == 0 and st.large == 0;
        // What's left is probed and empty.
        for (s in pool.values()) switch (set.addressOf(D, s)) {
          case (?r) assert r.count == 0 and r.probed and r.balance == 0;
          case null {};
        };
      },
    );
  },
);

suite(
  "UtxoSet cases",
  func() {
    test(
      "a lone UTXO links to itself; spend it and the record goes",
      func() {
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        let s = Script.p2pkh(M.bytes(20, 1));
        ignore set.add(D, 5, 0, 1234, s);
        let r = switch (set.addressOf(D, s)) { case (?r) r; case null Runtime.trap("no record") };
        assert r.count == 1 and r.balance == 1234 and not r.probed;
        assert set.outpointsOf(r) == [(5, 0)];
        M.expectClean(set.check(D));
        switch (set.spend(5, 0)) {
          case (?sp) assert sp.amount == 1234 and sp.deleted and not sp.other;
          case null Runtime.trap("not spent");
        };
        assert set.addressOf(D, s) == null;
        assert set.spend(5, 0) == null;
        M.expectClean(set.check(D));
      },
    );
    test(
      "the oldest moves on when it's spent; the list stays sorted",
      func() {
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        let s = Script.witness(1, M.bytes(32, 2));
        for (f in [1, 2, 3, 4].values()) ignore set.add(D, f, 1, f * 10, s);
        ignore set.spend(1, 1);
        ignore set.spend(3, 1);
        let r = switch (set.addressOf(D, s)) { case (?r) r; case null Runtime.trap("no record") };
        assert set.outpointsOf(r) == [(2, 1), (4, 1)];
        assert r.balance == 60 and r.other;
        ignore set.add(D, 9, 0, 5, s);
        M.expectClean(set.check(D));
      },
    );
    test(
      "large amounts and high vouts",
      func() {
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        let s = Script.p2sh(M.bytes(20, 3));
        let big = 2_100_000_000_000_000; // 21M BTC
        ignore set.add(D, 7, 0, big, s);
        ignore set.add(D, 7, 70_000, UtxoSet.MAX_SMALL_AMOUNT, s);
        ignore set.add(D, 7, 16_777_215, UtxoSet.MAX_SMALL_AMOUNT + 1, s);
        let st = set.stats();
        assert st.utxos == 3 and st.high == 2 and st.large == 2;
        switch (set.get(7, 0)) { case (?c) assert c.amount == big; case null assert false };
        switch (set.get(7, 16_777_215)) { case (?c) assert c.amount == UtxoSet.MAX_SMALL_AMOUNT + 1; case null assert false };
        M.expectClean(set.check(D));
        switch (set.spend(7, 0)) { case (?sp) assert sp.amount == big; case null assert false };
        // A spent entry leaves the counts (the metric `set_utxos` is this one).
        assert set.stats().utxos == 2 and set.stats().high == 2 and set.stats().large == 1;
        M.expectClean(set.check(D));
      },
    );
    test(
      "long scripts: stored once per address, freed with the record",
      func() {
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        let s = M.bytes(10_000, 14);
        let ms = M.multisig(3, 33, 4);
        assert ms.size() == 105;
        ignore set.add(D, 1, 0, 1, s);
        ignore set.add(D, 1, 1, 2, ms);
        ignore set.add(D, 2, 0, 3, s);
        switch (set.get(2, 0)) { case (?c) assert c.script == s; case null assert false };
        switch (set.get(1, 1)) { case (?c) assert c.script == ms; case null assert false };
        M.expectClean(set.check(D));
        ignore set.spend(1, 0);
        ignore set.spend(2, 0);
        ignore set.spend(1, 1);
        assert set.stats().addressesOther == 0;
        // The freed blocks are reused.
        let pages = set.stats().allocPages;
        var i = 0;
        while (i < 20) { ignore set.add(D, 10 + i, 0, 1, s); ignore set.spend(10 + i, 0); i += 1 };
        assert set.stats().allocPages == pages;
      },
    );
    test(
      "unspendable outputs are not stored",
      func() {
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        assert set.add(D, 1, 0, 5, "\6a\01\00") == #unspendable;
        assert set.add(D, 1, 1, 5, M.bytes(10_001, 3)) == #unspendable;
        assert set.stats().utxos == 0;
      },
    );
    test(
      "probing: the collision case of the spec's undo log",
      func() {
        // Two scripts whose 1-byte keys collide.
        let set = UtxoSet.new(UtxoSet.testConfig(1));
        let pool = M.scriptPool(30);
        let firstByte = func(s : Blob) : Nat8 = set.addressKey(D, (do { D.reset(); D.writeBlob(s); D.sum() }), 0)[0];
        var pair : ?(Blob, Blob) = null;
        label find for (i in pool.keys()) for (j in pool.keys()) {
          let (a, b) = (pool[i], pool[j]);
          if (i < j and not Script.isUnspendable(a) and not Script.isUnspendable(b) and firstByte(a) == firstByte(b)) {
            // Both in the same map.
            let both20 = a.size() <= 25 and b.size() <= 25 and (Script.isP2pkh(a) or Script.isP2sh(a) or Script.isP2wpkh(a)) and (Script.isP2pkh(b) or Script.isP2sh(b) or Script.isP2wpkh(b));
            if (both20) { pair := ?(a, b); break find };
          };
        };
        let (a, b) = switch pair { case (?p) p; case null Runtime.trap("no colliding pair in the pool") };
        // A at K0; B passes it (A probed) and lands at K1.
        ignore set.add(D, 1, 0, 10, a);
        switch (set.add(D, 2, 0, 20, b)) {
          case (#added found) { assert found.created; assert found.passed.size() >= 1 };
          case _ assert false;
        };
        M.expectClean(set.check(D));
        // A's last UTXO goes; A stays, probed and empty.
        switch (set.spend(1, 0)) { case (?sp) assert not sp.deleted; case null assert false };
        switch (set.addressOf(D, a)) { case (?r) assert r.count == 0 and r.probed; case null assert false };
        M.expectClean(set.check(D));
        // B's goes: B isn't probed, so it's deleted.
        switch (set.spend(2, 0)) { case (?sp) assert sp.deleted; case null assert false };
        M.expectClean(set.check(D));
        // B again: it passes A again and lands where it was.
        ignore set.add(D, 3, 0, 30, b);
        // A again: found at K0.
        switch (set.add(D, 4, 0, 40, a)) { case (#added found) assert not found.created and found.passed.size() == 0; case _ assert false };
        M.expectClean(set.check(D));
        switch (set.addressOf(D, b)) { case (?r) assert r.count == 1 and r.balance == 30; case null assert false };
      },
    );
    test(
      "a paged dump by leaf index lists every UTXO once",
      func() {
        let rng = M.Rng(5);
        let pool = M.scriptPool(3);
        let set = UtxoSet.new(UtxoSet.testConfig(12));
        let model = M.Model();
        var f = 0;
        while (f < 300) {
          let s = pool[rng.below(pool.size())];
          let v = if (rng.chance(10)) 70_000 else 0;
          ignore set.add(D, f, v, f, s);
          model.add(f, v, f, s);
          if (rng.chance(30)) { ignore set.spend(f, v); ignore model.spend(f, v) };
          f += 1;
        };
        let seen = List.empty<UtxoSet.DumpEntry>();
        let outpoints = Set.empty<Nat>(); // f * 2^24 + vout
        for (high in [false, true].values()) {
          var from = 0;
          label pages loop {
            let p = set.dumpPage(high, from, 37);
            for (e in p.entries.values()) {
              let key = e.f * 0x100_0000 + e.vout;
              if (outpoints.contains(Nat.compare, key)) Runtime.trap("listed twice: " # e.f.toText() # ":" # e.vout.toText());
              outpoints.add(Nat.compare, key);
              seen.add(e);
            };
            from += 37;
            if (from >= p.leaves) break pages;
          };
        };
        // No outpoint twice, as many as the model's, each the model's: so
        // none is missing.
        assert seen.size() == model.size();
        for (e in seen.values()) expectCoin(?{ amount = e.amount; script = e.script }, model.get(e.f, e.vout), "dump");
      },
    );

    test(
      "the checker in pages: the pages' sums match the maps, and a wrong total is reported",
      func() {
        let rng = M.Rng(6);
        let pool = M.scriptPool(10);
        let set = UtxoSet.new(UtxoSet.testConfig(1)); // 1-byte keys: probing
        let model = M.Model();
        var f = 0;
        while (f < 400) {
          let s = pool[rng.below(pool.size())];
          let amount = if (rng.chance(8)) UtxoSet.MAX_SMALL_AMOUNT + rng.below(1_000_000) else rng.below(5_000_000_000);
          ignore set.add(D, f, 0, amount, s);
          model.add(f, 0, amount, s);
          if (rng.chance(4)) { ignore set.spend(f, 0); ignore model.spend(f, 0) };
          f += 1;
        };
        // Pages of 5 leaves, and pages cut by a budget, down to one unit a
        // page: a list walk that runs out of budget goes on in the next
        // page, and the sums come out the same.
        var listed = 0;
        var flagged = 0;
        for (budget in [1_000_000, 1, 2, 3, 7].values()) {
          var l = 0;
          var fl = 0;
          var pages = 0;
          var resumed = 0;
          for (other in [false, true].values()) {
            var from = 0;
            var walk : ?UtxoSet.Walk = null;
            label paging loop {
              let p = set.checkRecords(D, other, from, 5, walk, budget);
              M.expectClean(p.errs);
              assert p.next > from or p.walk != null;
              l += p.listed;
              fl += p.flagged;
              pages += 1;
              if (p.walk != null) resumed += 1;
              from := p.next;
              walk := p.walk;
              if (from >= p.leaves) break paging;
            };
          };
          assert pages > 10;
          if (budget < 1_000) assert resumed > 0 else assert resumed == 0;
          if (budget == 1_000_000) { listed := l; flagged := fl } else {
            assert l == listed;
            assert fl == flagged;
          };
        };
        assert listed == model.size();
        assert flagged == set.stats().large and flagged > 0;
        M.expectClean(set.checkTotals(listed, flagged));
        assert set.checkTotals(listed + 1, flagged).size() == 1;
        assert set.checkTotals(listed, flagged + 1).size() == 1;
      },
    );
  },
);
