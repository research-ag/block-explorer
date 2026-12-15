// @testmode wasi
// Tests for the mempool (Mempool.mo) on synthetic worlds
// (support/World) whose coins are P2WPKH outputs of one key, spent by
// transactions signed for real (support/Sign), so that the checks the
// interpreter collects pass or fail as a verifier would say (Check.verify,
// the Motoko verification, stands in for the verifier canister):
//   - conflicts kept (2d): a fee bump and a double-spend, told apart by
//     their outputs, each version's status and the group's ranking, Core's
//     rules as a label, the per-group cap and its eviction, the conflicts
//     still refused, versions lost to a mined one and kept 24 hours (or
//     the cap's slack), a version beside a journaled conflict, and the
//     routes and the typed query that show them..
//
// The mempool's tests are five files (Mempool, MempoolSync, MempoolConflicts,
// MempoolView, MempoolSettle.test.mo) sharing support/MempoolHarness, so that no one
// wasmtime process holds them all: see the harness for why.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Sha256 "mo:sha2/Sha256";
import BitcoinTx "mo:bitcoin-primitives/Tx";
import BlockEngine "../src/block_explorer/BlockEngine";
import Esplora "../src/block_explorer/Esplora";
import RawBlocks "../src/block_explorer/RawBlocks";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

type Setup = H.Setup;
let {
  SHA;
  KEY;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  uploadAt;
  upload;
  expectOutcomes;
  has;
  inspect;
  hex;
  occurrences;
  route;
  expectRoute;
  reads;
  bodyOf;
  OTHER;
  conflictsOf;
  statusOf;
} = H.Harness();

// --- Conflicts kept (step 2d) --------------------------------------------

let SEC : Int = 1_000_000_000;

// A version spending `ins` to OTHER, `fee` left over: a double-spend of
// one that pays SCRIPT.
func payOther(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, OTHER)]);
};



func entryOf2(s : Setup, txid : Blob) : Mempool.Entry = switch (s.pool.get(txid)) {
  case (?e) e;
  case null Runtime.trap("not in the mempool");
};

func outs(l : [(Nat, Blob)]) : [BitcoinTx.Output] = l.map<(Nat, Blob), BitcoinTx.Output>(func((v, script)) = { value = v.toNat64(); script });

// The block engine's pause in a block of `txs` (with a last transaction
// `fan`, to pause in): stored, then applied up to `fan`'s input.
func pauseIn(s : Setup, txs : [W.Paid], steps : Nat, applied : Nat) : B.Blk {
  let blk = s.w.blockOf(txs, W.p2wpkh(60 + txs.size()), true);
  B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
  ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
  assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(steps)) == null;
  switch (BlockEngine.status(s.w.eng()).in_progress) {
    case (?p) assert p.applied == applied;
    case null Runtime.trap("nothing in progress");
  };
  blk;
};

// Two headers on `parent`: the block in progress is undone.
func undoBy(s : Setup, parent : (Blob, Nat), seed : Nat) {
  var prev = parent.0;
  for (i in Nat.range(0, 2)) {
    let h = B.mkBlock(SHA, prev, parent.1 + 1 + i, [(1 + i, W.p2wpkh(seed + i))], [], false);
    B.addHeader(SHA, s.w.chain, h);
    s.w.raw.syncSet(s.w.chain, ?s.w.eng());
    prev := h.hash;
  };
  ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
  assert BlockEngine.status(s.w.eng()).in_progress == null;
};

suite(
  "conflicts kept",
  func() {
    test(
      "a fee bump: kept beside the version it replaces, which is outranked",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], 10 * SEC), ["admitted", "admitted"]);
        // Not a conflict yet: nothing to tell.
        assert conflictsOf(s, a.txid) == null;
        expectOutcomes(uploadAt(s, [a2.full], 70 * SEC), ["admitted"]);
        assert has(s, a.txid) and has(s, a2.txid) and s.pool.status().count == 3;
        // The mempool's spender of the coin: the version ranked first.
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a2.txid, 0);
        let e2 = entryOf2(s, a2.txid);
        assert e2.replaces == [a.txid] and not e2.coreRefuses;
        let ea = entryOf2(s, a.txid);
        switch (conflictsOf(s, a.txid)) {
          case (?c) {
            assert c.status == #replaced { by = a2.txid; height = null; via = null };
            assert c.replaced_by == ?a2.txid and c.replaces == [] and not c.core_would_refuse;
            assert c.versions == [{ txid = a2.txid; first_seen = 70 * SEC; fee = 2_000; vsize = e2.vsize; value = AMOUNT - 2_000; relation = #fee_bump; state = #pending }];
          };
          case null assert false;
        };
        switch (conflictsOf(s, a2.txid)) {
          case (?c) {
            assert c.status == #pending and c.replaces == [a.txid] and c.replaced_by == null;
            assert c.versions == [{ txid = a.txid; first_seen = 10 * SEC; fee = 1_000; vsize = ea.vsize; value = AMOUNT - 1_000; relation = #fee_bump; state = #outranked }];
          };
          case null assert false;
        };
        // The routes.
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"replaced\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":null,\"via\":null");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"status\":\"pending\"");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"replaces\":[\"" # hex(a.txid) # "\"]");
        expectRoute(s, "/api/tx/" # hex(a2.txid) # "/conflicts", 200, "\"relation\":\"fee-bump\",\"status\":\"outranked\"");
        // A mempool transaction without conflicts, a confirmed one, an
        // unknown one.
        expectRoute(s, "/api/tx/" # hex(b.txid) # "/conflicts", 200, "\"status\":\"pending\",\"by\":null");
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/conflicts", 200, "\"status\":\"confirmed\"");
        expectRoute(s, "/api/tx/" # hex(Sha256.fromBlob(#sha256, "nothing")) # "/conflicts", 404, "");
        // mempool.space's: the tree from the latest version, and the list.
        let tree = "{\"replacements\":{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\",\"fee\":2000";
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, tree);
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"replaces\":null}");
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, tree);
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"interval\":60,");
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"replaces\":[\"" # hex(a.txid) # "\"]}");
        expectRoute(s, "/api/v1/tx/" # hex(b.txid) # "/rbf", 200, "{\"replacements\":null,\"replaces\":null}");
        expectRoute(s, "/api/v1/replacements", 200, "[{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\"");
        expectRoute(s, "/api/mempool/replacements", 200, "[{\"txid\":\"" # hex(a2.txid) # "\",\"replaces\":[\"" # hex(a.txid) # "\"],\"double_spend\":false,\"core_would_refuse\":false,\"first_seen\":70,");
        // Both are in the routes' view; /mempool/txids lists both.
        expectRoute(s, "/api/tx/" # hex(a.txid), 200, "\"confirmed\":false");
        let (_, txids) = route(s, "/api/mempool/txids");
        assert occurrences(txids, hex(a.txid)) == 1 and occurrences(txids, hex(a2.txid)) == 1;
        // The typed query.
        switch (Query.tx(reads(s, Query.REPLY_BYTES), a.txid).conflicts) {
          case (?c) assert c.status == #replaced { by = a2.txid; height = null; via = null };
          case null assert false;
        };
        assert Query.tx(reads(s, Query.REPLY_BYTES), b.txid).conflicts == null;
      },
    );
    test(
      "a double-spend, told by its outputs; one at a lower fee rate is outranked, labeled",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let d = payOther([inOf(s.coins[0])], 3_000);
        let low = payOther([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        expectOutcomes(upload(s, [low.full]), ["admitted"]);
        assert statusOf(s, a.txid) == ?#double_spent { by = d.txid; height = null; via = null };
        assert statusOf(s, d.txid) == ?#pending;
        // Low pays OTHER, as D does, more: D is a fee bump of it, as the
        // outputs tell it.
        assert statusOf(s, low.txid) == ?#replaced { by = d.txid; height = null; via = null };
        let el = entryOf2(s, low.txid);
        assert el.replaces == [] and el.coreRefuses;
        assert entryOf2(s, d.txid).replaces == [a.txid];
        switch (conflictsOf(s, d.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.Relation, Esplora.VersionState)>(func v = (v.txid, v.relation, v.state)) == [(a.txid, #double_spend, #outranked), (low.txid, #fee_bump, #outranked)];
          case null assert false;
        };
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"double-spent\"");
        expectRoute(s, "/api/tx/" # hex(low.txid) # "/conflicts", 200, "\"core_would_refuse\":true");
        expectRoute(s, "/api/mempool/replacements", 200, "\"double_spend\":true");
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"doubleSpend\":true");
      },
    );
    test(
      "Core's rules, as a label: a higher fee rate that doesn't pay for the descendants",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 1_500);
        expectOutcomes(upload(s, [a.full, ac.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        // It replaces A (its own rate is higher), and Core, which would
        // evict A's child with it, would refuse it (rule 3).
        let e2 = entryOf2(s, a2.txid);
        assert e2.replaces == [a.txid] and e2.coreRefuses;
        // A's child loses with A.
        assert statusOf(s, ac.txid) == ?#replaced { by = a2.txid; height = null; via = ?a.txid };
        assert has(s, ac.txid);
      },
    );
    test(
      "the group keeps 25 versions: a 26th ranked last is refused; ranked first, it evicts the last with its descendants",
      func() {
        let s = setup(1);
        let vs = Array.tabulate<B.Tx>(25, func i = pay([inOf(s.coins[0])], 1_000 * (i + 1)));
        for (v in vs.values()) expectOutcomes(upload(s, [v.full]), ["admitted"]);
        let child = pay([out0(vs[0], AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [child.full]), ["admitted"]);
        assert s.pool.status().count == 26;
        // Each replaced the one before.
        assert entryOf2(s, vs[24].txid).replaces == [vs[23].txid];
        let low = pay([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [low.full]), ["its conflict group keeps 25 versions"]);
        assert not inspect(s, [low.full]);
        let high = pay([inOf(s.coins[0])], 30_000);
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        assert not has(s, vs[0].txid) and not has(s, child.txid) and has(s, vs[1].txid);
        let st = s.pool.status();
        assert st.count == 25 and st.evicted == 2;
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(high.txid, 0);
        // Evicted: out of every view, its outpoint released.
        assert conflictsOf(s, vs[0].txid) == null;
        assert s.pool.spender(s.w.chain, vs[0].txid, 0) == null;
        // The list keeps the 25 latest, newest first.
        let rs = s.pool.replacements(s.clock.ns);
        assert rs.size() == 25 and rs[0].txid == high.txid and rs[0].replaces == [vs[24].txid];
      },
    );
    test(
      "conflicts refused: with a block's transaction, with an ancestor",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        // A block whose txids are complete holds A: its input is spent.
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(62), true);
        expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 5_000).full]), ["a transaction a block holds spends an input"]);
        // X spends C's output and C's input: it conflicts with its parent.
        let x = pay([out0(c, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [x.full]), ["bad-txns-spends-conflicting-tx"]);
      },
    );
    test(
      "a block mines one version: the others are lost with their descendants, kept 24 hours",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let d = payOther([inOf(s.coins[0])], 500);
        expectOutcomes(upload(s, [a.full, ac.full]), ["admitted", "admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        let t0 = 1_000 * SEC;
        s.clock.ns := t0;
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(63), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().count == 0;
        let st = s.pool.status();
        assert st.removed == 1 and st.dropped == 3 and st.gone == 4 and st.bytes == 0;
        assert st.gone_bytes == a.full.size() + ac.full.size() + a2.full.size() + d.full.size();
        // Each lost version's status: to A2, at its height; A's child
        // through A.
        let h = ?blk.height;
        assert statusOf(s, a.txid) == ?#replaced { by = a2.txid; height = h; via = null };
        assert statusOf(s, d.txid) == ?#double_spent { by = a2.txid; height = h; via = null };
        assert statusOf(s, ac.txid) == ?#replaced { by = a2.txid; height = h; via = ?a.txid };
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a2.txid, #confirmed { height = blk.height }), (d.txid, #lost)];
          case null assert false;
        };
        // A2, mined: confirmed, with the versions it beat.
        switch (conflictsOf(s, a2.txid)) {
          case (?c) {
            assert c.status == #confirmed { height = blk.height } and c.replaces == [a.txid];
            assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a.txid, #lost), (d.txid, #lost)];
          };
          case null assert false;
        };
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"replaced\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":" # blk.height.toText());
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "\"mined\":true");
        // Not in the routes' view of the mempool: it never was mined.
        expectRoute(s, "/api/tx/" # hex(a.txid), 404, "");
        // The typed query: its body and prevouts, its outputs never made.
        let q = Query.tx(reads(s, Query.REPLY_BYTES), a.txid);
        assert q.fee == ?1_000 and bodyOf(q).inputs[0].prevout != null and q.mempool != null;
        switch (q.spent_missing, q.conflicts) {
          case (?#not_found _, ?c) assert c.status == #replaced { by = a2.txid; height = h; via = null };
          case _ assert false;
        };
        // 24 hours on, they go (with A2's record).
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [b.full], t0 + Mempool.LOST_KEPT - 1), ["admitted"]);
        assert s.pool.status().gone == 4;
        // At 24 hours, with no write to sweep them: the reads don't see them.
        s.clock.ns := t0 + Mempool.LOST_KEPT;
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, a2.txid) == null and s.pool.status().gone == 4;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
        expectRoute(s, "/api/v1/tx/" # hex(a.txid) # "/rbf", 200, "{\"replacements\":null,\"replaces\":null}");
        assert Query.tx(reads(s, Query.REPLY_BYTES), a.txid).mempool == null;
        expectOutcomes(uploadAt(s, [pay([out0(b, AMOUNT - 1_000)], 1_000).full], t0 + Mempool.LOST_KEPT), ["admitted"]);
        assert s.pool.status().gone == 0 and s.pool.status().expired == 4 and s.pool.status().gone_bytes == 0;
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, a2.txid) == null;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
      },
    );
    test(
      "a version a block double-spends is kept past 24 hours, and for a new mempool over the log; a fee bump's loss and a descendant aren't (2d.1)",
      func() {
        let s = setup(3);
        let a = pay([inOf(s.coins[0])], 1_000);
        let ac = pay([out0(a, AMOUNT - 1_000)], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let d = payOther([inOf(s.coins[0])], 500);
        let e = pay([inOf(s.coins[1])], 1_000);
        let ec = pay([out0(e, AMOUNT - 1_000)], 1_000);
        // X, never in the mempool, double-spends E.
        let x = payOther([inOf(s.coins[1])], 3_000);
        expectOutcomes(uploadAt(s, [a.full, ac.full, e.full, ec.full], 5 * SEC), ["admitted", "admitted", "admitted", "admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [d.full], 7 * SEC), ["admitted"]);
        let t0 = 1_000 * SEC;
        s.clock.ns := t0;
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000), (x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(63), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        // D and E kept; A, which a fee bump replaced, and the children of A
        // and E aren't.
        let st = s.pool.status();
        func listed(m : Mempool.State, lastSeen : ?Blob) : ?[Blob] = do ? { m.doubleSpends(s.w.chain, lastSeen, false)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        func recordOf(t : Blob) : Nat = switch (s.pool.log.txs.get(t)) { case (?r) Mempool.recordBytes(r); case null 0 };
        assert st.dropped == 5 and st.double_spends == 2 and st.double_spends_dropped == 0;
        assert st.double_spends_bytes == recordOf(d.txid) + recordOf(e.txid) and recordOf(d.txid) > d.full.size();
        assert listed(s.pool, null) == ?[e.txid, d.txid];
        // Past 24 hours, the kept versions swept: D and E from the log.
        let later = t0 + Mempool.LOST_KEPT;
        expectOutcomes(uploadAt(s, [pay([inOf(s.coins[2])], 1_000).full], later), ["admitted"]);
        s.clock.ns := later;
        assert s.pool.status().gone == 0 and s.pool.status().double_spends == 2;
        let h = ?blk.height;
        assert statusOf(s, d.txid) == ?#double_spent { by = a2.txid; height = h; via = null };
        switch (conflictsOf(s, d.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, (Blob, Esplora.Relation, Esplora.VersionState, Nat, Int)>(func v = (v.txid, v.relation, v.state, v.fee, v.first_seen)) == [(a2.txid, #double_spend, #confirmed { height = blk.height }, 2_000, 6 * SEC)];
          case null assert false;
        };
        switch (conflictsOf(s, e.txid)) {
          case (?c) assert c.status == #double_spent { by = x.txid; height = h; via = null } and c.versions == [];
          case null assert false;
        };
        assert conflictsOf(s, a.txid) == null and conflictsOf(s, ac.txid) == null and conflictsOf(s, ec.txid) == null;
        expectRoute(s, "/api/tx/" # hex(d.txid) # "/conflicts", 200, "\"status\":\"double-spent\",\"by\":\"" # hex(a2.txid) # "\",\"block_height\":" # blk.height.toText());
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 404, "");
        // The typed query: D's body, prevouts and fee, its outputs never made.
        let q = Query.tx(reads(s, Query.REPLY_BYTES), d.txid);
        assert q.fee == ?500 and bodyOf(q).inputs[0].prevout != null and (do ? { q.mempool!.first_seen }) == ?(7 * SEC);
        switch (q.spent_missing, q.conflicts) {
          case (?#not_found _, ?c) assert c.status == #double_spent { by = a2.txid; height = h; via = null };
          case _ assert false;
        };
        // The list, newest first, a page after a txid of it.
        expectRoute(s, "/api/mempool/double-spends", 200, "[{\"txid\":\"" # hex(e.txid) # "\",\"by\":\"" # hex(x.txid) # "\",\"block_height\":" # blk.height.toText() # ",\"status\":\"double-spent\",\"first_seen\":5,\"fee\":1000,");
        expectRoute(s, "/api/mempool/double-spends/" # hex(e.txid), 200, "[{\"txid\":\"" # hex(d.txid) # "\",\"by\":\"" # hex(a2.txid) # "\"");
        assert route(s, "/api/mempool/double-spends/" # hex(d.txid)) == (200, "[]");
        expectRoute(s, "/api/mempool/double-spends/" # hex(a.txid), 400, "is not a double-spend the explorer keeps");
        expectRoute(s, "/api/mempool/double-spends/xyz", 400, "");
        // The typed query's part, as the route: E with its figures, a page
        // after a txid of the list, #not_found for one it doesn't keep.
        func page(after : ?Blob) : ?{ #ok : [Esplora.DoubleSpend]; #err : Query.Error } = Query.doubleSpends(reads(s, Query.REPLY_BYTES), after, false);
        func pageTxids(after : ?Blob) : ?[Blob] = switch (page(after)) { case (?#ok l) ?l.map<Esplora.DoubleSpend, Blob>(func r = r.txid); case _ null };
        switch (page(null)) {
          case (?#ok l) assert l.size() == 2 and l[0].by == x.txid and l[0].block_height == h and l[0].status == #double_spent and l[0].first_seen == 5 * SEC and l[0].fee == 1_000;
          case _ assert false;
        };
        assert pageTxids(null) == ?[e.txid, d.txid] and pageTxids(?e.txid) == ?[d.txid] and pageTxids(?d.txid) == ?[];
        switch (page(?a.txid)) { case (?#err(#not_found _)) {}; case _ assert false };
        // An upgrade: a new mempool over the same log answers the same.
        let m2 = Mempool.keeping(s.pool.log, s.pool.reorged, s.pool.records);
        assert m2.status().double_spends == 2 and listed(m2, null) == ?[e.txid, d.txid];
        assert do ? { m2.conflicts(s.w.chain, d.txid, later)!.status } == ?#double_spent { by = a2.txid; height = h; via = null };
        assert m2.pool(s.w.chain, s.w.raw, ?s.w.eng(), later, func() = false).gone(e.txid) != null;
      },
    );
    test(
      "a double-spend kept isn't shown while it's in the mempool again, nor once a block holds it; the list says pending, then confirmed (2d.1)",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert statusOf(s, a.txid) == ?#double_spent { by = x.txid; height = ?blk.height; via = null };
        assert s.pool.status().double_spends == 1;
        // A branch without X: its block undone whole. A comes again: the
        // mempool's copy answers, and the list leaves it out.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"pending\"");
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":null,\"status\":\"pending\"");
        // A block mines A: confirmed, the log's record not shown (still kept).
        let b = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(67), true);
        ignore s.w.upload(b, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and statusOf(s, a.txid) == null;
        expectRoute(s, "/api/tx/" # hex(a.txid) # "/conflicts", 200, "\"status\":\"confirmed\"");
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":null,\"status\":\"confirmed\"");
        // X, which had a confirmation in the undone block, lost to A: kept
        // too (2d.2).
        assert s.pool.status().double_spends == 2 and s.pool.status().double_spends_reorged == 1;
        assert statusOf(s, x.txid) == ?#double_spent { by = a.txid; height = ?b.height; via = null };
      },
    );
    test(
      "a double-spend kept whose winner's block is undone isn't shown till a block holds the winner again, at that one's height (2d.1)",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        // A branch without X, past 24 hours: no block holds X, so A isn't
        // shown as double-spent; the list says pending.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        s.clock.ns := Mempool.LOST_KEPT;
        assert statusOf(s, a.txid) == null and s.pool.status().double_spends == 1;
        expectRoute(s, "/api/mempool/double-spends", 200, "\"by\":\"" # hex(x.txid) # "\",\"block_height\":null,\"status\":\"pending\"");
        // X mined again, higher: A double-spent at that block's height.
        let again = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(67), true);
        ignore s.w.upload(again, 10, 10_000_000);
        s.w.notHalted();
        assert again.height > blk.height;
        assert statusOf(s, a.txid) == ?#double_spent { by = x.txid; height = ?again.height; via = null };
        expectRoute(s, "/api/mempool/double-spends", 200, "\"block_height\":" # again.height.toText() # ",\"status\":\"double-spent\"");
      },
    );
    test(
      "a double-spend kept again keeps its place in the list, so a page's cursor stays where it was (2d.1)",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        let x = payOther([inOf(s.coins[0])], 3_000);
        let y = payOther([inOf(s.coins[1])], 3_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], 5 * SEC), ["admitted", "admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(63), true), 10, 10_000_000);
        ignore s.w.upload(s.w.blockOf([(y, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(64), true), 10, 10_000_000);
        s.w.notHalted();
        func listed(lastSeen : ?Blob) : ?[Blob] = do ? { s.pool.doubleSpends(s.w.chain, lastSeen, false)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        assert listed(null) == ?[b.txid, a.txid];
        // A branch without X and Y; A comes again, and X, mined again,
        // beats it again: A keeps its place, after B.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        let e3 = s.w.blockOf([], W.p2wpkh(67), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        ignore s.w.upload(e3, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        let again = s.w.blockOf([(x, [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(68), true);
        ignore s.w.upload(again, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().double_spends == 2;
        assert listed(null) == ?[b.txid, a.txid] and listed(?b.txid) == ?[a.txid];
        expectRoute(s, "/api/mempool/double-spends/" # hex(b.txid), 200, "[{\"txid\":\"" # hex(a.txid) # "\",\"by\":\"" # hex(x.txid) # "\",\"block_height\":" # again.height.toText() # ",\"status\":\"double-spent\"");
      },
    );
    test(
      "the log keeps to its ceiling: past it, the oldest double-spends go, never the one just kept (2d.1)",
      func() {
        let s = setup(4);
        let a = Array.tabulate<B.Tx>(4, func i = pay([inOf(s.coins[i])], 1_000));
        let x = Array.tabulate<B.Tx>(4, func i = payOther([inOf(s.coins[i])], 3_000));
        expectOutcomes(uploadAt(s, a.map<B.Tx, Blob>(func t = t.full), 5 * SEC), ["admitted", "admitted", "admitted", "admitted"]);
        func mine(i : Nat, n : Nat) {
          ignore s.w.upload(s.w.blockOf([(x[i], [(AMOUNT - 3_000 : Nat, OTHER)], 3_000)], W.p2wpkh(n), true), 10, 10_000_000);
          s.w.notHalted();
        };
        func listed() : ?[Blob] = do ? { s.pool.doubleSpends(s.w.chain, null, false)!.map<Esplora.DoubleSpend, Blob>(func r = r.txid) };
        mine(0, 63);
        mine(1, 64);
        let two = s.pool.status().double_spends_bytes;
        // Room for two and a half records: A0's goes for A2's.
        s.pool.logCap := two + two / 4;
        mine(2, 65);
        let st = s.pool.status();
        assert st.double_spends == 2 and st.double_spends_dropped == 1 and st.double_spends_bytes <= s.pool.logCap;
        assert listed() == ?[a[2].txid, a[1].txid];
        // Past 24 hours, nothing answers for A0, and it's no cursor.
        s.clock.ns := Mempool.LOST_KEPT;
        assert statusOf(s, a[0].txid) == null and statusOf(s, a[1].txid) != null;
        expectRoute(s, "/api/mempool/double-spends/" # hex(a[0].txid), 400, "");
        // A ceiling below one record: the one just kept stays alone.
        s.pool.logCap := 1;
        mine(3, 66);
        assert listed() == ?[a[3].txid] and s.pool.status().double_spends_dropped == 3;
      },
    );
    test(
      "a lost version comes again: admitted in its first-seen place; its winner's block undone, pending",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(64), true), 10, 10_000_000);
        s.w.notHalted();
        // A branch without A2: the block undone whole, A2's input free.
        // A is still lost (a documented limit), till it comes again.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(65), false);
        let e2 = s.w.blockOf([], W.p2wpkh(66), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // Kept: A, lost, and A2, mined. A2's block left the chain: it's
        // pending again, not confirmed, nor mined in A's tree.
        assert not has(s, a.txid) and s.pool.status().gone == 2;
        assert statusOf(s, a2.txid) == ?#pending;
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.versions.map<Esplora.Version, Esplora.VersionState>(func v = v.state) == [#pending];
          case null assert false;
        };
        let (code, tree) = route(s, "/api/v1/tx/" # hex(a.txid) # "/rbf");
        assert code == 200 and tree.startsWith(#text("{\"replacements\":{\"tx\":{\"txid\":\"" # hex(a2.txid) # "\""));
        assert tree.contains(#text("\"replaces\":[{\"tx\":{\"txid\":\"" # hex(a.txid) # "\"")) and not tree.contains(#text "\"mined\":true");
        // B, admitted meanwhile, and R, a version of A's coin at a lower
        // fee rate; then A again: A keeps its first-seen time and its place
        // before them, and replaces R a second after R came.
        let b = pay([inOf(s.coins[1])], 1_000);
        let r = pay([inOf(s.coins[0])], 900);
        expectOutcomes(uploadAt(s, [b.full], 7 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [r.full], 8 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a.full], 9 * SEC), ["admitted"]);
        assert entryOf2(s, a.txid).time == 5 * SEC and s.pool.status().gone == 1;
        assert s.pool.summary(10 * SEC).oldest == ?(5 * SEC);
        assert s.pool.page(s.w.chain, #first_seen, false, 0, 10).rows.map<Mempool.Row, Blob>(func r = r.txid) == [a.txid, b.txid, r.txid];
        assert entryOf2(s, a.txid).replaces == [r.txid];
        // And what replaced it when it came, A2.
        switch (conflictsOf(s, a.txid)) {
          case (?c) assert c.replaced_by == ?a2.txid and c.replaces == [r.txid];
          case null assert false;
        };
        expectRoute(s, "/api/v1/tx/" # hex(r.txid) # "/rbf", 200, "\"time\":8,\"interval\":1,");
      },
    );
    test(
      "a winner that comes again after its block's undo: its lost versions list it",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(uploadAt(s, [a.full], 5 * SEC), ["admitted"]);
        expectOutcomes(uploadAt(s, [a2.full], 6 * SEC), ["admitted"]);
        let m = s.w.mark();
        let blk = s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(69), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(70), false);
        let e2 = s.w.blockOf([], W.p2wpkh(71), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(uploadAt(s, [a2.full], 7 * SEC), ["admitted"]);
        assert has(s, a2.txid) and s.pool.status().gone == 1;
        // It keeps its history: it replaced A when it came.
        assert entryOf2(s, a2.txid).replaces == [a.txid];
        expectRoute(s, "/api/v1/tx/" # hex(a2.txid) # "/rbf", 200, "\"replaces\":[{\"tx\":{\"txid\":\"" # hex(a.txid) # "\"");
        switch (conflictsOf(s, a.txid)) {
          case (?c) {
            assert c.status == #replaced { by = a2.txid; height = ?blk.height; via = null };
            assert c.versions.map<Esplora.Version, (Blob, Esplora.VersionState)>(func v = (v.txid, v.state)) == [(a2.txid, #pending)];
          };
          case null assert false;
        };
      },
    );
    test(
      "a child of two versions of one coin is refused; of two compatible parents, admitted",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        let p = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        // C spends an output of each version: they can't both be mined.
        let c = pay([out0(a, AMOUNT - 1_000), out0(a2, AMOUNT - 2_000)], 1_000);
        assert not inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["bad-txns-spends-conflicting-tx"]);
        // D spends A's and P's: admitted.
        let d = pay([out0(a, AMOUNT - 1_000), out0(p, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        assert not has(s, c.txid) and has(s, d.txid);
      },
    );
    test(
      "a parent back after an undo evicts a waiting descendant that spends its input",
      func() {
        let s = setup(2);
        // A spends X and Y, mined; B spends A's output.
        let a = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(2 * AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(72), true), 10, 10_000_000);
        s.w.notHalted();
        let b = pay([out0(a, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        // A's block undone: B waits for A, and Y is free.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(73), false);
        let e2 = s.w.blockOf([], W.p2wpkh(74), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        assert has(s, b.txid);
        // C spends B's output and Y: admitted while A is away.
        let c = pay([out0(b, 2 * AMOUNT - 2_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        // A comes back: C, its descendant spending its input, goes.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert has(s, a.txid) and has(s, b.txid) and not has(s, c.txid) and s.pool.status().evicted == 1;
        assert conflictsOf(s, a.txid) == null;
        assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(a.txid, 1);
      },
    );
    test(
      "a parent back after an undo evicts a waiting descendant whose other ancestor spends its input",
      func() {
        let s = setup(1);
        // A spends X, mined; B spends A's output.
        let a = pay([inOf(s.coins[0])], 1_000);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(75), true), 10, 10_000_000);
        s.w.notHalted();
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        // A's block undone: B waits for A, and X is free.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(76), false);
        let e2 = s.w.blockOf([], W.p2wpkh(77), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // P spends X; D spends B's output and P's: admitted while A is
        // away.
        let p = pay([inOf(s.coins[0])], 2_000);
        let d = pay([out0(b, AMOUNT - 2_000), out0(p, AMOUNT - 2_000)], 1_000);
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        // A comes back, a version of P: D needs both, and goes; B stays.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert has(s, a.txid) and has(s, b.txid) and has(s, p.txid) and not has(s, d.txid) and s.pool.status().evicted == 1;
      },
    );
    test(
      "a conflict with a journaled ancestor is refused",
      func() {
        let s = setup(3);
        // A spends X and Y; its child B, A's output.
        let a = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        let b = pay([out0(a, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        // A block holding A pauses after spending X: A goes into the
        // journal, B stays, Y is still A's.
        let parent = (s.w.tip, s.w.height);
        ignore pauseIn(s, [(a, [(2 * AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 3, 1);
        assert not has(s, a.txid) and has(s, b.txid);
        // C spends B's output and Y: it conflicts with A, its ancestor.
        let c = pay([out0(b, 2 * AMOUNT - 2_000), inOf(s.coins[1])], 5_000);
        assert not inspect(s, [c.full]);
        expectOutcomes(upload(s, [c.full]), ["bad-txns-spends-conflicting-tx"]);
        // A version of Y alone is admitted beside A.
        expectOutcomes(upload(s, [payOther([inOf(s.coins[1])], 5_000).full]), ["admitted"]);
        undoBy(s, parent, 950);
        assert has(s, a.txid) and has(s, b.txid) and not has(s, c.txid);
      },
    );
    test(
      "a batch's transaction that the cap evicts for a later one of it isn't admitted",
      func() {
        let s = setup(2);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // 23 versions of X, and a bridge spending X and Y: 24.
        for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([x], 2_000 + 1_000 * i).full]), ["admitted"]);
        expectOutcomes(upload(s, [pay([x, y], 40_000).full]), ["admitted"]);
        // A, a version of Y at the lowest fee rate, is the 25th; N, of X,
        // the 26th, which evicts A.
        let a = pay([y], 1_000);
        let n = pay([x], 60_000);
        expectOutcomes(upload(s, [a.full, n.full]), ["evicted it for a later transaction of the batch", "admitted"]);
        assert not has(s, a.txid) and has(s, n.txid) and s.pool.status().evicted == 1 and s.pool.status().count == 25;
      },
    );
    test(
      "an undo keeps its groups within 25 versions",
      func() {
        let s = setup(3);
        // C spends coins 0 and 1; a block's C2 spends coin 0: C goes into
        // the journal.
        let c = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        let parent = (s.w.tip, s.w.height);
        let c2 = payOther([inOf(s.coins[0])], 5_000);
        let fan = pay([inOf(s.coins[2])], 1_000);
        ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
        // 25 versions of coin 1 meanwhile, V0 at a lower fee rate than C.
        let v0 = pay([inOf(s.coins[1])], 300);
        expectOutcomes(upload(s, [v0.full]), ["admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([inOf(s.coins[1])], 9_000 + 1_000 * i).full]), ["admitted"]);
        assert s.pool.status().count == 25 and s.pool.status().evicted == 0;
        // Undone: C is back, and the group of 26 keeps 25: V0 is evicted.
        undoBy(s, parent, 960);
        assert has(s, c.txid) and not has(s, v0.txid) and s.pool.status().count == 25 and s.pool.status().evicted == 1;
        switch (conflictsOf(s, c.txid)) {
          case (?k) assert k.versions.size() == 24;
          case null assert false;
        };
      },
    );
    test(
      "the cap never evicts the version admitted: one whose ancestor it would evict is refused",
      func() {
        let s = setup(2);
        let (x, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // L and 23 more spend X; the bridge B spends X and Y: 25 versions.
        let l = pay([x], 1_000);
        expectOutcomes(upload(s, [l.full]), ["admitted"]);
        for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([x], 2_000 + 1_000 * i).full]), ["admitted"]);
        let bridge = pay([x, y], 40_000);
        expectOutcomes(upload(s, [bridge.full]), ["admitted"]);
        assert s.pool.status().count == 25;
        // N spends L's output and Y: it conflicts with B only, and its
        // group reaches L through B. Ranked first, it would evict L, its
        // parent, ranked 26th.
        let n = pay([out0(l, AMOUNT - 1_000), y], 90_000);
        assert not inspect(s, [n.full]);
        expectOutcomes(upload(s, [n.full]), ["would evict one of its ancestors"]);
        assert has(s, l.txid) and not has(s, n.txid) and s.pool.status().evicted == 0;
      },
    );
    test(
      "an evicted version takes its journaled descendants: an undo doesn't put them back",
      func() {
        let s = setup(3);
        // A spends X; its child C spends A's output and Y. 24 more
        // versions of X outrank A.
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([out0(a, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 2_000 + 1_000 * i).full]), ["admitted"]);
        // A block in progress spends Y otherwise: C goes into the journal.
        let parent = (s.w.tip, s.w.height);
        let c2 = payOther([inOf(s.coins[1])], 5_000);
        let fan = pay([inOf(s.coins[2])], 1_000);
        ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
        assert not has(s, c.txid) and has(s, a.txid);
        // A 26th version evicts A, and C with it.
        let high = pay([inOf(s.coins[0])], 30_000);
        expectOutcomes(upload(s, [high.full]), ["admitted"]);
        assert not has(s, a.txid) and s.pool.status().evicted == 2 and s.pool.status().dropped == 0;
        // Undone: C stays out, its outpoints free.
        undoBy(s, parent, 940);
        assert not has(s, c.txid) and not has(s, a.txid) and s.pool.status().count == 25;
        assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == null;
        assert s.pool.spender(s.w.chain, a.txid, 0) == null;
      },
    );
    test(
      "the spender of an outpoint is the version a block holds, before a higher fee rate",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a2.txid, 0);
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(68), true);
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(a.txid, 0);
        expectRoute(s, "/api/tx/" # hex(s.coins[0].txid) # "/outspend/" # s.coins[0].vout.toText(), 200, "\"txid\":\"" # hex(a.txid) # "\"");
      },
    );
    test(
      "lost versions keep only the cap's slack",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = pay([inOf(s.coins[0])], 2_000);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        expectOutcomes(upload(s, [a2.full]), ["admitted"]);
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(67), true), 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().gone == 2;
        // A transaction that fills the cap: the kept ones make room.
        let b = pay([inOf(s.coins[1])], 1_000);
        s.pool.cap := b.full.size();
        expectOutcomes(upload(s, [b.full]), ["admitted"]);
        assert s.pool.status().gone == 0 and s.pool.status().expired == 2;
      },
    );
    test(
      "a version that comes while its conflict waits in the journal",
      func() {
        for (finish in [false, true].values()) {
          let s = setup(3);
          // C spends coins 0 and 1; a block's C2 spends coin 0, to OTHER.
          let c = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
          expectOutcomes(upload(s, [c.full]), ["admitted"]);
          let parent = (s.w.tip, s.w.height);
          let c2 = payOther([inOf(s.coins[0])], 5_000);
          let fan = pay([inOf(s.coins[2])], 1_000);
          ignore pauseIn(s, [(c2, [(AMOUNT - 5_000 : Nat, OTHER)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], 5, 2);
          assert not has(s, c.txid);
          // Z spends coin 1, which C reserves: admitted.
          let z = pay([inOf(s.coins[1])], 9_000);
          expectOutcomes(upload(s, [z.full]), ["admitted"]);
          assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(z.txid, 0);
          if (finish) {
            // Applied whole: C is lost to C2, read from the raw buffer.
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            assert not has(s, c.txid) and has(s, z.txid);
            assert statusOf(s, c.txid) == ?#double_spent { by = c2.txid; height = ?(parent.1 + 1); via = null };
            assert conflictsOf(s, z.txid) == null;
          } else {
            // Undone: C is back, beside Z, which outranks it.
            undoBy(s, parent, 930);
            assert has(s, c.txid) and has(s, z.txid) and s.pool.status().count == 2;
            assert statusOf(s, c.txid) == ?#replaced { by = z.txid; height = null; via = null };
            assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == ?(c.txid, 0);
            assert s.pool.spender(s.w.chain, s.coins[1].txid, s.coins[1].vout) == ?(z.txid, 0);
          };
        };
      },
    );
    test(
      "relation: a fee bump pays every script as much, but one, still paid",
      func() {
        let (p, q, ch) : (Blob, Blob, Blob) = ("\01", "\02", "\03");
        assert Mempool.relation(outs([(1_000, p)]), outs([(900, p)])) == #fee_bump;
        assert Mempool.relation(outs([(1_000, p)]), outs([(900, q)])) == #double_spend;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(500, p), (400, ch)])) == #fee_bump;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(500, p), (300, ch), (100, q)])) == #fee_bump;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(400, p), (400, ch)])) == #double_spend;
        assert Mempool.relation(outs([(500, p), (500, ch)]), outs([(1_000, ch)])) == #double_spend;
        // Two outputs to one script count as one.
        assert Mempool.relation(outs([(300, p), (300, p)]), outs([(550, p)])) == #fee_bump;
        // Nothing paid: nothing to keep.
        assert Mempool.relation(outs([(0, p)]), outs([(900, q)])) == #fee_bump;
      },
    );
    test(
      "coreRefuses: rules 3 and 4, and the fee rate",
      func() {
        assert not Mempool.coreRefuses(2_000, 110, [], 0);
        assert not Mempool.coreRefuses(2_000, 110, [(1_000, 110)], 0);
        // Rule 4: 1_000 + 11 at 100 sat/kvB.
        assert not Mempool.coreRefuses(1_011, 110, [(1_000, 110)], 0);
        assert Mempool.coreRefuses(1_010, 110, [(1_000, 110)], 0);
        // Rule 3: the descendants' fees too.
        assert Mempool.coreRefuses(2_000, 110, [(1_000, 110)], 1_000);
        assert not Mempool.coreRefuses(2_100, 110, [(1_000, 110)], 1_000);
        // A lower fee rate than one displaced, though it pays more.
        assert Mempool.coreRefuses(5_000, 600, [(1_000, 110)], 0);
        // Two displaced: their sum.
        assert Mempool.coreRefuses(2_000, 110, [(1_000, 110), (1_000, 110)], 0);
        assert not Mempool.coreRefuses(2_011, 110, [(1_000, 110), (1_000, 110)], 0);
      },
    );
  },
);
