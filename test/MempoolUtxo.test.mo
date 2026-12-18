// @testmode wasi
// Tests for `/address/:address/utxo` and `/scripthash/:hash/utxo` with the
// mempool (Esplora.utxoPage over Mempool.outputsIn), on the worlds of the
// mempool's other tests (support/MempoolHarness):
//   - an output the mempool spends is left out, one it funds is listed,
//     unconfirmed, and both at once; only by the versions the ranking
//     counts;
//   - the order, and every page of it: no output twice or missing, the
//     cursor on an output unconfirmed, spent in the mempool, outranked or
//     gone;
//   - a block whose txids are complete and that the set hasn't applied:
//     the list is already the one after it, and stays it at every pause
//     of the apply, inside a transaction too;
//   - the routes' stop, and no mempool;
//   - the typed query's script part (Query.withMempool) in every world
//     above: the mempool's outputs, then the set's UTXOs that nothing
//     spends, are the route's list; each other UTXO with its spender (and
//     its block, where one holds it); at most MEMPOOL_UTXOS of the
//     mempool's; all of the mempool or none where the budget ends.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Json "mo:esplora/Json";
import Types "mo:esplora/Types";
import Sha256 "mo:sha2/Sha256";
import Address "mo:bitcoin-primitives/Address";
import Header "mo:bitcoin-primitives/Header";
import Chain "../src/block_explorer/Chain";
import Esplora "../src/block_explorer/Esplora";
import HeaderValue "../src/block_explorer/HeaderValue";
import Query "../src/block_explorer/Query";
import RawBlocks "../src/block_explorer/RawBlocks";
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
  OTHER;
  setup;
  inOf;
  pay;
  out0;
  upload;
  expectOutcomes;
  has;
  hex;
  route;
  routeStopping;
  entryOf;
  reads;
  readsStopping;
  statusOf;
} = H.Harness();

func scripthashHex(script : Blob) : Text = Header.bytesToHex(Sha256.fromBlob(#sha256, script));

let UTXO = "/api/scripthash/" # scripthashHex(SCRIPT) # "/utxo";
let OTHERS = "/api/scripthash/" # scripthashHex(OTHER) # "/utxo";

// An output: its transaction, vout and amount.
type Out = (Blob, Nat, Nat);

// `spend` of `ins` to `outs`, signed.
func spend(ins : [Out], outs : [B.Out]) : B.Tx = Sign.spendP2wpkh(SHA, KEY, ins, outs);

// The list's JSON of `outs`, each with its transaction's status: the block
// that holds it, if its txids are complete.
func listOf(s : Setup, outs : [Out]) : Text = Json.utxos(outs.map<Out, Types.Utxo>(func((txid, vout, value)) = { txid; vout; value; status = statusIn(s, txid) }).values());

func statusIn(s : Setup, txid : Blob) : Types.TxStatus {
  let ?l = s.w.chain.indexedTxLocation(txid) else return #unconfirmed;
  let ?b = s.w.chain.canonicalAt(l.height) else Runtime.trap("no block");
  #confirmed { blockHeight = l.height; blockHash = b.hash; blockTime = HeaderValue.timeOf(b.value) };
};

func expect(s : Setup, url : Text, status : Nat16, body : Text) {
  let (code, got) = route(s, url);
  if (code != status or got != body) Runtime.trap(url # ": " # code.toText() # " " # got # "\nexpected " # status.toText() # " " # body);
};

func after(o : Out) : Text = "after=" # hex(o.0) # ":" # o.1.toText();

func gone(s : Setup, o : Out) = expect(s, UTXO # "?" # after(o), 400, after(o) # " is not an unspent output of this address (spent since the page before?): start over");

func drop<T>(xs : [T], n : Nat) : [T] = xs.sliceToArray(Nat.min(n, xs.size()), xs.size());

// The block that holds `txid`, if its txids are complete.
func heightIn(s : Setup, txid : Blob) : ?Nat = do ? { s.w.chain.indexedTxLocation(txid)!.height };

// SCRIPT's typed query, all of its UTXOs in one page, from `r`.
func viewWith(r : Query.Reads) : Query.ScriptUtxos = switch (Query.utxos(r, SHA, SCRIPT, null, Query.UTXO_LIMIT)) {
  case (#ok u) u;
  case (#err e) Runtime.trap(debug_show e);
};

func view(s : Setup) : Query.ScriptUtxos = viewWith(reads(s, Query.REPLY_BYTES));

func outOf(u : Query.Utxo) : Out = (u.txid, u.vout.toNat(), u.value.toNat());

// UTXO `o` of the set in SCRIPT's typed query: its spender there.
func spenderIn(u : Query.ScriptUtxos, o : Out) : ?Query.Spender {
  let ?x = u.utxos.find(func(x : Query.Utxo) : Bool = outOf(x) == o) else Runtime.trap("not a UTXO of the set: " # hex(o.0) # ":" # o.1.toText());
  x.spender;
};

// SCRIPT's typed query has the route's list `outs`: the mempool's outputs
// (`mempool.utxos`, each with the block that holds it, if one does), then
// the set's UTXOs without a spender. Each set UTXO with one is one that a
// live transaction spends: the route leaves it out.
func expectView(s : Setup, outs : [Out]) {
  let u = view(s);
  let ?m = u.mempool else Runtime.trap("no mempool");
  let mine = m.utxos.map<Query.MempoolUtxo, Out>(func o = (o.txid, o.vout.toNat(), o.value.toNat()));
  let unspent = u.utxos.filter(func(x : Query.Utxo) : Bool = x.spender == null).map<Query.Utxo, Out>(outOf);
  let got = mine.concat(unspent);
  if (got != outs) Runtime.trap("the typed query's list: " # debug_show got # "\nexpected " # debug_show outs);
  assert not m.more;
  for (o in m.utxos.values()) assert o.height == heightIn(s, o.txid);
  for (x in u.utxos.values()) switch (x.spender) {
    case (?sp) assert sp.height == heightIn(s, sp.txid) and sp.txid != x.txid;
    case null {};
  };
};

// SCRIPT's list is `outs`, whole and in pages of every size, each from the
// last output of the page before; and the typed query's.
func expectPages(s : Setup, outs : [Out]) {
  expectView(s, outs);
  expect(s, UTXO, 200, listOf(s, outs));
  for (limit in Nat.range(1, outs.size() + 2)) {
    var from = 0;
    while (from < outs.size()) {
      let cursor = if (from == 0) "" else "&" # after(outs[from - 1]);
      expect(s, UTXO # "?limit=" # limit.toText() # cursor, 200, listOf(s, outs.sliceToArray(from, Nat.min(from + limit, outs.size()))));
      from += limit;
    };
  };
  if (outs.size() > 0) expect(s, UTXO # "?" # after(outs[outs.size() - 1]), 200, "[]");
};

suite(
  "UTXO lists with the mempool",
  func() {
    test(
      "spent in the mempool: left out; the script it pays lists the output, unconfirmed",
      func() {
        let s = setup(3);
        let (c0, c1, c2) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        expect(s, UTXO, 200, listOf(s, [c2, c1, c0]));
        expect(s, OTHERS, 200, "[]");
        let t = spend([c1], [(400_000, OTHER), (500_000, OTHER)]);
        expectOutcomes(upload(s, [t.full]), ["admitted"]);
        expectPages(s, [c2, c0]);
        // A script without UTXOs in the set: by its address too.
        let body = "[{\"txid\":\"" # hex(t.txid) # "\",\"vout\":1,\"status\":{\"confirmed\":false},\"value\":500000},{\"txid\":\"" # hex(t.txid) # "\",\"vout\":0,\"status\":{\"confirmed\":false},\"value\":400000}]";
        expect(s, OTHERS, 200, body);
        let ?a = Address.fromScript(Address.MAINNET, OTHER) else Runtime.trap("no address");
        expect(s, "/api/address/" # a # "/utxo", 200, body);
        expect(s, OTHERS # "?" # after((t.txid, 1, 0)), 200, listOf(s, [(t.txid, 0, 400_000)]));
        // The spent coin is still a place in the list to go on from.
        expect(s, UTXO # "?" # after(c1), 200, listOf(s, [c0]));
        // The typed query has the set's, and the mempool's part apart: the
        // spent coin with its spender.
        switch (Query.utxos(reads(s, Query.REPLY_BYTES), SHA, SCRIPT, null, 10)) {
          case (#ok u) {
            assert u.utxos.size() == 3 and (do ? { u.mempool!.spent_count }) == ?1 and (do ? { u.mempool!.funded_count }) == ?0;
            assert spenderIn(u, c1) == ?{ txid = t.txid; vin = 0; height = null };
            assert spenderIn(u, c0) == null and spenderIn(u, c2) == null;
            assert (do ? { u.mempool!.utxos.size() }) == ?0;
          };
          case (#err e) Runtime.trap(debug_show e);
        };
        // Without a mempool, the set's alone.
        let r = Esplora.handle(s.w.chain, s.w.raw, ?s.w.eng(), SHA, func() = "", { method = "GET"; url = UTXO; headers = []; body = "" });
        assert r.status_code == 200 and r.body.decodeUtf8() == ?listOf(s, [c2, c1, c0]);
      },
    );
    test(
      "funded and spent at once, in the mempool too: every page, every cursor",
      func() {
        let s = setup(6);
        let cs = s.coins.map<W.Coin, Out>(func c = inOf(c));
        let t1 = spend([cs[5]], [(100_000, SCRIPT), (200_000, OTHER), (300_000, SCRIPT), (390_000, SCRIPT)]);
        let t2 = pay([cs[2]], 1_000);
        expectOutcomes(upload(s, [t1.full, t2.full]), ["admitted", "admitted"]);
        let t3 = spend([(t1.txid, 2, 300_000)], [(100_000, OTHER), (190_000, SCRIPT)]);
        // The newest first: T2, then T1's, the highest vout first.
        let (o3, o2, o13, o12, o10) : (Out, Out, Out, Out, Out) = ((t3.txid, 1, 190_000), (t2.txid, 0, AMOUNT - 1_000), (t1.txid, 3, 390_000), (t1.txid, 2, 300_000), (t1.txid, 0, 100_000));
        let set = [cs[4], cs[3], cs[1], cs[0]];
        expectPages(s, [o2, o13, o12, o10].concat(set));
        // T3 spends T1's output 2 (its vout 1 comes back to the script).
        expectOutcomes(upload(s, [t3.full]), ["admitted"]);
        let all = [o3, o2, o13, o10].concat(set);
        expectPages(s, all);
        // A cursor spent since, in the mempool: the list goes on where it
        // was, an output of the mempool or of the set.
        expect(s, UTXO # "?" # after(o12), 200, listOf(s, drop(all, 3)));
        expect(s, UTXO # "?" # after(cs[5]), 200, listOf(s, set));
        expect(s, UTXO # "?" # after(cs[2]), 200, listOf(s, [cs[1], cs[0]]));
        // No place in this list: another script's output, no such output,
        // no such transaction.
        gone(s, (t1.txid, 1, 0));
        gone(s, (t1.txid, 4, 0));
        gone(s, (t1.txid, 4_294_967_295, 0));
        gone(s, (s.w.tip, 0, 0));
        expect(s, UTXO # "?limit=0", 200, "[]");
      },
    );
    test(
      "conflicting versions: the list is the counted one's",
      func() {
        let s = setup(2);
        let (c0, c1) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // X and Y share coin 0; X spends coin 1 too. Both pay the script.
        let x = pay([c0, c1], 1_000);
        let y = pay([c0], 20_000);
        let (ox, oy) : (Out, Out) = ((x.txid, 0, 2 * AMOUNT - 1_000), (y.txid, 0, AMOUNT - 20_000));
        expectOutcomes(upload(s, [x.full]), ["admitted"]);
        expectPages(s, [ox]);
        // Y outranks X: X's output goes, and coin 1, which only X spends,
        // is back.
        expectOutcomes(upload(s, [y.full]), ["admitted"]);
        assert has(s, x.txid) and statusOf(s, y.txid) == ?#pending;
        expectPages(s, [oy, c1]);
        // A page that ended with X's output goes on after it.
        expect(s, UTXO # "?" # after(ox), 200, listOf(s, [c1]));
        // X's child, not counted either, neither spends nor funds.
        let c = pay([ox], 1_000);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        expectPages(s, [oy, c1]);
        // A version that outranks Y and pays another: only what it spends.
        let z = spend([c0, c1], [(AMOUNT, OTHER)]);
        expectOutcomes(upload(s, [z.full]), ["admitted"]);
        expectPages(s, []);
        expect(s, OTHERS, 200, listOf(s, [(z.txid, 0, AMOUNT)]));
      },
    );
    test(
      "a block the set hasn't applied: the list after it, before and after",
      func() {
        let s = setup(6);
        let cs = s.coins.map<W.Coin, Out>(func c = inOf(c));
        let t1 = spend([cs[5]], [(100_000, SCRIPT), (200_000, OTHER), (300_000, SCRIPT), (390_000, SCRIPT)]);
        let t2 = pay([cs[2]], 1_000);
        let t3 = spend([(t1.txid, 2, 300_000)], [(100_000, OTHER), (190_000, SCRIPT)]);
        // M, and X, which outranks it: both pay the script.
        let m = pay([cs[4]], 500);
        let x = pay([cs[4]], 50_000);
        expectOutcomes(upload(s, [m.full, t1.full, t2.full, t3.full]), ["admitted", "admitted", "admitted", "admitted"]);
        expectOutcomes(upload(s, [x.full]), ["admitted"]);
        let (o3, o2, o13, o12, o10) : (Out, Out, Out, Out, Out) = ((t3.txid, 1, 190_000), (t2.txid, 0, AMOUNT - 1_000), (t1.txid, 3, 390_000), (t1.txid, 2, 300_000), (t1.txid, 0, 100_000));
        let (om, ox) : (Out, Out) = ((m.txid, 0, AMOUNT - 500), (x.txid, 0, AMOUNT - 50_000));
        let set = [cs[3], cs[1], cs[0]];
        expectPages(s, [ox, o3, o2, o13, o10].concat(set));
        // Coin 4: X spends it, unconfirmed.
        assert spenderIn(view(s), cs[4]) == ?{ txid = x.txid; vin = 0; height = null };
        // A block holds T2, M and T1, in this order, which isn't the
        // mempool's: M's output is listed, not X's; T3 stays.
        let b = s.w.blockOf([(t2, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (m, [(AMOUNT - 500 : Nat, SCRIPT)], 500), (t1, [(100_000, SCRIPT), (200_000, OTHER), (300_000, SCRIPT), (390_000, SCRIPT)], 10_000)], W.p2wpkh(81), true);
        let all = [o3, o13, o10, om, o2].concat(set);
        func check() {
          expectPages(s, all);
          // After an output of the block, spent in the mempool.
          expect(s, UTXO # "?" # after(o12), 200, listOf(s, drop(all, 2)));
        };
        assert has(s, x.txid) and statusIn(s, m.txid) != #unconfirmed;
        check();
        // Coin 4 now: M, in the block.
        let ?hb = heightIn(s, m.txid) else Runtime.trap("no block");
        assert spenderIn(view(s), cs[4]) == ?{ txid = m.txid; vin = 0; height = ?hb };
        switch (view(s).mempool) {
          case (?mp) assert mp.utxos.find(func(o : Query.MempoolUtxo) : Bool = o.txid == m.txid) == ?{ txid = m.txid; vout = 0; value = (AMOUNT - 500 : Nat).toNat64(); height = ?hb };
          case null assert false;
        };
        // Applied: the same list, M's and T1's outputs the set's now.
        ignore s.w.upload(b, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, x.txid) and not has(s, m.txid) and has(s, t3.txid);
        check();
        gone(s, ox);
      },
    );
    test(
      "more than two blocks to apply: what they hold, each transaction looked up",
      func() {
        let s = setup(3);
        let (c0, c1, c2) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        let a = pay([c1], 1_000);
        let b = pay([c2], 1_000);
        let c = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full, c.full]), ["admitted", "admitted", "admitted"]);
        let (ob, oc) : (Out, Out) = ((b.txid, 0, AMOUNT - 1_000), (c.txid, 0, AMOUNT - 2_000));
        expectPages(s, [oc, ob, c0]);
        let outs = [(AMOUNT - 1_000 : Nat, SCRIPT)];
        let blocks = [
          s.w.blockOf([(b, outs, 1_000)], W.p2wpkh(91), true),
          s.w.blockOf([(a, outs, 1_000)], W.p2wpkh(92), true),
          s.w.blockOf([], W.p2wpkh(93), true),
        ];
        expectPages(s, [oc, ob, c0]);
        for (x in blocks.values()) {
          ignore s.w.upload(x, 10, 10_000_000);
          s.w.notHalted();
          expectPages(s, [oc, ob, c0]);
        };
        assert has(s, c.txid) and not has(s, a.txid) and not has(s, b.txid);
      },
    );
    test(
      "a block applied one input or output at a time: the same list at every pause",
      func() {
        let s = setup(7);
        let cs = s.coins.map<W.Coin, Out>(func c = inOf(c));
        // T spends three coins and has four outputs, three of them the
        // script's, one spent by C, its child.
        let outs : [B.Out] = [(100_000, SCRIPT), (200_000, OTHER), (300_000, SCRIPT), (2_390_000, SCRIPT)];
        let t = spend([cs[5], cs[1], cs[3]], outs);
        let c = pay([(t.txid, 2, 300_000)], 1_000);
        // L shares only T's last input, and has an input of its own: a
        // version that loses to T, but not by T's first input. D is its
        // child.
        let l = pay([cs[3], cs[2]], 1_000);
        let d = pay([out0(l, 2 * AMOUNT - 1_000)], 1_000);
        // P pays the script, and is mined after T. Only T pays OTHER.
        let p = pay([cs[6]], 1_000);
        expectOutcomes(upload(s, [t.full, c.full, p.full]), ["admitted", "admitted", "admitted"]);
        expectOutcomes(upload(s, [l.full]), ["admitted"]);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        let (oc, op) : (Out, Out) = ((c.txid, 0, 299_000), (p.txid, 0, AMOUNT - 1_000));
        let (t3, t2, t0) : (Out, Out, Out) = ((t.txid, 3, 2_390_000), (t.txid, 2, 300_000), (t.txid, 0, 100_000));
        let b = s.w.blockOf([(t, outs, 10_000), (p, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(84), true);
        let all = [oc, op, t3, t0, cs[4], cs[2], cs[0]];
        func check() {
          expectPages(s, all);
          expect(s, OTHERS, 200, listOf(s, [(t.txid, 1, 200_000)]));
          // After T's output that C spends.
          expect(s, UTXO # "?" # after(t2), 200, listOf(s, drop(all, 3)));
          // The typed query: T's coins the set still has, T's input each;
          // T's output 2, once the set has it, C's.
          let u = view(s);
          for ((o, by, vin) in [(cs[5], t.txid, 0), (cs[1], t.txid, 1), (cs[3], t.txid, 2), (t2, c.txid, 0)].values()) {
            switch (u.utxos.find(func(x : Query.Utxo) : Bool = outOf(x) == o)) {
              case (?x) assert (do ? { x.spender!.txid }) == ?by and (do ? { x.spender!.vin }) == ?vin;
              case null {};
            };
          };
        };
        check();
        let w = s.w;
        B.uploadWtxids(SHA, w.raw, w.chain, w.eng(), b);
        ignore B.get(B.pushBoth(SHA, w.raw, w.chain, w.eng(), b.hash, 0, b.txs.map<B.Tx, RawBlocks.Entry>(func x = #whole(x.full))));
        // Where the pauses fell in T: (inputs, outputs) done.
        var within : [(Nat, Nat)] = [];
        while (w.raw.workPending(w.chain, w.eng())) {
          assert w.raw.step(w.chain, SHA, w.eng(), B.steps(1)) == null;
          switch (w.eng().state.block) {
            case (?x) if (x.applied == 1) switch (x.cursor) {
              case (?at) within := within.concat([(at.input, at.output)]);
              case null {};
            };
            case null {};
          };
          check();
        };
        w.notHalted();
        assert [(1, 0), (2, 0), (3, 0), (3, 1), (3, 2), (3, 3)].all(func(x : (Nat, Nat)) : Bool = within.any(func(y : (Nat, Nat)) : Bool = x == y));
        assert not has(s, t.txid) and not has(s, l.txid) and not has(s, d.txid) and has(s, c.txid);
      },
    );
    test(
      "the routes' stop: a 503 wherever it falls, never a short list",
      func() {
        let s = setup(6);
        let cs = s.coins.map<W.Coin, Out>(func c = inOf(c));
        let t = pay([cs[5]], 1_000);
        let n = pay([cs[0]], 1_000);
        expectOutcomes(upload(s, [t.full, n.full]), ["admitted", "admitted"]);
        s.pool.stopEvery := 1;
        var asked = 0;
        let (code, whole) = routeStopping(s, UTXO, func() { asked += 1; false });
        assert code == 200 and whole == listOf(s, [(n.txid, 0, AMOUNT - 1_000), (t.txid, 0, AMOUNT - 1_000), cs[4], cs[3], cs[2], cs[1]]);
        // Each of the mempool's outputs and each of the set's six asks.
        assert asked >= 8;
        let all = asked;
        for (k in Nat.range(0, all)) {
          var left = k;
          let (c, body) = routeStopping(s, UTXO, func() : Bool { if (left == 0) return true; left -= 1; false });
          if (c != 503 or not body.contains(#text "Unavailable: the mempool view took more instructions")) Runtime.trap("stopped after " # k.toText() # ": " # Nat16.toText(c) # " " # body);
        };
        // Nothing of the mempool's to read: never asked.
        expect(s, OTHERS, 200, "[]");
        assert routeStopping(s, OTHERS, func() = true) == (200, "[]");
        assert entryOf(s, t.txid).fee == 1_000;
      },
    );
    test(
      "the typed query: confirmed outputs an unconfirmed transaction spends, and what it pays back",
      func() {
        // As bc1qeaz8f8…: two confirmed outputs, a transaction of the
        // mempool spending both, paying the address back at vout 1.
        let s = setup(3);
        let (c0, c1, c2) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        let t = spend([c0, c2], [(1_988_000, OTHER), (11_225, SCRIPT)]);
        expectOutcomes(upload(s, [t.full]), ["admitted"]);
        let back : Out = (t.txid, 1, 11_225);
        expectPages(s, [back, c1]);
        let u = view(s);
        assert u.count == 3 and u.balance == 3 * AMOUNT and u.utxos.size() == 3;
        assert spenderIn(u, c0) == ?{ txid = t.txid; vin = 0; height = null };
        assert spenderIn(u, c2) == ?{ txid = t.txid; vin = 1; height = null };
        assert spenderIn(u, c1) == null;
        switch (u.mempool) {
          case (?m) {
            assert m.utxos == [{ txid = t.txid; vout = 1 : Nat32; value = 11_225 : Nat64; height = null }] and not m.more;
            assert m.tx_count == 1 and m.txids == [t.txid] and m.funded_sum == 11_225 and m.spent_sum == 2 * AMOUNT;
          };
          case null assert false;
        };
        // A page from a cursor: the same spenders, the same mempool.
        switch (Query.utxos(reads(s, Query.REPLY_BYTES), SHA, SCRIPT, ?{ txid = c2.0; vout = c2.1.toNat32() }, 1)) {
          case (#ok p) {
            assert p.utxos.size() == 1 and outOf(p.utxos[0]) == c1 and p.utxos[0].spender == null and p.next == ?{ txid = c1.0; vout = c1.1.toNat32() };
            assert (do ? { p.mempool!.utxos }) == (do ? { u.mempool!.utxos });
          };
          case (#err e) Runtime.trap(debug_show e);
        };
        // A script the mempool doesn't touch: an empty mempool part.
        switch (Query.utxos(reads(s, Query.REPLY_BYTES), SHA, Sign.p2wpkh(0x0b5e), null, 10)) {
          case (#ok o) assert o.utxos.size() == 0 and o.mempool == ?{ funded_count = 0; funded_sum = 0; spent_count = 0; spent_sum = 0; tx_count = 0; txids = []; utxos = []; more = false };
          case (#err e) Runtime.trap(debug_show e);
        };
        // Without a mempool: the set's, no spenders.
        let alone = viewWith(Query.Reads(s.w.chain, s.w.raw, ?s.w.eng(), Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = 0), null));
        assert alone.mempool == null and alone.utxos.all(func(x : Query.Utxo) : Bool = x.spender == null) and alone.utxos.size() == 3;
      },
    );
    test(
      "the typed query: at most MEMPOOL_UTXOS of the mempool's outputs, `more` past them",
      func() {
        let s = setup(1);
        let n = Query.MEMPOOL_UTXOS + 1;
        let outs = Array.tabulate<B.Out>(n, func(_) = (19_000, SCRIPT));
        let t = spend([inOf(s.coins[0])], outs);
        expectOutcomes(upload(s, [t.full]), ["admitted"]);
        // The highest vout first: n - 1 down to 1, vout 0 past the cap.
        let ?m = view(s).mempool else Runtime.trap("no mempool");
        assert m.more and m.utxos.size() == Query.MEMPOOL_UTXOS;
        for (i in m.utxos.keys()) assert m.utxos[i] == { txid = t.txid; vout = (n - 1 - i : Nat).toNat32(); value = 19_000 : Nat64; height = null };
        // The route lists them all.
        let (code, body) = route(s, UTXO);
        assert code == 200 and body == listOf(s, Array.tabulate<Out>(n, func i = (t.txid, n - 1 - i, 19_000)));
        // One spent in the mempool: the rest fit.
        let c = spend([(t.txid, 0, 19_000)], [(18_000, OTHER)]);
        expectOutcomes(upload(s, [c.full]), ["admitted"]);
        expectView(s, Array.tabulate<Out>(n - 1, func i = (t.txid, n - 1 - i, 19_000)));
      },
    );
    test(
      "the typed query's budget: all of the mempool's part or none",
      func() {
        let s = setup(4);
        let cs = s.coins.map<W.Coin, Out>(func c = inOf(c));
        let t = spend([cs[0], cs[1]], [(1_000_000, OTHER), (990_000, SCRIPT)]);
        let n = pay([cs[3]], 1_000);
        expectOutcomes(upload(s, [t.full, n.full]), ["admitted", "admitted"]);
        let whole = view(s);
        let ?m = whole.mempool else Runtime.trap("no mempool");
        assert m.utxos.size() == 2 and whole.utxos.size() == 4;
        // The page's bytes, then the mempool's outputs, then the spenders.
        let need = 64 * 4 + Query.MEMPOOL_UTXO_BYTES * 2 + Query.SPENDER_BYTES * 3;
        for (b in Nat.range(0, need + 1)) {
          let u = viewWith(reads(s, b));
          if (b < need) {
            if (u.mempool != null or u.utxos.any(func(x : Query.Utxo) : Bool = x.spender != null)) Runtime.trap("a part at " # b.toText() # " bytes");
          } else assert u == whole;
        };
        // The view's stop, wherever it falls: none of it.
        s.pool.stopEvery := 1;
        var asked = 0;
        assert viewWith(readsStopping(s, Query.REPLY_BYTES, func() { asked += 1; false })) == whole;
        assert asked > 0;
        for (k in Nat.range(0, asked)) {
          var left = k;
          let u = viewWith(readsStopping(s, Query.REPLY_BYTES, func() : Bool { if (left == 0) return true; left -= 1; false }));
          if (u.mempool != null or u.utxos.any(func(x : Query.Utxo) : Bool = x.spender != null)) Runtime.trap("stopped after " # k.toText() # ": a part");
          assert u.utxos.size() == 4 and u.count == 4;
        };
      },
    );
  },
);
