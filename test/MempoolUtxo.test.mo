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
//   - the routes' stop, and no mempool.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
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

// SCRIPT's list is `outs`, whole and in pages of every size, each from the
// last output of the page before.
func expectPages(s : Setup, outs : [Out]) {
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
        // The typed query has the set's, and the mempool's part apart.
        switch (Query.utxos(reads(s, Query.REPLY_BYTES), SHA, SCRIPT, null, 10)) {
          case (#ok u) assert u.utxos.size() == 3 and (do ? { u.mempool!.spent_count }) == ?1 and (do ? { u.mempool!.funded_count }) == ?0;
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
  },
);
