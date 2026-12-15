// @testmode wasi
// Tests for the typed query's parts (Query.mo; main.mo's `get`) on
// synthetic worlds (support/World), against what each world knows and
// against the Esplora routes, which read the same state:
//   - a window's transactions: every field from the bytes, each input's
//     prevout the coin the world spent, the fee, each output's spent flag
//     from the set; the same prevouts and fee as `/tx/:txid` (its JSON
//     rebuilt from the typed answer); a block's pages, which hold the same
//     records, and their `next`;
//   - where the answers stop: a block below the window, before the index,
//     the block in progress, a halted set, bytes the raw buffer let go;
//   - the budget: a page that ends early, a transaction over the bytes or
//     the instructions left (its prevouts or its spent flags left out);
//   - a script's UTXOs, paged with the cursor, as `/scripthash/:hash/utxo`;
//   - blocks and their fee fields, as `/blocks`.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";

import Json "mo:esplora/Json";
import Types "mo:esplora/Types";

import Address "mo:bitcoin-primitives/Address";
import Header "mo:bitcoin-primitives/Header";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import DeletionIndex "../src/block_explorer/DeletionIndex";
import Esplora "../src/block_explorer/Esplora";
import HeaderValue "../src/block_explorer/HeaderValue";
import Headers "../src/block_explorer/Headers";
import Query "../src/block_explorer/Query";
import RawBlocks "../src/block_explorer/RawBlocks";
import UndoLog "../src/block_explorer/UndoLog";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import W "support/World";

// --- Harness -------------------------------------------------------------

let SHA = Sha256.new(#sha256);

func be(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);
func p2wsh(seed : Nat) : Blob = B.join(["\00\20", B.fill(32, seed)]);
func p2pkh(seed : Nat) : Blob = B.join(["\76\a9\14", B.fill(20, seed), "\88\ac"]);
func p2tr(seed : Nat) : Blob = B.join(["\51\20", B.fill(32, seed)]);

// The reads of one query on world `w`, as main.mo's `get` makes them
// (the records synced first), with `budget`.
func readsWith(w : W.World, budget : Query.Budget) : Query.Reads {
  w.raw.syncSet(w.chain, ?w.eng());
  w.raw.hideMarked(?w.eng());
  w.raw.sync(w.chain);
  Query.Reads(w.chain, w.raw, ?w.eng(), budget, null);
};

func reads(w : W.World) : Query.Reads = readsWith(w, Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = 0));

func stored(w : W.World, hash : Blob) : Chain.StoredBlock = switch (w.chain.byHashInternal(hash)) {
  case (?b) b;
  case null Runtime.trap("no block " # be(hash));
};

func parse(t : B.Tx) : BitcoinTx.Tx = switch (BitcoinTx.parse(t.full)) {
  case (#ok x) x;
  case (#err e) Runtime.trap(e);
};

func bodyOf(t : Query.Tx) : Query.TxBody = switch (t.body) {
  case (#ok x) x;
  case (#err e) Runtime.trap("no body: " # debug_show e);
};

func show(e : ?Query.Error) : Text = debug_show e;

func coinsSpent(coins : [W.Coin]) : [(Nat, Blob)] = coins.map<W.Coin, (Nat, Blob)>(func(c) = (c.amount, c.script));

// The typed answer `q` is transaction `t` of block `b`, at `pos`, which
// spent `spent` (empty for a coinbase): its fields from its bytes, its
// prevouts, its fee, and each output's spent flag as the set has it. And
// its JSON, rebuilt from `q`, is `/tx/:txid`'s.
func expectTx(w : W.World, q : Query.Tx, t : B.Tx, pos : Nat, spent : [(Nat, Blob)], b : B.Blk) {
  let p = parse(t);
  let x = bodyOf(q);
  assert q.txid == t.txid;
  switch (q.block) {
    case (?l) assert l.hash == b.hash and l.height == b.height and l.position == pos;
    case null Runtime.trap("no block");
  };
  assert x.version == p.version and x.locktime == p.locktime and x.size == p.size and x.weight == p.weight;
  assert x.inputs.size() == p.inputs.size() and x.outputs.size() == p.outputs.size();
  if (q.prevouts_missing != null or q.spent_missing != null) Runtime.trap("missing: " # show(q.prevouts_missing) # " " # show(q.spent_missing));
  for (k in x.inputs.keys()) {
    let i = x.inputs[k];
    assert i.prev_txid == p.inputs[k].prevTxid and i.prev_vout == p.inputs[k].prevVout;
    assert i.sequence == p.inputs[k].sequence and i.script_sig == p.inputs[k].scriptSig and i.witness == p.witnesses[k];
    if (pos == 0) assert i.prevout == null else switch (i.prevout) {
      case (?o) assert o.value.toNat() == spent[k].0 and o.script == spent[k].1;
      case null Runtime.trap("no prevout for input " # k.toText());
    };
  };
  var inSum = 0;
  for ((a, _) in spent.values()) inSum += a;
  var outSum = 0;
  let f = switch (q.index) { case (?f) f; case null Runtime.trap("no index") };
  for (v in x.outputs.keys()) {
    let o = x.outputs[v];
    assert o.value == p.outputs[v].value and o.script == p.outputs[v].script;
    outSum += o.value.toNat();
    let unspent = w.engine.set.has(f, v) or (o.script.size() > 0 and o.script[0] == 0x6a);
    assert o.spent == ?(not unspent);
  };
  if (pos == 0) assert q.fee == null else assert q.fee == ?(inSum - outSum : Nat);
  // The route's JSON, from the typed prevouts and fee.
  let sb = stored(w, b.hash);
  let rebuilt : Types.Tx = {
    txid = q.txid;
    tx = p;
    prevouts = x.inputs.map<Query.Input, ?Types.TxOut>(func(i) = do ? { let o = i.prevout!; { value = o.value.toNat(); script = o.script } });
    fee = switch (q.fee) { case (?n) n; case null 0 };
    status = #confirmed { blockHeight = b.height; blockHash = b.hash; blockTime = HeaderValue.timeOf(sb.value) };
  };
  let r = Esplora.handle(w.chain, w.raw, ?w.eng(), SHA, func() = "", { method = "GET"; url = "/api/tx/" # be(t.txid); headers = []; body = "" });
  let route = switch (r.body.decodeUtf8()) { case (?s) s; case null "" };
  if (r.status_code != 200 or route != Json.tx(Address.MAINNET, rebuilt)) Runtime.trap("the route's JSON differs:\n  " # route # "\n  " # Json.tx(Address.MAINNET, rebuilt));
};

func pageOf(r : { #ok : Query.TxPage; #err : Query.Error }) : Query.TxPage = switch r {
  case (#ok p) p;
  case (#err e) Runtime.trap("page: " # debug_show e);
};

// A world with a block of 31 transactions: transaction 1 spends two
// coins, 2 to 30 one each, of every script type, some with a witness.
// Returns the block, and what each transaction spent.
func world31() : (W.World, B.Blk, [[(Nat, Blob)]]) {
  let w = W.World(12, 0);
  func script(i : Nat) : Blob = switch (i % 4) {
    case 0 p2wpkh(i);
    case 1 p2wsh(i);
    case 2 p2pkh(i);
    case _ p2tr(i);
  };
  for (i in Nat.range(0, 31)) ignore w.fund(script(i));
  let coins = w.takeWhere(func(_) = true, 31);
  let spent = List.empty<[(Nat, Blob)]>();
  spent.add([]);
  let paid = List.empty<W.Paid>();
  spent.add(coinsSpent([coins[0], coins[1]]));
  paid.add(w.pay([coins[0], coins[1]], [(coins[0].amount + coins[1].amount - 2_000 : Nat, p2wpkh(500)), (0, "\6a\01\07")], ?3, 0));
  for (i in Nat.range(2, 31)) {
    let c = coins[i];
    spent.add(coinsSpent([c]));
    paid.add(w.pay([c], [(c.amount - 1_000 - i : Nat, script(600 + i)), (500, script(700 + i))], if (i % 3 == 0) ?(i % 5 + 1) else null, i));
  };
  let b = w.blockOf(paid.toArray(), p2wpkh(800), true);
  ignore w.upload(b, 10, 1_000);
  w.notHalted();
  (w, b, spent.toArray());
};

// --- Transactions ---------------------------------------------------------

suite(
  "Query: transactions",
  func() {
    test(
      "a window's transactions: fields, prevouts, fee, spent flags, as /tx/:txid; then an output spent",
      func() {
        let (w, b, spent) = world31();
        for (i in b.txs.keys()) expectTx(w, Query.tx(reads(w), b.txs[i].txid), b.txs[i], i, spent[i], b);
        // Spend output 1 of transaction 5 in the next block: its flag.
        let c = w.takeWhere(func(c) = c.txid == b.txs[5].txid and c.vout == 1, 1);
        assert c.size() == 1;
        let t = w.pay(c, [(c[0].amount - 100 : Nat, p2wpkh(900))], null, 0);
        let b2 = w.blockOf([t], p2wpkh(901), false);
        ignore w.upload(b2, 10, 1_000);
        w.notHalted();
        let q = Query.tx(reads(w), b.txs[5].txid);
        assert bodyOf(q).outputs[1].spent == ?true and bodyOf(q).outputs[0].spent == ?false;
        expectTx(w, q, b.txs[5], 5, spent[5], b);
        expectTx(w, Query.tx(reads(w), t.0.txid), t.0, 1, coinsSpent(c), b2);
      },
    );

    test(
      "a block's pages: the same records, `max` of them, `next` where the next starts",
      func() {
        let (w, b, _) = world31();
        let sb = stored(w, b.hash);
        let all = List.empty<Query.Tx>();
        var start = 0;
        var pages = 0;
        label walk loop {
          let p = pageOf(Query.page(reads(w), sb, start, 7));
          assert p.start == start and p.txs.size() == Nat.min(7, 31 - start : Nat);
          for (t in p.txs.values()) all.add(t);
          pages += 1;
          switch (p.next) {
            case (?n) { assert n == start + 7; start := n };
            case null break walk;
          };
        };
        assert pages == 5 and all.size() == 31;
        for (i in Nat.range(0, 31)) {
          let one = Query.tx(reads(w), b.txs[i].txid);
          assert all.at(i) == one;
        };
        // The whole block in one page; a start past the last; a page of
        // none, whose `next` would be its start.
        assert pageOf(Query.page(reads(w), sb, 0, 1_000)).txs.size() == 31;
        assert Query.page(reads(w), sb, 31, 10) == #err(#invalid("start index out of range: the block has 31 transactions"));
        assert Query.page(reads(w), sb, 0, 0) == #err(#invalid("max is 0: a page holds at least one transaction"));
      },
    );

    test(
      "a coinbase: no prevouts, no fee; an unknown txid; a malformed one",
      func() {
        let (w, b, _) = world31();
        let q = Query.tx(reads(w), b.txs[0].txid);
        expectTx(w, q, b.txs[0], 0, [], b);
        assert bodyOf(q).inputs[0].prevout == null and q.fee == null;
        let unknown = Query.tx(reads(w), B.fill(32, 77));
        assert unknown.block == null and unknown.body == #err(#not_found("Transaction not in the best chain's indexed blocks"));
        assert Query.tx(reads(w), "\01\02").body == #err(#invalid("a txid is 32 bytes, 2 given"));
        // A list of them, in the order asked, up to TXS_LIMIT.
        switch (Query.txs(reads(w), [B.fill(32, 77), b.txs[0].txid])) {
          case (#ok l) assert l.size() == 2 and l[0] == unknown and l[1] == q;
          case (#err _) assert false;
        };
        let many = Array.tabulate<Blob>(Query.TXS_LIMIT + 1, func(_) = b.txs[0].txid);
        assert Query.txs(reads(w), many) == #err(#invalid("at most 100 txids a query, 101 given"));
        switch (Query.txs(reads(w), many.sliceToArray(0, Query.TXS_LIMIT))) {
          case (#ok l) assert l.size() == Query.TXS_LIMIT;
          case (#err _) assert false;
        };
        // A list with a malformed txid: refused whole, none echoed.
        assert Query.txs(reads(w), [b.txs[0].txid, B.fill(1_000, 1)]) == #err(#invalid("txid 1: a txid is 32 bytes, 1000 given"));
        // A block of one transaction, a start past it.
        let one = w.fund(p2wpkh(990));
        assert Query.page(reads(w), stored(w, one.hash), 1, 10) == #err(#invalid("start index out of range: the block has 1 transaction"));
      },
    );

    test(
      "where prevouts stop: below the window, before the index; a halted set; coinbases at any height",
      func() {
        let w = W.World(12, 0);
        w.window(3, UndoLog.RING_BYTES);
        for (i in Nat.range(0, 2)) ignore w.fund(p2wpkh(1 + i));
        let coins = w.takeWhere(func(_) = true, 1);
        let t = w.pay(coins, [(coins[0].amount - 1_000 : Nat, p2wpkh(10))], null, 0);
        let b3 = w.blockOf([t], p2wpkh(11), false);
        ignore w.upload(b3, 10, 1_000);
        expectTx(w, Query.tx(reads(w), t.0.txid), t.0, 1, coinsSpent(coins), b3);
        for (i in Nat.range(0, 3)) ignore w.fund(p2wpkh(20 + i));
        assert w.log.floor == 3;
        // Below the window: the body, the spent flags, no prevouts.
        let q = Query.tx(reads(w), t.0.txid);
        assert q.prevouts_missing == ?#not_found("Prevouts not available: block 3 is older than the last blocks the UTXO set applied (its undo log's window, blocks 4 and up), whose spent outputs are kept; coinbases are served at any height");
        assert q.fee == null and q.spent_missing == null;
        assert bodyOf(q).inputs[0].prevout == null and bodyOf(q).outputs[0].spent == ?false;
        // Its block's page says the same for each.
        let p = pageOf(Query.page(reads(w), stored(w, b3.hash), 0, 25));
        assert p.txs.size() == 2 and p.txs[1].prevouts_missing == q.prevouts_missing and p.txs[0].prevouts_missing == null;
        expectTx(w, Query.tx(reads(w), b3.txs[0].txid), b3.txs[0], 0, [], b3);

        // The index made after block 3 (step 1g's upgrade).
        let u = W.World(12, 0);
        for (i in Nat.range(0, 2)) ignore u.fund(p2wpkh(1 + i));
        let us = u.takeWhere(func(_) = true, 2);
        let t3 = u.pay([us[0]], [(us[0].amount - 1_000 : Nat, p2wpkh(10))], null, 0);
        let u3 = u.blockOf([t3], p2wpkh(11), false);
        ignore u.upload(u3, 10, 1_000);
        u.index := DeletionIndex.forLog(u.log);
        assert Query.tx(reads(u), t3.0.txid).prevouts_missing == ?#not_found("Prevouts not available: the deletion index covers no block yet (it began at step 1g's upgrade, with the next block the UTXO set applies)");
        ignore u.fund(p2wpkh(30));
        assert Query.tx(reads(u), t3.0.txid).prevouts_missing == ?#not_found("Prevouts not available: block 3 is older than the deletion index, which covers blocks 4 and up (it began at step 1g's upgrade, and covers the whole window 100 blocks later)");
        // A halted set: neither prevouts nor spent flags.
        u.engine.halt("a test's halt");
        let h = Query.tx(reads(u), t3.0.txid);
        assert h.prevouts_missing == ?#unavailable("the UTXO set halted: a test's halt");
        assert h.spent_missing == ?#unavailable("the UTXO set halted: a test's halt");
        assert bodyOf(h).outputs[0].spent == null;
      },
    );

    test(
      "the block in progress: before the cursor answered, from it on unavailable",
      func() {
        let w = W.World(12, 0);
        for (i in Nat.range(0, 3)) ignore w.fund(p2wpkh(1 + i));
        let cs = w.takeWhere(func(_) = true, 3);
        let ts = cs.map<W.Coin, W.Paid>(func(c) = w.pay([c], [(c.amount - 1_000 : Nat, p2wpkh(50))], null, 0));
        let b = w.blockOf(ts, p2wpkh(51), false);
        // Paused in transaction 2: 4 steps are the coinbase's output and
        // transaction 1's input and output, and transaction 2's input.
        let entries = b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        ignore B.get(B.pushStep(SHA, w.raw, w.chain, w.eng(), b.hash, 0, entries, B.steps(4)));
        expectTx(w, Query.tx(reads(w), ts[0].0.txid), ts[0].0, 1, coinsSpent([cs[0]]), b);
        let later = #unavailable("the UTXO set hasn't applied this transaction yet (block 4; the newest applied block is 3)");
        let q = Query.tx(reads(w), ts[1].0.txid);
        assert q.prevouts_missing == ?later and q.spent_missing == ?later and bodyOf(q).size == parse(ts[1].0).size;
        let p = pageOf(Query.page(reads(w), stored(w, b.hash), 0, 10));
        assert p.txs.size() == 4 and p.txs[1].prevouts_missing == null and p.txs[2].prevouts_missing == ?later and p.txs[3].spent_missing == ?later;
        // Asked for in one query, the later one first: its "not yet" is its
        // own, not the earlier one's.
        switch (Query.txs(reads(w), [ts[1].0.txid, ts[0].0.txid])) {
          case (#ok l) {
            assert l[0].prevouts_missing == ?later;
            expectTx(w, l[1], ts[0].0, 1, coinsSpent([cs[0]]), b);
          };
          case (#err e) Runtime.trap(debug_show e);
        };
        ignore B.drain(SHA, w.raw, w.chain, w.eng(), 1_000);
        w.notHalted();
        expectTx(w, Query.tx(reads(w), ts[2].0.txid), ts[2].0, 3, coinsSpent([cs[2]]), b);
      },
    );

    test(
      "bytes the raw buffer let go: no body, the page lists the txids; the coinbase from the stored coinbases",
      func() {
        let w = W.World(12, 0);
        w.raw := RawBlocks.newStateWithRing(0, 2_000);
        for (i in Nat.range(0, 2)) ignore w.fund(p2wpkh(1 + i));
        let cs = w.takeWhere(func(_) = true, 2);
        let ts = cs.map<W.Coin, W.Paid>(func(c) = w.pay([c], [(c.amount - 1_000 : Nat, p2wpkh(60))], null, 0));
        let b = w.blockOf(ts, p2wpkh(61), false);
        ignore w.upload(b, 10, 1_000);
        for (i in Nat.range(0, 20)) ignore w.fund(p2wpkh(70 + i));
        w.notHalted();
        assert w.raw.txBytes(b.hash, 1) == null;
        let q = Query.tx(reads(w), ts[0].0.txid);
        switch (q.body) {
          case (#err(#not_found t)) assert t.startsWith(#text "Raw transaction not stored");
          case _ Runtime.trap("a body: " # debug_show q.body);
        };
        assert q.block != null and q.index != null;
        let p = pageOf(Query.page(reads(w), stored(w, b.hash), 0, 10));
        assert p.txs.size() == 3 and p.next == null;
        assert p.txs[1].txid == ts[0].0.txid and p.txs[1].body == q.body;
        assert bodyOf(p.txs[0]).outputs.size() == 1;
      },
    );
  },
);

// --- The budget -----------------------------------------------------------

suite(
  "Query: the budget",
  func() {
    test(
      "reply bytes: a page ends early, the first transaction comes whatever; one over the bytes left has no body",
      func() {
        let (w, b, _) = world31();
        let sb = stored(w, b.hash);
        // About three transactions' bounds (each about 400 bytes).
        let p = pageOf(Query.page(readsWith(w, Query.Budget(1_500, Query.INSTRUCTIONS, func() = 0)), sb, 1, 25));
        assert p.txs.size() >= 1 and p.txs.size() < 5;
        assert p.next == ?(1 + p.txs.size());
        for (t in p.txs.values()) assert t.prevouts_missing == null and t.spent_missing == null;
        // No bytes left: the page holds its first, without a body.
        let z = pageOf(Query.page(readsWith(w, Query.Budget(0, Query.INSTRUCTIONS, func() = 0)), sb, 0, 25));
        assert z.txs.size() == 1 and z.next == ?1;
        switch (z.txs[0].body) {
          case (#err(#too_large t)) assert t.contains(#text "ask for it in a query of its own");
          case _ Runtime.trap("a body: " # debug_show z.txs[0].body);
        };
      },
    );

    test(
      "instructions: prevouts and spent flags left out when their estimate is over what is left",
      func() {
        // A transaction of 10 inputs and 30 outputs, and one after it.
        let w = W.World(12, 0);
        for (i in Nat.range(0, 11)) ignore w.fund(p2wpkh(1 + i));
        let coins = w.takeWhere(func(_) = true, 11);
        let ten = Array.tabulate<W.Coin>(10, func(i) = coins[i]);
        let t = w.pay(ten, Array.tabulate<B.Out>(30, func(i) = (10_000 + i, p2wpkh(100 + i))), null, 0);
        let t2 = w.pay([coins[10]], [(coins[10].amount - 1_000 : Nat, p2wpkh(200))], null, 0);
        let b = w.blockOf([t, t2], p2wpkh(201), false);
        ignore w.upload(b, 10, 1_000);
        w.notHalted();
        let size = parse(t.0).size;
        // Room for the body: not for 10 prevouts, nor 30 spent flags.
        let left = Query.COST_TX + Query.COST_BYTE * size + 10_000;
        assert left < 10 * Query.COST_INPUT and left < 30 * Query.COST_OUTPUT;
        let used = Query.INSTRUCTIONS - Nat64.fromNat(left);
        func tight() : Query.Reads = readsWith(w, Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = used));
        let q = Query.tx(tight(), t.0.txid);
        switch (q.prevouts_missing, q.spent_missing) {
          case (?#too_large(a), ?#too_large(c)) {
            assert a.startsWith(#text "Prevouts not read: 10 inputs") and a.contains(#text "query of its own");
            assert c.startsWith(#text "Spent flags not read: 30 outputs");
          };
          case _ Runtime.trap(show(q.prevouts_missing) # " " # show(q.spent_missing));
        };
        assert q.fee == null and bodyOf(q).inputs[0].prevout == null and bodyOf(q).outputs[0].spent == null;
        assert bodyOf(q).size == size;
        // A page with that budget (the counter stands still here): its
        // first transaction so; the next, whose estimate fits, whole.
        let p = pageOf(Query.page(tight(), stored(w, b.hash), 1, 25));
        assert p.txs.size() == 2 and p.next == null and p.txs[0] == q;
        assert p.txs[1].prevouts_missing == null and p.txs[1].spent_missing == null;
        // With all of it: whole.
        expectTx(w, Query.tx(reads(w), t.0.txid), t.0, 1, coinsSpent(ten), b);
        assert pageOf(Query.page(reads(w), stored(w, b.hash), 1, 25)).txs.size() == 2;
      },
    );

    test(
      "spent scripts over the bytes left: the prevouts are left out as they are read; a page's later transaction not at all",
      func() {
        // 20 outputs of 9,990-byte long scripts, spent by one transaction,
        // after one that spends a short one.
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(5));
        let payouts = Array.tabulate<B.Out>(20, func(i) = (1_000_000, B.join(["\51", B.fill(32, 900 + i), B.fill(9_957, i)])));
        let first = w.nextF;
        let b1 = w.block(payouts, [], false);
        w.received(b1.txs[0].txid, first, payouts);
        ignore w.upload(b1, 10, 10_000_000);
        w.notHalted();
        let coins = w.takeWhere(func(c) = c.txid == b1.txs[0].txid, 20);
        let small = w.takeWhere(func(c) = c.script == p2wpkh(5), 1);
        assert coins.size() == 20 and small.size() == 1;
        let s = w.pay(small, [(small[0].amount - 1_000 : Nat, p2wpkh(8))], null, 0);
        let t = w.pay(coins, [(20 * 1_000_000 - 10_000 : Nat, p2wpkh(9))], null, 0);
        let b2 = w.blockOf([s, t], p2wpkh(10), false);
        ignore w.upload(b2, 10, 10_000_000);
        w.notHalted();
        func budget(n : Nat) : Query.Reads = readsWith(w, Query.Budget(n, Query.INSTRUCTIONS, func() = 0));
        let over = ?#too_large("Prevouts not read: their scripts are over the bytes this query had left; ask for the transaction in a query of its own");
        let q = Query.tx(budget(100_000), t.0.txid);
        assert q.prevouts_missing == over;
        expectTx(w, Query.tx(reads(w), t.0.txid), t.0, 2, coinsSpent(coins), b2);
        // The bytes it takes: its body's bound, and each prevout's fixed
        // bytes and script. One byte short, none.
        let need = Query.bodyBytes(parse(t.0).size) + 20 * Query.PREVOUT_BYTES + 20 * 9_990;
        assert Query.tx(budget(need - 1 : Nat), t.0.txid).prevouts_missing == over;
        assert Query.tx(budget(need), t.0.txid) == Query.tx(reads(w), t.0.txid);
        // A page from the short one: it, then not the long one, whose
        // estimate fit but whose scripts don't. The next page starts at it,
        // and holds it as `tx` does.
        let sb = stored(w, b2.hash);
        let p = pageOf(Query.page(budget(100_000), sb, 1, 25));
        assert p.txs.size() == 1 and p.next == ?2 and p.txs[0].prevouts_missing == null;
        let p2 = pageOf(Query.page(budget(100_000), sb, 2, 25));
        assert p2.txs.size() == 1 and p2.next == null and p2.txs[0] == q;
      },
    );
  },
);

// --- UTXOs and blocks -------------------------------------------------------

suite(
  "Query: a script's UTXOs; blocks",
  func() {
    test(
      "UTXOs newest first in pages, as /scripthash/:hash/utxo; the cursor; an unknown script; a spent cursor",
      func() {
        let w = W.World(12, 0);
        let a = p2wpkh(7);
        for (i in Nat.range(0, 5)) ignore w.fund(p2wpkh(1 + i));
        // 12 UTXOs of `a` in 4 blocks.
        for (k in Nat.range(0, 4)) {
          let c = w.takeWhere(func(c) = c.script != a, 1);
          let t = w.pay(c, [(1_000 + k, a), (2_000 + k, a), (3_000 + k, a)], null, k);
          ignore w.upload(w.blockOf([t], p2wpkh(20 + k), false), 10, 1_000);
          w.notHalted();
        };
        let r = reads(w);
        let all = switch (Query.utxos(r, SHA, a, null, 100)) { case (#ok x) x; case (#err e) Runtime.trap(debug_show e) };
        assert all.count == 12 and all.utxos.size() == 12 and all.next == null and all.height == w.height and all.in_progress == null;
        var sum = 0;
        for (u in all.utxos.values()) sum += u.value.toNat();
        assert all.balance == sum;
        // The route's order and values.
        let d = Sha256.new(#sha256);
        d.writeBlob(a);
        let route = Esplora.handle(w.chain, w.raw, ?w.eng(), SHA, func() = "", { method = "GET"; url = "/api/scripthash/" # Header.bytesToHex(d.sum()) # "/utxo"; headers = []; body = "" });
        let json = switch (route.body.decodeUtf8()) { case (?s) s; case null "" };
        // In the same order: each item found, after the one before.
        var at = 0;
        for (u in all.utxos.values()) {
          let item = "{\"txid\":\"" # be(u.txid) # "\",\"vout\":" # u.vout.toText() # ",";
          let pre = switch (json.split(#text item).next()) { case (?x) x.size(); case null json.size() };
          assert pre < json.size() and pre >= at and json.contains(#text (item # "\"status\""));
          at := pre + 1;
        };
        // Pages of 5 with the cursor: the same 12.
        let paged = List.empty<Query.Utxo>();
        var after : ?Query.Outpoint = null;
        label pages loop {
          let p = switch (Query.utxos(reads(w), SHA, a, after, 5)) { case (#ok x) x; case (#err e) Runtime.trap(debug_show e) };
          for (u in p.utxos.values()) paged.add(u);
          switch (p.next) { case (?n) after := ?n; case null break pages };
        };
        assert paged.toArray() == all.utxos;
        // A script with none; a cursor spent since.
        switch (Query.utxos(reads(w), SHA, p2wpkh(999), null, 10)) {
          case (#ok x) assert x.count == 0 and x.balance == 0 and x.utxos.size() == 0 and x.next == null;
          case (#err e) Runtime.trap(debug_show e);
        };
        let gone = all.utxos[0];
        let c = w.takeWhere(func(c) = c.txid == gone.txid and c.vout == gone.vout.toNat(), 1);
        ignore w.upload(w.blockOf([w.pay(c, [(c[0].amount - 100 : Nat, p2wpkh(40))], null, 0)], p2wpkh(41), false), 10, 1_000);
        w.notHalted();
        assert Query.utxos(reads(w), SHA, a, ?{ txid = gone.txid; vout = gone.vout }, 5) == #err(#invalid("the cursor is not an unspent output of this script (spent since the page before?): start over"));
        // A set that can't be read.
        w.engine.halt("a test's halt");
        assert Query.utxos(reads(w), SHA, a, null, 5) == #err(#unavailable("the UTXO set halted: a test's halt"));
      },
    );

    test(
      "blocks from a height down, with the records' size, weight and fees; by tip, height and hash",
      func() {
        let (w, b, _) = world31();
        let list = Query.blocks(w.chain, w.raw, ?w.eng(), null, 5);
        assert list.size() == 5 and list[0].height == w.height and list[0].hash == b.hash;
        let r = w.record(b.height);
        assert list[0].tx_count == ?31 and list[0].size == ?r.size and list[0].weight == ?r.weight;
        // The rates as the record has them, not rounded to whole sat/vB.
        assert list[0].fees == ?{ total = r.fees; rates = r.feeRates };
        for (i in Nat.range(1, 5)) assert list[i].height + i == w.height;
        // From a height; past the tip; near genesis.
        assert Query.blocks(w.chain, w.raw, ?w.eng(), ?3, 10).size() == 4;
        assert Query.blocks(w.chain, w.raw, ?w.eng(), ?1_000, 2)[0].height == w.height;
        assert Query.blocks(w.chain, w.raw, ?w.eng(), null, 1_000).size() == Nat.min(Query.BLOCKS_LIMIT, w.height + 1);
        // Fee fields from `ratesFrom` on, as /blocks.
        w.ratesFrom := b.height + 1;
        assert Query.blocks(w.chain, w.raw, ?w.eng(), null, 1)[0].fees == null;
        // The block by id.
        func hashOf(x : ?Chain.StoredBlock) : ?Blob = do ? { x!.hash };
        assert hashOf(Query.blockAt(w.chain, #tip)) == ?b.hash;
        assert hashOf(Query.blockAt(w.chain, #height(b.height))) == ?b.hash;
        assert hashOf(Query.blockAt(w.chain, #hash(b.hash))) == ?b.hash;
        assert hashOf(Query.blockAt(w.chain, #hash("\00"))) == null;
        assert hashOf(Query.blockAt(w.chain, #height(1_000))) == null;
        // A hash no block can have, on a chain of production key width (28
        // bytes): null, where the header trie's lookup used to trap.
        let p = Chain.fromRootHex("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c", Headers.KEY_SIZE);
        assert hashOf(Query.blockAt(p, #hash(B.fill(32, 7)))) == null;
        assert hashOf(Query.blockAt(p, #hash(p.tipBlock().hash))) == ?p.tipBlock().hash;
      },
    );
  },
);
