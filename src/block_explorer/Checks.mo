// The checks query (main.mo's `script_checks`, step 2b in
// docs/utxo-set-spec.md): a transaction's signature checks, as the mempool
// of step 2c will collect them, for the transactions whose prevouts the
// explorer serves (the rule in "Spent outputs of recent transactions":
// the undo log's window that the deletion index covers).
//
// Each input's scripts run in bitcoin-primitives' interpreter
// (Interpreter.verifyInput), which collects the checks instead of
// verifying them (spec, "Collecting the checks"): an ECDSA or Schnorr
// check is a key, a signature hash and a signature; a legacy
// CHECKMULTISIG is one unit; a taproot script path's commitment is a
// check of its own. Every collected check must pass for the input to be
// valid; the verifier canister (verifier/) says whether each does, and
// its Candid `Check` is this one. An input whose scripts fail whatever
// its signatures says why (Core's error name), with no checks.
//
// With each input its instructions (the interpreter's run, by the
// performance counter), and with each transaction the instructions to
// read it and its prevouts and to compute its shared signature-hash data
// (Interpreter.context): the mainnet figures for "Cost".
//
// Paging, as the typed query's (Query.mo): a query may take 5B
// instructions and reply 3 MiB, and the legacy signature hash grows with
// the square of a transaction's size (a 100 kB transaction of P2PKH
// inputs takes 4.75B), so an answer ends where the budget (Query.Budget)
// runs out, and `next` says where to go on: a transaction and its input.
// An input is started only when its estimate (`estimate`) fits what is
// left; the first input of a query always is, unless even a fresh query
// couldn't take it (#too_large). A transaction answered in parts reads its
// prevouts and computes its shared data in each.
//
// Free and public: it changes no state, and stays after 2b as the
// mainnet regression check of the interpreter (spec, "2b").

import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Check "mo:bitcoin-primitives/Check";
import Interpreter "mo:bitcoin-primitives/Interpreter";
import Script "mo:bitcoin-primitives/Script";

import Chain "Chain";
import Esplora "Esplora";
import Query "Query";

module {

  // ------------------------------------------------------------------
  // Candid types.
  // ------------------------------------------------------------------

  // As the verifier's (verifier/verifier.did) and bitcoin-primitives'
  // Check.mo: #ecdsa, #schnorr, #multisig (legacy CHECKMULTISIG, the keys
  // and the signatures with their hashes), #taptweak (a taproot script
  // path's commitment).
  public type Check = Check.Check;

  // What to answer, with Core's script verification flags (null: Core's
  // standard flags, Interpreter.STANDARD):
  //   - #txid: one transaction (internal byte order), from input `input`;
  //   - #block: a page of a canonical block's transactions from
  //     `position` (the coinbase, 0, runs no scripts: a page from 0 starts
  //     at 1), up to `max` of them (at most 1,000), the first from input
  //     `input`.
  public type Request = {
    tx : {
      #txid : Blob;
      #block : { id : Query.BlockId; position : Nat; max : Nat };
    };
    input : Nat;
    flags : ?Nat32;
  };

  // An input: what it spends (`kind`, see `kindOf`); its checks, or the
  // error that fails its scripts whatever its signatures (Core's name);
  // the interpreter's instructions on it.
  public type Input = {
    kind : Text;
    result : { #ok : [Check]; #err : Text };
    instructions : Nat64;
  };

  // A transaction's inputs from `start`, as many as the budget allowed (at
  // least one in the first transaction of an answer). `read`: the
  // instructions to read its bytes, parse it and read its prevouts;
  // `context`: to compute its shared signature-hash data. Both are spent
  // again in each part of a transaction answered in parts.
  public type TxChecks = {
    txid : Blob;
    position : Nat;
    size : Nat;
    weight : Nat;
    input_count : Nat;
    start : Nat;
    inputs : [Input];
    read : Nat64;
    context : Nat64;
  };

  // Where an answer ends: the transaction and its input to ask for next.
  public type Cursor = { position : Nat; input : Nat };

  // The block, the flags the scripts ran with, the transactions in block
  // order, and `next`: where to go on, null when nothing is left (with
  // #txid, of that transaction; with #block, of the block).
  public type Reply = {
    height : Nat;
    hash : Blob;
    flags : Nat32;
    txs : [TxChecks];
    next : ?Cursor;
  };

  public type Response = { #ok : Reply; #err : Query.Error };

  // ------------------------------------------------------------------
  // Estimates.
  // ------------------------------------------------------------------

  // An input's interpreter run, besides its legacy signature hashes and
  // the bytes it executes: measured 0.1M (P2TR key path) to 1.2M (P2SH
  // 2-of-3), the first input of a transaction more (Appendix A,
  // "Calibration, step 2a").
  public let COST_INPUT_RUN : Nat = 2_000_000;

  // A legacy signature hash, per byte of the transaction: the whole
  // transaction is serialized and hashed for each one, about 70
  // instructions a byte (7M an input at 100 kB, step 2a).
  public let COST_SIGHASH_BYTE : Nat = 100;

  // A byte of an input's scriptSig and witness: parsed, pushed, and in
  // segwit hashed for each signature.
  public let COST_SCRIPT_BYTE : Nat = 1_000;

  // A transaction's bytes read and parsed, and its shared signature-hash
  // data: per byte; and each prevout read (Query.COST_INPUT).
  public let COST_TX_BYTE : Nat = 1_000;

  // A byte of the scripts a transaction spends: read from the deletion
  // index, and hashed once into BIP341's sha_scriptpubkeys over all of
  // them (sha2's Digest: 131 a byte). The interpreter hashes them lazily,
  // for the first taproot signature hash without ANYONECANPAY, so each
  // taproot input's estimate carries it until its cache holds the hash.
  public let COST_SPENT_BYTE : Nat = 200;

  // Reply bytes, besides the checks': an input's record and a
  // transaction's.
  public let INPUT_BYTES : Nat = 64;
  public let TX_BYTES : Nat = 128;

  // Every flag bit Core's standard flags and SIGPUSHONLY use
  // (Interpreter.STANDARD | Interpreter.SIGPUSHONLY).
  public let KNOWN_FLAGS : Nat32 = 0x1f_ffff;

  // Core's GetSigOpCount(fAccurate = true): CHECKSIG and CHECKSIGVERIFY
  // count 1, CHECKMULTISIG and CHECKMULTISIGVERIFY the key count before
  // them (OP_1 to OP_16), else 20. It stops at a push past the end.
  public func sigops(script : Blob) : Nat {
    let size = script.size();
    var n = 0;
    var i = 0;
    var last : Nat8 = 0xff;
    while (i < size) {
      let op = script[i];
      i += 1;
      if (op <= 0x4e) {
        var len = 0;
        if (op <= 0x4b) {
          len := op.toNat();
        } else {
          let k : Nat = if (op == 0x4c) 1 else if (op == 0x4d) 2 else 4;
          if ((size - i : Nat) < k) return n;
          var j = k;
          while (j > 0) { j -= 1; len := len * 256 + script[i + j].toNat() };
          i += k;
        };
        if (len > (size - i : Nat)) return n;
        i += len;
      } else if (op == 0xac or op == 0xad) {
        n += 1;
      } else if (op == 0xae or op == 0xaf) {
        n += if (last >= 0x51 and last <= 0x60) (last - 0x50 : Nat8).toNat() else 20;
      };
      last := op;
    };
    n;
  };

  // The instructions input `k` of `tx`, spending `prev`, may take: the
  // run, a legacy signature hash of the whole transaction for each sigop
  // of its legacy scripts (scriptSig, the spent script, a P2SH redeem
  // script), and its scriptSig's and witness's bytes.
  public func estimate(tx : BitcoinTx.Tx, k : Nat, prev : Blob) : Nat {
    let scriptSig = tx.inputs[k].scriptSig;
    var legacy = sigops(scriptSig) + sigops(prev);
    if (Script.isP2sh(prev)) switch (Script.lastPush(scriptSig)) {
      case (?redeem) legacy += sigops(redeem);
      case null {};
    };
    COST_INPUT_RUN + legacy * COST_SIGHASH_BYTE * tx.size + COST_SCRIPT_BYTE * (scriptSig.size() + witnessBytes(tx, k));
  };

  // The bytes of spent scripts a transaction may read when `room`
  // instructions are left for them: reading them and hashing them once.
  public func spentRoom(room : Nat) : Nat = room / COST_SPENT_BYTE;

  // The cost of hashing spent scripts of `bytes` bytes into a taproot
  // input's shared data: carried by each taproot input until it's done.
  public func sharedCost(bytes : Nat) : Nat = COST_SPENT_BYTE * bytes;

  // The reply bytes input `k`'s checks may take: a check is a key, a hash
  // and a signature, about twice a signature's bytes, which come from the
  // scriptSig, the witness or the spent script; a legacy signature hash of
  // 32 bytes for each sigop.
  public func estimateBytes(tx : BitcoinTx.Tx, k : Nat, prev : Blob) : Nat {
    let scriptSig = tx.inputs[k].scriptSig;
    INPUT_BYTES + 3 * (scriptSig.size() + witnessBytes(tx, k) + prev.size()) + 64 * (sigops(scriptSig) + sigops(prev));
  };

  func witnessBytes(tx : BitcoinTx.Tx, k : Nat) : Nat {
    if (k >= tx.witnesses.size()) return 0;
    var n = 0;
    for (item in tx.witnesses[k].values()) n += item.size() + 1;
    n;
  };

  // The reply bytes of checks `cs`: their blobs and Candid's framing.
  public func checksBytes(cs : [Check]) : Nat {
    var n = 0;
    for (c in cs.values()) {
      n += 8 + (
        switch c {
          case (#ecdsa x) x.key.size() + x.sighash.size() + x.sig.size() + 6;
          case (#schnorr x) x.key.size() + x.sighash.size() + x.sig.size() + 6;
          case (#multisig x) {
            var m = 4;
            for (key in x.keys.values()) m += key.size() + 2;
            for (s in x.sigs.values()) m += s.sighash.size() + s.sig.size() + 4;
            m;
          };
          case (#taptweak x) x.internal.size() + x.tweak.size() + x.output.size() + 8;
        }
      );
    };
    n;
  };

  // ------------------------------------------------------------------
  // What an input spends.
  // ------------------------------------------------------------------

  // A bare multisig script: OP_1..OP_16 first, CHECKMULTISIG last.
  func isMultisig(s : Blob) : Bool {
    let n = s.size();
    n >= 3 and s[0] >= 0x51 and s[0] <= 0x60 and s[n - 1 : Nat] == 0xae;
  };

  // A taproot spend is a script path when, without its annex (a last item
  // starting with 0x50, if there are two or more), two or more items are
  // left: the script and the control block.
  func isScriptPath(witness : [Blob]) : Bool {
    let n = witness.size();
    let annex = n >= 2 and witness[n - 1 : Nat].size() > 0 and witness[n - 1 : Nat][0] == 0x50;
    (if annex n - 1 : Nat else n) >= 2;
  };

  // The kind of an input, by the script it spends and, for P2SH and P2TR,
  // how: p2pkh, p2pk, multisig (bare), p2sh-p2wpkh, p2sh-p2wsh,
  // p2sh-multisig, p2sh (another redeem script), p2wpkh, p2wsh, p2tr-key,
  // p2tr-script, witness-unknown (another witness program), nonstandard.
  public func kindOf(prev : Blob, scriptSig : Blob, witness : [Blob]) : Text {
    if (Script.isP2pkh(prev)) return "p2pkh";
    if (Script.isP2wpkh(prev)) return "p2wpkh";
    if (Script.isP2wsh(prev)) return "p2wsh";
    if (Script.isP2tr(prev)) return if (isScriptPath(witness)) "p2tr-script" else "p2tr-key";
    if (Script.isP2sh(prev)) return switch (Script.lastPush(scriptSig)) {
      case (?r) if (Script.isP2wpkh(r)) "p2sh-p2wpkh" else if (Script.isP2wsh(r)) "p2sh-p2wsh" else if (isMultisig(r)) "p2sh-multisig" else "p2sh";
      case null "p2sh";
    };
    if (Script.isP2pk(prev)) return "p2pk";
    if (isMultisig(prev)) return "multisig";
    switch (Script.witnessProgram(prev)) {
      case (?_) "witness-unknown";
      case null "nonstandard";
    };
  };

  // ------------------------------------------------------------------
  // The query.
  // ------------------------------------------------------------------

  // Flags Core's interpreter asserts on: only known bits; WITNESS needs
  // P2SH; CLEANSTACK needs P2SH and WITNESS (Core's VerifyScript).
  public func flagsError(flags : Nat32) : ?Text {
    if (flags & (^KNOWN_FLAGS) != 0) return ?("unknown flag bits " # (flags & (^KNOWN_FLAGS)).toText());
    if (flags & Interpreter.WITNESS != 0 and flags & Interpreter.P2SH == 0) return ?"WITNESS needs P2SH";
    if (flags & Interpreter.CLEANSTACK != 0 and (flags & Interpreter.P2SH == 0 or flags & Interpreter.WITNESS == 0)) return ?"CLEANSTACK needs P2SH and WITNESS";
    null;
  };

  // The answer to `req`, read with `r`; `counter` is the call's
  // performance counter (main.mo), which `r`'s budget reads too.
  public func run(r : Query.Reads, counter : () -> Nat64, req : Request) : Response {
    let flags = switch (req.flags) { case (?f) f; case null Interpreter.STANDARD };
    switch (flagsError(flags)) {
      case (?e) return #err(#invalid("flags: " # e));
      case null {};
    };
    // The block, the first position and the txids to answer.
    let (b, first, txids, single) : (Chain.StoredBlock, Nat, [Blob], Bool) = switch (req.tx) {
      case (#txid t) {
        if (t.size() != 32) return #err(#invalid("a txid is 32 bytes, " # t.size().toText() # " given"));
        let ?l = r.chain.indexedTxLocation(t) else return #err(#not_found("Transaction not in the best chain's indexed blocks"));
        let ?b = r.chain.canonicalAt(l.height) else return #err(#not_found("Transaction not found"));
        if (l.position == 0) return #err(#invalid("a coinbase runs no scripts"));
        (b, l.position, [t], true);
      };
      case (#block q) {
        if (q.max == 0) return #err(#invalid("max is 0: a page holds at least one transaction"));
        let ?b = Query.blockAt(r.chain, q.id) else return #err(#not_found("Block not found"));
        if (not Chain.isOnCanonical(b)) return #err(#not_found("Block transactions are served for the best chain's blocks only"));
        let ?n = r.chain.txCountOf(b) else return #err(#not_found("Block transactions not indexed"));
        if (q.position >= n) return #err(#invalid("position out of range: the block has " # n.toText() # (if (n == 1) " transaction" else " transactions")));
        let start = Nat.max(q.position, 1);
        if (start >= n) return #ok { height = b.height; hash = b.hash; flags; txs = []; next = null };
        let count = Nat.min(Nat.min(q.max, Query.PAGE_LIMIT), n - start : Nat);
        (b, start, r.chain.blockTxidsOf(b, start, count), false);
      };
    };
    let sp = switch (r.spending(b, first)) {
      case (#ok sp) sp;
      case (#err e) return #err e;
    };
    let budget = r.budget;
    let out = List.empty<TxChecks>();
    var next : ?Cursor = null;
    label txs for (i in txids.keys()) {
      let pos = first + i;
      let isFirst = i == 0;
      if (not isFirst and not Esplora.appliedAt(r.raw, sp.en, b.height, pos)) {
        next := ?{ position = pos; input = 0 };
        break txs;
      };
      let t0 = counter();
      let bytes_ = switch (Esplora.rawTx(r.chain, r.raw, b, pos)) {
        case (#ok t) t;
        case (#err why) {
          if (isFirst) return #err(#not_found why);
          next := ?{ position = pos; input = 0 };
          break txs;
        };
      };
      let tx = switch (BitcoinTx.parse(bytes_)) {
        case (#ok t) t;
        case (#err e) return #err(#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " not parsed: " # e));
      };
      let nIn = tx.inputs.size();
      let start = if isFirst req.input else 0;
      if (start >= nIn) return #err(#invalid("input " # start.toText() # " out of range: the transaction has " # nIn.toText() # (if (nIn == 1) " input" else " inputs")));
      // Its prevouts and shared data, and its first input, must fit; the
      // first transaction's are read whatever the budget, as far as one
      // query can.
      let readCost = Query.COST_TX + COST_TX_BYTE * tx.size + Query.COST_INPUT * nIn;
      if (isFirst) {
        if (readCost > Query.INSTRUCTIONS.toNat()) return #err(#too_large("Prevouts not read: " # nIn.toText() # " inputs and " # tx.size.toText() # " bytes, over what one query can take"));
      } else {
        // Its prevouts' scripts are read below: the first input's estimate
        // without its spent script here, and with it before it runs.
        if (not budget.fits(TX_BYTES + INPUT_BYTES, readCost + estimate(tx, start, ""))) {
          next := ?{ position = pos; input = 0 };
          break txs;
        };
      };
      // Its spent scripts, as far as the instructions left can read and
      // hash them: the first transaction's, those of a fresh query.
      let left = if (isFirst) Query.INSTRUCTIONS.toNat() else budget.instructionsLeft();
      let room = if (left > readCost) spentRoom(left - readCost : Nat) else 0;
      let spent = switch (Esplora.spentOf(r.chain, b, pos, tx, sp, 2 * room)) {
        case (#ok(s, _)) s.map<{ amount : Nat; script : Blob }, BitcoinTx.Output>(func(o) = { value = o.amount.toNat64(); script = o.script });
        case (#over hex) {
          if (isFirst) return #err(#too_large("Prevouts not read: their scripts take over " # (hex / 2).toText() # " bytes, over what one query can read and hash"));
          next := ?{ position = pos; input = 0 };
          break txs;
        };
        case (#err e) return #err e;
      };
      var spentBytes = 0;
      for (o in spent.values()) spentBytes += o.script.size();
      // Hashed once, by a taproot input that computes a signature hash
      // without ANYONECANPAY, so not always the first one.
      let hashing = sharedCost(spentBytes);
      let t1 = counter();
      let ctx = Interpreter.context(tx, spent);
      let t2 = counter();
      budget.take(TX_BYTES);
      let inputs = List.empty<Input>();
      var k = start;
      label ins while (k < nIn) {
        let prev = spent[k].script;
        let taproot = Script.isP2tr(prev);
        let cost = estimate(tx, k, prev) + (if (taproot and ctx.cache.shaScripts == null) hashing else 0);
        if (isFirst and k == start) {
          // The first input of an answer runs whatever is left, but not
          // one that even a fresh query couldn't take.
          if (readCost + cost > Query.INSTRUCTIONS.toNat()) return #err(#too_large("Input " # k.toText() # " not run: about " # cost.toText() # " instructions by its estimate, over what one query can take"));
        } else if (not budget.fits(estimateBytes(tx, k, prev), cost)) break ins;
        let witness = if (k < tx.witnesses.size()) tx.witnesses[k] else [];
        let kind = kindOf(prev, tx.inputs[k].scriptSig, witness);
        let checks = List.empty<Check>();
        let c0 = counter();
        let ran = Interpreter.verifyInput(ctx, k, flags, checks);
        let instructions = counter() - c0;
        let result = switch ran {
          case (#ok) { let cs = checks.toArray(); budget.take(checksBytes(cs)); #ok cs };
          case (#err e) #err e;
        };
        inputs.add({ kind; result; instructions });
        budget.take(INPUT_BYTES + kind.size());
        k += 1;
      };
      // A later transaction whose first input didn't fit after all is
      // left for the next answer.
      if (inputs.size() == 0) {
        next := ?{ position = pos; input = start };
        break txs;
      };
      out.add({
        txid = txids[i];
        position = pos;
        size = tx.size;
        weight = tx.weight;
        input_count = nIn;
        start;
        inputs = inputs.toArray();
        read = t1 - t0;
        context = t2 - t1;
      });
      if (k < nIn) {
        next := ?{ position = pos; input = k };
        break txs;
      };
    };
    // A page that answered its last transaction whole: the next page, if
    // the block has more.
    if (next == null and not single) {
      let end = first + txids.size();
      switch (r.chain.txCountOf(b)) {
        case (?n) if (end < n) next := ?{ position = end; input = 0 };
        case null {};
      };
    };
    #ok { height = b.height; hash = b.hash; flags; txs = out.toArray(); next };
  };

};
