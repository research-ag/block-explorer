// The outputs a transaction of the undo log's window spent (step 1g;
// docs/utxo-set-spec.md, "Spent outputs of recent transactions" under
// "Undo log"): each input's amount and script, for `/tx/:txid` and
// `/block/:hash/txs` (Esplora's `prevout` and the fee).
//
// Finding an input's record: the transaction's start offset in its block's
// log, then its inputs' Removed records in input order. Every input logs
// exactly one Removed record, and an Address deleted record follows its
// Removed record when the input emptied its address; a transaction's
// outputs are logged after its inputs. The Removed record holds the amount
// and the address record's key K; the script is the payload of the first
// "Address deleted K" after it within the window (DeletionIndex), or else
// the live record at K.
//
// Reads, per input: its Removed record and the record after it, which is
// the Address deleted record when the input emptied its address (most do:
// no search then); else a search of the index from the transaction's
// block up to the newest, which most blocks' filters answer without a
// binary search, and either a log record or one lookup in an address map;
// plus a long script from the allocator. The caller checks that the set
// can be read, that the transaction is applied, and that its block and
// every later one are
// indexed (DeletionIndex.coveredFrom).

import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";

import BlockEngine "BlockEngine";
import DeletionIndex "DeletionIndex";
import UndoLog "UndoLog";
import UtxoSet "UtxoSet";

module {

  public type Spent = { amount : Nat; script : Blob };

  // The Address deleted record at `at`, before `end`, if it deleted the
  // record at `key` in map `other`: the input whose Removed record is just
  // before it emptied its address, and this is the first deletion of the
  // key after it, found without the index.
  func deletedNext(log : UndoLog.State, at : Nat64, end : Nat64, key : Blob, other : Bool) : ?{ typ : Nat8; payload : Blob } {
    if (at >= end or log.peek(at).0 != UndoLog.DELETED) return null;
    switch (log.read(at).0) {
      case (#deleted d) if (d.key == key and d.other == other) ?{ typ = d.typ; payload = d.payload } else null;
      case _ null;
    };
  };

  // What `of` gives: the spent outputs; an error, which means the log
  // doesn't hold what applying the transaction logged (a bug, not a
  // state); or, once the spent scripts' hex passed the budget, its length
  // so far (the scripts are read no further).
  public type Outcome = { #ok : [Spent]; #err : Text; #over : Nat };

  // The outputs transaction `pos` (not the coinbase) of block log `l`
  // spent, one per input in input order; `outpoints` are the inputs'
  // outpoints as (F, vout), which each Removed record's key must match.
  // `budget` bounds the spent scripts' hex (twice their bytes), which a
  // JSON writes: a long script has up to 10,000 bytes.
  public func of(en : BlockEngine.Engine, reader : DeletionIndex.Reader, l : UndoLog.BlockLog, pos : Nat, outpoints : [(Nat, Nat)], budget : Nat) : Outcome {
    let log = en.log;
    let set = en.state.set;
    let where_ = "transaction " # pos.toText() # " of block " # l.height.toText();
    if (pos == 0 or pos >= l.begun) return #err(where_ # " has no records in the log");
    let start = l.start + l.txStarts[pos].toNat64();
    let end = if (pos + 1 < l.begun) l.start + l.txStarts[pos + 1].toNat64() else l.end;
    let out = List.empty<Spent>();
    var hex = 0;
    var at = start;
    while (out.size() < outpoints.size()) {
      if (at >= end) return #err(where_ # ": " # out.size().toText() # " Removed records for " # outpoints.size().toText() # " inputs");
      let (kind, n) = log.peek(at);
      if (kind == UndoLog.REMOVED) {
        let x = switch (log.read(at).0) {
          case (#removed x) x;
          case _ return #err(where_ # ": a record that peeks as Removed");
        };
        let i = out.size();
        if (UtxoSet.outpointOf(x.key) != outpoints[i]) return #err(where_ # ", input " # i.toText() # ": the Removed record is another output's");
        let script = switch (deletedNext(log, at + n.toNat64(), end, x.address, x.other)) {
          case (?d) set.scriptOfPayload(d.typ, d.payload);
          case null switch (reader.firstAfter(l.height, (at - l.start).toNat(), x.address, x.other)) {
            case (?(h, offset)) {
              let ?dl = log.at(h) else return #err(where_ # ", input " # i.toText() # ": no log at " # h.toText());
              switch (log.read(dl.start + offset.toNat64()).0) {
                case (#deleted d) set.scriptOfPayload(d.typ, d.payload);
                case _ return #err(where_ # ", input " # i.toText() # ": the index points at a record that isn't Address deleted");
              };
            };
            case null switch (set.recordAt(x.other, x.address)) {
              case (?r) set.scriptOf(r);
              case null return #err(where_ # ", input " # i.toText() # ": its address record is gone and no deletion is logged");
            };
          };
        };
        hex += 2 * script.size();
        if (hex > budget) return #over(hex);
        out.add({ amount = x.amount; script });
      } else if (kind != UndoLog.DELETED) {
        return #err(where_ # ": " # out.size().toText() # " Removed records before its outputs, for " # outpoints.size().toText() # " inputs");
      };
      at += n.toNat64();
    };
    #ok(out.toArray());
  };

};
