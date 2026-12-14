// The per-transaction record (step 2f; spec "Per-transaction record").
//
// One stable Region, kept forever: a 4-byte record for each transaction
// the raw upload applies, from the first block applied after 2f's upgrade
// on. Record i belongs to the transaction at F₀ + i (F₀: the F of the
// first block the Region covers), so the records are dense and found in
// O(1).
//
// A record, a little-endian Nat32:
//   - bits 0–23, seconds pending: our first-seen time of the block minus
//     the transaction's, 0 if we saw it only after the block's header;
//     NOT_SEEN for the coinbase and the transactions we never had,
//     LONGER for one pending longer than MAX_SECONDS;
//   - bits 24–31, the history flags: bits 0–3 the earlier versions it
//     replaced (capped at 15), bit 4 it replaced or beat a double-spend,
//     bit 5 it was mined with another witness than we first saw, bit 6 it
//     signaled replaceability (BIP125), bit 7 reserved (0).
//
// Starts and ends:
//   - The Region starts at a coinbase: while F₀ isn't set, the records of
//     a block's other transactions are skipped (a block in progress at
//     the upgrade has none). The first coinbase written sets F₀.
//   - An undo truncates the Region to the undone block's first F (the
//     mempool copies the records of a block applied whole back first). A
//     truncation at or below F₀ empties the Region and clears F₀: the next
//     coinbase written sets it again, since the new branch's blocks need
//     not start at the old F₀.

import Int "mo:core/Int";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Region "mo:core/Region";

import PR "../PR";
import Prof "../Prof";
import Runtime "mo:core/Runtime";

module {

  // The seconds pending a record holds: 3 bytes less the two reserved
  // values, about 194 days.
  public let MAX_SECONDS : Nat = 0xFF_FFFD;
  // The reserved values of the seconds pending.
  let LONGER : Nat32 = 0xFF_FFFE;
  let NOT_SEEN : Nat32 = 0xFF_FFFF;

  // The earlier versions a record counts, at most.
  public let MAX_REPLACED : Nat = 15;

  let FLAG_DOUBLE_SPEND : Nat32 = 0x10;
  let FLAG_OTHER_WITNESS : Nat32 = 0x20;
  let FLAG_RBF : Nat32 = 0x40;

  // One region page = 64 KiB: 16,384 records.
  let PAGE : Nat64 = 65536;

  // How long a transaction was pending before its block: seconds (0 when
  // seen only after the block's header arrived), longer than
  // MAX_SECONDS, or not seen before the block.
  public type Pending = { #seconds : Nat; #longer; #not_seen };

  // A record, decoded: the reads' shape (Query.TxRecord).
  public type Record = {
    pending : Pending;
    // The earlier versions it replaced, capped at MAX_REPLACED.
    replaced : Nat;
    // It replaced or beat a double-spend (other outputs), not just a fee
    // bump.
    double_spend : Bool;
    // It was mined with another witness than we first saw.
    other_witness : Bool;
    // It signaled replaceability (BIP125).
    rbf : Bool;
  };

  // The history a record carries back into the mempool after an undo
  // (Mempool's `Returning`, `Entry.carried`): bits 0–5 of the flags.
  public type History = { replaced : Nat; double_spend : Bool; other_witness : Bool };

  public let NO_HISTORY : History = { replaced = 0; double_spend = false; other_witness = false };

  public func historyOf(r : Record) : History = {
    replaced = r.replaced;
    double_spend = r.double_spend;
    other_witness = r.other_witness;
  };

  // Two histories of one transaction, merged: the larger count, either's
  // flags.
  public func merge(a : History, b : History) : History = {
    replaced = Nat.max(a.replaced, b.replaced);
    double_spend = a.double_spend or b.double_spend;
    other_witness = a.other_witness or b.other_witness;
  };

  // A record of a transaction we never had: its replaceability only.
  public func notSeen(rbf : Bool) : Record = {
    pending = #not_seen;
    replaced = 0;
    double_spend = false;
    other_witness = false;
    rbf;
  };

  // `first`: F₀ and the height of its block, null while the Region waits
  // for its first coinbase; `count`: the records.
  public type State = {
    // Gate A's profiler (Prof.mo).
    prof : Prof.Prof;
    region : Region.Region;
    var first : ?{ f : Nat; height : Nat };
    var count : Nat;
  };

  public func new() : State = newIn(Prof.off());

  public func newIn(prof : Prof.Prof) : State = { prof; region = Region.new(); var first = null; var count = 0 };

  // ---------------------------------------------------------------------
  // The encoding.
  // ---------------------------------------------------------------------

  public func encode(r : Record) : Nat32 {
    let pending : Nat32 = switch (r.pending) {
      case (#seconds s) if (s > MAX_SECONDS) LONGER else s.toNat32();
      case (#longer) LONGER;
      case (#not_seen) NOT_SEEN;
    };
    var flags : Nat32 = Nat.min(r.replaced, MAX_REPLACED).toNat32();
    if (r.double_spend) flags |= FLAG_DOUBLE_SPEND;
    if (r.other_witness) flags |= FLAG_OTHER_WITNESS;
    if (r.rbf) flags |= FLAG_RBF;
    pending | (flags << 24);
  };

  public func decode(x : Nat32) : Record {
    let p = x & 0xFF_FFFF;
    let flags = x >> 24;
    {
      pending = if (p == NOT_SEEN) #not_seen else if (p == LONGER) #longer else #seconds(p.toNat());
      replaced = (flags & 0x0F).toNat();
      double_spend = flags & FLAG_DOUBLE_SPEND != 0;
      other_witness = flags & FLAG_OTHER_WITNESS != 0;
      rbf = flags & FLAG_RBF != 0;
    };
  };

  // The seconds pending of a transaction first seen at `time` (ns), in a
  // block first seen at `blockSeen` (s).
  public func pendingOf(blockSeen : Nat, time : Int) : Pending {
    let d : Int = blockSeen * 1_000_000_000 - time;
    if (d <= 0) return #seconds 0;
    let s = Int.abs(d) / 1_000_000_000;
    if (s > MAX_SECONDS) #longer else #seconds s;
  };

  // The first-seen time (ns) a record gives back, in a block first seen
  // at `blockSeen` (s): null when not seen before the block. One pending
  // longer than MAX_SECONDS gets MAX_SECONDS + 1.
  public func timeOf(blockSeen : Nat, p : Pending) : ?Int = switch p {
    case (#seconds s) ?((blockSeen - s : Int) * 1_000_000_000);
    case (#longer) ?((blockSeen - MAX_SECONDS - 1 : Int) * 1_000_000_000);
    case (#not_seen) null;
  };

  // ---------------------------------------------------------------------
  // The Region.
  // ---------------------------------------------------------------------

  // The F past the last record, or null while F₀ isn't set.
  public func end(self : State) : ?Nat = switch (self.first) {
    case (?s) ?(s.f + self.count);
    case null null;
  };

  // The record of the transaction at F `f`, if the Region has it.
  public func get(self : State, f : Nat) : ?Record {
    Prof.enter(self.prof, Prof.RECORDS);
    let r = get0(self, f);
    Prof.leave(self.prof);
    r;
  };

  func get0(self : State, f : Nat) : ?Record {
    let ?s = self.first else return null;
    if (f < s.f or f >= s.f + self.count) return null;
    ?decode(PR.loadNat32(self.prof, Prof.RECORDS_R, self.region, (f - s.f : Nat).toNat64() * 4));
  };

  // Write the record of the transaction at F `f`, at position `pos` of
  // the block at `height`. Before F₀ is set, only a coinbase starts the
  // Region. Records at or above `f` are dropped first (an undo that
  // didn't truncate, defensively); a gap below `f` is filled with
  // records of transactions not seen.
  public func write(self : State, f : Nat, pos : Nat, height : Nat, r : Record) {
    Prof.enter(self.prof, Prof.RECORDS);
    write0(self, f, pos, height, r);
    Prof.leave(self.prof);
  };

  func write0(self : State, f : Nat, pos : Nat, height : Nat, r : Record) {
    let s = switch (self.first) {
      case (?s) s;
      case null {
        if (pos != 0) return;
        let s = { f; height };
        self.first := ?s;
        self.count := 0;
        s;
      };
    };
    if (f < s.f) {
      if (pos != 0) return;
      // A block below F₀, applied again without the undo's truncation.
      self.first := ?{ f; height };
      self.count := 0;
      return write0(self, f, pos, height, r);
    };
    let i = f - s.f : Nat;
    if (i < self.count) self.count := i;
    let blank = encode(notSeen(false));
    while (self.count < i) store(self, self.count, blank);
    store(self, i, encode(r));
  };

  func store(self : State, i : Nat, x : Nat32) {
    let at = i.toNat64() * 4;
    let want = (at + 4 + PAGE - 1) / PAGE;
    let have = self.region.size();
    if (want > have and self.region.grow(want - have) == 0xffff_ffff_ffff_ffff) {
      Runtime.trap("TxRecords: the Region can't grow");
    };
    PR.storeNat32(self.prof, Prof.RECORDS_R, self.region, at, x);
    if (i >= self.count) self.count := i + 1;
  };

  // Drop the records from F `f` on. At or below F₀, the Region is emptied
  // and F₀ cleared.
  public func truncate(self : State, f : Nat) {
    let ?s = self.first else return;
    if (f <= s.f) {
      self.first := null;
      self.count := 0;
    } else {
      let i = f - s.f : Nat;
      if (i < self.count) self.count := i;
    };
  };

};
