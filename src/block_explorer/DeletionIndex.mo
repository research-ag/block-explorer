// The deletion index of docs/utxo-set-spec.md ("Spent outputs of recent
// transactions" under "Undo log", step 1g): for each block in the undo
// log's window, where its log deleted an address record, by the record's
// key. With it a query finds the script an input of the window spent.
//
// An input's Removed record names its address only by the record's key K
// (12 bytes, in one of the two address maps). By the time of a query that
// record may be gone, or K may hold another, colliding script. The rule:
// the script for K at log position t is the payload of the first "Address
// deleted K" after t within the window, or else the live record at K. A
// key can't change owner without a logged deletion, and probed records are
// never deleted. A deleted record's long script stays allocated until its
// block leaves the window, which is after any earlier block has left it.
//
// Its own stable value beside the log (main.mo's `spentIndex`), as the log
// is beside the engine: UndoLog.State's stable type can't gain a field
// without a migration. BlockEngine.Engine pairs the three.
//
// Storage (spec: flat, not a map of small objects): per block one Blob of
// 16-byte entries, K (12 bytes) then the record's offset in its block's
// log (31 bits, big-endian) with the map in the top bit (set for the map
// of other addresses). Sorted bytewise, that is by (K, map, offset), when
// the block completes. The block in progress keeps its entries unsorted,
// one Blob each; a query that reads them sorts a copy (Reader), at most
// about 24,000 of them (a block's inputs). About 3,700 entries a block,
// 59 KB; 100 blocks, 6 MB.
//
// Which blocks are indexed: those whose log opened after the index was
// created (`open`, with the log, in BlockEngine.beginBlock). At step 1g's
// upgrade the window's blocks, and a block in progress, have no entries,
// so the index is complete 100 blocks later (`coveredFrom`). An undone
// block's entries go with its log (`drop`); a block that left the window
// keeps its slot until a block 102 heights up takes it, and is never read
// (a slot is read only for a log of the window, by height and hash).

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import UndoLog "UndoLog";

module {

  public let KEY_BYTES : Nat = 12;
  public let ENTRY_BYTES : Nat = 16;

  // The top bit of an entry's last four bytes: the map of other addresses.
  let OTHER : Nat32 = 0x8000_0000;
  let OFFSET_MASK : Nat32 = 0x7fff_ffff;

  // One block's deletions.
  public type Block = {
    hash : Blob;
    height : Nat;
    var sorted : Blob; // once complete: the entries, sorted
    pending : List.List<Blob>; // while in progress: each entry, unsorted
    var complete : Bool;
  };

  public type State = {
    slots : [var ?Block]; // the block at height h is in slot h % size
  };

  // An empty index with `size` slots: more than the window holds logs (the
  // log's own slot count, its window + 2).
  public func new(size : Nat) : State {
    if (size < 2) Runtime.trap("DeletionIndex: fewer than 2 slots");
    { slots = VarArray.repeat<?Block>(null, size) };
  };

  // The index for `log`: as many slots as the log.
  public func forLog(log : UndoLog.State) : State = new(log.slots.size());

  func slot(self : State, height : Nat) : Nat = height % self.slots.size();

  // The block at `height` with `hash`, if the index has it.
  func blockAt(self : State, hash : Blob, height : Nat) : ?Block {
    switch (self.slots[slot(self, height)]) {
      case (?b) if (b.height == height and b.hash == hash) ?b else null;
      case null null;
    };
  };

  // Whether log `l`'s block is indexed (its log opened after the index).
  public func has(self : State, l : UndoLog.BlockLog) : Bool = switch (blockAt(self, l.hash, l.height)) {
    case (?_) true;
    case null false;
  };

  // ---------------------------------------------------------------------
  // Entries.
  // ---------------------------------------------------------------------

  // The 16-byte entry of key `key` in map `other` at log offset `offset`.
  public func entry(key : Blob, other : Bool, offset : Nat) : Blob {
    if (key.size() != KEY_BYTES) Runtime.trap("DeletionIndex: a key of " # key.size().toText() # " bytes");
    if (offset > OFFSET_MASK.toNat()) Runtime.trap("DeletionIndex: an offset past 2^31");
    let tail : Nat32 = offset.toNat32() | (if other OTHER else 0 : Nat32);
    Array.tabulate<Nat8>(
      ENTRY_BYTES,
      func(i) = if (i < KEY_BYTES) key[i] else ((tail >> (8 * (15 - i : Nat)).toNat32()) & 0xff).toNat().toNat8(),
    ).toBlob();
  };

  // Entries sorted and packed into one Blob.
  func pack(entries : [Blob]) : Blob {
    let sorted = entries.sort(Blob.compare);
    let buf = VarArray.repeat<Nat8>(0, sorted.size() * ENTRY_BYTES);
    var j = 0;
    for (e in sorted.values()) {
      var i = 0;
      while (i < ENTRY_BYTES) { buf[j] := e[i]; j += 1; i += 1 };
    };
    buf.toBlob();
  };

  // ---------------------------------------------------------------------
  // Building (BlockEngine).
  // ---------------------------------------------------------------------

  // The block `hash` at `height` begins, with its log: its entries start.
  // A block that was here before (a block undone and applied again, or
  // one 102 heights down) is replaced.
  public func open(self : State, hash : Blob, height : Nat) {
    self.slots[slot(self, height)] := ?{
      hash;
      height;
      var sorted = "";
      pending = List.empty<Blob>();
      var complete = false;
    };
  };

  // The block in progress deleted the record at `key` in map `other`, by
  // the Address deleted record at `offset` in its log. Nothing if the
  // block isn't indexed (it began before the index).
  public func add(self : State, hash : Blob, height : Nat, key : Blob, other : Bool, offset : Nat) {
    switch (blockAt(self, hash, height)) {
      case (?b) {
        if (b.complete) Runtime.trap("DeletionIndex: an entry for a complete block");
        b.pending.add(entry(key, other, offset));
      };
      case null {};
    };
  };

  // The block is applied whole: its entries are sorted into one Blob.
  // About 2 Blob comparisons per entry per halving, under 50M
  // instructions for a block's most, about 24,000.
  public func seal(self : State, hash : Blob, height : Nat) {
    switch (blockAt(self, hash, height)) {
      case (?b) {
        b.sorted := pack(b.pending.toArray());
        b.pending.clear();
        b.complete := true;
      };
      case null {};
    };
  };

  // The block was undone: its entries go with its log.
  public func drop(self : State, hash : Blob, height : Nat) {
    switch (blockAt(self, hash, height)) {
      case (?_) self.slots[slot(self, height)] := null;
      case null {};
    };
  };

  // ---------------------------------------------------------------------
  // Reading (the routes, step 1g).
  // ---------------------------------------------------------------------

  // The lowest height from which every log of the window up to the newest
  // is indexed: an input of a transaction at that height or above has its
  // script by the rule. Null if the newest log isn't indexed, or the
  // window is empty.
  public func coveredFrom(self : State, log : UndoLog.State) : ?Nat {
    var from : ?Nat = null;
    var h = log.floor + log.count;
    while (h > log.floor) {
      switch (log.at(h)) {
        case (?l) if (has(self, l)) from := ?h else return from;
        case null return from;
      };
      h -= 1;
    };
    from;
  };

  // The entries of the logs in the window that the index has, and their
  // bytes (the metrics).
  public func size(self : State, log : UndoLog.State) : { blocks : Nat; entries : Nat } {
    var blocks = 0;
    var entries = 0;
    var h = log.floor + 1;
    while (h <= log.floor + log.count) {
      switch (log.at(h)) {
        case (?l) switch (blockAt(self, l.hash, l.height)) {
          case (?b) {
            blocks += 1;
            entries += if (b.complete) b.sorted.size() / ENTRY_BYTES else b.pending.size();
          };
          case null {};
        };
        case null {};
      };
      h += 1;
    };
    { blocks; entries };
  };

  // Compare entry `i` of `buf` with `probe` (16 bytes), bytewise.
  func compareAt(buf : Blob, i : Nat, probe : Blob) : { #less; #equal; #greater } {
    let at = i * ENTRY_BYTES;
    var j = 0;
    while (j < ENTRY_BYTES) {
      let a = buf[at + j];
      let b = probe[j];
      if (a < b) return #less;
      if (a > b) return #greater;
      j += 1;
    };
    #equal;
  };

  // The first entry of sorted `buf` at or after `probe`, if it has `key`
  // and map `other`: its offset.
  func firstFrom(buf : Blob, probe : Blob, key : Blob, other : Bool) : ?Nat {
    var lo = 0;
    var hi = buf.size() / ENTRY_BYTES;
    while (lo < hi) {
      let mid = (lo + hi) / 2;
      if (compareAt(buf, mid, probe) == #less) lo := mid + 1 else hi := mid;
    };
    if (lo == buf.size() / ENTRY_BYTES) return null;
    let at = lo * ENTRY_BYTES;
    var j = 0;
    while (j < KEY_BYTES) {
      if (buf[at + j] != key[j]) return null;
      j += 1;
    };
    let tail = (buf[at + 12].toNat().toNat32() << 24) | (buf[at + 13].toNat().toNat32() << 16) | (buf[at + 14].toNat().toNat32() << 8) | buf[at + 15].toNat().toNat32();
    if ((tail & OTHER != 0) != other) return null;
    ?(tail & OFFSET_MASK).toNat();
  };

  // A reader for one query (Reader).
  public func reader(self : State, log : UndoLog.State) : Reader = Reader(self, log);

  // A query's reader of the index and the log. It sorts a copy of the
  // block in progress's entries the first time it needs them.
  public class Reader(self : State, log : UndoLog.State) {

    var inProgress : ?(Blob, Nat, Blob) = null; // hash, height, its entries sorted

    // The sorted entries of indexed log `l`.
    func entriesOf(l : UndoLog.BlockLog) : ?Blob {
      let ?b = blockAt(self, l.hash, l.height) else return null;
      if (b.complete) return ?b.sorted;
      switch inProgress {
        case (?(h, height, sorted)) if (h == l.hash and height == l.height) return ?sorted;
        case null {};
      };
      let sorted = pack(b.pending.toArray());
      inProgress := ?(l.hash, l.height, sorted);
      ?sorted;
    };

    // The first Address deleted record of `key` in map `other` after
    // offset `after` of the log at `height`: in that log, then in each
    // later one in turn, up to the newest. Its height and its offset in
    // its log. Null if there is none, or a log on the way isn't indexed
    // (the caller checks `coveredFrom` first).
    public func firstAfter(height : Nat, after : Nat, key : Blob, other : Bool) : ?(Nat, Nat) {
      let first = entry(key, other, after + 1);
      let later = entry(key, other, 0);
      var h = height;
      while (h <= log.floor + log.count) {
        let ?l = log.at(h) else return null;
        let ?buf = entriesOf(l) else return null;
        switch (firstFrom(buf, if (h == height) first else later, key, other)) {
          case (?offset) return ?(h, offset);
          case null {};
        };
        h += 1;
      };
      null;
    };
  };

};
