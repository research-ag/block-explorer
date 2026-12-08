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
// the block completes. The block in progress keeps its entries in an
// ordered map instead (a deviation from the spec's sorted run per call,
// merged at the end): the block's end walks the map once, linear, rather
// than sort or merge; a query reads the map as it is. About 3,700 entries
// a block, 59 KB; 100 blocks, 6 MB; at most about 24,000 in a block (its
// inputs). Beside them a filter of the block's keys (below), 32 KiB a
// block, 3.3 MB in all, so that a search passes most blocks without a
// binary search.
//
// Costs, measured with mops bench (moc 2.2.5, -O3): an entry about 16,000
// instructions as it is added (the map's insert, the filter's two bits),
// next to an input's 1.4M; `seal` 20M at 3,700 entries and 122M at
// 24,000 (it runs in BlockEngine.finishBlock, in the ~200M the apply
// budget leaves a call, with the fee percentiles' sort: at most about
// 125M together, as a block's weight bounds its inputs and transactions
// together). A query's search for a key that no block of a full window
// deleted: 39K (100 filters, a binary search for one in about 1,300); in
// the block in progress, the map, about 20K.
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
import Map "mo:core/Map";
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
    var filter : Blob; // once complete: the filter of their keys
    pending : Map.Map<Blob, ()>; // while in progress: the entries, ordered
    var bits : [var Nat8]; // while in progress: the filter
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
    let buf = VarArray.repeat<Nat8>(0, ENTRY_BYTES);
    var i = 0;
    while (i < KEY_BYTES) { buf[i] := key[i]; i += 1 };
    while (i < ENTRY_BYTES) {
      buf[i] := ((tail >> (8 * (ENTRY_BYTES - 1 - i : Nat)).toNat32()) & 0xff).toNat().toNat8();
      i += 1;
    };
    buf.toBlob();
  };

  // ---------------------------------------------------------------------
  // The filter: a block's keys in a Bloom filter of 2^18 bits (32 KiB), two
  // bits a key, set as each entry is added. A key the block has no entry
  // for passes it one time in 1,300 at 3,700 entries, one in 36 at 24,000,
  // and only then is searched for: a query passes most blocks for the price
  // of two byte reads. The bits come from a hash of the key's 12 bytes,
  // not the bytes themselves, as short keys (a test's) are zero-padded.
  // ---------------------------------------------------------------------

  let FILTER_BYTES : Nat = 32_768;
  let FILTER_MASK : Nat32 = 0x3_ffff; // its bits, less one

  // A key's two bits: their bytes and masks.
  public type Probe = { i1 : Nat; m1 : Nat8; i2 : Nat; m2 : Nat8 };

  // MurmurHash3's finalizer: every bit of `h` reaches every bit.
  func fmix(h0 : Nat32) : Nat32 {
    var h = h0;
    h ^= h >> 16;
    h *%= 0x85eb_ca6b;
    h ^= h >> 13;
    h *%= 0xc2b2_ae35;
    h ^ (h >> 16);
  };

  // The bits of `key` (its first 12 bytes): FNV-1a of its bytes, mixed two
  // ways.
  public func probeOf(key : Blob) : Probe {
    var h : Nat32 = 0x811c_9dc5;
    var i = 0;
    while (i < KEY_BYTES) {
      h := (h ^ key[i].toNat().toNat32()) *% 0x0100_0193;
      i += 1;
    };
    let b1 = fmix(h) & FILTER_MASK;
    let b2 = fmix(h ^ 0x9e37_79b9) & FILTER_MASK;
    {
      i1 = (b1 >> 3).toNat();
      m1 = (1 : Nat8) << (b1 & 7).toNat().toNat8();
      i2 = (b2 >> 3).toNat();
      m2 = (1 : Nat8) << (b2 & 7).toNat().toNat8();
    };
  };

  // Whether a complete block whose filter is `filter` may have an entry
  // with the key of `p`: false means it has none.
  func maybe(filter : Blob, p : Probe) : Bool = filter[p.i1] & p.m1 != 0 and filter[p.i2] & p.m2 != 0;

  // The same for the block in progress.
  func maybeIn(bits : [var Nat8], p : Probe) : Bool = bits[p.i1] & p.m1 != 0 and bits[p.i2] & p.m2 != 0;

  // The entries of an ordered map packed into one Blob, in order.
  func pack(entries : Map.Map<Blob, ()>) : Blob {
    let buf = VarArray.repeat<Nat8>(0, entries.size() * ENTRY_BYTES);
    var j = 0;
    for (e in entries.keys()) {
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
      var filter = "";
      pending = Map.empty<Blob, ()>();
      var bits = VarArray.repeat<Nat8>(0, FILTER_BYTES);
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
        b.pending.add(Blob.compare, entry(key, other, offset), ());
        let p = probeOf(key);
        b.bits[p.i1] := b.bits[p.i1] | p.m1;
        b.bits[p.i2] := b.bits[p.i2] | p.m2;
      };
      case null {};
    };
  };

  // The block is applied whole: its entries, in order, into one Blob.
  public func seal(self : State, hash : Blob, height : Nat) {
    switch (blockAt(self, hash, height)) {
      case (?b) {
        b.sorted := pack(b.pending);
        b.filter := b.bits.toBlob();
        b.bits := [var];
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

  // The offset of the entry at `at` in `buf`, if it has `key` and map
  // `other`.
  func offsetIf(buf : Blob, at : Nat, key : Blob, other : Bool) : ?Nat {
    var j = 0;
    while (j < KEY_BYTES) {
      if (buf[at + j] != key[j]) return null;
      j += 1;
    };
    let tail = (buf[at + 12].toNat().toNat32() << 24) | (buf[at + 13].toNat().toNat32() << 16) | (buf[at + 14].toNat().toNat32() << 8) | buf[at + 15].toNat().toNat32();
    if ((tail & OTHER != 0) != other) return null;
    ?(tail & OFFSET_MASK).toNat();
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
    offsetIf(buf, lo * ENTRY_BYTES, key, other);
  };

  // The same in the ordered map of a block in progress.
  func firstIn(entries : Map.Map<Blob, ()>, probe : Blob, key : Blob, other : Bool) : ?Nat {
    switch (entries.entriesFrom(Blob.compare, probe).next()) {
      case (?(e, _)) offsetIf(e, 0, key, other);
      case null null;
    };
  };

  // A reader for one query (Reader).
  public func reader(self : State, log : UndoLog.State) : Reader = Reader(self, log);

  // A query's reader of the index and the log.
  public class Reader(self : State, log : UndoLog.State) {

    // The window's blocks as the index has them, from the floor up, found
    // once a query.
    var window : ?[?Block] = null;

    func blocks() : [?Block] {
      switch window {
        case (?w) w;
        case null {
          let w = Array.tabulate<?Block>(
            log.count,
            func(i) = switch (log.at(log.floor + 1 + i)) {
              case (?l) blockAt(self, l.hash, l.height);
              case null null;
            },
          );
          window := ?w;
          w;
        };
      };
    };

    // The first Address deleted record of `key` in map `other` after
    // offset `after` of the log at `height`: in that log, then in each
    // later one in turn, up to the newest. Its height and its offset in
    // its log. Null if there is none, or a log on the way isn't indexed
    // (the caller checks `coveredFrom` first).
    public func firstAfter(height : Nat, after : Nat, key : Blob, other : Bool) : ?(Nat, Nat) {
      if (height <= log.floor) return null;
      let w = blocks();
      let p = probeOf(key);
      var i = height - log.floor - 1 : Nat;
      while (i < w.size()) {
        let ?b = w[i] else return null;
        let found = if (b.complete) {
          if (maybe(b.filter, p)) firstFrom(b.sorted, entry(key, other, if (i == height - log.floor - 1) after + 1 else 0), key, other) else null;
        } else {
          if (maybeIn(b.bits, p)) firstIn(b.pending, entry(key, other, if (i == height - log.floor - 1) after + 1 else 0), key, other) else null;
        };
        switch found {
          case (?offset) return ?(log.floor + 1 + i, offset);
          case null {};
        };
        i += 1;
      };
      null;
    };
  };

};
