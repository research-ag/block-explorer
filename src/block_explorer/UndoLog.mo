// The undo log of docs/utxo-set-spec.md ("Undo log", step 1e): the changes
// each of the last WINDOW applied blocks made to the UTXO set, so that a
// reorg can put spent outputs back.
//
// Its own stable value beside the engine's (main.mo's `undoLog`): the
// engine's stable type (BlockEngine.State) can't gain a field without a
// migration, and the set it holds must not be rewritten or walked. So the
// log is a new stable variable, and BlockEngine.Engine pairs the two.
//
// Records, appended in the order the changes are made; the first byte is
// the flags (bits 0-1 the kind, then the flags below):
//
//   kind           bytes                        content
//   Added          1 + 6                        the output's key
//   Removed        1 + 6 + 6 + 12 + 6 + 6       the entry's key, its amount,
//                                                its address's key, the keys
//                                                of its previous and next UTXO
//   Address del.   1 + 12 + 1 + 20 or 32        the record's key, type and
//                                                payload (by its map)
//   Probed         1 + 12                       a record whose probed flag
//                                                an insert set
//
//   - a 7-byte key (vout >= 65,536) adds a byte, flagged per key;
//   - an amount of 2^47 or more takes 8 bytes, flagged;
//   - a Removed entry that was its address's oldest is flagged; one that was
//     its address's only UTXO has its own key as both neighbors;
//   - OTHER: the address is in the map of other scripts.
//
// Keys, not leaf indexes: a re-inserted entry takes whatever leaf is on top
// of the free list, so saved leaf indexes would go stale.
//
// Storage (spec "Storage"): the records of all logs share one Region used as
// a ring of RING_BYTES, so the incremental GC never sees them; positions are
// absolute (bytes written since the ring was created), the ring offset is
// the position mod the ring's size. Each block's header is on the heap: its
// hash and height, where its records start and end, each transaction's
// start offset (from the log's start, so step 1g needs no new format), and
// the long scripts its deletions left allocated (late frees).
//
// The window (spec "Window"): logs at heights floor + 1 to floor + count,
// consecutive, in `slots` by height. The last may be the block in progress.
// A completed block beyond WINDOW drops the oldest log: `floor` moves up to
// it before its long scripts are freed, and the frees go to `queue`, worked
// off by the steps of the chain that applies, under each step's budget. If the ring
// fills (about 100 maximal blocks would take 212 MB of its 256 MiB), the
// oldest log is dropped early in the same way.
//
// The mark (`undoing`): the hash of the block being undone, the newest log.
// Undo works from the log's end back to its start (BlockEngine.undoStep),
// the end moving down as it goes, so the end is the cursor.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Region "mo:core/Region";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

module {

  // ---------------------------------------------------------------------
  // Constants.
  // ---------------------------------------------------------------------

  // The logs of the last WINDOW applied blocks.
  public let WINDOW : Nat = 100;

  // The ring: 256 MiB, above 101 maximal blocks' logs (about 2.1 MB each).
  public let RING_BYTES : Nat64 = 268_435_456;

  // The kinds, bits 0-1 of the flags.
  public let ADDED : Nat8 = 0;
  public let REMOVED : Nat8 = 1;
  public let DELETED : Nat8 = 2;
  public let PROBED : Nat8 = 3;

  let KIND : Nat8 = 0x03;
  let OTHER : Nat8 = 0x04; // the address is in addrOther
  let KEY7 : Nat8 = 0x08; // the entry's key is 7 bytes
  let PREV7 : Nat8 = 0x10; // the previous UTXO's key is 7 bytes
  let NEXT7 : Nat8 = 0x20; // the next UTXO's key is 7 bytes
  let LARGE : Nat8 = 0x40; // an 8-byte amount
  let OLDEST : Nat8 = 0x80; // the entry was its address's oldest

  let ADDRESS_KEY : Nat = 12;
  let MAX_SMALL_AMOUNT : Nat = 140_737_488_355_327; // 2^47 - 1, UtxoSet's
  let PAGE : Nat64 = 65_536;

  // A long script's pointer and size, packed: pointer * 2^14 + size (a
  // stored script is at most 10,000 bytes).
  let SIZE_BITS : Nat = 16_384;

  // ---------------------------------------------------------------------
  // Types.
  // ---------------------------------------------------------------------

  public type Record = {
    #added : { key : Blob };
    #removed : {
      key : Blob;
      amount : Nat;
      address : Blob; // the address record's key
      other : Bool;
      prev : Blob; // the neighbors' keys; the entry's own when it was alone
      next : Blob;
      oldest : Bool;
    };
    #deleted : { key : Blob; other : Bool; typ : Nat8; payload : Blob };
    #probed : { key : Blob; other : Bool };
  };

  // One block's log.
  public type BlockLog = {
    hash : Blob;
    height : Nat;
    start : Nat64; // absolute position of its first record
    var end : Nat64; // after its last record; the undo cursor while undone
    // txStarts[i]: where transaction i's records start, from `start`, for
    // the transactions [0, begun) that have begun.
    txStarts : [var Nat32];
    var begun : Nat;
    frees : List.List<Nat>; // long scripts its deletions left allocated
  };

  public type State = {
    window : Nat;
    ringBytes : Nat64;
    ring : Region.Region;
    var head : Nat64; // absolute position of the next byte
    slots : [var ?BlockLog]; // the log at height h is in slot h % size
    var floor : Nat; // the last block that left the window
    var floorHash : Blob; // its hash
    var count : Nat; // logs at heights floor + 1 to floor + count
    var undoing : ?Blob; // the mark: the block being undone, the newest log
    queue : List.List<Nat>; // frees of logs that left the window
    var freed : Nat; // queue[0, freed) are done
    var undone : Nat; // blocks undone, ever
    var dropped : Nat; // logs that left the window, ever
  };

  // A log with nothing in its window: `floor` is the block at `floorHash`,
  // the newest applied block when the log starts (spec: the upgrade of step
  // 1e, or the snapshot's block).
  public func new(window : Nat, ringBytes : Nat64, floor : Nat, floorHash : Blob) : State {
    if (window == 0) Runtime.trap("UndoLog: a window of 0");
    {
      window;
      ringBytes;
      ring = Region.new();
      var head = 0;
      slots = VarArray.repeat<?BlockLog>(null, window + 2);
      var floor = floor;
      var floorHash = floorHash;
      var count = 0;
      var undoing = null;
      queue = List.empty<Nat>();
      var freed = 0;
      var undone = 0;
      var dropped = 0;
    };
  };

  // ---------------------------------------------------------------------
  // The window.
  // ---------------------------------------------------------------------

  func slot(self : State, height : Nat) : Nat = height % self.slots.size();

  // The log at `height`, if it's in the window.
  public func at(self : State, height : Nat) : ?BlockLog {
    if (height <= self.floor or height > self.floor + self.count) return null;
    self.slots[slot(self, height)];
  };

  // The newest log: the newest applied block, or the block in progress.
  public func newest(self : State) : ?BlockLog = at(self, self.floor + self.count);

  // The hash of the block at `height` that the logs know: the floor's, or a
  // log's.
  public func hashAt(self : State, height : Nat) : ?Blob {
    if (height == self.floor) return ?self.floorHash;
    switch (at(self, height)) {
      case (?l) ?l.hash;
      case null null;
    };
  };

  // A new log, for the block above the newest log (or above the floor).
  public func open(self : State, hash : Blob, height : Nat, txCount : Nat) : BlockLog {
    if (height != self.floor + self.count + 1) Runtime.trap("UndoLog: a log for " # height.toText() # " above " # (self.floor + self.count).toText());
    let l : BlockLog = {
      hash;
      height;
      start = self.head;
      var end = self.head;
      txStarts = VarArray.repeat<Nat32>(0, txCount);
      // Transaction 0 starts at 0, so it has begun with the log.
      var begun = if (txCount > 0) 1 else 0;
      frees = List.empty<Nat>();
    };
    self.slots[slot(self, height)] := ?l;
    self.count += 1;
    l;
  };

  // Transaction `i` of the newest log `l` begins: its records start here.
  public func beginTx(self : State, l : BlockLog, i : Nat) {
    if (i == 0) return;
    l.txStarts[i] := (self.head - l.start).toNat32();
    l.begun := i + 1;
  };

  // Drop the oldest log: `floor` moves up to it first (a block counts as
  // gone from the moment its drop starts), then its frees join the queue.
  func dropOldest(self : State) {
    let h = self.floor + 1;
    let l = switch (at(self, h)) {
      case (?l) l;
      case null Runtime.trap("UndoLog: no log to drop");
    };
    self.floor := h;
    self.floorHash := l.hash;
    self.slots[slot(self, h)] := null;
    self.count -= 1;
    self.dropped += 1;
    for (f in l.frees.values()) self.queue.add(f);
  };

  // A block completed: drop the logs beyond the window.
  public func trim(self : State) {
    while (self.count > self.window) dropOldest(self);
  };

  // Remove the newest log, once its undo has reached its start.
  public func pop(self : State) : BlockLog {
    let l = switch (newest(self)) {
      case (?l) l;
      case null Runtime.trap("UndoLog: no log to pop");
    };
    if (l.end != l.start) Runtime.trap("UndoLog: popping a log that isn't undone");
    self.slots[slot(self, l.height)] := null;
    self.count -= 1;
    self.head := l.start;
    l;
  };

  // ---------------------------------------------------------------------
  // Late frees.
  // ---------------------------------------------------------------------

  public func packFree(pointer : Nat32, size : Nat) : Nat = pointer.toNat() * SIZE_BITS + size;

  public func unpackFree(x : Nat) : (Nat32, Nat) = ((x / SIZE_BITS).toNat32(), x % SIZE_BITS);

  // Frees pending in the queue.
  public func pendingFrees(self : State) : Nat = self.queue.size() - self.freed;

  // The next pending free, taken off the queue.
  public func nextFree(self : State) : ?(Nat32, Nat) {
    if (self.freed >= self.queue.size()) return null;
    let x = self.queue.at(self.freed);
    self.freed += 1;
    if (self.freed == self.queue.size()) {
      self.queue.clear();
      self.freed := 0;
    };
    ?unpackFree(x);
  };

  // ---------------------------------------------------------------------
  // The ring.
  // ---------------------------------------------------------------------

  func ensureRing(self : State, end : Nat64) {
    let want = (end + PAGE - 1) / PAGE;
    let have = self.ring.size();
    if (want > have and self.ring.grow(want - have) == 0xffff_ffff_ffff_ffff) {
      Runtime.trap("UndoLog: the ring's Region can't grow");
    };
  };

  func part(b : Blob, from : Nat, n : Nat) : Blob = Array.tabulate<Nat8>(n, func(i) = b[from + i]).toBlob();

  func ringWrite(self : State, at : Nat64, b : Blob) {
    let n = b.size().toNat64();
    let off = at % self.ringBytes;
    if (off + n <= self.ringBytes) {
      ensureRing(self, off + n);
      self.ring.storeBlob(off, b);
    } else {
      let first = self.ringBytes - off;
      ensureRing(self, self.ringBytes);
      self.ring.storeBlob(off, part(b, 0, first.toNat()));
      self.ring.storeBlob(0, part(b, first.toNat(), (n - first).toNat()));
    };
  };

  func ringRead(self : State, at : Nat64, len : Nat) : Blob {
    let n = len.toNat64();
    let off = at % self.ringBytes;
    if (off + n <= self.ringBytes) return self.ring.loadBlob(off, len);
    let first = self.ringBytes - off;
    let a = self.ring.loadBlob(off, first.toNat());
    let b = self.ring.loadBlob(0, (n - first).toNat());
    Array.tabulate<Nat8>(len, func(i) = if (i < a.size()) a[i] else b[i - a.size() : Nat]).toBlob();
  };

  // Append record `r` to the newest log `l`. The oldest logs are dropped
  // early if the ring would overwrite them.
  public func append(self : State, l : BlockLog, r : Record) {
    let b = encode(r);
    let n = b.size().toNat64();
    label room while (self.count > 1) {
      let oldest = switch (at(self, self.floor + 1)) { case (?o) o; case null break room };
      if (self.head + n <= oldest.start + self.ringBytes) break room;
      dropOldest(self);
    };
    if (self.head + n > l.start + self.ringBytes) Runtime.trap("UndoLog: a block's log is larger than the ring");
    ringWrite(self, self.head, b);
    self.head += n;
    l.end := self.head;
  };

  // The kind and the size of the record at absolute position `at`, from
  // its flags alone.
  public func peek(self : State, at : Nat64) : (Nat8, Nat) {
    let flags = self.ring.loadNat8(at % self.ringBytes);
    (flags & KIND, sizeOf(flags));
  };

  // The record at absolute position `at`, and its size.
  public func read(self : State, at : Nat64) : (Record, Nat) {
    let flags = ringRead(self, at, 1)[0];
    let n = sizeOf(flags);
    (decode(ringRead(self, at, n)), n);
  };

  // The bytes of the logs in the window.
  public func bytes(self : State) : Nat {
    switch (at(self, self.floor + 1)) {
      case (?o) (self.head - o.start).toNat();
      case null 0;
    };
  };

  // ---------------------------------------------------------------------
  // Records.
  // ---------------------------------------------------------------------

  func keyBytes(flags : Nat8, flag : Nat8) : Nat = if (flags & flag != 0) 7 else 6;

  public func sizeOf(flags : Nat8) : Nat {
    let kind = flags & KIND;
    if (kind == ADDED) 1 + keyBytes(flags, KEY7) else if (kind == REMOVED) {
      1 + keyBytes(flags, KEY7) + (if (flags & LARGE != 0) 8 else 6) + ADDRESS_KEY + keyBytes(flags, PREV7) + keyBytes(flags, NEXT7);
    } else if (kind == DELETED) {
      1 + ADDRESS_KEY + 1 + (if (flags & OTHER != 0) 32 else 20);
    } else 1 + ADDRESS_KEY;
  };

  func flag(b : Bool, f : Nat8) : Nat8 = if b f else 0;

  func key7(k : Blob, f : Nat8) : Nat8 {
    if (k.size() == 7) return f;
    if (k.size() != 6) Runtime.trap("UndoLog: a UTXO key of " # k.size().toText() # " bytes");
    0;
  };

  func le(n : Nat, k : Nat) : [Nat8] {
    let out = VarArray.repeat<Nat8>(0, k);
    var x = n;
    var i = 0;
    while (i < k) { out[i] := (x % 256).toNat8(); x /= 256; i += 1 };
    out.toArray();
  };

  func cat(parts : [[Nat8]]) : Blob {
    var n = 0;
    for (p in parts.values()) n += p.size();
    let out = VarArray.repeat<Nat8>(0, n);
    var j = 0;
    for (p in parts.values()) for (x in p.values()) { out[j] := x; j += 1 };
    out.toBlob();
  };

  func addressKey(k : Blob) : [Nat8] {
    if (k.size() != ADDRESS_KEY) Runtime.trap("UndoLog: an address key of " # k.size().toText() # " bytes");
    k.toArray();
  };

  public func encode(r : Record) : Blob {
    switch r {
      case (#added { key }) cat([[ADDED | key7(key, KEY7)], key.toArray()]);
      case (#removed x) {
        let large = x.amount > MAX_SMALL_AMOUNT;
        let flags = REMOVED | flag(x.other, OTHER) | key7(x.key, KEY7) | key7(x.prev, PREV7) | key7(x.next, NEXT7) | flag(large, LARGE) | flag(x.oldest, OLDEST);
        cat([[flags], x.key.toArray(), le(x.amount, if large 8 else 6), addressKey(x.address), x.prev.toArray(), x.next.toArray()]);
      };
      case (#deleted x) {
        if (x.payload.size() != (if (x.other) 32 else 20)) Runtime.trap("UndoLog: a payload of " # x.payload.size().toText() # " bytes");
        cat([[DELETED | flag(x.other, OTHER)], addressKey(x.key), [x.typ], x.payload.toArray()]);
      };
      case (#probed x) cat([[PROBED | flag(x.other, OTHER)], addressKey(x.key)]);
    };
  };


  func readLE(b : Blob, at : Nat, k : Nat) : Nat {
    var x = 0;
    var i = k;
    while (i > 0) { i -= 1; x := x * 256 + b[at + i].toNat() };
    x;
  };

  public func decode(b : Blob) : Record {
    let flags = b[0];
    if (b.size() != sizeOf(flags)) Runtime.trap("UndoLog: a record of the wrong size");
    let kind = flags & KIND;
    let other = flags & OTHER != 0;
    if (kind == ADDED) return #added { key = part(b, 1, b.size() - 1 : Nat) };
    if (kind == REMOVED) {
      let k = keyBytes(flags, KEY7);
      let a = if (flags & LARGE != 0) 8 else 6;
      let p = keyBytes(flags, PREV7);
      let at = 1 + k + a + ADDRESS_KEY;
      return #removed {
        key = part(b, 1, k);
        amount = readLE(b, 1 + k, a);
        address = part(b, 1 + k + a, ADDRESS_KEY);
        other;
        prev = part(b, at, p);
        next = part(b, at + p, keyBytes(flags, NEXT7));
        oldest = flags & OLDEST != 0;
      };
    };
    if (kind == DELETED) return #deleted {
      key = part(b, 1, ADDRESS_KEY);
      other;
      typ = b[1 + ADDRESS_KEY];
      payload = part(b, 2 + ADDRESS_KEY, if other 32 else 20);
    };
    #probed { key = part(b, 1, ADDRESS_KEY); other };
  };

  // Whether a record starts an input's or an output's group (spec: a step
  // ends only between two inputs or outputs): a Removed, then its Address
  // deleted; Probed records, then the Added of their output. `prev` is the
  // kind of the record before it in the same transaction.
  public func startsGroup(kind : Nat8, prev : ?Nat8) : Bool {
    if (kind == REMOVED) return true;
    if (kind == DELETED) return false;
    prev != ?PROBED;
  };

  public func kindOf(r : Record) : Nat8 = switch r {
    case (#added _) ADDED;
    case (#removed _) REMOVED;
    case (#deleted _) DELETED;
    case (#probed _) PROBED;
  };

  // ---------------------------------------------------------------------
  // Status.
  // ---------------------------------------------------------------------

  public type Status = {
    floor : Nat;
    window : Nat; // logs in the window, with the block in progress
    window_bytes : Nat;
    undoing : ?Blob;
    pending_frees : Nat;
    blocks_undone : Nat;
    blocks_dropped : Nat;
  };

  public func status(self : State) : Status = {
    floor = self.floor;
    window = self.count;
    window_bytes = bytes(self);
    undoing = self.undoing;
    pending_frees = pendingFrees(self);
    blocks_undone = self.undone;
    blocks_dropped = self.dropped;
  };

};
