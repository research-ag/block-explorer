// The UTXO set of docs/utxo-set-spec.md ("UTXO entry", "Address record"):
// unspent outputs keyed by outpoint, each linked to the record of its
// address (its script), and each address's outputs in a circular doubly
// linked list through their entries. Step 1c builds it; nothing here is
// deployed yet.
//
// Five stable-trie Maps (arity 4, 4-byte pointers) and one allocator:
//
//   map         key                      value
//   utxos       6 B: UtxoKey.key6(F, v)   18 B: amount 6, address 4, prev 4, next 4
//   utxosHigh   7 B: UtxoKey.key7(F, v)   18 B: the same, for vout >= 65,536
//   large       7 B: UtxoKey.key7(F, v)   8 B: the amount, for amounts >= 2^47
//   addr20      12 B: address key         37 B: type 1, payload 20, oldest 4, balance 8, count 4
//   addrOther   12 B: address key         49 B: type 1, payload 32, oldest 4, balance 8, count 4
//   alloc       long scripts (type 40), whole, once per address record
//
// Numbers are little-endian. A key is big-endian (UtxoKey).
//
// Links are 4-byte leaf indexes (stable-trie 0.2.1's leaf API): bits 0–30
// the index, bit 31 the map. In an entry's previous and next links, and in
// a record's oldest link, bit 31 means utxosHigh; in an entry's address
// link it means addrOther. A leaf index stays valid while its entry lives
// (leaves never move), and the set never keeps a link to a removed entry.
//
// The amount field: the amount in bits 0–46, bit 47 the large-amount flag.
// A flagged entry's amount is in `large`, under the outpoint's 7-byte key
// whichever UTXO map holds the entry.
//
// The address key is the first 12 bytes of the script's SHA-256, or, at
// probe i > 0, of SHA-256(scripthash ‖ i) with i one byte. Every find
// compares the script; a mismatch probes on. An insert sets the probed
// flag (bit 7 of the type byte) on every record it passes, and a probed
// record is never deleted, so no probe sequence has a gap. `keyBytes` below
// 12 keeps only that many bytes of each key and zeroes the rest: tests use
// it to force collisions.
//
// Step 1e adds what the undo log needs (UndoLog, BlockEngine): `spendLate`,
// which leaves a deleted record's long script allocated and reports what
// the log records, and the four undo operations, `unadd`, `unspend`,
// `recreate` and `unprobe`, each the inverse of one logged change. Undo
// finds entries and records by key, never by a saved leaf index.
//
// Step 1f adds the routes' reads: `has` (outspends), `recordOfScripthash`
// (`/scripthash/:hash`) and `listNewest`, an address's UTXOs newest first
// in pages (`.../utxo`). Step 1g: `recordAt` and `scriptOfPayload`, for the
// scripts of spent outputs (`/tx/:txid`).

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat16 "mo:core/Nat16";
import Nat8 "mo:core/Nat8";
import Region "mo:core/Region";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import BuddyAlloc "mo:buddy-alloc";
import Sha256 "mo:sha2/Sha256";
import Map "mo:stable-trie/Map";

import AddressType "AddressType";
import UtxoKey "UtxoKey";

module {

  // ---------------------------------------------------------------------
  // Constants.
  // ---------------------------------------------------------------------

  public let ENTRY_BYTES : Nat = 18;
  public let KEY_BYTES : Nat = 12;

  // The largest amount stored in an entry itself (47 bits).
  public let MAX_SMALL_AMOUNT : Nat = 140_737_488_355_327; // 2^47 - 1
  let LARGE_FLAG : Nat = 140_737_488_355_328; // 2^47

  // Outputs with a vout below this go into `utxos`, the others into
  // `utxosHigh`.
  public let VOUT_LIMIT6 : Nat = 65_536;

  // The last probe index; past it a find traps.
  public let MAX_PROBE : Nat = 255;

  let HIGH : Nat32 = 0x8000_0000;
  let INDEX_MASK : Nat32 = 0x7fff_ffff;
  let PROBED : Nat8 = 0x80;

  // ---------------------------------------------------------------------
  // Types.
  // ---------------------------------------------------------------------

  // Root aridities of the large maps, and the address key's width.
  public type Config = {
    utxoRoot : Nat;
    addr20Root : Nat;
    addrOtherRoot : Nat;
    keyBytes : Nat;
  };

  // The spec's roots: 4^14, 4^14, 4^13.
  public let MAINNET : Config = {
    utxoRoot = 268_435_456;
    addr20Root = 268_435_456;
    addrOtherRoot = 67_108_864;
    keyBytes = KEY_BYTES;
  };

  // Small roots for tests and the local harness.
  public func testConfig(keyBytes : Nat) : Config = {
    utxoRoot = 256;
    addr20Root = 256;
    addrOtherRoot = 256;
    keyBytes;
  };

  public type State = {
    utxos : Map.Map;
    utxosHigh : Map.Map;
    large : Map.Map;
    addr20 : Map.Map;
    addrOther : Map.Map;
    alloc : BuddyAlloc.State;
    keyBytes : Nat;
  };

  // An unspent output.
  public type Coin = { amount : Nat; script : Blob };

  // A spent output, as `spend` removed it: its amount and its address
  // record, which `deleted` says is gone; and what the undo log's Removed
  // and Address deleted records hold (step 1e).
  public type Spent = {
    amount : Nat;
    addressKey : Blob;
    other : Bool; // the record is (was) in addrOther
    deleted : Bool;
    key : Blob; // the entry's key, 6 or 7 bytes
    prev : Blob; // its neighbors' keys; its own key when it was alone
    next : Blob;
    oldest : Bool; // it was its address's oldest
    typ : Nat8; // the record's type and payload (for a deleted record)
    payload : Blob;
  };

  // An address record, decoded, with where it lives.
  public type Record = {
    other : Bool; // in addrOther
    index : Nat; // its leaf index
    key : Blob;
    typ : Nat8; // without the probed flag
    probed : Bool;
    payload : Blob;
    oldest : Nat32; // a UTXO link; meaningless at count 0
    balance : Nat;
    count : Nat;
  };

  // What a find of an address record passed: the records whose probed
  // flag an insert sets (already set when the find succeeded), each once.
  public type Found = { record : Record; passed : [Record]; created : Bool };

  public func new(config : Config) : State {
    func map(keySize : Nat, valueSize : Nat, root : Nat) : Map.Map = Map.empty({
      pointer_size = 4;
      aridity = 4;
      root_aridity = ?root;
      key_size = keySize;
      value_size = valueSize;
    });
    if (config.keyBytes == 0 or config.keyBytes > KEY_BYTES) Runtime.trap("UtxoSet: keyBytes must be 1 to 12");
    {
      utxos = map(6, ENTRY_BYTES, config.utxoRoot);
      utxosHigh = map(7, ENTRY_BYTES, 4);
      large = map(7, 8, 4);
      addr20 = map(KEY_BYTES, 1 + 20 + 16, config.addr20Root);
      addrOther = map(KEY_BYTES, 1 + 32 + 16, config.addrOtherRoot);
      alloc = BuddyAlloc.new();
      keyBytes = config.keyBytes;
    };
  };

  // ---------------------------------------------------------------------
  // Bytes.
  // ---------------------------------------------------------------------

  func readLE(b : Blob, at : Nat, k : Nat) : Nat {
    var x = 0;
    var i = k;
    while (i > 0) { i -= 1; x := x * 256 + b[at + i].toNat() };
    x;
  };

  func readLE32(b : Blob, at : Nat) : Nat32 {
    b[at].toNat().toNat32() | (b[at + 1].toNat().toNat32() << 8) | (b[at + 2].toNat().toNat32() << 16) | (b[at + 3].toNat().toNat32() << 24);
  };

  func writeLE(buf : [var Nat8], at : Nat, n : Nat, k : Nat) {
    var x = n;
    var i = 0;
    while (i < k) { buf[at + i] := (x % 256).toNat8(); x /= 256; i += 1 };
  };

  func writeLE32(buf : [var Nat8], at : Nat, n : Nat32) {
    buf[at] := (n & 0xff).toNat().toNat8();
    buf[at + 1] := ((n >> 8) & 0xff).toNat().toNat8();
    buf[at + 2] := ((n >> 16) & 0xff).toNat().toNat8();
    buf[at + 3] := (n >> 24).toNat().toNat8();
  };

  func copyInto(buf : [var Nat8], at : Nat, b : Blob) {
    var i = 0;
    let n = b.size();
    while (i < n) { buf[at + i] := b[i]; i += 1 };
  };

  // ---------------------------------------------------------------------
  // Links and entries.
  // ---------------------------------------------------------------------

  func link(high : Bool, index : Nat) : Nat32 {
    let i = index.toNat32(); // traps at 2^32; below 2^31 with 4-byte pointers
    if (i >= HIGH) Runtime.trap("UtxoSet: leaf index above 2^31");
    if (high) i | HIGH else i;
  };

  func linkIndex(l : Nat32) : Nat = (l & INDEX_MASK).toNat();

  func utxoMapOf(self : State, l : Nat32) : Map.Map = if (l & HIGH != 0) self.utxosHigh else self.utxos;

  func addrMapOf(self : State, l : Nat32) : Map.Map = if (l & HIGH != 0) self.addrOther else self.addr20;

  // Where outpoint (f, vout) lives: its map, its key, and whether it's the
  // high map.
  func slot(self : State, f : Nat, vout : Nat) : (Map.Map, Blob, Bool) {
    if (vout < VOUT_LIMIT6) (self.utxos, UtxoKey.key6(f.toNat32(), vout.toNat16()), false) else (self.utxosHigh, UtxoKey.key7(f.toNat32(), vout.toNat32()), true);
  };

  // The key of outpoint (f, vout): 6 bytes, or 7 for a vout of 65,536 and
  // up.
  public func keyOf(f : Nat, vout : Nat) : Blob = slot_(f, vout).0;

  func slot_(f : Nat, vout : Nat) : (Blob, Bool) {
    if (vout < VOUT_LIMIT6) (UtxoKey.key6(f.toNat32(), vout.toNat16()), false) else (UtxoKey.key7(f.toNat32(), vout.toNat32()), true);
  };

  // The map of a UTXO key, by its length, and whether it's utxosHigh.
  func mapOfKey(self : State, key : Blob) : (Map.Map, Bool) {
    if (key.size() == 6) (self.utxos, false) else if (key.size() == 7) (self.utxosHigh, true) else Runtime.trap("UtxoSet: a UTXO key of " # key.size().toText() # " bytes");
  };

  // The link to the live entry at `key`.
  func linkOfKey(self : State, key : Blob) : Nat32 {
    let (m, high) = mapOfKey(self, key);
    switch (m.lookupLeaf(key)) {
      case (?(_, i)) link(high, i);
      case null Runtime.trap("UtxoSet: no entry at a logged key");
    };
  };

  // The key of the entry a link points to.
  func keyAtLink(self : State, l : Nat32) : Blob = utxoMapOf(self, l).keyAt(linkIndex(l));

  type Entry = { amount6 : Nat; address : Nat32; prev : Nat32; next : Nat32 };

  func encodeEntry(e : Entry) : Blob {
    let buf = VarArray.repeat<Nat8>(0, ENTRY_BYTES);
    writeLE(buf, 0, e.amount6, 6);
    writeLE32(buf, 6, e.address);
    writeLE32(buf, 10, e.prev);
    writeLE32(buf, 14, e.next);
    buf.toBlob();
  };

  func decodeEntry(v : Blob) : Entry = {
    amount6 = readLE(v, 0, 6);
    address = readLE32(v, 6);
    prev = readLE32(v, 10);
    next = readLE32(v, 14);
  };

  func entryAt(self : State, l : Nat32) : Entry = decodeEntry(utxoMapOf(self, l).valueAt(linkIndex(l)));

  func storeEntry(self : State, l : Nat32, e : Entry) = utxoMapOf(self, l).setValueAt(linkIndex(l), encodeEntry(e));

  func setPrev(self : State, l : Nat32, prev : Nat32) {
    let e = entryAt(self, l);
    storeEntry(self, l, { e with prev });
  };

  func setNext(self : State, l : Nat32, next : Nat32) {
    let e = entryAt(self, l);
    storeEntry(self, l, { e with next });
  };

  // The full amount of an entry at outpoint (f, vout).
  func amountOf(self : State, e : Entry, f : Nat, vout : Nat) : Nat {
    if (e.amount6 < LARGE_FLAG) return e.amount6;
    switch (self.large.get(UtxoKey.key7(f.toNat32(), vout.toNat32()))) {
      case (?v) readLE(v, 0, 8);
      case null Runtime.trap("UtxoSet: a flagged entry without its large amount");
    };
  };

  // The outpoint of an entry's key.
  public func outpointOf(key : Blob) : (Nat, Nat) {
    if (key.size() == 6) {
      let (f, v) = UtxoKey.outpoint6(key);
      (f.toNat(), v.toNat());
    } else {
      let (f, v) = UtxoKey.outpoint7(key);
      (f.toNat(), v.toNat());
    };
  };

  // ---------------------------------------------------------------------
  // Address records.
  // ---------------------------------------------------------------------

  func payloadBytes(other : Bool) : Nat = if (other) 32 else 20;

  func decodeRecord(other : Bool, index : Nat, key : Blob, v : Blob) : Record {
    let p = payloadBytes(other);
    {
      other;
      index;
      key;
      typ = v[0] & 0x7f;
      probed = v[0] & PROBED != 0;
      payload = Array.tabulate<Nat8>(p, func(i) = v[1 + i]).toBlob();
      oldest = readLE32(v, 1 + p);
      balance = readLE(v, 5 + p, 8);
      count = readLE(v, 13 + p, 4);
    };
  };

  func encodeRecord(r : Record) : Blob {
    let p = payloadBytes(r.other);
    let buf = VarArray.repeat<Nat8>(0, 17 + p);
    buf[0] := if (r.probed) r.typ | PROBED else r.typ;
    copyInto(buf, 1, r.payload);
    writeLE32(buf, 1 + p, r.oldest);
    writeLE(buf, 5 + p, r.balance, 8);
    writeLE(buf, 13 + p, r.count, 4);
    buf.toBlob();
  };

  func recordMap(self : State, other : Bool) : Map.Map = if (other) self.addrOther else self.addr20;

  func storeRecord(self : State, r : Record) = recordMap(self, r.other).setValueAt(r.index, encodeRecord(r));

  func recordLink(r : Record) : Nat32 = link(r.other, r.index);

  func recordAtLink(self : State, l : Nat32) : Record {
    let other = l & HIGH != 0;
    let m = addrMapOf(self, l);
    let i = linkIndex(l);
    decodeRecord(other, i, m.keyAt(i), m.valueAt(i));
  };

  // The key at probe `i` of scripthash `sh`, cut to `keyBytes`.
  public func addressKey(self : State, d : Sha256.Digest, sh : Blob, i : Nat) : Blob {
    let full = if (i == 0) sh else {
      if (i > MAX_PROBE) Runtime.trap("UtxoSet: probe sequence past 255");
      d.reset();
      d.writeBlob(sh);
      d.writeBlob([i.toNat8()].toBlob());
      d.sum();
    };
    let k = self.keyBytes;
    Array.tabulate<Nat8>(KEY_BYTES, func(j) = if (j < k) full[j] else 0).toBlob();
  };

  func sha256(d : Sha256.Digest, b : Blob) : Blob {
    d.reset();
    d.writeBlob(b);
    d.sum();
  };

  // The script of a record.
  public func scriptOf(self : State, r : Record) : Blob = scriptOfPayload(self, r.typ, r.payload);

  // The script of a record of type `typ` with `payload`: a template's, or a
  // long script from the allocator. Step 1g reads a deleted record's from
  // its Address deleted record: its long script stays allocated while its
  // block is in the window.
  public func scriptOfPayload(self : State, typ : Nat8, payload : Blob) : Blob {
    if (typ < AddressType.LONG) return AddressType.script(typ, payload);
    let (p, size) = AddressType.longRef(payload);
    self.alloc.region().loadBlob(BuddyAlloc.offset(p), size);
  };

  // Whether record `r` holds the script of class `c` (and bytes `script`).
  func matches(self : State, r : Record, c : AddressType.Class, script : Blob) : Bool {
    switch c {
      case (#short(t, payload)) r.typ == t and r.payload == payload;
      case (#long) {
        if (r.typ != AddressType.LONG) return false;
        let (p, size) = AddressType.longRef(r.payload);
        size == script.size() and self.alloc.region().loadBlob(BuddyAlloc.offset(p), size) == script;
      };
      case (#unspendable) false;
    };
  };

  // Which map a class goes in: addr20 for types 0–2, addrOther else.
  func isOther(c : AddressType.Class) : Bool = switch c {
    case (#short(t, _)) t > AddressType.P2WPKH;
    case _ true;
  };

  // Find the record of `script` (class `c`), or insert an empty one when
  // `insert`. Probes on a mismatch; an insert sets the probed flag on every
  // record it passed.
  func findRecord(self : State, d : Sha256.Digest, script : Blob, c : AddressType.Class, insert : Bool) : ?Found {
    let other = isOther(c);
    let m = recordMap(self, other);
    let sh = sha256(d, script);
    let passed = List.empty<Record>();
    var i = 0;
    loop {
      let key = addressKey(self, d, sh, i);
      switch (m.lookupLeaf(key)) {
        case (?(v, index)) {
          let r = decodeRecord(other, index, key, v);
          if (matches(self, r, c, script)) return ?{ record = r; passed = passed.toArray(); created = false };
          // A short key can come round again in the sequence: each record
          // is passed once (one Probed record each, step 1e).
          if (passed.all(func(q : Record) : Bool = q.key != key)) passed.add(r);
        };
        case null {
          if (not insert) return null;
          for (q in passed.values()) if (not q.probed) storeRecord(self, { q with probed = true });
          let (typ, payload) = switch c {
            case (#short(t, p)) (t, p);
            case _ {
              let p = self.alloc.alloc(script.size());
              self.alloc.region().storeBlob(BuddyAlloc.offset(p), script);
              (AddressType.LONG, AddressType.longPayload(p, script.size()));
            };
          };
          let fresh : Record = {
            other;
            index = 0;
            key;
            typ;
            probed = false;
            payload;
            oldest = 0;
            balance = 0;
            count = 0;
          };
          let (isNew, index) = m.insertLeaf(key, encodeRecord(fresh));
          if (not isNew) Runtime.trap("UtxoSet: address key taken during an insert");
          return ?{ record = { fresh with index }; passed = passed.toArray(); created = true };
        };
      };
      i += 1;
    };
  };

  // Delete record `r` (count 0, not probed); free its long script when
  // `free`, else leave it allocated (a late free, step 1e).
  func deleteRecord(self : State, r : Record, free : Bool) {
    ignore recordMap(self, r.other).delete(r.key);
    if (free) freeScript(self, r.typ, r.payload);
  };

  // Free the long script of a record of type `typ` with `payload`, if it
  // has one.
  public func freeScript(self : State, typ : Nat8, payload : Blob) {
    if (typ == AddressType.LONG) {
      let (p, size) = AddressType.longRef(payload);
      self.alloc.free(p, size);
    };
  };

  // Free a long script by its pointer and size (a late free).
  public func free(self : State, pointer : Nat32, size : Nat) = self.alloc.free(pointer, size);

  // The pointer and size of a long script that a late free must release,
  // if the record of type `typ` with `payload` has one.
  public func longScript(typ : Nat8, payload : Blob) : ?(Nat32, Nat) {
    if (typ == AddressType.LONG) ?AddressType.longRef(payload) else null;
  };

  // ---------------------------------------------------------------------
  // Adding and spending.
  // ---------------------------------------------------------------------

  public type AddResult = {
    #unspendable; // not stored: OP_RETURN, or over 10,000 bytes
    #added : Found; // the address record, as found or created
  };

  // Add the output (f, vout) with `amount` and `script`. It goes at the
  // newest end of its address's list, so outputs must come in (F, vout)
  // order per address, as blocks and the snapshot bring them. Traps if the
  // outpoint is in the set already.
  public func add(self : State, d : Sha256.Digest, f : Nat, vout : Nat, amount : Nat, script : Blob) : AddResult {
    let c = AddressType.classify(script);
    if (c == #unspendable) return #unspendable;
    let found = switch (findRecord(self, d, script, c, true)) {
      case (?x) x;
      case null Runtime.trap("UtxoSet: unreachable");
    };
    let r = found.record;
    let (m, key, high) = slot(self, f, vout);
    let amount6 = if (amount > MAX_SMALL_AMOUNT) {
      if (not self.large.insert(UtxoKey.key7(f.toNat32(), vout.toNat32()), Array.tabulate<Nat8>(8, func(i) = ((amount / (256 ** i)) % 256).toNat8()).toBlob())) {
        Runtime.trap("UtxoSet: large amount present already");
      };
      LARGE_FLAG;
    } else amount;
    let address = recordLink(r);
    let oldest = if (r.count == 0) {
      let (isNew, index) = m.insertLeaf(key, encodeEntry({ amount6; address; prev = 0; next = 0 }));
      if (not isNew) Runtime.trap("UtxoSet: outpoint present already");
      let self_ = link(high, index);
      m.setValueAt(index, encodeEntry({ amount6; address; prev = self_; next = self_ }));
      self_;
    } else {
      let oldest = r.oldest;
      let newest = entryAt(self, oldest).prev;
      let (isNew, index) = m.insertLeaf(key, encodeEntry({ amount6; address; prev = newest; next = oldest }));
      if (not isNew) Runtime.trap("UtxoSet: outpoint present already");
      let self_ = link(high, index);
      setNext(self, newest, self_);
      setPrev(self, oldest, self_);
      oldest;
    };
    let updated = { r with oldest; balance = r.balance + amount; count = r.count + 1 };
    storeRecord(self, updated);
    #added({ found with record = updated });
  };

  // Spend the output (f, vout): remove it, unlink it, update its address,
  // and delete the record at count 0 unless it's probed, freeing its long
  // script at once. Null, and nothing changes, if it isn't in the set.
  public func spend(self : State, f : Nat, vout : Nat) : ?Spent = remove(self, f, vout, true);

  // As `spend`, but a deleted record's long script stays allocated: the
  // block engine frees it once the block's log leaves the window (step 1e,
  // "Long scripts are freed late"), since undo re-creates the record with
  // the same pointer.
  public func spendLate(self : State, f : Nat, vout : Nat) : ?Spent = remove(self, f, vout, false);

  func remove(self : State, f : Nat, vout : Nat, free : Bool) : ?Spent {
    let (m, key, high) = slot(self, f, vout);
    let (v, index) = switch (m.lookupLeaf(key)) {
      case (?x) x;
      case null return null;
    };
    let e = decodeEntry(v);
    let amount = amountOf(self, e, f, vout);
    let self_ = link(high, index);
    let alone = e.prev == self_;
    let (prev, next) = if alone (key, key) else (keyAtLink(self, e.prev), keyAtLink(self, e.next));
    if (e.amount6 >= LARGE_FLAG) ignore self.large.delete(UtxoKey.key7(f.toNat32(), vout.toNat32()));
    ignore m.delete(key);
    let r = recordAtLink(self, e.address);
    let wasOldest = r.oldest == self_;
    let oldest = if alone {
      if (r.count != 1) Runtime.trap("UtxoSet: a lone entry in a record of count " # r.count.toText());
      r.oldest;
    } else {
      setNext(self, e.prev, e.next);
      setPrev(self, e.next, e.prev);
      if wasOldest e.next else r.oldest;
    };
    let updated = { r with oldest; balance = r.balance - amount : Nat; count = r.count - 1 : Nat };
    let deleted = updated.count == 0 and not updated.probed;
    if (deleted) deleteRecord(self, updated, free) else storeRecord(self, updated);
    ?{
      amount;
      addressKey = r.key;
      other = r.other;
      deleted;
      key;
      prev;
      next;
      oldest = wasOldest;
      typ = r.typ;
      payload = r.payload;
    };
  };

  // ---------------------------------------------------------------------
  // Undo (step 1e). Each operation is the inverse of one logged change,
  // and runs on the set exactly as it was right after that change (the log
  // is replayed in reverse). A state that contradicts the log traps: it can
  // only be a bug, and a trap changes nothing.
  // ---------------------------------------------------------------------

  // Undo an Added record: remove the output at `key`, its address's newest
  // entry, unlink it and subtract it; delete the record at count 0 unless
  // it's probed, and free its long script at once (the record was created
  // by this very output).
  public func unadd(self : State, key : Blob) {
    let (m, high) = mapOfKey(self, key);
    let (v, index) = switch (m.lookupLeaf(key)) {
      case (?x) x;
      case null Runtime.trap("UtxoSet.unadd: no entry at the key");
    };
    let e = decodeEntry(v);
    let (f, vout) = outpointOf(key);
    let amount = amountOf(self, e, f, vout);
    let self_ = link(high, index);
    let r = recordAtLink(self, e.address);
    let alone = e.prev == self_;
    if (alone and r.count != 1) Runtime.trap("UtxoSet.unadd: a lone entry in a record of count " # r.count.toText());
    if (not alone and e.next != r.oldest) Runtime.trap("UtxoSet.unadd: not its address's newest entry");
    if (e.amount6 >= LARGE_FLAG) ignore self.large.delete(UtxoKey.key7(f.toNat32(), vout.toNat32()));
    ignore m.delete(key);
    if (not alone) {
      setNext(self, e.prev, e.next);
      setPrev(self, e.next, e.prev);
    };
    let updated = { r with balance = r.balance - amount : Nat; count = r.count - 1 : Nat };
    if (updated.count == 0 and not updated.probed) deleteRecord(self, updated, true) else storeRecord(self, updated);
  };

  // Undo a Removed record: put the entry at `key` back with `amount`, under
  // the address record at `addressKey` (in addrOther when `other`), between
  // its logged neighbors, which are live and adjacent; or alone, when they
  // are its own key. Restore `oldest` if it was the oldest.
  public func unspend(self : State, key : Blob, amount : Nat, addressKey : Blob, other : Bool, prev : Blob, next : Blob, oldest : Bool) {
    let am = recordMap(self, other);
    let r = switch (am.lookupLeaf(addressKey)) {
      case (?(rv, ri)) decodeRecord(other, ri, addressKey, rv);
      case null Runtime.trap("UtxoSet.unspend: no address record at the key");
    };
    let (m, high) = mapOfKey(self, key);
    let (f, vout) = outpointOf(key);
    let amount6 = if (amount > MAX_SMALL_AMOUNT) {
      if (not self.large.insert(UtxoKey.key7(f.toNat32(), vout.toNat32()), Array.tabulate<Nat8>(8, func(i) = ((amount / (256 ** i)) % 256).toNat8()).toBlob())) {
        Runtime.trap("UtxoSet.unspend: large amount present already");
      };
      LARGE_FLAG;
    } else amount;
    let address = recordLink(r);
    let newOldest = if (prev == key) {
      if (next != key or r.count != 0) Runtime.trap("UtxoSet.unspend: alone, but the record has count " # r.count.toText());
      let (isNew, index) = m.insertLeaf(key, encodeEntry({ amount6; address; prev = 0; next = 0 }));
      if (not isNew) Runtime.trap("UtxoSet.unspend: outpoint present already");
      let self_ = link(high, index);
      m.setValueAt(index, encodeEntry({ amount6; address; prev = self_; next = self_ }));
      self_;
    } else {
      let pl = linkOfKey(self, prev);
      let nl = linkOfKey(self, next);
      if (entryAt(self, pl).next != nl or entryAt(self, nl).prev != pl) Runtime.trap("UtxoSet.unspend: the neighbors aren't adjacent");
      let (isNew, index) = m.insertLeaf(key, encodeEntry({ amount6; address; prev = pl; next = nl }));
      if (not isNew) Runtime.trap("UtxoSet.unspend: outpoint present already");
      let self_ = link(high, index);
      setNext(self, pl, self_);
      setPrev(self, nl, self_);
      if oldest self_ else r.oldest;
    };
    storeRecord(self, { r with oldest = newOldest; balance = r.balance + amount; count = r.count + 1 });
  };

  // Undo an Address deleted record: the record at `key` again, of `typ`
  // with `payload` (a long script's pointer still allocated), empty and not
  // probed. The Removed records logged before it, undone next, refill it.
  public func recreate(self : State, other : Bool, key : Blob, typ : Nat8, payload : Blob) {
    let fresh : Record = {
      other;
      index = 0;
      key;
      typ;
      probed = false;
      payload;
      oldest = 0;
      balance = 0;
      count = 0;
    };
    let (isNew, _) = recordMap(self, other).insertLeaf(key, encodeRecord(fresh));
    if (not isNew) Runtime.trap("UtxoSet.recreate: the key is taken");
  };

  // Undo a Probed record: clear the probed flag of the record at `key`.
  public func unprobe(self : State, other : Bool, key : Blob) {
    let m = recordMap(self, other);
    let r = switch (m.lookupLeaf(key)) {
      case (?(v, i)) decodeRecord(other, i, key, v);
      case null Runtime.trap("UtxoSet.unprobe: no record at the key");
    };
    if (not r.probed) Runtime.trap("UtxoSet.unprobe: the record isn't probed");
    storeRecord(self, { r with probed = false });
  };

  // ---------------------------------------------------------------------
  // Reads.
  // ---------------------------------------------------------------------

  public func get(self : State, f : Nat, vout : Nat) : ?Coin {
    let (m, key, _) = slot(self, f, vout);
    switch (m.get(key)) {
      case (?v) {
        let e = decodeEntry(v);
        ?{ amount = amountOf(self, e, f, vout); script = scriptOf(self, recordAtLink(self, e.address)) };
      };
      case null null;
    };
  };

  // The record of `script`, if it has one.
  public func addressOf(self : State, d : Sha256.Digest, script : Blob) : ?Record {
    let c = AddressType.classify(script);
    if (c == #unspendable) return null;
    switch (findRecord(self, d, script, c, false)) {
      case (?x) ?x.record;
      case null null;
    };
  };

  // Whether the output (f, vout) is in the set. A vout of 2^24 or more
  // never is (no key has room for it).
  public func has(self : State, f : Nat, vout : Nat) : Bool {
    if (vout > UtxoKey.MAX_VOUT7.toNat()) return false;
    let (m, key, _) = slot(self, f, vout);
    m.get(key) != null;
  };

  // The record whose script hashes to `sh` (SHA-256, 32 bytes), if it has
  // one: the probe sequence of `sh` in each address map, addr20 first,
  // each to its first absent key (a probed record is never deleted, so a
  // sequence has no gap), checking that a record's script hashes to all
  // 32 bytes (spec "Lookups": by scripthash). Its class, and with it its
  // map, isn't known, so both are searched.
  public func recordOfScripthash(self : State, d : Sha256.Digest, sh : Blob) : ?Record {
    if (sh.size() != 32) return null;
    for (other in [false, true].values()) {
      let m = recordMap(self, other);
      var i = 0;
      label probe while (i <= MAX_PROBE) {
        let key = addressKey(self, d, sh, i);
        switch (m.lookupLeaf(key)) {
          case (?(v, index)) {
            let r = decodeRecord(other, index, key, v);
            if (sha256(d, scriptOf(self, r)) == sh) return ?r;
          };
          case null break probe;
        };
        i += 1;
      };
    };
    null;
  };

  // The record at `key` in map `other` (addrOther, else addr20), if there
  // is one (step 1g: the live record an input's Removed record names).
  public func recordAt(self : State, other : Bool, key : Blob) : ?Record {
    switch (recordMap(self, other).lookupLeaf(key)) {
      case (?(v, index)) ?decodeRecord(other, index, key, v);
      case null null;
    };
  };

  // A UTXO of a listing: its outpoint and amount.
  public type Listed = { f : Nat; vout : Nat; amount : Nat };

  // Record `r`'s UTXOs, newest first (the spec's `/address/:address/utxo`):
  // from its newest, or with `after`, the key of one of its UTXOs, from the
  // one before it. Null if `after` isn't one of `r`'s UTXOs: spent since,
  // or another address's. Each step follows a `prev` link, as it's asked
  // for, and the walk ends at `oldest`; nothing may change the set while it
  // runs.
  public func newest(self : State, r : Record, after : ?Blob) : ?Iter.Iter<Listed> {
    var l : ?Nat32 = ?(switch after {
      case null {
        if (r.count == 0) return ?Iter.empty();
        entryAt(self, r.oldest).prev;
      };
      case (?k) {
        if (r.count == 0 or (k.size() != 6 and k.size() != 7)) return null;
        let (m, high) = mapOfKey(self, k);
        switch (m.lookupLeaf(k)) {
          case null return null;
          case (?(v, index)) {
            let e = decodeEntry(v);
            if (e.address != recordLink(r)) return null;
            if (link(high, index) == r.oldest) return ?Iter.empty();
            e.prev;
          };
        };
      };
    });
    ?{
      next = func() : ?Listed {
        let ?at = l else return null;
        let m = utxoMapOf(self, at);
        let index = linkIndex(at);
        let (f, vout) = outpointOf(m.keyAt(index));
        let e = decodeEntry(m.valueAt(index));
        l := if (at == r.oldest) null else ?e.prev;
        ?{ f; vout; amount = amountOf(self, e, f, vout) };
      };
    };
  };

  // Up to `n` of them.
  public func listNewest(self : State, r : Record, after : ?Blob, n : Nat) : ?[Listed] = do ? { newest(self, r, after)!.take(n).toArray() };

  // The outpoints of a record's UTXOs, oldest first.
  public func outpointsOf(self : State, r : Record) : [(Nat, Nat)] {
    let out = List.empty<(Nat, Nat)>();
    if (r.count == 0) return [];
    var l = r.oldest;
    var i = 0;
    while (i < r.count) {
      let m = utxoMapOf(self, l);
      out.add(outpointOf(m.keyAt(linkIndex(l))));
      l := decodeEntry(m.valueAt(linkIndex(l))).next;
      i += 1;
    };
    out.toArray();
  };

  // Every address record, both maps (addr20 first), in each map's key
  // order: for tests that compare whole sets.
  public func records(self : State) : Iter.Iter<Record> {
    func of(other : Bool) : Iter.Iter<Record> {
      let m = recordMap(self, other);
      m.entries().map(
        func((k, v) : (Blob, Blob)) : Record {
          let i = switch (m.lookupLeaf(k)) { case (?(_, i)) i; case null Runtime.trap("UtxoSet: unreachable") };
          decodeRecord(other, i, k, v);
        }
      );
    };
    of(false).concat(of(true));
  };

  // The amount and the address record's key of the live entry at `key`.
  public func entryOfKey(self : State, key : Blob) : ?{ amount : Nat; address : Blob } {
    let (m, _) = mapOfKey(self, key);
    switch (m.get(key)) {
      case (?v) {
        let e = decodeEntry(v);
        let (f, vout) = outpointOf(key);
        ?{ amount = amountOf(self, e, f, vout); address = recordAtLink(self, e.address).key };
      };
      case null null;
    };
  };

  public type Stats = {
    utxos : Nat; // both UTXO maps
    high : Nat; // in utxosHigh
    large : Nat;
    addresses20 : Nat;
    addressesOther : Nat;
    allocPages : Nat;
  };

  public func stats(self : State) : Stats = {
    utxos = self.utxos.size() + self.utxosHigh.size();
    high = self.utxosHigh.size();
    large = self.large.size();
    addresses20 = self.addr20.size();
    addressesOther = self.addrOther.size();
    allocPages = self.alloc.stats().regionPages;
  };

  // A UTXO as a dump lists it.
  public type DumpEntry = { f : Nat; vout : Nat; amount : Nat; script : Blob };

  // Every UTXO, in key order (mixed: no useful order), both maps.
  public func entries(self : State) : Iter.Iter<DumpEntry> {
    func of(it : Iter.Iter<(Blob, Blob)>) : Iter.Iter<DumpEntry> = it.map(
      func((k, v) : (Blob, Blob)) : DumpEntry {
        let (f, vout) = outpointOf(k);
        let e = decodeEntry(v);
        { f; vout; amount = amountOf(self, e, f, vout); script = scriptOf(self, recordAtLink(self, e.address)) };
      }
    );
    of(self.utxos.entries()).concat(of(self.utxosHigh.entries()));
  };

  // The live entries among leaves [from, from + n) of the main UTXO map
  // (`high` false) or of utxosHigh, and the leaf count: a paged dump that
  // needs no iteration state. A leaf is live when a lookup of its key finds
  // it at its own index.
  public func dumpPage(self : State, high : Bool, from : Nat, n : Nat) : { entries : [DumpEntry]; leaves : Nat } {
    let m = if (high) self.utxosHigh else self.utxos;
    let leaves = m.leaf_count.toNat();
    let out = List.empty<DumpEntry>();
    var i = from;
    while (i < leaves and i < from + n) {
      let k = m.keyAt(i);
      switch (m.lookupLeaf(k)) {
        case (?(v, j)) if (j == i) {
          let (f, vout) = outpointOf(k);
          let e = decodeEntry(v);
          out.add({ f; vout; amount = amountOf(self, e, f, vout); script = scriptOf(self, recordAtLink(self, e.address)) });
        };
        case null {};
      };
      i += 1;
    };
    { entries = out.toArray(); leaves };
  };

  // ---------------------------------------------------------------------
  // The invariant checker (tests, and the local harness).
  // ---------------------------------------------------------------------

  // Every violation found, as text; empty if none:
  //   - each record's list is circular, symmetric (next's prev is itself),
  //     has `count` entries that link back to the record, and is sorted
  //     by (F, vout) strictly increasing from `oldest`;
  //   - each record's balance is the sum of its entries' amounts;
  //   - a record at count 0 is probed;
  //   - every entry is on some record's list (the counts add up);
  //   - each entry's large flag matches the large-amount map;
  //   - no probe gaps: every key before a record's own in its script's
  //     probe sequence holds a probed record;
  //   - a record's script classifies to its own type and payload.
  //
  // Paged, so that a set of mainnet size can be checked in calls under the
  // instruction limit: `checkRecords` checks leaves [from, from + n) of one
  // record map (`other`: the map of other scripts), at most `budget` units
  // of work (a leaf visited, a list entry walked), and returns what its
  // records list and flag and where the next page starts: `next`, and
  // `walk` when the budget ran out within a record's list, so that a script
  // with millions of coins takes several pages. `checkTotals` compares the
  // sums over all pages with the maps. `check` runs both over everything.
  public type Walk = { link : Nat32; walked : Nat; sum : Nat; last : ?(Nat, Nat) };

  public type CheckPage = { errs : [Text]; listed : Nat; flagged : Nat; leaves : Nat; next : Nat; walk : ?Walk };

  // A page's budget in the canister's check_page: well under a query's
  // instruction limit at mainnet size.
  public let CHECK_BUDGET : Nat = 40_000;

  public func check(self : State, d : Sha256.Digest) : [Text] {
    let errs = List.empty<Text>();
    var listed = 0;
    var flagged = 0;
    for (other in [false, true].values()) {
      var from = 0;
      var walk : ?Walk = null;
      label pages loop {
        let p = checkRecords(self, d, other, from, 4096, walk, 1_048_576);
        for (t in p.errs.values()) if (errs.size() < 50) errs.add(t);
        listed += p.listed;
        flagged += p.flagged;
        from := p.next;
        walk := p.walk;
        if (from >= p.leaves) break pages;
      };
    };
    for (t in checkTotals(self, listed, flagged).values()) if (errs.size() < 50) errs.add(t);
    errs.toArray();
  };

  public func checkTotals(self : State, listed : Nat, flagged : Nat) : [Text] {
    let errs = List.empty<Text>();
    let total = self.utxos.size() + self.utxosHigh.size();
    if (listed != total) errs.add("lists hold " # listed.toText() # " entries, the maps " # total.toText());
    if (flagged != self.large.size()) errs.add(flagged.toText() # " flagged entries, " # self.large.size().toText() # " large amounts");
    errs.toArray();
  };

  public func checkRecords(self : State, d : Sha256.Digest, other : Bool, from : Nat, n : Nat, resume : ?Walk, budget : Nat) : CheckPage {
    let errs = List.empty<Text>();
    func err(t : Text) { if (errs.size() < 50) errs.add(t) };
    var listed = 0;
    var flagged = 0;
    let m = recordMap(self, other);
    let leaves = m.leaf_count.toNat();
    let end = Nat.min(from + n, leaves);
    // A page makes progress at any budget: its first unit is always spent.
    let units = Nat.max(budget, 1);
    var spent = 0;
    var cursor = resume;
    func page(next : Nat, walk : ?Walk) : CheckPage = { errs = errs.toArray(); listed; flagged; leaves; next; walk };
    var index = from;
    while (index < end) {
      if (spent >= units) return page(index, null);
      let key = m.keyAt(index);
      switch (m.lookupLeaf(key)) {
        case (?(v, j)) if (j == index) {
          let r = decodeRecord(other, index, key, v);
          let name = "record " # debug_show key;
          var l = r.oldest;
          var sum = 0;
          var last : ?(Nat, Nat) = null;
          var walked = 0;
          switch cursor {
            case (?w) {
              // The rest of a list a page before began.
              l := w.link;
              sum := w.sum;
              last := w.last;
              walked := w.walked;
              cursor := null;
            };
            case null {
              spent += 1;
              let script = scriptOf(self, r);
              // Its type and payload.
              let c = AddressType.classify(script);
              if (not matches(self, r, c, script) or isOther(c) != other) err(name # ": the script doesn't classify to its type and map");
              // No probe gaps.
              let sh = sha256(d, script);
              var i = 0;
              label probe loop {
                let k = addressKey(self, d, sh, i);
                if (k == key) break probe;
                switch (m.lookupLeaf(k)) {
                  case (?(pv, pi)) {
                    let q = decodeRecord(other, pi, k, pv);
                    if (not q.probed) err(name # ": passes an unprobed record at probe " # i.toText());
                  };
                  case null { err(name # ": a gap at probe " # i.toText()); break probe };
                };
                i += 1;
                if (i > MAX_PROBE) { err(name # ": not on its probe sequence"); break probe };
              };
              if (r.count == 0 and not r.probed) err(name # ": count 0 but not probed");
            };
          };
          if (r.count > 0) {
            // Walk the list from the oldest, or from where the page before
            // stopped.
            let self_ = recordLink(r);
            label walk while (walked < r.count) {
              if (spent >= units) return page(index, ?{ link = l; walked; sum; last });
              spent += 1;
              let em = utxoMapOf(self, l);
              if (linkIndex(l) >= em.leaf_count.toNat()) { err(name # ": a link out of range"); break walk };
              let k = em.keyAt(linkIndex(l));
              switch (em.lookupLeaf(k)) {
                case (?(_, j)) if (j != linkIndex(l)) { err(name # ": a link to a dead leaf"); break walk };
                case null { err(name # ": a link to a dead leaf"); break walk };
              };
              let e = decodeEntry(em.valueAt(linkIndex(l)));
              let (f, vout) = outpointOf(k);
              if (e.address != self_) err(name # ": an entry links to another address");
              if (decodeEntry(utxoMapOf(self, e.next).valueAt(linkIndex(e.next))).prev != l) err(name # ": asymmetric links");
              switch last {
                case (?(lf, lv)) if (not (lf < f or (lf == f and lv < vout))) err(name # ": list not sorted");
                case null {};
              };
              if (e.amount6 >= LARGE_FLAG) flagged += 1;
              sum += amountOf(self, e, f, vout);
              last := ?(f, vout);
              l := e.next;
              walked += 1;
            };
            if (l != r.oldest) err(name # ": the list doesn't close after count entries");
            if (sum != r.balance) err(name # ": balance " # r.balance.toText() # ", entries sum to " # sum.toText());
            listed += r.count;
          };
        };
        case _ {
          spent += 1;
          switch cursor {
            case (?_) { err("leaf " # index.toText() # ": a walk resumes at no record"); cursor := null };
            case null {};
          };
        };
      };
      index += 1;
    };
    page(index, null);
  };

};
