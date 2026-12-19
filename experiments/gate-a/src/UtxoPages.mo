// Gate A: the UTXO set as a salted hash table of 64 KiB pages in a Region
// (docs/mempool-canister-plan.md, "Data structures and layout").
//
// The key is an outpoint group, (txid, vout >> 6): up to 64 outputs of
// one transaction share a group, and so a page. SipHash-1-3-128 under a
// secret salt gives the bucket (fastrange of the low word over B buckets)
// and an 8-byte fingerprint (the high word), whose top 16 bits are the
// page directory's tag.
//
// A page (a slotted page):
//   0   groups      u16  entries in the directory
//   2   dropped     u16  of them, groups with no unspent output left
//   4   start       u32  where the group data begins (65536 when empty)
//   8   dead        u32  bytes of data no unspent output uses: spent
//                        records, dropped groups, bytes left by removals
//   12  next        u32  overflow page + 1 (0: none)
//   16  directory   groups × (tag u16, offset u16), sorted by tag
//   ... free
//   start..65536    groups, growing down
// A group:
//   fp u64 | len u16 (the group's bytes) | height × 2 + coinbase u24 | n u8
//   records to `len`: vout & 63 u8 | Core's compressed amount, LEB128 |
//   script. n counts the unspent ones.
// A script: a type byte, then
//   0 P2PKH, 1 P2SH, 2 P2WPKH: 20 bytes; 3 P2WSH, 4 P2TR: 32 bytes;
//   5 P2PK with a compressed key: 33 bytes; 6 any other of at most 128
//   bytes: LEB128 length, bytes; 7 longer: offset u48 and length u16 in
//   the arena Region.
//
// A spend marks its record (SPENT, the first byte's top bit) and lowers n:
// one byte and the header written, the record found by its length fields,
// so its cost doesn't grow with what the group holds. Its undo clears the
// mark. A group whose last output is spent stays, dropped (n 0), so the
// undo finds its records. The marked records and dropped groups are the
// page's dead bytes, freed by its next compaction, which runs when a group
// placed in the page needs the room: dead bytes never take an overflow
// page, so the set's pages follow its unspent outputs, as before.
// Pages written before the marks (no mark, n every record, dropped 0) read
// the same.
//
// One lookup reads one page (two when the bucket has an overflow page);
// one spend or creation writes one.
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Region "mo:core/Region";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Prim "mo:⛔";

import PR "PR";
import Prof "Prof";

module {
  public let PAGE : Nat64 = 65536;
  let HDR : Nat64 = 16;
  let H_DROPPED : Nat64 = 2;
  let H_START : Nat64 = 4;
  let H_DEAD : Nat64 = 8;
  let H_NEXT : Nat64 = 12;
  let GROUP_HDR : Nat = 14;
  let GROUP_HDR64 : Nat64 = 14;
  // A spent record's first byte has this bit (vout & 63 never has it); a
  // record replaced by an `add` of its output has RETIRED's two.
  let SPENT : Nat8 = 0x80;
  let RETIRED : Nat8 = 0xc0;
  public let MAX_INLINE : Nat = 128;
  let REGION_BLOCK : Nat64 = 128; // a Region grows in blocks of 128 pages

  public type Coin = { value : Nat64; script : Blob; height : Nat; coinbase : Bool };
  // An output of a group: vout & 63, its value and its script.
  public type Out = (Nat8, Nat64, Blob);

  public type Table = {
    // Gate A's profiler (Prof.mo).
    prof : Prof.Prof;
    region : Region.Region;
    arena : Region.Region;
    var arenaEnd : Nat64;
    var buckets : Nat64;
    var pages : Nat64; // pages in use: the buckets, then overflow pages
    k0 : Nat64;
    k1 : Nat64;
    // Groups whose fingerprint another group of their bucket has (by the
    // full key, txid ‖ chunk): expected never with the salt secret.
    collided : Map.Map<Blob, Blob>;
    var groups : Nat;
    var outputs : Nat;
    var overflowPages : Nat;
    var compactions : Nat;
    var collisions : Nat;
    // The set's version for the mempool (Mempool.Base.version).
    var spends : Nat;
    var creates : Nat;
    var undone : Nat;
  };

  // ------------------------------------------------------------------
  // Words and bytes.
  // ------------------------------------------------------------------

  func n8to64(x : Nat8) : Nat64 = Prim.nat32ToNat64(Prim.nat16ToNat32(Prim.nat8ToNat16(x)));
  func n64toNat(x : Nat64) : Nat = Prim.nat64ToNat(x);
  func natTo64(x : Nat) : Nat64 = Prim.natToNat64(x);
  func n16to64(x : Nat16) : Nat64 = Prim.nat32ToNat64(Prim.nat16ToNat32(x));
  // The low 16 and 8 bits (the conversions trap on a loss).
  func n64to16(x : Nat64) : Nat16 = Prim.nat32ToNat16(Prim.nat64ToNat32(x & 0xffff));
  func n64to8(x : Nat64) : Nat8 = Prim.nat16ToNat8(Prim.nat32ToNat16(Prim.nat64ToNat32(x & 0xff)));

  // A little-endian 64-bit word of `b` at `i`.
  func word(b : Blob, i : Nat) : Nat64 {
    n8to64(b[i]) | (n8to64(b[i + 1]) << 8) | (n8to64(b[i + 2]) << 16) | (n8to64(b[i + 3]) << 24) | (n8to64(b[i + 4]) << 32) | (n8to64(b[i + 5]) << 40) | (n8to64(b[i + 6]) << 48) | (n8to64(b[i + 7]) << 56);
  };

  // ------------------------------------------------------------------
  // The key.
  // ------------------------------------------------------------------

  // SipHash-1-3 with a 128-bit output of txid ‖ chunk (LE u32): 36 bytes.
  public func hash(t : Table, txid : Blob, chunk : Nat32) : (Nat64, Nat64) {
    var v0 = t.k0 ^ 0x736f6d6570736575;
    var v1 = t.k1 ^ 0x646f72616e646f6d ^ 0xee;
    var v2 = t.k0 ^ 0x6c7967656e657261;
    var v3 = t.k1 ^ 0x7465646279746573;
    var i = 0;
    while (i < 5) {
      let m : Nat64 = if (i < 4) word(txid, 8 * i) else Prim.nat32ToNat64(chunk) | (36 << 56);
      v3 ^= m;
      v0 +%= v1; v1 := v1 <<> 13; v1 ^= v0; v0 := v0 <<> 32;
      v2 +%= v3; v3 := v3 <<> 16; v3 ^= v2;
      v0 +%= v3; v3 := v3 <<> 21; v3 ^= v0;
      v2 +%= v1; v1 := v1 <<> 17; v1 ^= v2; v2 := v2 <<> 32;
      v0 ^= m;
      i += 1;
    };
    v2 ^= 0xee;
    var r = 0;
    while (r < 3) {
      v0 +%= v1; v1 := v1 <<> 13; v1 ^= v0; v0 := v0 <<> 32;
      v2 +%= v3; v3 := v3 <<> 16; v3 ^= v2;
      v0 +%= v3; v3 := v3 <<> 21; v3 ^= v0;
      v2 +%= v1; v1 := v1 <<> 17; v1 ^= v2; v2 := v2 <<> 32;
      r += 1;
    };
    let h1 = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xdd;
    r := 0;
    while (r < 3) {
      v0 +%= v1; v1 := v1 <<> 13; v1 ^= v0; v0 := v0 <<> 32;
      v2 +%= v3; v3 := v3 <<> 16; v3 ^= v2;
      v0 +%= v3; v3 := v3 <<> 21; v3 ^= v0;
      v2 +%= v1; v1 := v1 <<> 17; v1 ^= v2; v2 := v2 <<> 32;
      r += 1;
    };
    (h1, v0 ^ v1 ^ v2 ^ v3);
  };

  // Fastrange: the bucket of hash word `lo`, B < 2^32.
  public func bucketOf(t : Table, lo : Nat64) : Nat64 {
    let b = t.buckets;
    ((lo >> 32) * b + (((lo & 0xffff_ffff) * b) >> 32)) >> 32;
  };

  func keyOf(txid : Blob, chunk : Nat32) : Blob {
    let c = Prim.nat32ToNat64(chunk);
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(36, func i = if (i < 32) txid[i] else n64to8(c >> natTo64(8 * (i - 32 : Nat)))));
  };

  // ------------------------------------------------------------------
  // The table.
  // ------------------------------------------------------------------

  public func new(salt : Blob, buckets : Nat, prof : Prof.Prof) : Table {
    if (salt.size() != 16) Runtime.trap("the salt is 16 bytes");
    if (buckets == 0) Runtime.trap("at least one bucket");
    let region = Region.new();
    let arena = Region.new();
    let b = natTo64(buckets);
    let blocks = (b + REGION_BLOCK - 1) / REGION_BLOCK;
    if (Region.grow(region, blocks * REGION_BLOCK) == 0xffff_ffff_ffff_ffff) Runtime.trap("can't grow the table");
    {
      prof;
      region;
      arena;
      var arenaEnd = 0;
      var buckets = b;
      var pages = b;
      k0 = word(salt, 0);
      k1 = word(salt, 8);
      collided = Map.empty();
      var groups = 0;
      var outputs = 0;
      var overflowPages = 0;
      var compactions = 0;
      var collisions = 0;
      var spends = 0;
      var creates = 0;
      var undone = 0;
    };
  };

  // A page never written reads as zeros: no groups, and `start` 0, which
  // means an empty page (65536).
  func startOf(t : Table, base : Nat64) : Nat64 {
    let s = Prim.nat32ToNat64(PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_START));
    if (s == 0) PAGE else s;
  };

  func groupsOf(t : Table, base : Nat64) : Nat64 = n16to64(PR.loadNat16(t.prof, Prof.TABLE_R, t.region, base));

  func tagAt(t : Table, base : Nat64, i : Nat64) : Nat16 = PR.loadNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * i);
  func offAt(t : Table, base : Nat64, i : Nat64) : Nat64 = n16to64(PR.loadNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * i + 2));

  // The first directory index whose tag is at least `tag`.
  func lowerBound(t : Table, base : Nat64, n : Nat64, tag : Nat16) : Nat64 {
    var lo : Nat64 = 0;
    var hi = n;
    while (lo < hi) {
      let mid = (lo + hi) >> 1;
      if (tagAt(t, base, mid) < tag) lo := mid + 1 else hi := mid;
    };
    lo;
  };

  // The group with fingerprint `fp` in the bucket chain from page `p0`:
  // its page, directory index and offset in the page.
  func find(t : Table, p0 : Nat64, fp : Nat64) : ?(Nat64, Nat64, Nat64) {
    let tag = n64to16(fp >> 48);
    var p = p0;
    loop {
      let base = p * PAGE;
      let n = groupsOf(t, base);
      var i = lowerBound(t, base, n, tag);
      while (i < n and tagAt(t, base, i) == tag) {
        let off = offAt(t, base, i);
        if (PR.loadNat64(t.prof, Prof.TABLE_R, t.region, base + off) == fp) return ?(p, i, off);
        i += 1;
      };
      let next = PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_NEXT);
      if (next == 0) return null;
      p := Prim.nat32ToNat64(next) - 1;
    };
  };

  func droppedOf(t : Table, base : Nat64) : Nat64 = n16to64(PR.loadNat16(t.prof, Prof.TABLE_R, t.region, base + H_DROPPED));
  func setDropped(t : Table, base : Nat64, d : Nat64) = PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + H_DROPPED, n64to16(d));
  func deadOf(t : Table, base : Nat64) : Nat64 = Prim.nat32ToNat64(PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD));
  func setDead(t : Table, base : Nat64, d : Nat64) = PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD, Prim.nat64ToNat32(d));

  // The header of the group at `g` (an address in the Region), in one
  // read: its length, its height × 2 + coinbase and its unspent outputs.
  func headerAt(t : Table, g : Nat64) : (Nat64, Nat64, Nat8) {
    let w = PR.loadNat64(t.prof, Prof.TABLE_R, t.region, g + 8);
    (w & 0xffff, (w >> 16) & 0xff_ffff, n64to8(w >> 40));
  };

  // ------------------------------------------------------------------
  // A group's records, read where they are.
  // ------------------------------------------------------------------

  // A group's bytes read 8 at a time, never past its end (`end`; a group
  // is longer than 8 bytes).
  type Reader = { t : Table; end : Nat64; var at : Nat64; var w : Nat64 };

  func reader(t : Table, end : Nat64) : Reader = { t; end; var at = end; var w = 0 };

  // The byte at `i`, as a Nat64.
  func byteAt(r : Reader, i : Nat64) : Nat64 {
    if (i < r.at or i >= r.at + 8) {
      let s = if (i + 8 <= r.end) i else r.end - 8;
      r.w := PR.loadNat64(r.t.prof, Prof.TABLE_R, r.t.region, s);
      r.at := s;
    };
    (r.w >> ((i - r.at) << 3)) & 0xff;
  };

  // The record at `i`: its first byte (vout & 63, with SPENT once spent),
  // its compressed amount, where its script's type byte is and where the
  // record ends. Only its length fields are read.
  func recordAt(r : Reader, i : Nat64) : (Nat64, Nat64, Nat64, Nat64) {
    let first = byteAt(r, i);
    var j = i + 1;
    var x : Nat64 = 0;
    var shift : Nat64 = 0;
    label amount loop {
      let b = byteAt(r, j);
      j += 1;
      x |= (b & 0x7f) << shift;
      if (b < 0x80) break amount;
      shift += 7;
    };
    let end = switch (byteAt(r, j)) {
      case (0 or 1 or 2) j + 21;
      case (3 or 4) j + 33;
      case 5 j + 34;
      case 6 {
        var k = j + 1;
        var len : Nat64 = 0;
        var sh : Nat64 = 0;
        label length loop {
          let b = byteAt(r, k);
          k += 1;
          len |= (b & 0x7f) << sh;
          if (b < 0x80) break length;
          sh += 7;
        };
        k + len;
      };
      case _ j + 9;
    };
    (first, x, j, end);
  };

  // The record of the group at `g` (`len` bytes) whose first byte is
  // `byte`: where it starts, its amount, its type byte and its end.
  func locate(t : Table, g : Nat64, len : Nat64, byte : Nat8) : ?(Nat64, Nat64, Nat64, Nat64) {
    let first = n8to64(byte);
    let r = reader(t, g + len);
    var i = g + GROUP_HDR64;
    while (i < g + len) {
      let (f, x, ty, e) = recordAt(r, i);
      if (f == first) return ?(i, x, ty, e);
      i := e;
    };
    null;
  };

  // The coin of a located record in a group of height × 2 + coinbase `hc`:
  // its own bytes read.
  func coinOf(t : Table, hc : Nat64, x : Nat64, ty : Nat64, e : Nat64) : Coin {
    let s = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, ty, n64toNat(e - ty));
    { value = decompressAmount(x); script = scriptAt(t, s, 0); height = n64toNat(hc >> 1); coinbase = hc & 1 == 1 };
  };

  // The bytes of the group at `g` (`len` bytes, `n` unspent outputs) its
  // page counts as dead: its spent records, or all of it once dropped.
  func deadIn(t : Table, g : Nat64, len : Nat64, n : Nat8) : Nat64 {
    if (n == 0) return len;
    let r = reader(t, g + len);
    var i = g + GROUP_HDR64;
    var dead : Nat64 = 0;
    while (i < g + len) {
      let (f, _, _, e) = recordAt(r, i);
      if (f >= 0x80) dead += e - i;
      i := e;
    };
    dead;
  };

  // ------------------------------------------------------------------
  // Amounts and scripts.
  // ------------------------------------------------------------------

  // Core's CompressAmount and DecompressAmount (compressor.cpp).
  public func compressAmount(n0 : Nat64) : Nat64 {
    if (n0 == 0) return 0;
    var n = n0;
    var e : Nat64 = 0;
    while (n % 10 == 0 and e < 9) { n /= 10; e += 1 };
    if (e < 9) {
      let d = n % 10;
      n /= 10;
      1 + (n * 9 + d - 1) * 10 + e;
    } else 1 + (n - 1) * 10 + 9;
  };

  public func decompressAmount(x0 : Nat64) : Nat64 {
    if (x0 == 0) return 0;
    var x = x0 - 1;
    var e = x % 10;
    x /= 10;
    var n : Nat64 = if (e < 9) {
      let d = (x % 9) + 1;
      x /= 9;
      x * 10 + d;
    } else x + 1;
    while (e > 0) { n *= 10; e -= 1 };
    n;
  };

  func leb128Size(x : Nat64) : Nat {
    var n = 1;
    var v = x >> 7;
    while (v != 0) { n += 1; v >>= 7 };
    n;
  };

  // A script's type and the bytes of its payload in `s`.
  func classify(s : Blob) : (Nat8, Nat, Nat) {
    let n = s.size();
    if (n == 25 and s[0] == 0x76 and s[1] == 0xa9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == 0xac) return (0, 3, 20);
    if (n == 23 and s[0] == 0xa9 and s[1] == 0x14 and s[22] == 0x87) return (1, 2, 20);
    if (n == 22 and s[0] == 0x00 and s[1] == 0x14) return (2, 2, 20);
    if (n == 34 and s[0] == 0x00 and s[1] == 0x20) return (3, 2, 32);
    if (n == 34 and s[0] == 0x51 and s[1] == 0x20) return (4, 2, 32);
    if (n == 35 and s[0] == 0x21 and (s[1] == 0x02 or s[1] == 0x03) and s[34] == 0xac) return (5, 1, 33);
    if (n <= MAX_INLINE) return (6, 0, n);
    (7, 0, n);
  };

  // The bytes an output takes in a group.
  func outSize(value : Nat64, script : Blob) : Nat {
    let (k, _, len) = classify(script);
    1 + leb128Size(compressAmount(value)) + 1 + (if (k == 6) leb128Size(natTo64(len)) + len else if (k == 7) 8 else len);
  };

  // A growing byte buffer of a known final size.
  type Buf = { a : [var Nat8]; var n : Nat };
  func buf(size : Nat) : Buf = { a = VarArray.repeat<Nat8>(0, size); var n = 0 };
  func put(b : Buf, x : Nat8) { b.a[b.n] := x; b.n += 1 };
  func putLe(b : Buf, x : Nat64, bytes : Nat) {
    var i = 0;
    while (i < bytes) { put(b, n64to8(x >> natTo64(8 * i))); i += 1 };
  };
  func putLeb(b : Buf, x0 : Nat64) {
    var x = x0;
    while (x >= 0x80) { put(b, n64to8(x & 0x7f) | 0x80); x >>= 7 };
    put(b, n64to8(x));
  };
  func putRange(b : Buf, s : Blob, from : Nat, len : Nat) {
    var i = 0;
    while (i < len) { put(b, s[from + i]); i += 1 };
  };

  func putOut(t : Table, b : Buf, vlo : Nat8, value : Nat64, script : Blob) {
    put(b, vlo);
    putLeb(b, compressAmount(value));
    let (k, from, len) = classify(script);
    put(b, k);
    if (k == 6) { putLeb(b, natTo64(len)); putRange(b, script, 0, len) } else if (k == 7) {
      let at = t.arenaEnd;
      let need = at + natTo64(len);
      let size = Region.size(t.arena) * PAGE;
      if (need > size) ignore Region.grow(t.arena, (need - size + PAGE - 1) / PAGE);
      PR.storeBlob(t.prof, Prof.ARENA_R, t.arena, at, script);
      t.arenaEnd := need;
      putLe(b, at, 6);
      putLe(b, natTo64(len), 2);
    } else putRange(b, script, from, len);
  };

  func readLeb(g : Blob, i0 : Nat) : (Nat64, Nat) {
    var i = i0;
    var x : Nat64 = 0;
    var shift : Nat64 = 0;
    loop {
      let byte = g[i];
      i += 1;
      x |= (n8to64(byte) & 0x7f) << shift;
      if (byte < 0x80) return (x, i);
      shift += 7;
    };
  };

  // Where output `i0`'s script ends (from its type byte).
  func scriptEnd(g : Blob, i0 : Nat) : Nat {
    switch (g[i0]) {
      case (0 or 1 or 2) i0 + 21;
      case (3 or 4) i0 + 33;
      case 5 i0 + 34;
      case 6 { let (len, i) = readLeb(g, i0 + 1); i + n64toNat(len) };
      case _ i0 + 9;
    };
  };

  func bytesOf(g : Blob, from : Nat, len : Nat, pre : [Nat8], post : [Nat8]) : Blob {
    let p = pre.size();
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(p + len + post.size(), func i = if (i < p) pre[i] else if (i < p + len) g[from + i - p] else post[i - p - len]));
  };

  func scriptAt(t : Table, g : Blob, i0 : Nat) : Blob {
    let f = i0 + 1;
    switch (g[i0]) {
      case 0 bytesOf(g, f, 20, [0x76, 0xa9, 0x14], [0x88, 0xac]);
      case 1 bytesOf(g, f, 20, [0xa9, 0x14], [0x87]);
      case 2 bytesOf(g, f, 20, [0x00, 0x14], []);
      case 3 bytesOf(g, f, 32, [0x00, 0x20], []);
      case 4 bytesOf(g, f, 32, [0x51, 0x20], []);
      case 5 bytesOf(g, f, 33, [0x21], [0xac]);
      case 6 { let (len, i) = readLeb(g, f); bytesOf(g, i, n64toNat(len), [], []) };
      case _ {
        var at : Nat64 = 0;
        var k = 0;
        while (k < 6) { at |= n8to64(g[f + k]) << natTo64(8 * k); k += 1 };
        let len = n8to64(g[f + 6]) | (n8to64(g[f + 7]) << 8);
        PR.loadBlob(t.prof, Prof.ARENA_R, t.arena, at, n64toNat(len));
      };
    };
  };

  func heightOf(g : Blob) : (Nat, Bool) {
    let hc = n8to64(g[10]) | (n8to64(g[11]) << 8) | (n8to64(g[12]) << 16);
    (n64toNat(hc >> 1), hc & 1 == 1);
  };

  // Output `vlo` of group `g` (its bytes): where its record starts and
  // ends, and where its amount and script start. A record marked spent
  // never matches (`vlo` is below SPENT).
  func findOut(g : Blob, vlo : Nat8) : ?(Nat, Nat, Nat) {
    var i = GROUP_HDR;
    while (i < g.size()) {
      let start = i;
      let v = g[i];
      let (_, afterAmount) = readLeb(g, i + 1);
      let end = scriptEnd(g, afterAmount);
      if (v == vlo) return ?(start, end, afterAmount);
      i := end;
    };
    null;
  };

  // The bytes of an output's record.
  func recordBytes(t : Table, vlo : Nat8, value : Nat64, script : Blob) : Blob {
    let b = buf(outSize(value, script));
    putOut(t, b, vlo, value, script);
    Prim.arrayMutToBlob(b.a);
  };

  func coinAt(t : Table, g : Blob, start : Nat, scriptAtIdx : Nat) : Coin {
    let (x, _) = readLeb(g, start + 1);
    let (height, coinbase) = heightOf(g);
    { value = decompressAmount(x); script = scriptAt(t, g, scriptAtIdx); height; coinbase };
  };

  // A group's bytes: its header and outputs `outs`.
  func encode(t : Table, fp : Nat64, height : Nat, coinbase : Bool, outs : [Out]) : Blob {
    var size = GROUP_HDR;
    for ((_, v, s) in outs.values()) size += outSize(v, s);
    let b = buf(size);
    putLe(b, fp, 8);
    putLe(b, natTo64(size), 2);
    putLe(b, natTo64(height) * 2 + (if coinbase 1 else 0), 3);
    put(b, Prim.natToNat8(outs.size()));
    for ((vlo, v, s) in outs.values()) putOut(t, b, vlo, v, s);
    Prim.arrayMutToBlob(b.a);
  };

  // Group `g` without its record [from, to): the header's length and
  // count updated, the other records copied.
  func without(g : Blob, from : Nat, to : Nat) : Blob {
    let size = g.size() - (to - from) : Nat;
    let n = Prim.nat8ToNat(g[13]) - 1 : Nat;
    let lenLo = Prim.natToNat8(size % 256);
    let lenHi = Prim.natToNat8(size / 256);
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(size, func i = if (i == 8) lenLo else if (i == 9) lenHi else if (i == 13) Prim.natToNat8(n) else if (i < from) g[i] else g[i + (to - from)]));
  };

  // ------------------------------------------------------------------
  // Placing and removing groups in a page.
  // ------------------------------------------------------------------

  // Room for a group of `len` bytes and tag `tag` in page `p`, compacting
  // it first if that makes room: its offset (its directory entry made), or
  // null when it doesn't fit.
  func tryReserve(t : Table, p : Nat64, tag : Nat16, len : Nat64) : ?Nat64 {
    let base = p * PAGE;
    var n = groupsOf(t, base);
    var start = startOf(t, base);
    if (start < HDR + 4 * (n + 1) + len) {
      // A compaction frees the dead bytes and the dropped groups' entries.
      let dead = deadOf(t, base);
      let dropped = droppedOf(t, base);
      if (dead == 0 and dropped == 0) return null;
      if (start + dead + 4 * dropped < HDR + 4 * (n + 1) + len) return null;
      compact(t, p);
      start := startOf(t, base);
      n := groupsOf(t, base);
    };
    let at = start - len;
    let pos = lowerBound(t, base, n, tag);
    if (pos < n) {
      let tail = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos, n64toNat(4 * (n - pos)));
      PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * (pos + 1), tail);
    };
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos, tag);
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos + 2, n64to16(at));
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base, n64to16(n + 1));
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.nat64ToNat32(at));
    ?at;
  };

  // Room for a group of `len` bytes and fingerprint `fp` in the bucket
  // chain from `p0` (an overflow page when the chain's pages are full):
  // its page and offset.
  func reserve(t : Table, p0 : Nat64, fp : Nat64, len : Nat64) : (Nat64, Nat64) {
    let tag = n64to16(fp >> 48);
    var p = p0;
    loop {
      switch (tryReserve(t, p, tag, len)) {
        case (?at) return (p, at);
        case null {};
      };
      let base = p * PAGE;
      let next = PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_NEXT);
      if (next != 0) p := Prim.nat32ToNat64(next) - 1 else {
        let q = t.pages;
        t.pages += 1;
        t.overflowPages += 1;
        let have = Region.size(t.region);
        if (t.pages > have) ignore Region.grow(t.region, REGION_BLOCK);
        PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_NEXT, Prim.nat64ToNat32(q + 1));
        p := q;
      };
    };
  };

  // Group `bytes` into the bucket chain from `p0`.
  func place(t : Table, p0 : Nat64, fp : Nat64, bytes : Blob) {
    let (p, at) = reserve(t, p0, fp, natTo64(bytes.size()));
    PR.storeBlob(t.prof, Prof.TABLE_R, t.region, p * PAGE + at, bytes);
  };

  // Directory entry `i` of page `p` and its group of `len` bytes at `off`
  // removed: `counted` of its bytes the page counts as dead already, all
  // of them for a dropped group.
  func removeAt(t : Table, p : Nat64, i : Nat64, off : Nat64, len : Nat64, counted : Nat64) {
    let base = p * PAGE;
    let n = groupsOf(t, base);
    if (i + 1 < n) {
      let tail = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * (i + 1), n64toNat(4 * (n - i - 1)));
      PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * i, tail);
    };
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base, n64to16(n - 1));
    if (counted == len) setDropped(t, base, droppedOf(t, base) - 1);
    let start = startOf(t, base);
    let dead = deadOf(t, base);
    if (off == start) {
      PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.nat64ToNat32(start + len));
      if (counted > 0) setDead(t, base, dead - counted);
    } else setDead(t, base, dead + len - counted);
  };

  // Page `p`'s groups with unspent outputs moved together at its end,
  // without their spent records: the dropped groups, their entries and the
  // dead bytes freed. The groups are walked by address (an index by offset
  // / 16: groups are at least 18 bytes, so no two share a slot), the
  // highest first, and each maximal run of kept bytes moves in one copy:
  // each lands at or above where it was, over bytes already moved or
  // dead, so a run still to move is never written over.
  func compact(t : Table, p : Nat64) {
    t.compactions += 1;
    let base = p * PAGE;
    let n = n64toNat(groupsOf(t, base));
    let s = n64toNat(startOf(t, base));
    let data = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + natTo64(s), n64toNat(PAGE) - s : Nat);
    let dir = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR, 4 * n);
    func offOf(i : Nat) : Nat = Prim.nat8ToNat(dir[4 * i + 2]) + 256 * Prim.nat8ToNat(dir[4 * i + 3]);
    let slots = VarArray.repeat<Nat16>(0, 4096);
    var i = 0;
    while (i < n) { slots[offOf(i) / 16] := Prim.natToNat16(i + 1); i += 1 };
    // Each entry's new offset; 0 for a dropped group (no group starts at 0).
    let newOff = VarArray.repeat<Nat16>(0, n);
    // The runs of kept bytes, highest first: [from, to).
    let runs = List.empty<(Nat, Nat)>();
    func keep(f : Nat, e : Nat) {
      let r = runs.size();
      if (r > 0) {
        let (pf, pe) = runs.at(r - 1 : Nat);
        if (e == pf) return runs.put(r - 1 : Nat, (f, pe));
      };
      runs.add((f, e));
    };
    // The groups that lost records: their new offset and length.
    let shrunk = List.empty<(Nat, Nat)>();
    var top = n64toNat(PAGE);
    var kept = 0;
    var slot = 4096;
    while (slot > s / 16) {
      slot -= 1;
      let k = Prim.nat16ToNat(slots[slot]);
      if (k > 0) {
        let o = offOf(k - 1 : Nat);
        let rel = o - s : Nat;
        let len = Prim.nat8ToNat(data[rel + 8]) + 256 * Prim.nat8ToNat(data[rel + 9]);
        if (data[rel + 13] != 0) {
          // Its spent records' bytes, and the kept pieces when it has any.
          var spent = 0;
          var j = rel + GROUP_HDR;
          while (j < rel + len) {
            let (_, afterAmount) = readLeb(data, j + 1);
            let e = scriptEnd(data, afterAmount);
            if (data[j] >= SPENT) spent += e - j;
            j := e;
          };
          if (spent == 0) keep(o, o + len) else {
            // Its pieces, ascending, then kept from the highest.
            let pieces = List.empty<(Nat, Nat)>();
            var from = o;
            var to = o + GROUP_HDR;
            j := rel + GROUP_HDR;
            while (j < rel + len) {
              let (_, afterAmount) = readLeb(data, j + 1);
              let e = scriptEnd(data, afterAmount);
              if (data[j] < SPENT) {
                if (s + j == to) to := s + e else {
                  pieces.add((from, to));
                  from := s + j;
                  to := s + e;
                };
              };
              j := e;
            };
            pieces.add((from, to));
            var q = pieces.size();
            while (q > 0) { q -= 1; let (f, e) = pieces.at(q); keep(f, e) };
          };
          let size = len - spent : Nat;
          top -= size;
          newOff[k - 1] := Prim.natToNat16(top);
          if (spent > 0) shrunk.add((top, size));
          kept += 1;
        };
      };
    };
    // The runs moved, the highest first.
    var at = n64toNat(PAGE);
    for ((f, e) in runs.values()) {
      at -= e - f;
      if (at != f) PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + natTo64(at), PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + natTo64(f), e - f));
    };
    for ((o, size) in shrunk.values()) PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + natTo64(o) + 8, Prim.natToNat16(size));
    // The kept entries, in tag order as before.
    let newDir = VarArray.repeat<Nat8>(0, 4 * kept);
    var d = 0;
    i := 0;
    while (i < n) {
      let o = Prim.nat16ToNat(newOff[i]);
      if (o != 0) {
        newDir[4 * d] := dir[4 * i];
        newDir[4 * d + 1] := dir[4 * i + 1];
        newDir[4 * d + 2] := Prim.natToNat8(o % 256);
        newDir[4 * d + 3] := Prim.natToNat8(o / 256);
        d += 1;
      };
      i += 1;
    };
    if (kept > 0) PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR, Prim.arrayMutToBlob(newDir));
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base, Prim.natToNat16(kept));
    setDropped(t, base, 0);
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.natToNat32(top));
    setDead(t, base, 0);
  };

  // ------------------------------------------------------------------
  // The operations.
  // ------------------------------------------------------------------

  func vloOf(vout : Nat32) : Nat8 = Prim.nat16ToNat8(Prim.nat32ToNat16(vout & 63));

  // Output `vout` of `txid`, if unspent.
  func get0(t : Table, txid : Blob, vout : Nat32) : ?Coin {
    let chunk = vout >> 6;
    let vlo = vloOf(vout);
    if (t.collided.size() > 0) switch (t.collided.get(Blob.compare, keyOf(txid, chunk))) {
      case (?g) return do ? { let (s, _, a) = findOut(g, vlo)!; coinAt(t, g, s, a) };
      case null {};
    };
    let (lo, fp) = hash(t, txid, chunk);
    let ?(p, _, off) = find(t, bucketOf(t, lo), fp) else return null;
    // The group read whole, as a lookup needs no more (and its records
    // marked spent never match `vlo`).
    let g = p * PAGE + off;
    let (len, _, n) = headerAt(t, g);
    if (n == 0) return null;
    let b = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, g, n64toNat(len));
    let ?(s, _, a) = findOut(b, vlo) else return null;
    ?coinAt(t, b, s, a);
  };

  // Whether any output of `txid`'s first group (outputs 0-63) is unspent:
  // its height. A transaction whose outputs 0-63 are all spent reads as
  // unknown even with a later one unspent: the table keeps no txid index.
  // Mempool.mo asks it only for a missing input, so a resubmission of such
  // a transaction is rejected for its missing inputs rather than as
  // already in a block.
  func hasTx0(t : Table, txid : Blob) : ?Nat {
    if (t.collided.size() > 0) switch (t.collided.get(Blob.compare, keyOf(txid, 0))) {
      case (?g) return if (g[13] == 0) null else ?heightOf(g).0;
      case null {};
    };
    let (lo, fp) = hash(t, txid, 0);
    let ?(p, _, off) = find(t, bucketOf(t, lo), fp) else return null;
    let (_, hc, n) = headerAt(t, p * PAGE + off);
    if (n == 0) return null;
    ?n64toNat(hc >> 1);
  };

  // Output `vout` of `txid` spent: the coin, or null if there's none. In a
  // page, its record marked spent where it is; the group dropped with its
  // last output.
  func spend0(t : Table, txid : Blob, vout : Nat32) : ?Coin {
    let chunk = vout >> 6;
    let vlo = vloOf(vout);
    if (t.collided.size() > 0) {
      let key = keyOf(txid, chunk);
      switch (t.collided.get(Blob.compare, key)) {
        case (?g) {
          let ?(s, e, a) = findOut(g, vlo) else return null;
          let c = coinAt(t, g, s, a);
          // The last output spent leaves the group's header (no outputs):
          // its key keeps resolving here, never to the page's group that
          // shares its fingerprint.
          t.collided.add(Blob.compare, key, without(g, s, e));
          if (g[13] == 1) t.groups -= 1;
          t.outputs -= 1;
          t.spends += 1;
          return ?c;
        };
        case null {};
      };
    };
    let (lo, fp) = hash(t, txid, chunk);
    let ?(p, k, off) = find(t, bucketOf(t, lo), fp) else return null;
    let base = p * PAGE;
    let g = base + off;
    let (len, hc, n) = headerAt(t, g);
    if (n == 0) return null;
    let ?(i, x, ty, e) = locate(t, g, len, vlo) else return null;
    let c = coinOf(t, hc, x, ty, e);
    t.outputs -= 1;
    t.spends += 1;
    if (n == 1) {
      t.groups -= 1;
      // The page's newest group removed at once, its bytes free (its other
      // records were spent before: the page counts them as dead).
      if (off == startOf(t, base)) {
        removeAt(t, p, k, off, len, len - GROUP_HDR64 - (e - i));
        return ?c;
      };
    };
    PR.storeNat8(t.prof, Prof.TABLE_R, t.region, i, vlo | SPENT);
    PR.storeNat8(t.prof, Prof.TABLE_R, t.region, g + 13, n - 1);
    var dead = e - i;
    if (n == 1) {
      // The group dropped: its header dead too.
      dead += GROUP_HDR64;
      setDropped(t, base, droppedOf(t, base) + 1);
    };
    setDead(t, base, deadOf(t, base) + dead);
    ?c;
  };

  // A group kept apart from the pages, by its full key, as a fingerprint
  // collision keeps it (another group of its bucket has its fingerprint).
  func keepApart(t : Table, txid : Blob, chunk : Nat32, bytes : Blob) {
    t.collisions += 1;
    t.collided.add(Blob.compare, keyOf(txid, chunk), bytes);
  };

  // A new group: outputs `outs` (vout & 63, value, script) of `txid`'s
  // chunk `chunk`, made at `height`.
  func create0(t : Table, txid : Blob, chunk : Nat32, height : Nat, coinbase : Bool, outs : [Out]) {
    if (outs.size() == 0) return;
    let (lo, fp) = hash(t, txid, chunk);
    let p0 = bucketOf(t, lo);
    let bytes = encode(t, fp, height, coinbase, outs);
    t.groups += 1;
    t.outputs += outs.size();
    t.creates += 1;
    switch (find(t, p0, fp)) {
      case (?(p, i, off)) {
        let (len, _, n) = headerAt(t, p * PAGE + off);
        if (n != 0) return keepApart(t, txid, chunk, bytes);
        // A dropped group is gone: this one takes its place.
        removeAt(t, p, i, off, len, len);
      };
      case null {};
    };
    place(t, p0, fp, bytes);
  };

  // `txid`'s group `chunk` deleted (an undo of the block that made it).
  func removeGroup0(t : Table, txid : Blob, chunk : Nat32) {
    if (t.collided.size() > 0) {
      let key = keyOf(txid, chunk);
      switch (t.collided.get(Blob.compare, key)) {
        case (?g) {
          t.outputs -= Prim.nat8ToNat(g[13]);
          if (g[13] > 0) t.groups -= 1;
          t.collided.remove(Blob.compare, key);
          return;
        };
        case null {};
      };
    };
    let (lo, fp) = hash(t, txid, chunk);
    let ?(p, i, off) = find(t, bucketOf(t, lo), fp) else return;
    let g = p * PAGE + off;
    let (len, _, n) = headerAt(t, g);
    t.outputs -= Prim.nat8ToNat(n);
    if (n > 0) t.groups -= 1;
    removeAt(t, p, i, off, len, deadIn(t, g, len, n));
  };

  // Output `vout` of `txid` put back (an undo of the block that spent it).
  func restore0(t : Table, txid : Blob, vout : Nat32, c : Coin) {
    add0(t, txid, vout, c, true);
    t.undone += 1;
  };

  // Group `g` with output `vlo` of coin `c` appended: its records copied
  // as they are (a long script's arena reference too), only the new one
  // encoded. For a group kept apart (a heap blob).
  func appendOut(t : Table, g : Blob, vlo : Nat8, c : Coin) : Blob {
    let one = encode(t, 0, 0, false, [(vlo, c.value, c.script)]);
    let m = g.size();
    let size = m + one.size() - GROUP_HDR : Nat;
    let n = Prim.nat8ToNat(g[13]) + 1;
    let lenLo = Prim.natToNat8(size % 256);
    let lenHi = Prim.natToNat8(size / 256);
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(size, func i = if (i == 8) lenLo else if (i == 9) lenHi else if (i == 13) Prim.natToNat8(n) else if (i < m) g[i] else one[i - m + GROUP_HDR]));
  };

  // Output `vout` of `txid` added to its group, or as a new group. For an
  // undo (`undo`), a record of it marked spent in its group is the coin,
  // as the spend left it: the mark cleared. Otherwise such a record is
  // retired (RETIRED: no undo finds it) and the coin added.
  func add0(t : Table, txid : Blob, vout : Nat32, c : Coin, undo : Bool) {
    let chunk = vout >> 6;
    let vlo = vloOf(vout);
    let (lo, fp) = hash(t, txid, chunk);
    // A group kept apart by its full key, or the header its last spend
    // left: the output goes there, never to the page.
    if (t.collided.size() > 0) {
      let key = keyOf(txid, chunk);
      switch (t.collided.get(Blob.compare, key)) {
        case (?g) {
          if (g[13] == 0) {
            t.collided.add(Blob.compare, key, encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
            t.groups += 1;
          } else t.collided.add(Blob.compare, key, appendOut(t, g, vlo, c));
          t.outputs += 1;
          return;
        };
        case null {};
      };
    };
    let p0 = bucketOf(t, lo);
    let hc = natTo64(c.height) * 2 + (if (c.coinbase) 1 else 0);
    switch (find(t, p0, fp)) {
      case (?(p, i, off)) {
        let base = p * PAGE;
        let g = base + off;
        let (len, ghc, n) = headerAt(t, g);
        let same = ghc == hc;
        if (undo and same) switch (locate(t, g, len, vlo | SPENT)) {
          case (?(r, _, _, e)) {
            // The spend undone: its mark cleared.
            PR.storeNat8(t.prof, Prof.TABLE_R, t.region, r, vlo);
            PR.storeNat8(t.prof, Prof.TABLE_R, t.region, g + 13, n + 1);
            var live = e - r;
            if (n == 0) {
              live += GROUP_HDR64;
              setDropped(t, base, droppedOf(t, base) - 1);
              t.groups += 1;
            };
            setDead(t, base, deadOf(t, base) - live);
            t.outputs += 1;
            return;
          };
          case null {};
        };
        if (n == 0) {
          // A dropped group is gone: the coin a new group in its place.
          removeAt(t, p, i, off, len, len);
          place(t, p0, fp, encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
          t.groups += 1;
          t.outputs += 1;
          return;
        };
        if (not same) {
          // Another transaction's group with the same fingerprint: this
          // one kept apart, by its full key.
          keepApart(t, txid, chunk, encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
          t.groups += 1;
          t.outputs += 1;
          return;
        };
        // Not an undo: a record of the output marked spent is retired.
        if (not undo) switch (locate(t, g, len, vlo | SPENT)) {
          case (?(r, _, _, _)) PR.storeNat8(t.prof, Prof.TABLE_R, t.region, r, vlo | RETIRED);
          case null {};
        };
        // The record gone (a compaction took it, its group's last spend
        // removed the group, or it is a new output): the group moved
        // whole, the record after it. Its spent records move along, dead
        // where they land too.
        let counted = deadIn(t, g, len, n);
        let old = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, g, n64toNat(len));
        removeAt(t, p, i, off, len, counted);
        let one = recordBytes(t, vlo, c.value, c.script);
        let size = len + natTo64(one.size());
        if (size > 0xffff) Runtime.trap("a group over 65535 bytes");
        let (q, at) = reserve(t, p0, fp, size);
        let qb = q * PAGE;
        PR.storeBlob(t.prof, Prof.TABLE_R, t.region, qb + at, old);
        PR.storeBlob(t.prof, Prof.TABLE_R, t.region, qb + at + len, one);
        PR.storeNat16(t.prof, Prof.TABLE_R, t.region, qb + at + 8, n64to16(size));
        PR.storeNat8(t.prof, Prof.TABLE_R, t.region, qb + at + 13, n + 1);
        if (counted > 0) setDead(t, qb, deadOf(t, qb) + counted);
        t.outputs += 1;
      };
      case null {
        place(t, p0, fp, encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
        t.groups += 1;
        t.outputs += 1;
      };
    };
  };

  // As create on a fingerprint collision: the group kept apart, by its
  // full key. For TableTest: the salt keeps real collisions away.
  public func createApart(t : Table, txid : Blob, chunk : Nat32, height : Nat, coinbase : Bool, outs : [Out]) {
    let (_, fp) = hash(t, txid, chunk);
    t.groups += 1;
    t.outputs += outs.size();
    t.creates += 1;
    keepApart(t, txid, chunk, encode(t, fp, height, coinbase, outs));
  };

  // ------------------------------------------------------------------
  // The bench's synthetic fill.
  // ------------------------------------------------------------------

  // Page `p` (a bucket never written) filled with `n` groups of made-up
  // outputs whose sizes and script types follow the set's mix (P2TR
  // 32.4%, P2WPKH 30.6%, P2PKH 26.6%, P2SH 7.1%, P2WSH 1.7%, bare
  // multisig 1.6%), with random fingerprints no key will ask for.
  public func fillSynthetic(t : Table, p : Nat64, n : Nat, seed : Nat64) : Nat {
    var x = seed ^ 0x9e37_79b9_7f4a_7c15 ^ (p *% 0xbf58_476d_1ce4_e5b9);
    func rnd() : Nat64 {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      x;
    };
    let page = VarArray.repeat<Nat8>(0, n64toNat(PAGE));
    let tags = VarArray.repeat<(Nat16, Nat)>((0, 0), n);
    var start = n64toNat(PAGE);
    var placed = 0;
    label groups while (placed < n) {
      let r = rnd();
      // Outputs per group: 1 (62%), 2 (35%), 3 to 8 (3%): ~1.49.
      let pct = r % 100;
      let outs = if (pct < 3) 3 + n64toNat((r >> 8) % 6) else if (pct < 38) 2 else 1;
      // Each output: vout, amount (~3.5 bytes), script.
      let script = func(k : Nat64) : (Nat8, Nat) {
        let m = k % 1000;
        if (m < 324) (4, 32) else if (m < 630) (2, 20) else if (m < 896) (0, 20) else if (m < 967) (1, 20) else if (m < 984) (3, 32) else (6, 105);
      };
      var size = GROUP_HDR;
      let kinds = Prim.Array_tabulate<(Nat8, Nat)>(outs, func _ = script(rnd()));
      for ((k, len) in kinds.values()) size += 1 + 4 + 1 + (if (k == 6) 1 + len else len);
      if (start < size + n64toNat(HDR) + 4 * (placed + 1)) break groups;
      start -= size;
      let fp = rnd();
      var at = start;
      func b(v : Nat8) { page[at] := v; at += 1 };
      var i = 0;
      while (i < 8) { b(n64to8(fp >> natTo64(8 * i))); i += 1 };
      b(Prim.natToNat8(size % 256));
      b(Prim.natToNat8(size / 256));
      let hc = (rnd() % 977_000) * 2 + (if (rnd() % 100 == 0) 1 else 0);
      b(n64to8(hc));
      b(n64to8(hc >> 8));
      b(n64to8(hc >> 16));
      b(Prim.natToNat8(outs));
      var k = 0;
      while (k < outs) {
        b(Prim.natToNat8(k));
        // A 4-byte LEB128 amount.
        let v = rnd();
        b(n64to8(v) | 0x80);
        b(n64to8(v >> 8) | 0x80);
        b(n64to8(v >> 16) | 0x80);
        b(n64to8(v >> 24) & 0x7f);
        let (kind, len) = kinds[k];
        b(kind);
        if (kind == 6) b(Prim.natToNat8(len));
        var j = 0;
        while (j < len) { b(n64to8(rnd())); j += 1 };
        k += 1;
      };
      tags[placed] := (n64to16(fp >> 48), start);
      placed += 1;
    };
    let sorted = Array.sort<(Nat16, Nat)>(Array.tabulate<(Nat16, Nat)>(placed, func i = tags[i]), func(a, b) = Nat16.compare(a.0, b.0));
    var i = 0;
    while (i < placed) {
      let (tag, off) = sorted[i];
      let d = n64toNat(HDR) + 4 * i;
      page[d] := Prim.natToNat8(Prim.nat16ToNat(tag) % 256);
      page[d + 1] := Prim.natToNat8(Prim.nat16ToNat(tag) / 256);
      page[d + 2] := Prim.natToNat8(off % 256);
      page[d + 3] := Prim.natToNat8(off / 256);
      i += 1;
    };
    page[0] := Prim.natToNat8(placed % 256);
    page[1] := Prim.natToNat8(placed / 256);
    page[4] := Prim.natToNat8(start % 256);
    page[5] := Prim.natToNat8((start / 256) % 256);
    page[6] := Prim.natToNat8(start / 65536);
    PR.storeBlob(t.prof, Prof.TABLE_R, t.region, p * PAGE, Prim.arrayMutToBlob(page));
    t.groups += placed;
    placed;
  };

  // ------------------------------------------------------------------
  // The fill (Gate B): groups the offline tool encoded (gate-fill), in
  // bucket order.
  // ------------------------------------------------------------------

  // A group of the fill, as bytes [off, off + len) of a blob.
  public type Src = (Blob, Nat, Nat);

  // The fill's group at `i` of `d`, in stored form, and where the next
  // one starts. A group whose length field is 0 carries scripts over
  // MAX_INLINE bytes inline (type 7: LEB128 length, bytes): it is
  // encoded here, its long scripts going to the arena.
  public func fillGroup(t : Table, d : Blob, i : Nat) : (Src, Nat) {
    let len = Prim.nat8ToNat(d[i + 8]) + 256 * Prim.nat8ToNat(d[i + 9]);
    if (len != 0) return ((d, i, len), i + len);
    let fp = word(d, i);
    let (height, coinbase) = heightOf(Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(14, func k = d[i + k])));
    let n = Prim.nat8ToNat(d[i + 13]);
    let outs = VarArray.repeat<Out>((0, 0, ""), n);
    var at = i + GROUP_HDR;
    var k = 0;
    while (k < n) {
      let vlo = d[at];
      let (x, a2) = readLeb(d, at + 1);
      let (script, end) = if (d[a2] == 7) {
        let (l, s) = readLeb(d, a2 + 1);
        let e = s + n64toNat(l);
        (Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(e - s, func j = d[s + j])), e);
      } else (scriptAt(t, d, a2), scriptEnd(d, a2));
      outs[k] := (vlo, decompressAmount(x), script);
      at := end;
      k += 1;
    };
    let g = encode(t, fp, height, coinbase, VarArray.toArray(outs));
    ((g, 0, g.size()), at);
  };

  // Bucket `p`'s groups `gs`: a fresh page written whole with those that
  // fit, its directory in tag order; the rest placed after it (overflow
  // pages). A page already in use takes them all one by one.
  public func fillPage(t : Table, p : Nat64, gs : [Src]) {
    for ((d, off, len) in gs.values()) t.outputs += Prim.nat8ToNat(d[off + 13]);
    t.groups += gs.size();
    let base = p * PAGE;
    // A page in use, or emptied with overflow pages still linked: each
    // group placed in turn, so the chain stays.
    if (groupsOf(t, base) != 0 or PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_NEXT) != 0) {
      for ((d, off, len) in gs.values()) place(t, p, word(d, off), Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(len, func j = d[off + j])));
      return;
    };
    let page = VarArray.repeat<Nat8>(0, n64toNat(PAGE));
    let tags = VarArray.repeat<(Nat16, Nat)>((0, 0), gs.size());
    var start = n64toNat(PAGE);
    var placed = 0;
    let rest = VarArray.repeat<Bool>(false, gs.size());
    var k = 0;
    while (k < gs.size()) {
      let (d, off, len) = gs[k];
      if (start >= len + n64toNat(HDR) + 4 * (placed + 1)) {
        start -= len;
        var j = 0;
        while (j < len) { page[start + j] := d[off + j]; j += 1 };
        let tag = Prim.nat8ToNat16(d[off + 6]) | (Prim.nat8ToNat16(d[off + 7]) << 8);
        tags[placed] := (tag, start);
        placed += 1;
      } else rest[k] := true;
      k += 1;
    };
    if (placed > 0) {
      let sorted = Array.sort<(Nat16, Nat)>(Array.tabulate<(Nat16, Nat)>(placed, func i = tags[i]), func(a, b) = Nat16.compare(a.0, b.0));
      var i = 0;
      while (i < placed) {
        let (tag, o) = sorted[i];
        let at = n64toNat(HDR) + 4 * i;
        page[at] := Prim.natToNat8(Prim.nat16ToNat(tag) % 256);
        page[at + 1] := Prim.natToNat8(Prim.nat16ToNat(tag) / 256);
        page[at + 2] := Prim.natToNat8(o % 256);
        page[at + 3] := Prim.natToNat8(o / 256);
        i += 1;
      };
      page[0] := Prim.natToNat8(placed % 256);
      page[1] := Prim.natToNat8(placed / 256);
      page[4] := Prim.natToNat8(start % 256);
      page[5] := Prim.natToNat8((start / 256) % 256);
      page[6] := Prim.natToNat8(start / 65536);
      PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base, Prim.arrayMutToBlob(page));
    };
    k := 0;
    while (k < gs.size()) {
      if (rest[k]) {
        let (d, off, len) = gs[k];
        place(t, p, word(d, off), Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(len, func j = d[off + j])));
      };
      k += 1;
    };
  };

  // How full page `p` is: its groups with unspent outputs and the bytes
  // those outputs take (their records, headers and entries).
  public func pageUse(t : Table, p : Nat64) : (Nat, Nat) {
    let base = p * PAGE;
    let n = groupsOf(t, base) - droppedOf(t, base);
    let start = startOf(t, base);
    (n64toNat(n), n64toNat(PAGE - start - deadOf(t, base) + HDR + 4 * n));
  };

  public func isEmpty(t : Table, p : Nat64) : Bool = groupsOf(t, p * PAGE) == 0;

  // The table's operations, each in the profiler's TABLE bucket.
  // ------------------------------------------------------------------
  // For the tests: every page checked against what the operations rely on.
  // ------------------------------------------------------------------

  // Every page with dead bytes or dropped groups compacted.
  public func compactAll(t : Table) {
    var p : Nat64 = 0;
    while (p < t.pages) {
      let base = p * PAGE;
      if (deadOf(t, base) != 0 or droppedOf(t, base) != 0) compact(t, p);
      p += 1;
    };
  };

  // Page `p`'s header: its groups, dropped groups, start and dead bytes.
  public func pageHeader(t : Table, p : Nat64) : (Nat, Nat, Nat, Nat) {
    let base = p * PAGE;
    (n64toNat(groupsOf(t, base)), n64toNat(droppedOf(t, base)), n64toNat(startOf(t, base)), n64toNat(deadOf(t, base)));
  };

  // The first fault found, or null: a page's directory out of tag order,
  // groups out of its data or overlapping, records not ending at their
  // group's length, a live count that isn't the unmarked records, dead
  // bytes or dropped groups miscounted, or totals that aren't the
  // table's counters.
  public func audit(t : Table) : ?Text {
    var groups = 0;
    var outputs = 0;
    var p : Nat64 = 0;
    while (p < t.pages) {
      let base = p * PAGE;
      let page = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base, n64toNat(PAGE));
      let n = n64toNat(groupsOf(t, base));
      let start = n64toNat(startOf(t, base));
      let where = "page " # Prim.nat64ToNat(p).toText() # ": ";
      if (start < n64toNat(HDR) + 4 * n) return ?(where # "directory over the data");
      var dropped = 0;
      var live = 0;
      let spans = List.empty<(Nat, Nat)>();
      var i = 0;
      var lastTag = 0;
      while (i < n) {
        let d = n64toNat(HDR) + 4 * i;
        let tag = Prim.nat8ToNat(page[d]) + 256 * Prim.nat8ToNat(page[d + 1]);
        let o = Prim.nat8ToNat(page[d + 2]) + 256 * Prim.nat8ToNat(page[d + 3]);
        if (tag < lastTag) return ?(where # "directory out of tag order");
        lastTag := tag;
        if (o < start or o + GROUP_HDR > n64toNat(PAGE)) return ?(where # "a group outside the data");
        let len = Prim.nat8ToNat(page[o + 8]) + 256 * Prim.nat8ToNat(page[o + 9]);
        if (o + len > n64toNat(PAGE)) return ?(where # "a group past the page");
        let fp = word(page, o);
        if (Prim.nat64ToNat(fp >> 48) != tag) return ?(where # "a tag not its group's");
        var k = o + GROUP_HDR;
        var unmarked = 0;
        var spent = 0;
        while (k < o + len) {
          let (_, a) = readLeb(page, k + 1);
          let e = scriptEnd(page, a);
          if (page[k] >= SPENT) spent += e - k else unmarked += 1;
          k := e;
        };
        if (k != o + len) return ?(where # "records not ending at the group's length");
        let cnt = Prim.nat8ToNat(page[o + 13]);
        if (cnt != unmarked) return ?(where # "live count " # cnt.toText() # ", unmarked records " # unmarked.toText());
        if (cnt == 0) dropped += 1 else {
          live += len - spent;
          groups += 1;
          outputs += cnt;
        };
        spans.add((o, o + len));
        i += 1;
      };
      let sorted = Array.sort<(Nat, Nat)>(spans.toArray(), func(a, b) = Nat.compare(a.0, b.0));
      var j = 1;
      while (j < sorted.size()) {
        if (sorted[j].0 < sorted[j - 1].1) return ?(where # "groups overlap");
        j += 1;
      };
      let dead = n64toNat(deadOf(t, base));
      if (dead + live != n64toNat(PAGE) - start) return ?(where # "dead " # dead.toText() # ", but " # (n64toNat(PAGE) - start - live : Nat).toText() # " bytes unused");
      if (n64toNat(droppedOf(t, base)) != dropped) return ?(where # "dropped " # Prim.nat64ToNat(droppedOf(t, base)).toText() # ", but " # dropped.toText() # " groups without outputs");
      p += 1;
    };
    for (g in t.collided.values()) {
      let cnt = Prim.nat8ToNat(g[13]);
      if (cnt > 0) groups += 1;
      outputs += cnt;
    };
    if (groups != t.groups) return ?("groups " # t.groups.toText() # ", but " # groups.toText() # " with outputs");
    if (outputs != t.outputs) return ?("outputs " # t.outputs.toText() # ", but " # outputs.toText() # " unspent");
    null;
  };


  public func get(t : Table, txid : Blob, vout : Nat32) : ?Coin { Prof.enter(t.prof, Prof.TABLE); let r = get0(t, txid, vout); Prof.leave(t.prof); r };
  public func hasTx(t : Table, txid : Blob) : ?Nat { Prof.enter(t.prof, Prof.TABLE); let r = hasTx0(t, txid); Prof.leave(t.prof); r };
  public func spend(t : Table, txid : Blob, vout : Nat32) : ?Coin { Prof.enter(t.prof, Prof.TABLE); let r = spend0(t, txid, vout); Prof.leave(t.prof); r };
  public func create(t : Table, txid : Blob, chunk : Nat32, height : Nat, coinbase : Bool, outs : [Out]) { Prof.enter(t.prof, Prof.TABLE); create0(t, txid, chunk, height, coinbase, outs); Prof.leave(t.prof) };
  public func removeGroup(t : Table, txid : Blob, chunk : Nat32) { Prof.enter(t.prof, Prof.TABLE); removeGroup0(t, txid, chunk); Prof.leave(t.prof) };
  public func restore(t : Table, txid : Blob, vout : Nat32, c : Coin) { Prof.enter(t.prof, Prof.TABLE); restore0(t, txid, vout, c); Prof.leave(t.prof) };
  public func add(t : Table, txid : Blob, vout : Nat32, c : Coin) { Prof.enter(t.prof, Prof.TABLE); add0(t, txid, vout, c, false); Prof.leave(t.prof) };
};
