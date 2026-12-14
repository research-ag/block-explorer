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
//   4   start       u32  where the group data begins (65536 when empty)
//   8   dead        u32  bytes of data no group uses
//   12  next        u32  overflow page + 1 (0: none)
//   16  directory   groups × (tag u16, offset u16), sorted by tag
//   ... free
//   start..65536    groups, growing down
// A group:
//   fp u64 | len u16 (the group's bytes) | height × 2 + coinbase u24 | n u8
//   n × (vout & 63 u8 | Core's compressed amount, LEB128 | script)
// A script: a type byte, then
//   0 P2PKH, 1 P2SH, 2 P2WPKH: 20 bytes; 3 P2WSH, 4 P2TR: 32 bytes;
//   5 P2PK with a compressed key: 33 bytes; 6 any other of at most 128
//   bytes: LEB128 length, bytes; 7 longer: offset u48 and length u16 in
//   the arena Region.
//
// One lookup reads one page (two when the bucket has an overflow page);
// one spend or creation writes one.
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Map "mo:core/Map";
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
  let H_START : Nat64 = 4;
  let H_DEAD : Nat64 = 8;
  let H_NEXT : Nat64 = 12;
  let GROUP_HDR : Nat = 14;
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

  func loadGroup(t : Table, base : Nat64, off : Nat64) : Blob {
    let len = n16to64(PR.loadNat16(t.prof, Prof.TABLE_R, t.region, base + off + 8));
    PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + off, n64toNat(len));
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

  // Output `vlo` of group `g`: where its record starts and ends, and where
  // its amount and script start.
  func findOut(g : Blob, vlo : Nat8) : ?(Nat, Nat, Nat) {
    let n = Prim.nat8ToNat(g[13]);
    var i = GROUP_HDR;
    var k = 0;
    while (k < n) {
      let start = i;
      let v = g[i];
      let (_, afterAmount) = readLeb(g, i + 1);
      let end = scriptEnd(g, afterAmount);
      if (v == vlo) return ?(start, end, afterAmount);
      i := end;
      k += 1;
    };
    null;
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

  // Group `bytes` with tag `tag` into page `p`, compacting it first if
  // that makes room; false when it doesn't fit.
  func tryPlace(t : Table, p : Nat64, tag : Nat16, bytes : Blob) : Bool {
    let base = p * PAGE;
    let len = natTo64(bytes.size());
    var n = groupsOf(t, base);
    var start = startOf(t, base);
    let dirEnd = HDR + 4 * (n + 1);
    if (start < dirEnd + len) {
      let dead = Prim.nat32ToNat64(PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD));
      if (dead == 0 or start + dead < dirEnd + len) return false;
      compact(t, p);
      start := startOf(t, base);
      n := groupsOf(t, base);
    };
    let at = start - len;
    PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + at, bytes);
    let pos = lowerBound(t, base, n, tag);
    if (pos < n) {
      let tail = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos, n64toNat(4 * (n - pos)));
      PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * (pos + 1), tail);
    };
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos, tag);
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * pos + 2, n64to16(at));
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base, n64to16(n + 1));
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.nat64ToNat32(at));
    true;
  };

  // Group `bytes` into the bucket chain from `p0`: an overflow page when
  // the chain's pages are full.
  func place(t : Table, p0 : Nat64, fp : Nat64, bytes : Blob) {
    let tag = n64to16(fp >> 48);
    var p = p0;
    loop {
      if (tryPlace(t, p, tag, bytes)) return;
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

  // Directory entry `i` of page `p` and its group of `len` bytes at `off`
  // removed.
  func removeAt(t : Table, p : Nat64, i : Nat64, off : Nat64, len : Nat64) {
    let base = p * PAGE;
    let n = groupsOf(t, base);
    if (i + 1 < n) {
      let tail = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * (i + 1), n64toNat(4 * (n - i - 1)));
      PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR + 4 * i, tail);
    };
    PR.storeNat16(t.prof, Prof.TABLE_R, t.region, base, n64to16(n - 1));
    let start = startOf(t, base);
    if (off == start) PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.nat64ToNat32(start + len)) else {
      let dead = PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD);
      PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD, dead + Prim.nat64ToNat32(len));
    };
  };

  // The group at `off` (`len` bytes) of page `p` rewritten in place as the
  // shorter `bytes`.
  func shrinkAt(t : Table, p : Nat64, off : Nat64, len : Nat64, bytes : Blob) {
    let base = p * PAGE;
    PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + off, bytes);
    let dead = PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD);
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD, dead + Prim.nat64ToNat32(len - natTo64(bytes.size())));
  };

  // Page `p`'s groups moved together at its end, the dead bytes freed.
  func compact(t : Table, p : Nat64) {
    t.compactions += 1;
    let base = p * PAGE;
    let n = groupsOf(t, base);
    let start = startOf(t, base);
    let data = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + start, n64toNat(PAGE - start));
    let dir = PR.loadBlob(t.prof, Prof.TABLE_R, t.region, base + HDR, n64toNat(4 * n));
    var total = 0;
    let lens = Prim.Array_tabulate<Nat>(n64toNat(n), func i {
      let off = Prim.nat8ToNat(dir[4 * i + 2]) + 256 * Prim.nat8ToNat(dir[4 * i + 3]);
      let rel = off - n64toNat(start) : Nat;
      let len = Prim.nat8ToNat(data[rel + 8]) + 256 * Prim.nat8ToNat(data[rel + 9]);
      total += len;
      len;
    });
    let newStart = n64toNat(PAGE) - total : Nat;
    let out = VarArray.repeat<Nat8>(0, total);
    let newDir = VarArray.repeat<Nat8>(0, 4 * n64toNat(n));
    var at = 0;
    var i = 0;
    while (i < n64toNat(n)) {
      let off = Prim.nat8ToNat(dir[4 * i + 2]) + 256 * Prim.nat8ToNat(dir[4 * i + 3]);
      let rel = off - n64toNat(start) : Nat;
      var k = 0;
      while (k < lens[i]) { out[at + k] := data[rel + k]; k += 1 };
      let o = newStart + at;
      newDir[4 * i] := dir[4 * i];
      newDir[4 * i + 1] := dir[4 * i + 1];
      newDir[4 * i + 2] := Prim.natToNat8(o % 256);
      newDir[4 * i + 3] := Prim.natToNat8(o / 256);
      at += lens[i];
      i += 1;
    };
    // An emptied page has no data to write (and its start is the page's end).
    if (total > 0) PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + natTo64(newStart), Prim.arrayMutToBlob(out));
    PR.storeBlob(t.prof, Prof.TABLE_R, t.region, base + HDR, Prim.arrayMutToBlob(newDir));
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_START, Prim.natToNat32(newStart));
    PR.storeNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD, 0);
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
    let g = loadGroup(t, p * PAGE, off);
    let ?(s, _, a) = findOut(g, vlo) else return null;
    ?coinAt(t, g, s, a);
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
    let g = loadGroup(t, p * PAGE, off);
    ?heightOf(g).0;
  };

  // Output `vout` of `txid` spent: the coin, or null if there's none.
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
    let ?(p, i, off) = find(t, bucketOf(t, lo), fp) else return null;
    let g = loadGroup(t, p * PAGE, off);
    let ?(s, e, a) = findOut(g, vlo) else return null;
    let c = coinAt(t, g, s, a);
    if (g[13] == 1) {
      removeAt(t, p, i, off, natTo64(g.size()));
      t.groups -= 1;
    } else shrinkAt(t, p, off, natTo64(g.size()), without(g, s, e));
    t.outputs -= 1;
    t.spends += 1;
    ?c;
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
    if (find(t, p0, fp) != null) {
      // A fingerprint collision: the group kept apart, by its full key.
      t.collisions += 1;
      t.collided.add(Blob.compare, keyOf(txid, chunk), bytes);
      return;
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
    let g = loadGroup(t, p * PAGE, off);
    t.outputs -= Prim.nat8ToNat(g[13]);
    t.groups -= 1;
    removeAt(t, p, i, off, natTo64(g.size()));
  };

  // Output `vout` of `txid` put back (an undo of the block that spent it).
  func restore0(t : Table, txid : Blob, vout : Nat32, c : Coin) {
    add(t, txid, vout, c);
    t.undone += 1;
  };

  // Group `g` with output `vlo` of coin `c` appended: its records copied
  // as they are (a long script's arena reference too), only the new one
  // encoded.
  func appendOut(t : Table, g : Blob, vlo : Nat8, c : Coin) : Blob {
    let one = encode(t, 0, 0, false, [(vlo, c.value, c.script)]);
    let m = g.size();
    let size = m + one.size() - GROUP_HDR : Nat;
    let n = Prim.nat8ToNat(g[13]) + 1;
    let lenLo = Prim.natToNat8(size % 256);
    let lenHi = Prim.natToNat8(size / 256);
    Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(size, func i = if (i == 8) lenLo else if (i == 9) lenHi else if (i == 13) Prim.natToNat8(n) else if (i < m) g[i] else one[i - m + GROUP_HDR]));
  };

  // Output `vout` of `txid` added to its group, or as a new group.
  func add0(t : Table, txid : Blob, vout : Nat32, c : Coin) {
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
    switch (find(t, p0, fp)) {
      case (?(p, i, off)) {
        let g = loadGroup(t, p * PAGE, off);
        if (heightOf(g) != (c.height, c.coinbase)) {
          // Another transaction's group with the same fingerprint: this
          // one kept apart, by its full key.
          t.collisions += 1;
          t.collided.add(Blob.compare, keyOf(txid, chunk), encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
          t.groups += 1;
        } else {
          // The group again with the output added: placed anew.
          removeAt(t, p, i, off, natTo64(g.size()));
          place(t, p0, fp, appendOut(t, g, vlo, c));
        };
        t.outputs += 1;
      };
      case null {
        place(t, p0, fp, encode(t, fp, c.height, c.coinbase, [(vlo, c.value, c.script)]));
        t.groups += 1;
        t.outputs += 1;
      };
    };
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

  // How full page `p` is: its groups and the bytes they take.
  public func pageUse(t : Table, p : Nat64) : (Nat, Nat) {
    let base = p * PAGE;
    let n = groupsOf(t, base);
    let start = startOf(t, base);
    let dead = Prim.nat32ToNat64(PR.loadNat32(t.prof, Prof.TABLE_R, t.region, base + H_DEAD));
    (n64toNat(n), n64toNat(PAGE - start - dead + HDR + 4 * n));
  };

  public func isEmpty(t : Table, p : Nat64) : Bool = groupsOf(t, p * PAGE) == 0;

  // The table's operations, each in the profiler's TABLE bucket.
  public func get(t : Table, txid : Blob, vout : Nat32) : ?Coin { Prof.enter(t.prof, Prof.TABLE); let r = get0(t, txid, vout); Prof.leave(t.prof); r };
  public func hasTx(t : Table, txid : Blob) : ?Nat { Prof.enter(t.prof, Prof.TABLE); let r = hasTx0(t, txid); Prof.leave(t.prof); r };
  public func spend(t : Table, txid : Blob, vout : Nat32) : ?Coin { Prof.enter(t.prof, Prof.TABLE); let r = spend0(t, txid, vout); Prof.leave(t.prof); r };
  public func create(t : Table, txid : Blob, chunk : Nat32, height : Nat, coinbase : Bool, outs : [Out]) { Prof.enter(t.prof, Prof.TABLE); create0(t, txid, chunk, height, coinbase, outs); Prof.leave(t.prof) };
  public func removeGroup(t : Table, txid : Blob, chunk : Nat32) { Prof.enter(t.prof, Prof.TABLE); removeGroup0(t, txid, chunk); Prof.leave(t.prof) };
  public func restore(t : Table, txid : Blob, vout : Nat32, c : Coin) { Prof.enter(t.prof, Prof.TABLE); restore0(t, txid, vout, c); Prof.leave(t.prof) };
  public func add(t : Table, txid : Blob, vout : Nat32, c : Coin) { Prof.enter(t.prof, Prof.TABLE); add0(t, txid, vout, c); Prof.leave(t.prof) };
};
