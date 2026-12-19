// Gate A's profiler: where a message's instructions go, by structure.
//
// - **Buckets:** each instruction counts for the innermost bucket entered;
//   a bucket entered inside another pauses it. What no bucket claims is
//   OTHER; the profiler's page bookkeeping is PROF.
// - **Region pages:** a Region access counts each 64 KiB page once a
//   message, for the bucket that touched it first: `touched` (read or
//   written: 80K instructions on Linux) and `dirtied` (written: 80K more).
//   That is the charge model; on Linux PocketIC 16.1.0 the Region buckets'
//   measured charges match it (a read-only page too).
// - **Page charges** aren't counted here: `harness/pages.py` runs the same
//   replay on Linux and on macOS PocketIC. macOS charges exactly a quarter
//   as much a page and counts every other instruction the same, so a
//   bucket's Linux page charges are 4/3 of its Linux − macOS difference.
//
// That needs both runs to allocate the same: the same heap, the same
// garbage collections, the same pages. On wasm32 a Nat of 2^30 or more,
// or a Nat64 of 2^31 or more, is boxed when it's stored, passed or
// returned, so an instruction count, larger on Linux, would allocate more
// there. Every instruction
// count lives in the profiler's own Region instead, as a Nat64 the Region
// prims load and store unboxed, and never crosses a function call. Gate's
// own counters (`G_*`) live there too.
//
// Off (`on` false, or `off()`) it costs a branch a call.
import Array "mo:core/Array";
import Region "mo:core/Region";
import VarArray "mo:core/VarArray";

import Prim "mo:⛔";

module {
  public let OTHER = 0;
  public let PROF = 1;
  public let PARSE = 2; // parsing, txids, the merkle root
  public let TABLE = 3; // UtxoPages: the work, and the heap it uses
  public let TABLE_R = 4; // UtxoPages: its bucket pages
  public let ARENA_R = 5; // UtxoPages: the long-script arena
  public let UNDO_R = 6; // the undo Region
  public let HEADERS_R = 7; // the headers Region
  public let RECORDS = 8; // TxRecords: the work
  public let RECORDS_R = 9; // TxRecords: its Region
  public let MEMPOOL = 10; // Mempool.mo, what no other bucket claims
  public let HI_TXS = 11; // the hash indexes
  public let HI_SPENTBY = 12;
  public let HI_SPENTOUTS = 13;
  public let HI_BYSCRIPT = 14;
  public let HI_JOURNALED = 15;
  public let HI_OTHER = 16; // gone, lostTo, replacedBy
  public let RANKING = 17; // the ranking: place, unplace, tally
  public let ORDERS = 18; // byTime, byRate, bySize and the bands
  public let SETTLE = 19; // settle's own work
  public let ADDRESS = 20; // the address index's per-script maps
  public let MARKS = 21; // dirty and regroup
  public let N = 22;

  // The sums' sources.
  public let FIRST = 0; // push_mempool's first message
  public let CALLBACK = 1; // its callback
  public let BLOCK = 2; // push_block
  public let UNDO = 3; // an undo (Gate's undoStep)
  let SOURCES = 4;

  // Gate's instruction counters.
  public let G_FIRST = 0; // first messages, in all
  public let G_CALLBACK = 1; // callbacks, in all
  public let G_BLOCK = 2; // push_block, in all
  public let G_LAST_FIRST = 3;
  public let G_LAST_CALLBACK = 4;
  public let G_LAST_BLOCK = 5;
  public let G_GC_FIRST = 6; // the collector, by the source before it
  public let G_GC_CALLBACK = 7;
  public let G_GC_BLOCK = 8;
  public let G_GC_OTHER = 9;
  public let G_PARSE = 10; // the last block: the counter after parsing,
  public let G_LOOP = 11; // after its loop,
  public let G_MEMPOOL = 12; // in Mempool.applied,
  public let G_EVENT = 13; // and by event: #spend, #tx, #finish (13–15)
  public let G_STAMP = 16; // scratch
  public let G_FIRST_STAMP = 17; // the first message's count, for its callback
  let G_SLOTS = 18;

  // The Region's 8-byte slots: the counter at the last switch; the
  // message's buckets; the sums, by source and bucket; Gate's counters.
  // (Module lets are literals: ACC + N, SUMS + SOURCES * N, G + G_SLOTS.)
  let ACC = 1;
  let SUMS = 23;
  let G = 111;
  let SLOTS = 129;

  public type Prof = {
    region : ?Region.Region;
    // False: never on (Gate's counters still count).
    var enabled : Bool;
    var on : Bool;
    touched : [var Nat];
    dirtied : [var Nat];
    touchedSum : [var Nat];
    dirtiedSum : [var Nat];
    stack : [var Nat];
    var depth : Nat;
    var msg : Nat;
    // By Region id: for each page, the last message that touched it and
    // the last that wrote it.
    var pages : [var ?([var Nat], [var Nat])];
  };

  public func new() : Prof {
    let region = Prim.regionNew();
    if (Prim.regionGrow(region, 1) == 0xffff_ffff_ffff_ffff) Prim.trap("Prof: no page");
    assert (SUMS == ACC + N and G == SUMS + SOURCES * N and SLOTS == G + G_SLOTS and SLOTS * 8 <= 65536);
    {
      region = ?region;
      var enabled = true;
      var on = false;
      touched = VarArray.repeat<Nat>(0, N);
      dirtied = VarArray.repeat<Nat>(0, N);
      touchedSum = VarArray.repeat<Nat>(0, SOURCES * N);
      dirtiedSum = VarArray.repeat<Nat>(0, SOURCES * N);
      stack = VarArray.repeat<Nat>(0, 64);
      var depth = 0;
      var msg = 0;
      var pages = [var];
    };
  };

  // A profiler that's always off.
  public func off() : Prof = {
    region = null;
    var enabled = false;
    var on = false;
    touched = [var];
    dirtied = [var];
    touchedSum = [var];
    dirtiedSum = [var];
    stack = [var];
    var depth = 0;
    var msg = 0;
    var pages = [var];
  };

  // Below 2^30: a slot's offset never boxes.
  func slot(i : Nat) : Nat64 = Prim.natToNat64(i * 8);

  // A message begins.
  public func begin(p : Prof) {
    if (not p.enabled) return;
    let ?r = p.region else return;
    p.msg += 1;
    start(p, r);
  };

  // The same message goes on after `endInto` (a callback without an
  // await): its pages stay touched.
  public func resume(p : Prof) {
    if (not p.enabled) return;
    let ?r = p.region else return;
    start(p, r);
  };

  func start(p : Prof, r : Region.Region) {
    var i = 0;
    while (i < N) {
      Prim.regionStoreNat64(r, slot(ACC + i), 0);
      p.touched[i] := 0;
      p.dirtied[i] := 0;
      i += 1;
    };
    p.depth := 0;
    p.stack[0] := OTHER;
    p.on := true;
    Prim.regionStoreNat64(r, 0, Prim.performanceCounter(0));
  };

  // The message's buckets, added to source `src`'s sums; the profiler off.
  public func endInto(p : Prof, src : Nat) {
    if (not p.on) return;
    let ?r = p.region else return;
    let t = Prim.performanceCounter(0);
    let at = slot(ACC + p.stack[p.depth]);
    Prim.regionStoreNat64(r, at, Prim.regionLoadNat64(r, at) + (t - Prim.regionLoadNat64(r, 0)));
    Prim.regionStoreNat64(r, 0, t);
    var i = 0;
    while (i < N) {
      let s = slot(SUMS + src * N + i);
      Prim.regionStoreNat64(r, s, Prim.regionLoadNat64(r, s) + Prim.regionLoadNat64(r, slot(ACC + i)));
      p.touchedSum[src * N + i] += p.touched[i];
      p.dirtiedSum[src * N + i] += p.dirtied[i];
      i += 1;
    };
    p.on := false;
  };

  // A message that returned early (an error): the profiler off, its
  // buckets not added anywhere.
  public func abort(p : Prof) { p.on := false };

  public func clearSums(p : Prof) {
    let ?r = p.region else return;
    var i = 0;
    while (i < SOURCES * N) {
      Prim.regionStoreNat64(r, slot(SUMS + i), 0);
      p.touchedSum[i] := 0;
      p.dirtiedSum[i] := 0;
      i += 1;
    };
  };

  // Source `src`'s sums (a query's: it allocates).
  public func sums(p : Prof, src : Nat) : { acc : [Nat]; touched : [Nat]; dirtied : [Nat] } {
    let ?r = p.region else return { acc = []; touched = []; dirtied = [] };
    {
      acc = Array.tabulate<Nat>(N, func i = Prim.nat64ToNat(Prim.regionLoadNat64(r, slot(SUMS + src * N + i))));
      touched = Array.tabulate<Nat>(N, func i = p.touchedSum[src * N + i]);
      dirtied = Array.tabulate<Nat>(N, func i = p.dirtiedSum[src * N + i]);
    };
  };

  public func enter(p : Prof, b : Nat) {
    if (not p.on) return;
    let ?r = p.region else return;
    let t = Prim.performanceCounter(0);
    let at = slot(ACC + p.stack[p.depth]);
    Prim.regionStoreNat64(r, at, Prim.regionLoadNat64(r, at) + (t - Prim.regionLoadNat64(r, 0)));
    Prim.regionStoreNat64(r, 0, t);
    p.depth += 1;
    p.stack[p.depth] := b;
  };

  public func leave(p : Prof) {
    if (not p.on) return;
    let ?r = p.region else return;
    let t = Prim.performanceCounter(0);
    let at = slot(ACC + p.stack[p.depth]);
    Prim.regionStoreNat64(r, at, Prim.regionLoadNat64(r, at) + (t - Prim.regionLoadNat64(r, 0)));
    Prim.regionStoreNat64(r, 0, t);
    p.depth -= 1;
  };

  // The page tables of Region `id`, holding page `page`.
  func tables(p : Prof, id : Nat, page : Nat) : ([var Nat], [var Nat]) {
    if (id >= p.pages.size()) {
      let grown = VarArray.repeat<?([var Nat], [var Nat])>(null, 2 * id + 2);
      for (i in p.pages.keys()) grown[i] := p.pages[i];
      p.pages := grown;
    };
    let (rd, wr) = switch (p.pages[id]) {
      case (?t) t;
      case null {
        let t = (VarArray.repeat<Nat>(0, 1024), VarArray.repeat<Nat>(0, 1024));
        p.pages[id] := ?t;
        t;
      };
    };
    if (page < rd.size()) return (rd, wr);
    var n = rd.size();
    while (n <= page) n *= 2;
    let rd2 = VarArray.repeat<Nat>(0, n);
    let wr2 = VarArray.repeat<Nat>(0, n);
    for (i in rd.keys()) {
      rd2[i] := rd[i];
      wr2[i] := wr[i];
    };
    let t = (rd2, wr2);
    p.pages[id] := ?t;
    t;
  };

  // Bytes [off, off + n) of Region `region` accessed (written if
  // `write`), in bucket `b`, entered: the access's instructions are b's,
  // until `leave`.
  public func touch(p : Prof, b : Nat, region : Region.Region, off : Nat64, n : Nat, write : Bool) {
    if (not p.on) return;
    let ?r = p.region else return;
    let t0 = Prim.performanceCounter(0);
    let at = slot(ACC + p.stack[p.depth]);
    Prim.regionStoreNat64(r, at, Prim.regionLoadNat64(r, at) + (t0 - Prim.regionLoadNat64(r, 0)));
    let id = Prim.regionId(region);
    let first = Prim.nat64ToNat(off / 65536);
    let last = if (n == 0) first else Prim.nat64ToNat((off + Prim.natToNat64(n) - 1) / 65536);
    // An empty access touches no page.
    var page = if (n == 0) last + 1 else first;
    while (page <= last) {
      let (rd, wr) = tables(p, id, page);
      if (rd[page] != p.msg) {
        rd[page] := p.msg;
        p.touched[b] += 1;
      };
      if (write and wr[page] != p.msg) {
        wr[page] := p.msg;
        p.dirtied[b] += 1;
      };
      page += 1;
    };
    let t1 = Prim.performanceCounter(0);
    let pa = slot(ACC + PROF);
    Prim.regionStoreNat64(r, pa, Prim.regionLoadNat64(r, pa) + (t1 - t0));
    Prim.regionStoreNat64(r, 0, t1);
    p.depth += 1;
    p.stack[p.depth] := b;
  };

  // ------------------------------------------------------------------
  // Gate's counters: slot `G + i`, each a Nat64 in the Region.
  // ------------------------------------------------------------------

  func g(i : Nat) : Nat64 = slot(G + i);

  // Counter i := the instruction counter now.
  public func stamp(p : Prof, i : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), Prim.performanceCounter(0));
  };

  // Counter i := now − counter s.
  public func setSince(p : Prof, i : Nat, s : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), Prim.performanceCounter(0) - Prim.regionLoadNat64(r, g(s)));
  };

  // Counters i and j += now − counter s.
  public func addSince(p : Prof, i : Nat, j : Nat, s : Nat) {
    let ?r = p.region else return;
    let d = Prim.performanceCounter(0) - Prim.regionLoadNat64(r, g(s));
    Prim.regionStoreNat64(r, g(i), Prim.regionLoadNat64(r, g(i)) + d);
    Prim.regionStoreNat64(r, g(j), Prim.regionLoadNat64(r, g(j)) + d);
  };

  // Counter i += counter s.
  public func addSlot(p : Prof, i : Nat, s : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), Prim.regionLoadNat64(r, g(i)) + Prim.regionLoadNat64(r, g(s)));
  };

  // Counter i := counter s.
  public func copySlot(p : Prof, i : Nat, s : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), Prim.regionLoadNat64(r, g(s)));
  };

  public func zero(p : Prof, i : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), 0);
  };

  // Counter i += n (a Nat, boxed already if it's large).
  public func addNat(p : Prof, i : Nat, n : Nat) {
    let ?r = p.region else return;
    Prim.regionStoreNat64(r, g(i), Prim.regionLoadNat64(r, g(i)) + Prim.natToNat64(n));
  };

  // Counter i (a query's: it may allocate).
  public func get(p : Prof, i : Nat) : Nat {
    let ?r = p.region else return 0;
    Prim.nat64ToNat(Prim.regionLoadNat64(r, g(i)));
  };
};
