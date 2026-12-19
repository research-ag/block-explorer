// Gate's verified headers: the heaviest chain it knows, over a trailing
// window, checked by Gate itself (docs: gate-verified-headers-plan.md).
//
// - The canonical chain: the last WINDOW headers, in a Region used as a
//   ring of 128-byte slots by height: hash 32 | raw header 80 | work 16
//   (the chain's work from the seed, LE). `index` maps a slot's hash to its
//   height, for a new header's parent.
// - Competing headers: the `heaviest-chain` package's fork store, pruned
//   FORK_DEPTH below the tip; its `Reorg.maybeReorg` switches the chain to
//   a heavier branch (strictly more work: the first seen keeps a tie).
// - Each header gets block_explorer's checks (Chain.mo's `push`), with
//   bitcoin-primitives' Header: the parent known, the one-year rule, the
//   expected bits (a retarget every 2016 blocks), proof of work, a time
//   above the median of the last 11 and at most 2 h ahead of the IC's
//   clock, and the versions of BIP34, BIP66 and BIP65.
// - `easy`, for tests only (Gate's `easy_pow`): every header's bits are
//   EASY_BITS (regtest's, about half of all hashes pass) and no retarget,
//   so a test can mine branches. Real headers then fail on their bits.
//
// The window holds everything a header's check reads: its parent's 11
// times, the parent's bits, and for a retarget the time 2016 blocks below.
// A header whose parent isn't in the window or the fork store is refused
// (unknown parent): a branch that forks below the window can't be weighed.
//
// The seed (`seed`) is the only trust: raw headers ending at a tip whose
// hash Gate holds already, each linked to the one before, from far enough
// back for the next header's checks.
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Region "mo:core/Region";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

import Sha256 "mo:sha2/Sha256";
import Header "mo:bitcoin-primitives/Header";
import ForkStore "mo:heaviest-chain/ForkStore";
import Reorg "mo:heaviest-chain/Reorg";

module {
  // Canonical headers kept: two difficulty periods and some.
  public let WINDOW : Nat = 4096;
  // Competing headers kept this far below the tip.
  public let FORK_DEPTH : Nat = 2000;
  // Regtest's bits: the easy difficulty of tests.
  public let EASY_BITS : Nat32 = 0x207fffff;
  // A header may be at most a year older than the tip (block_explorer's).
  public let ONE_YEAR_SECS : Nat = 31_536_000;

  let SLOT : Nat64 = 128;
  let RING_BYTES : Nat64 = 524_288; // WINDOW * SLOT
  let PAGE : Nat64 = 65_536;
  let RETARGET : Nat = 2016;
  let MTP_WINDOW : Nat = 11;

  // A header off the canonical chain.
  public type Fork = { hash : Blob; prev : Blob; raw : Blob; height : Nat; work : Nat };

  public type State = {
    ring : Region.Region;
    var ready : Bool; // seeded
    var low : Nat; // the lowest canonical height held
    var tip : Nat; // the canonical tip's height
    var tipWork : Nat;
    index : Map.Map<Blob, Nat>; // canonical hash -> height, the window's
    forks : ForkStore.ForkStore<Fork>;
    var switches : Nat; // the times the chain switched to another branch
  };

  public func new() : State {
    let ring = Region.new();
    ignore Region.grow(ring, RING_BYTES / PAGE);
    {
      ring;
      var ready = false;
      var low = 0;
      var tip = 0;
      var tipWork = 0;
      index = Map.empty<Blob, Nat>();
      forks = ForkStore.empty<Fork>();
      var switches = 0;
    };
  };

  // ------------------------------------------------------------------
  // The ring.
  // ------------------------------------------------------------------

  func at(h : Nat) : Nat64 = Prim.natToNat64(h % WINDOW) * SLOT;

  func held(s : State, h : Nat) : Bool = s.ready and h >= s.low and h <= s.tip;

  // The canonical header at height `h`, while the window holds it.
  public func hashAt(s : State, h : Nat) : ?Blob = if (held(s, h)) ?Region.loadBlob(s.ring, at(h), 32) else null;
  public func rawAt(s : State, h : Nat) : ?Blob = if (held(s, h)) ?Region.loadBlob(s.ring, at(h) + 32, 80) else null;

  func workAt(s : State, h : Nat) : Nat {
    let o = at(h) + 112;
    Prim.nat64ToNat(Region.loadNat64(s.ring, o)) + Prim.nat64ToNat(Region.loadNat64(s.ring, o + 8)) * 18_446_744_073_709_551_616;
  };

  func timeAt(s : State, h : Nat) : Nat32 = Region.loadNat32(s.ring, at(h) + 32 + 68);
  func bitsAt(s : State, h : Nat) : Nat32 = Region.loadNat32(s.ring, at(h) + 32 + 72);

  func write(s : State, h : Nat, hash : Blob, raw : Blob, work : Nat) {
    let o = at(h);
    Region.storeBlob(s.ring, o, hash);
    Region.storeBlob(s.ring, o + 32, raw);
    Region.storeNat64(s.ring, o + 112, Prim.natToNat64(work % 18_446_744_073_709_551_616));
    Region.storeNat64(s.ring, o + 120, Prim.natToNat64(work / 18_446_744_073_709_551_616));
  };

  // The canonical chain one longer: the window's lowest header goes when
  // the ring is full.
  func append(s : State, hash : Blob, raw : Blob, work : Nat) {
    let h = s.tip + 1;
    if (h >= s.low + WINDOW) {
      ignore s.index.delete(Blob.compare, Region.loadBlob(s.ring, at(s.low), 32));
      s.low += 1;
    };
    write(s, h, hash, raw, work);
    s.index.add(Blob.compare, hash, h);
    s.tip := h;
    s.tipWork := work;
  };

  // The canonical tip, taken off it.
  func demote(s : State) : Fork {
    let h = s.tip;
    if (h <= s.low) Runtime.trap("a switch below the window");
    let hash = Region.loadBlob(s.ring, at(h), 32);
    let raw = Region.loadBlob(s.ring, at(h) + 32, 80);
    let work = workAt(s, h);
    ignore s.index.delete(Blob.compare, hash);
    s.tip := h - 1;
    s.tipWork := workAt(s, h - 1);
    { hash; prev = slice(raw, 4, 32); raw; height = h; work };
  };

  func slice(b : Blob, from : Nat, n : Nat) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func i = b[from + i]));

  // Competing headers held.
  public func forkCount(s : State) : Nat = s.forks.byId.size();

  // ------------------------------------------------------------------
  // The seed.
  // ------------------------------------------------------------------

  // The first height a seed at `tip` must reach down to: 11 times for the
  // next header's median, and the current difficulty period's first
  // block, whose time the next retarget reads (not with `easy`).
  public func seedFrom(tip : Nat, easy : Bool) : Nat {
    let mtp = if (tip >= 10) tip - 10 else 0; // MTP_WINDOW - 1 below the tip
    if (easy) mtp else Nat.min(mtp, (tip / RETARGET) * RETARGET);
  };

  // The window anew: `raws`, the headers of heights `tip - raws.size() + 1`
  // to `tip`, each the parent of the next, the last `tipHash`'s. Where
  // `stored` has a height's hash, the header must hash to it. The work
  // counts from the first header (0).
  public func seed(s : State, sha : Sha256.Digest, raws : [Blob], tip : Nat, tipHash : Blob, stored : Nat -> ?Blob, easy : Bool) : Result.Result<(), Text> {
    let n = raws.size();
    if (n == 0) return #err("no headers");
    if (n > WINDOW) return #err("more headers than the window holds (" # WINDOW.toText() # ")");
    if (n > tip + 1) return #err("headers below height 0");
    let first = tip + 1 - n : Nat;
    if (first > seedFrom(tip, easy)) return #err("the headers must reach down to height " # seedFrom(tip, easy).toText() # ": for the next header's median time and retarget");
    let hashes = Prim.Array_tabulate<Blob>(n, func i = if (raws[i].size() == 80) Header.headerHashBlob(sha, raws[i]) else "");
    var i = 0;
    while (i < n) {
      if (raws[i].size() != 80) return #err("header " # i.toText() # " isn't 80 bytes");
      if (i > 0 and slice(raws[i], 4, 32) != hashes[i - 1]) return #err("header " # i.toText() # " isn't the child of the one before");
      switch (stored(first + i)) {
        case (?h) if (h != hashes[i]) return #err("header " # i.toText() # " isn't Gate's block at height " # (first + i).toText());
        case null {};
      };
      i += 1;
    };
    if (hashes[n - 1] != tipHash) return #err("the last header isn't Gate's tip");
    s.index.clear();
    s.forks.byId.clear();
    s.forks.byHeight.clear();
    s.low := first;
    var work = 0;
    i := 0;
    while (i < n) {
      if (i > 0) work += Header.chainWork(Header.bitsOf(raws[i]));
      write(s, first + i, hashes[i], raws[i], work);
      s.index.add(Blob.compare, hashes[i], first + i);
      i += 1;
    };
    s.tip := tip;
    s.tipWork := work;
    s.ready := true;
    #ok;
  };

  // ------------------------------------------------------------------
  // A header.
  // ------------------------------------------------------------------

  public type Pushed = {
    #known; // held already, on the canonical chain or off it
    #extended; // the canonical chain's new tip
    #fork; // off the canonical chain, not heavier than it
    #switched : { common : Nat; displaced : Nat }; // a heavier branch, now canonical
  };

  // What a header's checks read of its parent.
  type Parent = { hash : Blob; height : Nat; work : Nat; time : Nat32; bits : Nat32; canonical : Bool };

  func parentOf(s : State, prev : Blob) : ?Parent {
    switch (s.index.get(Blob.compare, prev)) {
      case (?h) return ?{ hash = prev; height = h; work = workAt(s, h); time = timeAt(s, h); bits = bitsAt(s, h); canonical = true };
      case null {};
    };
    switch (s.forks.get(prev)) {
      case (?f) ?{ hash = prev; height = f.height; work = f.work; time = Header.timeOf(f.raw); bits = Header.bitsOf(f.raw); canonical = false };
      case null null;
    };
  };

  // The times of `p` and its ancestors, newest first, `n` of them at most:
  // through the fork store, then down the canonical chain. Fewer where the
  // chain or the window ends.
  func timesFrom(s : State, p : Parent, n : Nat) : [Nat32] {
    let out = Prim.Array_init<Nat32>(n, 0);
    var k = 0;
    var canonFrom : ?Nat = if (p.canonical) ?p.height else null;
    var cur = p.hash;
    label walk while (canonFrom == null and k < n) {
      switch (s.forks.get(cur)) {
        case (?f) {
          out[k] := Header.timeOf(f.raw);
          k += 1;
          if (f.height == 0) break walk;
          cur := f.prev;
          if (not s.forks.contains(cur)) canonFrom := ?(f.height - 1 : Nat);
        };
        case null break walk;
      };
    };
    switch canonFrom {
      case (?h0) {
        var h = h0;
        label canon while (k < n and held(s, h)) {
          out[k] := timeAt(s, h);
          k += 1;
          if (h == 0) break canon;
          h -= 1;
        };
      };
      case null {};
    };
    Prim.Array_tabulate<Nat32>(k, func i = out[i]);
  };

  // The time of `p`'s ancestor at height `h` (<= p's height), if held.
  func timeOfAncestor(s : State, p : Parent, h : Nat) : ?Nat32 {
    if (h > p.height) return null;
    if (p.canonical) return if (held(s, h)) ?timeAt(s, h) else null;
    var cur = p.hash;
    loop {
      switch (s.forks.get(cur)) {
        case (?f) {
          if (f.height == h) return ?Header.timeOf(f.raw);
          cur := f.prev;
        };
        case null return if (held(s, h)) ?timeAt(s, h) else null;
      };
    };
  };

  func number(le : Blob) : Nat {
    var x = 0;
    var i = le.size();
    while (i > 0) { i -= 1; x := x * 256 + Prim.nat8ToNat(le[i]) };
    x;
  };

  func check(r : Result.Result<(), Text>) : ?Text = switch r { case (#err e) ?e; case (#ok) null };

  // Header `raw` checked and stored: on the canonical chain, beside it, or
  // in place of its tip and the blocks under it to a common ancestor (a
  // heavier branch). `nowSecs` is the IC's clock. A header above
  // `maxHeight` is refused: Gate keeps its applied blocks in the window.
  public func push(s : State, sha : Sha256.Digest, raw : Blob, nowSecs : Int, easy : Bool, maxHeight : Nat) : Result.Result<Pushed, Text> {
    if (not s.ready) return #err("Gate has no headers yet (to be seeded)");
    if (raw.size() != 80) return #err("a header is 80 bytes");
    let ?parsed = Header.parseHeader(raw) else return #err("the header doesn't parse");
    let hash = Header.headerHashBlob(sha, raw);
    if (s.index.get(Blob.compare, hash) != null or s.forks.contains(hash)) return #ok(#known);
    let ?p = parentOf(s, parsed.prev_hash) else return #err("unknown parent: not in Gate's window of " # WINDOW.toText() # " headers, nor a branch it holds");
    let height = p.height + 1;
    if (height > maxHeight) return #err("ahead of Gate's blocks: headers go at most to height " # maxHeight.toText() # " until more blocks are applied");
    // block_explorer's one-year rule: not far below the tip in time.
    if (Prim.nat32ToNat(parsed.time) + ONE_YEAR_SECS < Prim.nat32ToNat(timeAt(s, s.tip))) return #err("the header's time is more than a year before the tip's");
    let expected : Nat32 = if easy EASY_BITS else if (height % RETARGET == 0 and height >= RETARGET) {
      switch (timeOfAncestor(s, p, height - RETARGET)) {
        case (?first) Header.computeRetargetNBits(p.time, p.bits, first);
        case null return #err("its retarget reads a header below the window");
      };
    } else p.bits;
    let times = timesFrom(s, p, MTP_WINDOW);
    if (times.size() < MTP_WINDOW and times.size() < height) return #err("its median time reads headers below the window");
    let mtp = Header.medianTimePast(times);
    let failed = if easy {
      switch (check(Header.checkContinuity(parsed, p.hash))) {
        case (?e) ?e;
        case null switch (check(Header.checkBits(parsed.bits, expected))) {
          case (?e) ?e;
          case null if (number(hash) > Header.nBitsToTarget(EASY_BITS)) ?"proof-of-work failed" else switch (check(Header.checkMTP(parsed.time, mtp))) {
            case (?e) ?e;
            case null switch (check(Header.checkFutureDrift(parsed.time, nowSecs))) {
              case (?e) ?e;
              case null check(Header.checkVersion(parsed.version, height));
            };
          };
        };
      };
    } else check(Header.validateParsed(parsed, hash, height, expected, p.hash, mtp, nowSecs));
    switch failed { case (?e) return #err e; case null {} };
    let work = p.work + Header.chainWork(parsed.bits);
    if (p.canonical and p.height == s.tip) {
      append(s, hash, raw, work);
      prune(s);
      return #ok(#extended);
    };
    s.forks.add(hash, height, { hash; prev = parsed.prev_hash; raw; height; work });
    let result = if (work > s.tipWork) switchTo(s, hash, work) else #fork;
    prune(s);
    #ok(result);
  };

  // The chain switched to the branch ending at fork header `id`, heavier
  // than the tip: the canonical headers above the branch's common ancestor
  // go to the fork store, the branch's come out of it.
  func switchTo(s : State, id : Blob, work : Nat) : Pushed {
    let acc : Reorg.Accessors<Fork> = {
      id = func(f : Fork) : Blob = f.hash;
      parent = func(f : Fork) : Blob = f.prev;
      height = func(f : Fork) : Nat = f.height;
    };
    let canon : Reorg.Canonical<Fork> = {
      tipHeight = func() : Nat = s.tip;
      idAt = func(h : Nat) : ?Blob = hashAt(s, h);
      append = func(f : Fork) = append(s, f.hash, f.raw, f.work);
      demoteTip = func() : Fork = demote(s);
    };
    switch (Reorg.maybeReorg(s.forks, acc, canon, Reorg.noHooks(), id, work, s.tipWork)) {
      case (?e) {
        s.switches += 1;
        #switched { common = e.commonHeight; displaced = e.displaced };
      };
      case null #fork;
    };
  };

  // Competing headers more than FORK_DEPTH below the tip go, and with them
  // the rest of their branches: every header in the fork store keeps a
  // parent there or on the canonical chain, which `Reorg` walks down to.
  // FORK_DEPTH is under WINDOW, so the canonical parent is in the window.
  func prune(s : State) {
    if (s.tip < FORK_DEPTH) return;
    let cut = s.tip - FORK_DEPTH : Nat;
    var dropped = false;
    label drop loop {
      let ?(h, ids) = s.forks.byHeight.minEntry() else break drop;
      if (h >= cut) break drop;
      for (id in ids.values()) s.forks.remove(id, h);
      dropped := true;
    };
    if (not dropped) return;
    // Lowest first, so that an orphan's children see it gone.
    for ((h, ids) in Iter.toArray(s.forks.byHeight.entries()).values()) {
      for (id in ids.values()) switch (s.forks.get(id)) {
        case (?f) if (not s.forks.contains(f.prev) and s.index.get(Blob.compare, f.prev) == null) s.forks.remove(id, h);
        case null {};
      };
    };
  };
};
