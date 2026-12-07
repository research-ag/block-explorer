// The UTXO snapshot's published format (docs/utxo-set-spec.md, "Initial
// fill"): the chunks the converter cuts and the loader takes, and the
// RFC 6962 merkle tree over them whose root an upgrade pins. Pure: no
// state. scripts/utxo-snapshot.py writes the same format.
//
// A chunk is a list of groups, one per transaction it holds coins of, in
// (F, vout) order; a transaction whose coins span chunks starts a group in
// each. Little-endian:
//
//   group   F (4)  txid (32, internal order)  n (3, >= 1)  n coins
//   coin    vout (3)  amount (8)  script length (2)  script
//
// The tree: a leaf is SHA-256(0x00 ‖ chunk), a node SHA-256(0x01 ‖ left ‖
// right), and an odd node is carried up, not duplicated (RFC 6962, 2.1).
// A proof is the audit path of RFC 9162, 2.1.3; its length follows from
// the index and the count, and no other length verifies.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

module {

  // A chunk's cost when loaded, as the converter cuts them: per coin, the
  // insert with its address and links and the script's hash; per byte, the
  // update's SHA-256 over the chunk for the proof. At most LOAD_LIMIT, and
  // at most MAX_CHUNK_BYTES. Fixed before the first snapshot is published
  // (step 1d): the cut is part of the format, pinned with the root.
  //
  // The load is one-time, so it is cut for throughput and a chunk runs
  // over several rounds (DTS), not one (step 1d). MAX_CHUNK_BYTES keeps a
  // chunk, its proof and the request within the 2 MiB ingress limit. It
  // binds in about two thirds of the published chunks, LOAD_LIMIT in the
  // rest, those of shorter coins. LOAD_LIMIT is 24B, well under the 40B a
  // call may take, since a chunk past that would trap every time.
  public let COST_PER_COIN : Nat = 780_000;
  public let COST_PER_BYTE : Nat = 130;
  public let LOAD_LIMIT : Nat = 24_000_000_000;
  public let MAX_CHUNK_BYTES : Nat = 2_000_000;

  public let MAX_SCRIPT : Nat = 10_000; // Core's MAX_SCRIPT_SIZE: longer ones never enter the set
  public let MAX_VOUT : Nat = 0xff_ffff;

  // What an upgrade pins (step 1d): the tree's root and leaf count, and the
  // snapshot's height and block hash (internal order).
  public type Pin = { root : Blob; count : Nat; height : Nat; hash : Blob };

  public type Coin = { vout : Nat; amount : Nat; script : Blob };
  public type Group = { f : Nat; txid : Blob; coins : [Coin] };

  public func cost(coins : Nat, bytes : Nat) : Nat = coins * COST_PER_COIN + bytes * COST_PER_BYTE;

  // ---------------------------------------------------------------------
  // Chunks.
  // ---------------------------------------------------------------------

  func le(buf : List.List<Nat8>, n : Nat, k : Nat) {
    var x = n;
    var i = 0;
    while (i < k) { buf.add((x % 256).toNat8()); x /= 256; i += 1 };
  };

  func readLE(b : Blob, at : Nat, k : Nat) : Nat {
    var x = 0;
    var i = k;
    while (i > 0) { i -= 1; x := x * 256 + b[at + i].toNat() };
    x;
  };

  public func encodeChunk(groups : [Group]) : Blob {
    let buf = List.empty<Nat8>();
    for (g in groups.values()) {
      le(buf, g.f, 4);
      for (b in g.txid.values()) buf.add(b);
      le(buf, g.coins.size(), 3);
      for (c in g.coins.values()) {
        le(buf, c.vout, 3);
        le(buf, c.amount, 8);
        le(buf, c.script.size(), 2);
        for (b in c.script.values()) buf.add(b);
      };
    };
    buf.toArray().toBlob();
  };

  // The groups of a chunk. Checks the encoding only: a group has a coin,
  // no read runs past the end, scripts are at most MAX_SCRIPT bytes. A
  // group's count is checked against the bytes left (13 a coin at least)
  // before anything is allocated for it.
  public func decodeChunk(chunk : Blob) : Result.Result<[Group], Text> {
    let n = chunk.size();
    let groups = List.empty<Group>();
    var at = 0;
    while (at < n) {
      if (at + 39 > n) return #err("truncated group header at byte " # at.toText());
      let f = readLE(chunk, at, 4);
      let txid = Array.tabulate<Nat8>(32, func(i) = chunk[at + 4 + i]).toBlob();
      let count = readLE(chunk, at + 36, 3);
      at += 39;
      if (count == 0) return #err("a group without coins");
      if (count > (n - at : Nat) / 13) return #err("a group of " # count.toText() # " coins in " # (n - at : Nat).toText() # " bytes");
      let coins = VarArray.repeat<Coin>({ vout = 0; amount = 0; script = "" }, count);
      var i = 0;
      while (i < count) {
        if (at + 13 > n) return #err("truncated coin at byte " # at.toText());
        let vout = readLE(chunk, at, 3);
        let amount = readLE(chunk, at + 3, 8);
        let len = readLE(chunk, at + 11, 2);
        at += 13;
        if (len > MAX_SCRIPT) return #err("a script of " # len.toText() # " bytes");
        if (at + len > n) return #err("truncated script at byte " # at.toText());
        let start = at;
        coins[i] := { vout; amount; script = Array.tabulate<Nat8>(len, func(j) = chunk[start + j]).toBlob() };
        at += len;
        i += 1;
      };
      groups.add({ f; txid; coins = coins.toArray() });
    };
    #ok(groups.toArray());
  };

  // ---------------------------------------------------------------------
  // The tree (RFC 6962).
  // ---------------------------------------------------------------------

  public func leafHash(d : Sha256.Digest, chunk : Blob) : Blob {
    d.reset();
    d.writeBlob("\00");
    d.writeBlob(chunk);
    d.sum();
  };

  public func nodeHash(d : Sha256.Digest, l : Blob, r : Blob) : Blob {
    d.reset();
    d.writeBlob("\01");
    d.writeBlob(l);
    d.writeBlob(r);
    d.sum();
  };

  // The largest power of two below n (n >= 2).
  func split(n : Nat) : Nat {
    var k = 1;
    while (k * 2 < n) k *= 2;
    k;
  };

  func sub(hs : [Blob], from : Nat, to : Nat) : [Blob] = Array.tabulate<Blob>(to - from : Nat, func(i) = hs[from + i]);

  // MTH over leaf hashes (not chunks). Traps on none.
  public func rootOf(d : Sha256.Digest, leaves : [Blob]) : Blob {
    let n = leaves.size();
    if (n == 0) Runtime.trap("Snapshot.rootOf: no leaves");
    if (n == 1) return leaves[0];
    let k = split(n);
    nodeHash(d, rootOf(d, sub(leaves, 0, k)), rootOf(d, sub(leaves, k, n)));
  };

  // The audit path of leaf `m` among `leaves` (hashes), bottom up.
  public func pathOf(d : Sha256.Digest, leaves : [Blob], m : Nat) : [Blob] {
    let n = leaves.size();
    if (n <= 1) return [];
    let k = split(n);
    if (m < k) {
      let p = pathOf(d, sub(leaves, 0, k), m);
      Array.tabulate<Blob>(p.size() + 1, func(i) = if (i < p.size()) p[i] else rootOf(d, sub(leaves, k, n)));
    } else {
      let p = pathOf(d, sub(leaves, k, n), m - k : Nat);
      Array.tabulate<Blob>(p.size() + 1, func(i) = if (i < p.size()) p[i] else rootOf(d, sub(leaves, 0, k)));
    };
  };

  // The length of the audit path of leaf `index` of `count`: the hashes
  // `verify` takes, by its steps without the hashing. 0 for an index past
  // the count.
  public func proofLength(index : Nat, count : Nat) : Nat {
    if (index >= count) return 0;
    var fn = index;
    var sn = count - 1 : Nat;
    var n = 0;
    while (sn > 0) {
      if (fn % 2 == 0 and fn == sn) {
        while (fn % 2 == 0 and fn != 0) { fn /= 2; sn /= 2 };
      };
      fn /= 2;
      sn /= 2;
      n += 1;
    };
    n;
  };

  // Whether `proof` proves `chunk` as leaf `index` of `count` under `root`
  // (RFC 9162, 2.1.3.2). A path of any other length than the one `index`
  // and `count` fix fails, before anything is hashed.
  public func verify(d : Sha256.Digest, root : Blob, count : Nat, index : Nat, chunk : Blob, proof : [Blob]) : Bool {
    if (index >= count or proof.size() != proofLength(index, count)) return false;
    for (p in proof.values()) if (p.size() != 32) return false;
    var fn = index;
    var sn = count - 1 : Nat;
    var r = leafHash(d, chunk);
    for (p in proof.values()) {
      if (p.size() != 32 or sn == 0) return false;
      if (fn % 2 == 1 or fn == sn) {
        r := nodeHash(d, p, r);
        if (fn % 2 == 0) {
          while (fn % 2 == 0 and fn != 0) { fn /= 2; sn /= 2 };
        };
      } else {
        r := nodeHash(d, r, p);
      };
      fn /= 2;
      sn /= 2;
    };
    sn == 0 and r == root;
  };

};
