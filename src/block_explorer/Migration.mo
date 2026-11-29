// Inline actor migration to merkle (mmr's initial-package head, ec931f1).
//
// The package changed the stored shapes of its tree and its chunk verifier:
//   - `Peaks.Peaks {hasher; double; var count}` became
//     `Peaks.Tree {hasher; double; fill; var count}`: the tree now carries
//     its fill rule.
//   - `Chunks.Verifier` dropped `backup` and `fill` (the tree has it), made
//     `root` a var (for `reset`), and replaced the flags `done` and `failed`
//     with `state : {#running; #done; #failed}`.
//   - `Bitcoin.verifierOn(root, tree)`, which made a new verifier on a shared
//     tree for every upload, is gone. The explorer now keeps one verifier
//     (`chain.chunkVerifier`, replacing `chain.chunkTree`) and resets it for
//     each upload, so `BodyChunks` no longer holds a verifier.
//
// The old chunk tree's hashers are kept: they become the tree of the new
// verifier. An upload in progress carries over with its root, count and
// state; without one, the verifier gets the placeholder root and its state
// does not matter (every upload resets it).
//
// Everything else passes through by reference. The whole `chain` record must
// be rebuilt because it is a single bundled stable variable: a field left out
// here would be lost.
//
// Delete this file and the `(with migration = ...)` clause in main.mo once
// the upgrade has run on mainnet.

import List "mo:core/List";

import Hasher "mo:sha2/Hasher/Sha256";
import ForkStore "mo:heaviest-chain/ForkStore";
import StableTrie "mo:stable-trie/Enumeration";
import Chunks "mo:merkle/Chunks";
import Peaks "mo:merkle/Peaks";

import Chain "Chain";
import Coinbases "Coinbases";
import Uploaders "Uploaders";

module {

  // --- OLD stable shapes (mmr 8cbebae), inline: the package no longer has them ---

  public type OldPeaks = {
    hasher : [var Hasher.Hasher];
    double : Bool;
    var count : Nat64;
  };

  public type OldFill = {
    #skip;
    #copy;
    #zeros : { table : [Blob]; depth : ?Nat };
  };

  public type OldVerifier = {
    root : Blob;
    tree : OldPeaks;
    backup : ?OldPeaks;
    fill : OldFill;
    checked : Bool;
    var done : Bool;
    var failed : Bool;
  };

  public type OldBodyChunks = {
    hash : Blob;
    height : Nat;
    firstTxIndex : Nat;
    coinbase : Blob;
    verifier : OldVerifier;
  };

  public type OldState = {
    headerTrie : StableTrie.Enumeration;
    txTrie : StableTrie.Enumeration;
    forks : ForkStore.ForkStore<Chain.ForkBlock>;
    uploaders : Uploaders.Uploaders;
    reorgLog : List.List<Chain.ReorgEvent>;
    coinbasesRegion : Coinbases.Store;
    var coinbasesRegionSize : Nat64;
    var coinbaseBackfillCursor : Nat;
    var tipWork : Nat;
    var bodiesNextHeight : Nat;
    var bodyChunks : ?OldBodyChunks;
    chunkTree : OldPeaks;
    var recentTimes : [Nat32];
    var workMemo : Chain.WorkMemo;
    var initialized : Bool;
  };

  // The verifier for State.chunkVerifier, on the old chunk tree's hashers.
  // The old verifier of an upload in progress was made by verifierOn on that
  // same tree, so the tree's count is the upload's.
  public func verifier(o : OldState) : Chunks.Verifier {
    let fresh = Chain.newChunkVerifier();
    let tree : Peaks.Tree = {
      hasher = o.chunkTree.hasher;
      double = o.chunkTree.double;
      fill = fresh.tree.fill;
      var count = o.chunkTree.count;
    };
    switch (o.bodyChunks) {
      case (?p) {
        {
          var root = p.verifier.root;
          tree;
          checked = p.verifier.checked;
          var state = if (p.verifier.failed) #failed else if (p.verifier.done) #done else #running;
        };
      };
      case null {
        { var root = fresh.root; tree; checked = fresh.checked; var state = fresh.state };
      };
    };
  };

  public func bodyChunks(old : ?OldBodyChunks) : ?Chain.BodyChunks = switch old {
    case (?p) ?{
      hash = p.hash;
      height = p.height;
      firstTxIndex = p.firstTxIndex;
      coinbase = p.coinbase;
    };
    case null null;
  };

  public func run(old : { chain : OldState }) : { chain : Chain.State } {
    let o = old.chain;
    {
      chain : Chain.State = {
        headerTrie = o.headerTrie;
        txTrie = o.txTrie;
        forks = o.forks;
        uploaders = o.uploaders;
        reorgLog = o.reorgLog;
        coinbasesRegion = o.coinbasesRegion;
        var coinbasesRegionSize = o.coinbasesRegionSize;
        var coinbaseBackfillCursor = o.coinbaseBackfillCursor;
        var tipWork = o.tipWork;
        var bodiesNextHeight = o.bodiesNextHeight;
        var bodyChunks = bodyChunks(o.bodyChunks);
        chunkVerifier = verifier(o);
        var recentTimes = o.recentTimes;
        var workMemo = o.workMemo;
        var initialized = o.initialized;
      };
    };
  };

};
