// Inline actor migration to merkle (mmr's initial-package, 74fe77f) and sha2 0.4.
//
// The package changed the stored shapes of its tree and its chunk verifier:
//   - `Peaks.Peaks {hasher; double; var count}` became
//     `Peaks.Tree {hasher; double; fill; var count}`: the tree now carries
//     its fill rule.
//   - `Chunks.Verifier` dropped `backup` and `fill` (the tree has it), made
//     `root` a var (for `reset`), and replaced the flags `done` and `failed`
//     with `state : {#idle; #running; #done; #failed : Reject}`.
//   - `Bitcoin.verifierOn(root, tree)`, which made a new verifier on a shared
//     tree for every upload, is gone. The explorer now keeps one verifier
//     (`chain.chunkVerifier`, replacing `chain.chunkTree`) and resets it for
//     each upload, so `BodyChunks` no longer holds a verifier.
//   - sha2 0.4, which merkle now builds on, changed the SHA-256 hasher state
//     the trees are made of from 16 Nat16 words to 8 Nat32 words.
//
// Nothing of the old verifiers is kept: between uploads they hold nothing
// worth keeping, and the new verifier starts idle. An upload in progress
// would need its verifier, so the migration refuses to run during one: it
// traps, the IC rolls the upgrade back (old module, old state), and the
// upgrade can be retried once the upload has completed. A chunked upload only
// stays in progress between the calls of a block of more than one chunk, so
// at the tip this is a window of seconds. An upload left in progress by a
// stopped chunk uploader does not complete on its own: restart the uploader,
// or push the block whole with push_body.
//
// The old types are restated below because the migration's input must match
// the stored state; `bodyChunks` is a var, so its type must match exactly.
// Everything else passes through by reference. The whole `chain` record must
// be rebuilt because it is a single bundled stable variable: a field left out
// here would be lost.
//
// Delete this file and the `(with migration = ...)` clause in main.mo once
// the upgrade has run on mainnet.

import List "mo:core/List";
import Runtime "mo:core/Runtime";

import ForkStore "mo:heaviest-chain/ForkStore";
import StableTrie "mo:stable-trie/Enumeration";

import Chain "Chain";
import Coinbases "Coinbases";
import Uploaders "Uploaders";

module {

  // --- OLD stable shapes (mmr 8cbebae, sha2 0.3.4), inline: the packages no
  // longer have them ---

  // sha2 0.3's SHA-256 hasher state, 16 Nat16 words (0.4 has 8 Nat32 words).
  public type OldHasher = [var Nat16];

  public type OldPeaks = {
    hasher : [var OldHasher];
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

  // Why the migration cannot run on this state, if it cannot: an upload in
  // progress. (Its verifier's tree is chunkTree, so chunkTree's count is the
  // number of txids it has accepted.)
  public func blocker(o : OldState) : ?Text = switch (o.bodyChunks) {
    case (?p) ?(
      "a chunked upload is in progress (height " # debug_show p.height #
      ", " # debug_show o.chunkTree.count # " txids accepted); " #
      "retry the upgrade once it has completed"
    );
    case null null;
  };

  public func run(old : { chain : OldState }) : { chain : Chain.State } {
    let o = old.chain;
    switch (blocker(o)) {
      case (?reason) Runtime.trap("migration: " # reason);
      case null {};
    };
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
        var bodyChunks = null;
        chunkVerifier = Chain.newChunkVerifier();
        var recentTimes = o.recentTimes;
        var workMemo = o.workMemo;
        var initialized = o.initialized;
      };
    };
  };

};
