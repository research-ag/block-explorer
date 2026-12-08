// A canister for the raw-uploader's end-to-end run on a local replica
// (scripts/body-uploader/src/raw-e2e.ts), with real mainnet blocks.
//
// block_explorer starts at genesis, so a local copy can't hold a block at a
// mainnet height. Here the chain is rooted at any mainnet header (height 0
// here, Chain.fromRootHex), headers go on unchecked (the heights are
// relative, so difficulty can't be checked), and bodies as push_body takes
// them. The wtxid and raw uploads, `expected_next`, `status`, the inspect
// checks and the HTTP routes are block_explorer's own (RawBlocks, Esplora),
// with the start height H0 at the root: records start at the root's child.
//
// Not deployed anywhere but a local replica; anyone can reset it.

import Prim "mo:⛔";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Time "mo:core/Time";

import Sha256 "mo:sha2/Sha256";

import Header "mo:bitcoin-primitives/Header";

import Chain "../../src/block_explorer/Chain";
import Esplora "../../src/block_explorer/Esplora";
import Headers "../../src/block_explorer/Headers";
import RawBlocks "../../src/block_explorer/RawBlocks";

actor RawHarness {

  transient let sha = Sha256.new(#sha256);
  transient var chain : Chain.State = Chain.emptyForTest();
  transient var raw : RawBlocks.State = RawBlocks.newState(0);

  // A fresh chain rooted at `root_header`, and fresh uploads.
  public func reset(root_header : Blob) : async () {
    chain := Chain.fromRootHex(Header.bytesToHex(root_header), Headers.KEY_SIZE);
    raw := RawBlocks.newState(0);
  };

  // The header on its parent, without the proof-of-work checks. Returns
  // its (relative) height.
  public shared ({ caller }) func push_header(raw_header : Blob) : async Result.Result<Nat, Text> {
    chain.pushUnchecked(sha, raw_header, Time.now() / 1_000_000_000, caller).mapOk(func(ok) = ok.height);
  };

  // The block's txids and witness-stripped coinbase, as block_explorer's
  // push_body. Bodies go in height order, the root's first.
  public func push_body(block_hash_internal : Blob, txids : [Blob], coinbase_tx : Blob) : async Result.Result<Nat, Text> {
    chain.pushBody(block_hash_internal, txids, coinbase_tx).mapOk(func(ok) = ok.height);
  };

  // As block_explorer.
  public func push_wtxids(
    block_hash_internal : Blob,
    start : RawBlocks.WtxidStart,
    wtxids : [Blob],
    proof : [Blob],
  ) : async Result.Result<RawBlocks.WtxidOk, Text> {
    raw.pushWtxids(chain, sha, block_hash_internal, start, wtxids, proof, true);
  };

  public func push_raw(
    block_hash_internal : Blob,
    pos : Nat,
    entries : [RawBlocks.Entry],
  ) : async Result.Result<RawBlocks.RawOk, Text> {
    raw.pushRaw(chain, sha, block_hash_internal, pos, entries, true);
  };

  public query func expected_next() : async RawBlocks.Expected = raw.expected(chain);

  public query func status() : async RawBlocks.Status = raw.status(chain);

  public query func http_request(req : Esplora.Request) : async Esplora.HttpResponse {
    let r = Esplora.handle(chain, raw, null, sha, func() = "", req);
    Esplora.toHttp(r, RawHarness.http_request_streaming_callback, Prim.performanceCounter(0));
  };

  // As block_explorer's: the next piece of a body over a reply.
  public query func http_request_streaming_callback(token : Esplora.Token) : async Esplora.StreamingCallbackResponse {
    switch (Esplora.piece(raw, token)) {
      case (#ok p) p;
      case (#err why) Runtime.trap(why);
    };
  };

  // As block_explorer's inspect for the two uploads.
  system func inspect({
    caller : Principal;
    arg : Blob;
    msg : {
      #expected_next : () -> ();
      #http_request : () -> (req : Esplora.Request);
      #http_request_streaming_callback : () -> (token : Esplora.Token);
      #push_body : () -> (block_hash_internal : Blob, txids : [Blob], coinbase_tx : Blob);
      #push_header : () -> (raw_header : Blob);
      #push_raw : () -> (block_hash_internal : Blob, pos : Nat, entries : [RawBlocks.Entry]);
      #push_wtxids : () -> (block_hash_internal : Blob, start : RawBlocks.WtxidStart, wtxids : [Blob], proof : [Blob]);
      #reset : () -> (root_header : Blob);
      #status : () -> ();
    };
  }) : Bool {
    ignore caller;
    ignore arg;
    switch msg {
      case (#push_wtxids fetch) {
        let (hash, start, wtxids, proof) = fetch();
        isOk(raw.pushWtxids(chain, sha, hash, start, wtxids, proof, false));
      };
      case (#push_raw fetch) {
        let (hash, pos, entries) = fetch();
        isOk(raw.pushRaw(chain, sha, hash, pos, entries, false));
      };
      case _ true;
    };
  };

  transient func isOk<A, E>(r : Result.Result<A, E>) : Bool = switch r {
    case (#ok _) true;
    case (#err _) false;
  };

};
