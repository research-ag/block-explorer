// Subset of the Esplora HTTP API, served from the BlockExplorer
// canister via `http_request`. All routes are mounted under `/api/`
// to match mempool.space's URL shape (e.g. `https://mempool.space/api/...`).
// Formats, status codes and error texts follow Blockstream's esplora
// (API.md) and its electrs backend (src/rest.rs). The formatting is the
// `esplora` package's (research-ag/esplora: the records and their JSON,
// electrs's error answers, hash and number parsing); this module routes
// requests over the chain and the raw blocks and builds the records.
//
// Implemented (from headers, the indexed txids and the stored coinbases):
//   GET /api/blocks/tip/height            -> text
//   GET /api/blocks/tip/hash              -> text
//   GET /api/block-height/:height         -> text (canonical hash at height)
//   GET /api/block/:hash/header           -> text (160-char hex of 80-byte header)
//   GET /api/block/:hash/status           -> json {in_best_chain, height, next_best}
//   GET /api/block/:hash                  -> json (tx_count once the body is
//                                            indexed; size and weight once
//                                            the raw block is stored)
//   GET /api/block/:hash/txids            -> json [txid, ...] in block order
//   GET /api/block/:hash/txid/:index      -> text (txid at :index)
//   GET /api/block/:hash/raw              -> bytes (while in the raw buffer)
//   GET /api/blocks                       -> json (10 latest, descending)
//   GET /api/blocks/:start_height         -> json (10 ending at start_height, desc)
//   GET /api/tx/:txid                     -> json (coinbases only: see
//                                            "Transactions" below)
//   GET /api/tx/:txid/status              -> json {confirmed, block_height?,
//                                            block_hash?, block_time?}
//   GET /api/tx/:txid/merkle-proof        -> json {block_height, merkle, pos}
//                                            (Electrum's get_merkle)
//   GET /api/tx/:txid/merkleblock-proof   -> text (hex of bitcoind's merkleblock,
//                                            as `gettxoutproof`)
//   GET /api/tx/:txid/hex                 -> text  (see "Raw transactions"
//   GET /api/tx/:txid/raw                 -> bytes  below)
//
// The tx routes see the canonical chain up to the body tip (the txid
// index): a txid that isn't there is unconfirmed as far as these routes
// know, as with Esplora for one it hasn't indexed. `/block/:hash/txids`,
// `/txid/:index` and `tx_count` serve fork blocks too, once their bodies
// are stored. A block whose body isn't indexed yet (above the body tip, or
// mid-way through a chunked upload) has no txids: 404.
//
// Raw transactions: the blocks uploaded from the start height H0 on (step
// 1b, RawBlocks.mo) are in a ring buffer of 512 MiB, about the last 100 to
// 300 blocks; `/tx/:txid/hex`, `/raw` and `/block/:hash/raw` serve what is
// still there, a block's transactions from the time they arrive. Besides,
// each canonical block's coinbase is stored without its witness, once the
// body upload has reached the block. Where that is its full serialization
// (below segwit activation, 481 824, always; from there on where it has no
// witness commitment output) `/hex` and `/raw` serve it. A coinbase with a
// commitment has a witness, the 32-byte witness reserved value: it is
// served with the value from the block's per-block record (blocks above
// H0, once the raw upload has stored them), or else with the value a node
// scan found at that height (Coinbases.knownReserved, up to
// RESERVED_SCANNED_TO = 979,139, while the scanned block 979,139 is
// canonical), and is 404 where neither has it, rather than other bytes
// than Esplora's.
// `size` and `weight` come from the per-block record too.
//
// Transactions: `/tx/:txid` is Esplora's transaction JSON (esplora's
// Json.tx) for a canonical block's coinbase, whenever `/hex` serves it
// and the JSON fits in a reply (see MAX_BODY below: else a 404 that says
// so, as for `/hex`).
// Other transactions are 404: electrs writes each input's spent output
// (`prevout`) and the fee, which need the UTXO set.
//
// A canister's reply is at most 3 MiB, and one over it traps. So a block
// over about 3 MiB (`/block/:hash/raw`), a transaction over 3 MiB (`/raw`)
// or over 1.5 MiB (`/hex`, twice the bytes) is a 404 that says so, like
// bytes the buffer no longer holds.
//
// Not implemented (would require full tx / mempool / address data):
//   /block/:hash/txs[/...], /tx/:txid but for coinbases,
//   /tx/:txid/outspend[s], /address/...,
//   /scripthash/..., /mempool*, /fee-estimates, /asset/...

import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Text "mo:core/Text";

import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";

import Errors "mo:esplora/Errors";
import Json "mo:esplora/Json";
import Parse "mo:esplora/Parse";
import Types "mo:esplora/Types";

import Address "mo:bitcoin-primitives/Address";
import Header "mo:bitcoin-primitives/Header";
import MerkleBlock "mo:bitcoin-primitives/MerkleBlock";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import Chain "Chain";
import Coinbases "Coinbases";
import RawBlocks "RawBlocks";
import HeaderValue "HeaderValue";

module {

  public type Request = {
    method : Text;
    url : Text;
    headers : [(Text, Text)];
    body : Blob;
  };

  public type Response = {
    status_code : Nat16;
    headers : [(Text, Text)];
    body : Blob;
  };

  // Esplora-style CORS headers; allow plain GET from any origin.
  let CORS : [(Text, Text)] = [
    ("access-control-allow-origin", "*"),
    ("access-control-allow-methods", "GET, OPTIONS"),
    ("access-control-allow-headers", "*"),
  ];

  func bytes(status : Nat16, contentType : Text, body : Blob) : Response = {
    status_code = status;
    headers = [
      ("content-type", contentType),
      CORS[0],
      CORS[1],
      CORS[2],
    ];
    body;
  };

  func plain(status : Nat16, body : Text) : Response = bytes(status, "text/plain; charset=utf-8", body.encodeUtf8());

  func json(status : Nat16, body : Text) : Response = bytes(status, "application/json", body.encodeUtf8());

  func notFound(msg : Text) : Response = plain(404, msg);

  // The largest body served: a reply is at most 3 MiB (3,145,728 bytes),
  // headers and Candid included, and one over it traps (IC0504), which the
  // gateway passes on as a 5xx. 1 KiB is left for the rest of the reply
  // (about 190 bytes).
  public let MAX_BODY : Nat = 3_144_704; // 3,145,728 - 1,024

  func tooLarge(what : Text, size : Nat) : Response = notFound(what # " too large to serve: " # size.toText() # " bytes, over the 3 MiB limit of a canister's reply");
  func badRequest(msg : Text) : Response = plain(400, msg);

  // Esplora's (electrs's) error answers: a malformed hash or number, or a
  // block or transaction it doesn't have.
  func error(e : Errors.Error) : Response = plain(Errors.status(e), Errors.text(e));

  // Strip a leading '?...' query string from a URL, then split the
  // path on '/' and drop empty segments produced by the leading '/'.
  func splitPath(url : Text) : [Text] {
    let path = switch (url.split(#char '?').next()) {
      case (?p) p;
      case null url;
    };
    let out = List.empty<Text>();
    for (seg in path.split(#char '/')) {
      if (seg.size() > 0) out.add(seg);
    };
    out.toArray();
  };

  // The display hex of a 32-byte hash in internal order.
  func hashHex(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));

  // ------------------------------------------------------------------
  // Esplora's records, from the chain and the raw blocks.
  // ------------------------------------------------------------------

  // The per-block record of block `b`, if it's canonical and stored.
  func recordOf(raw : RawBlocks.State, b : Chain.StoredBlock) : ?RawBlocks.Record {
    if (Chain.isOnCanonical(b)) raw.recordAt(b.height) else null;
  };

  // A stored block as Esplora's `/block/:hash`. `tx_count` once the
  // block's body is indexed; `size` and `weight` once its raw transactions
  // are stored (from the per-block record, so for canonical blocks above
  // the start height only). Genesis (height 0) has no
  // `previousblockhash`.
  func blockOf(chain : Chain.State, raw : RawBlocks.State, b : Chain.StoredBlock) : Types.Block {
    let v = b.value;
    let record = recordOf(raw, b);
    {
      id = b.hash;
      height = b.height;
      version = HeaderValue.versionOf(v);
      timestamp = HeaderValue.timeOf(v);
      txCount = chain.txCountOf(b);
      size = do ? { record!.size };
      weight = do ? { record!.weight };
      merkleRoot = HeaderValue.merkleOf(v);
      previousBlockHash = if (b.height > 0) ?Chain.prevHashOf(b) else null;
      mediantime = chain.mediantimeOf(b);
      nonce = HeaderValue.nonceOf(v);
      bits = HeaderValue.bitsOf(v);
    };
  };

  // `/block/:hash/status`: `next_best` for a canonical block below the tip.
  // A fork block keeps its height, where electrs (which keeps no fork
  // blocks) writes null.
  func statusOf(chain : Chain.State, b : Chain.StoredBlock) : Types.BlockStatus {
    let inBestChain = Chain.isOnCanonical(b);
    {
      inBestChain;
      height = ?b.height;
      nextBest = if (inBestChain) do ? { chain.canonicalChildOf(b)!.hash } else null;
    };
  };

  // `/blocks/:start_height`: the canonical blocks from `startHeight` down,
  // 10 of them (fewer near genesis), each record built as the list is
  // written.
  func blocksList(chain : Chain.State, raw : RawBlocks.State, startHeight : Nat) : Text {
    let n : Nat = if (startHeight + 1 < 10) startHeight + 1 else 10;
    var i : Nat = 0;
    Json.blocks({
      next = func() : ?Types.Block {
        while (i < n) {
          let h : Nat = startHeight - i;
          i += 1;
          switch (chain.canonicalAt(h)) {
            case (?b) return ?blockOf(chain, raw, b);
            case null {};
          };
        };
        null;
      };
    });
  };

  // `/tx/:txid/status` for a txid at `loc` (null: unconfirmed).
  func txStatusOf(chain : Chain.State, loc : ?Chain.TxCanonLoc) : Types.TxStatus {
    let l = switch (loc) {
      case (?l) l;
      case null return #unconfirmed;
    };
    let b = switch (chain.canonicalAt(l.height)) {
      case (?b) b;
      case null return #unconfirmed;
    };
    #confirmed {
      blockHeight = l.height;
      blockHash = b.hash;
      blockTime = HeaderValue.timeOf(b.value);
    };
  };

  // The Merkle tree over the txids of canonical block `b`
  // (level 0 the txids, the last the root alone; Bitcoin's tree, where a
  // last node without a partner pairs with itself), or null if its body
  // isn't indexed. About one double SHA-256 per txid.
  func treeOf(chain : Chain.State, b : Chain.StoredBlock) : ?MerkleTree.MerkleTree {
    switch (chain.txCountOf(b)) {
      case (?n) ?Bitcoin.merkleTree(chain.blockTxidsOf(b, 0, n));
      case null null;
    };
  };

  // The full serialization of the transaction at `pos` in canonical block
  // `b`: from the raw buffer; for a coinbase also from the stored bytes. A
  // coinbase with a witness commitment gets the witness reserved value from
  // the block's record, or, for a block without one, from the scan in
  // Coinbases.knownReserved while the scanned chain is canonical.
  func rawTx(chain : Chain.State, raw : RawBlocks.State, b : Chain.StoredBlock, pos : Nat) : { #ok : Blob; #err : Text } {
    switch (raw.txBytes(b.hash, pos)) {
      case (?tx) return #ok(tx);
      case null {};
    };
    if (pos != 0) return #err("Raw transaction not stored (the raw buffer holds about the last 100 blocks)");
    let cb = switch (chain.getCanonicalCoinbase(b.height)) {
      case (?cb) cb;
      case null return #err("Raw transaction not stored (the coinbase isn't stored yet)");
    };
    if (Coinbases.isFullSerialization(b.height, cb)) return #ok(cb);
    let reserved = switch (raw.recordAt(b.height)) {
      case (?r) r.reserved;
      case null switch (Coinbases.knownReserved(b.height, do ? { chain.canonicalAt(Coinbases.RESERVED_SCANNED_TO)!.hash })) {
        case (?r) r;
        case null return #err("Raw transaction not stored (the coinbase's witness is not stored)");
      };
    };
    #ok(RawBlocks.coinbaseWithWitness(cb, reserved));
  };

  // ------------------------------------------------------------------
  // Router.
  // ------------------------------------------------------------------

  // `metricsBody` is the prerendered Prometheus exposition (called
  // lazily by main.mo when the route matches `/metrics`). Passing a
  // thunk avoids the cost when serving Esplora routes.
  public func handle(
    chain : Chain.State,
    raw : RawBlocks.State,
    metricsBody : () -> Text,
    req : Request,
  ) : Response {
    if (req.method == "OPTIONS") return plain(204, "");
    if (req.method != "GET") return badRequest("method not allowed");
    // The records must match the header chain (a reorg since the last
    // upload). In a query what this changes is discarded.
    raw.sync(chain);

    let segs = splitPath(req.url);

    // /metrics (kept compatible with the previous PromHttp mixin).
    if (segs.size() == 1 and segs[0] == "metrics") {
      return plain(200, metricsBody());
    };

    // All Esplora routes live under /api/...
    if (segs.size() < 2 or segs[0] != "api") {
      return notFound("not found");
    };
    let p = segs.values().drop(1).toArray();

    // /api/blocks/tip/height
    if (p.size() == 3 and p[0] == "blocks" and p[1] == "tip" and p[2] == "height") {
      return plain(200, chain.tipHeight().toText());
    };

    // /api/blocks/tip/hash
    if (p.size() == 3 and p[0] == "blocks" and p[1] == "tip" and p[2] == "hash") {
      let tip = chain.tipBlock();
      return plain(200, Header.bytesToHex(Header.reverse32(tip.hash)));
    };

    // /api/blocks            -> 10 latest
    // /api/blocks/:height    -> 10 ending at height
    if (p[0] == "blocks" and (p.size() == 1 or p.size() == 2)) {
      let start = if (p.size() == 1) chain.tipHeight() else switch (Parse.nat(p[1])) {
        case (?n) n;
        case null return badRequest("invalid height");
      };
      if (start > chain.tipHeight()) return notFound("height out of range");
      return json(200, blocksList(chain, raw, start));
    };

    // /api/block-height/:height
    if (p.size() == 2 and p[0] == "block-height") {
      let h = switch (Parse.nat(p[1])) {
        case (?n) n;
        case null return badRequest("invalid height");
      };
      switch (chain.canonicalAt(h)) {
        case (?b) return plain(200, Header.bytesToHex(Header.reverse32(b.hash)));
        case null return error(#blockNotFound);
      };
    };

    // /api/block/:hash[/...]
    if (p[0] == "block" and p.size() >= 2) {
      let route = if (p.size() == 2) "" else p[2];
      let known = switch (p.size()) {
        case 2 true;
        case 3 route == "header" or route == "status" or route == "txids" or route == "raw";
        case 4 route == "txid";
        case _ false;
      };
      if (not known) return notFound("not found");
      // Parse errors first, then the lookup: electrs's order.
      let hash = switch (Parse.hash(p[1])) {
        case (?h) h;
        case null return error(#invalidHex);
      };
      let index = if (route == "txid") switch (Parse.nat(p[3])) {
        case (?i) i;
        case null return error(#invalidNumber);
      } else 0;
      let b = switch (chain.byHashInternal(hash)) {
        case (?b) b;
        case null return error(#blockNotFound);
      };
      if (route == "") return json(200, Json.block(blockOf(chain, raw, b)));
      if (route == "raw") return switch (raw.blockBytes(b.hash)) {
        case (?bytes_) if (bytes_.size() > MAX_BODY) tooLarge("Raw block", bytes_.size()) else bytes(200, "application/octet-stream", bytes_);
        case null notFound("Raw block not stored (the raw buffer holds about the last 100 blocks)");
      };
      if (route == "header") {
        return plain(200, Header.bytesToHex(Chain.rawHeaderOf(b)));
      };
      if (route == "status") return json(200, Json.blockStatus(statusOf(chain, b)));
      // txids, txid/:index
      let n = switch (chain.txCountOf(b)) {
        case (?n) n;
        case null return notFound("Block transactions not indexed");
      };
      if (route == "txids") {
        return bytes(200, "application/json", Json.txids(chain.blockTxidsOf(b, 0, n)));
      };
      if (index >= n) return error(#txIndexOutOfRange);
      return plain(200, hashHex(chain.blockTxidsOf(b, index, 1)[0]));
    };

    // /api/tx/:txid: a coinbase's JSON.
    if (p[0] == "tx" and p.size() == 2) {
      let txid = switch (Parse.hash(p[1])) {
        case (?t) t;
        case null return error(#invalidHex);
      };
      let l = switch (chain.indexedTxLocation(txid)) {
        case (?l) l;
        case null return error(#txNotFound);
      };
      let b = switch (chain.canonicalAt(l.height)) {
        case (?b) b;
        case null return error(#txNotFound);
      };
      if (l.position != 0) return notFound("Transaction JSON is served for coinbases only (other transactions need the outputs they spend)");
      let bytes_ = switch (rawTx(chain, raw, b, 0)) {
        case (#ok tx) tx;
        case (#err why) return notFound(why);
      };
      let tx = switch (BitcoinTx.parse(bytes_)) {
        case (#ok t) t;
        case (#err e) return notFound("Transaction not parsed: " # e);
      };
      let body = Json.tx(Address.MAINNET, { txid; tx; fee = 0; status = txStatusOf(chain, ?l) });
      if (body.size() > MAX_BODY) return tooLarge("Transaction JSON", body.size());
      return json(200, body);
    };

    // /api/tx/:txid/...
    if (p[0] == "tx" and p.size() == 3) {
      let route = p[2];
      if (
        route != "status" and route != "merkle-proof" and route != "merkleblock-proof" and route != "hex" and route != "raw"
      ) return notFound("not found");
      let txid = switch (Parse.hash(p[1])) {
        case (?t) t;
        case null return error(#invalidHex);
      };
      let loc = chain.indexedTxLocation(txid);
      if (route == "status") return json(200, Json.txStatus(txStatusOf(chain, loc)));

      let l = switch (loc) {
        case (?l) l;
        case null return error(if (route == "hex" or route == "raw") #txNotFound else #txNotFoundOrUnconfirmed);
      };
      let b = switch (chain.canonicalAt(l.height)) {
        case (?b) b;
        case null return error(#txNotFoundOrUnconfirmed);
      };

      if (route == "hex" or route == "raw") {
        let tx = switch (rawTx(chain, raw, b, l.position)) {
          case (#ok tx) tx;
          case (#err why) return notFound(why);
        };
        if (route == "hex") {
          if (2 * tx.size() > MAX_BODY) return tooLarge("Transaction hex", 2 * tx.size());
          return plain(200, Header.bytesToHex(tx));
        };
        if (tx.size() > MAX_BODY) return tooLarge("Raw transaction", tx.size());
        return bytes(200, "application/octet-stream", tx);
      };

      let tree = switch (treeOf(chain, b)) {
        case (?t) t;
        case null return error(#txNotFoundOrUnconfirmed);
      };
      if (route == "merkle-proof") {
        return json(200, Json.merkleProof({ blockHeight = l.height; merkle = tree.branch(l.position); pos = l.position }));
      };
      return plain(200, Header.bytesToHex(MerkleBlock.encode(Chain.rawHeaderOf(b), tree.levels, l.position)));
    };

    notFound("not found");
  };

};
