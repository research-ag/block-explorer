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
//   GET /api/tx/:txid/status              -> json {confirmed, block_height?,
//                                            block_hash?, block_time?}
//   GET /api/tx/:txid/merkle-proof        -> json {block_height, merkle, pos}
//                                            (Electrum's get_merkle)
//   GET /api/tx/:txid/merkleblock-proof   -> text (hex of bitcoind's merkleblock,
//                                            as `gettxoutproof`)
//   GET /api/tx/:txid/hex                 -> text  (see "Raw transactions"
//   GET /api/tx/:txid/raw                 -> bytes  below)
//
// From the UTXO set (step 1f; see "The UTXO set" below):
//   GET /api/address/:address             -> json {address, chain_stats, mempool_stats}
//   GET /api/scripthash/:hash             -> json {chain_stats, mempool_stats, scripthash}
//   GET /api/address/:address/utxo        -> json [{txid, vout, status, value}, ...],
//   GET /api/scripthash/:hash/utxo           newest first, in pages: ?limit=&after=,
//                                            as the mempool leaves them
//   GET /api/tx/:txid/outspend/:vout      -> json {spent}
//   GET /api/tx/:txid/outspends           -> json [{spent}, ...]
//   and in /api/block/:hash and /api/blocks, mempool.space's fee fields
//   (`extras`: totalFees, medianFee, feeRange) for blocks above the
//   snapshot's height S (and from `ratesFrom`, see blockOf); the rates as
//   Core's getblockstats computes them, whole sat/vB weighted by weight.
//
// From the UTXO set's undo log and its deletion index (step 1g; see
// "Transactions" below), and for a coinbase from the stored coinbases:
//   GET /api/tx/:txid                     -> json (each input with its prevout;
//                                            the fee)
//   GET /api/block/:hash/txs              -> json [tx, ...], 25 from
//   GET /api/block/:hash/txs/:start_index    :start_index (0 by default)
//
// The tx routes see the canonical chain up to the body tip (the txid
// index): a txid that isn't there is unconfirmed as far as these routes
// know, as with Esplora for one it hasn't indexed. `/block/:hash/txids`,
// `/txid/:index` and `tx_count` serve fork blocks too, once their bodies
// are stored. A block whose body isn't indexed yet (above the body tip, or
// mid-way through a chunked upload) has no txids: 404.
//
// Raw transactions: the blocks uploaded from H0 + 1 on (step 1b,
// RawBlocks.mo) are in a ring buffer of 512 MiB (RAW_KEPT): the newest
// that fit, about 280 at 2026's 1.9 MB a block, and at least the last
// 100, as 100 of the largest (4 MB) fit, while the blocks a reorg
// displaced among them (their bytes stay until the ring wraps over them)
// take under the 137 MB left; until the ring first wraps, every block
// from H0 + 1 on. `/tx/:txid/hex`, `/raw` and `/block/:hash/raw` serve what is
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
// `size` and `weight` come from the per-block record too, and so do the
// fee fields: for blocks above S only, the blocks the set applied
// (`extras`; the records at or below S hold no fees), from `ratesFrom`.
//
// Transactions (step 1g): `/tx/:txid` and `/block/:hash/txs` are
// Esplora's transaction JSON (esplora's Json.tx), each input with the
// output it spent (`prevout`), and the fee. A coinbase spends nothing: its
// JSON is served for any canonical block, whenever `/hex` serves it. The
// outputs another transaction spent are read from the UTXO set's undo log
// (SpentOutputs), for the blocks of its window (the last 100 the set
// applied, and what it applied of the block in progress) that the deletion
// index covers: it began at step 1g's upgrade, and covers the whole window
// 100 blocks later. Else a 404 that says why (a block below the window, or
// one the index doesn't cover), or a 503 while the set can't be read (see
// "The UTXO set" below) or hasn't applied the transaction. A page needs
// its last transaction's (and so every one's), unless it holds only the
// coinbase.
//   - `/block/:hash/txs`: electrs's pages of 25 and its checks, in its
//     order: a start index that isn't a multiple of 25, then one at or past
//     the transaction count, is a 400; one that isn't a number is 0 (as
//     electrs parses it). Then ours: a block whose txids aren't indexed is
//     a 404, and so is a fork block (the set follows the best chain).
//   - A JSON over a reply is refused (a 404 that says so, as for `/hex`)
//     before the spent outputs are read: a lower bound on its length
//     (leastJson) bounds a query's work by what a reply can hold. The
//     dearest per byte of the bound are the smallest inputs: about 13,000,
//     about 250K instructions each (a P2SH prevout's address, its key
//     searched through 100 blocks), 3.3B; an input's witness and
//     scriptSig bytes and the outputs cost less per byte. Under 5B. The spent
//     scripts' hex (a long one has up to 10,000 bytes) counts as they are
//     read, so the JSON isn't built when they take it over.
//   - Each input's outpoint is checked against the Removed record read
//     for it, and the fee against the outputs: a mismatch is a bug, a
//     500 that says so.
//
// A canister's reply is at most 3 MiB, and one over it traps. So the
// bytes of a block over about 3 MiB (`/block/:hash/raw`), of a transaction
// over 3 MiB (`/raw`) or over 1.5 MiB (`/hex`, twice the bytes) go out in
// pieces that the HTTP gateway streams (see "Bodies over a reply" at
// `Token`); 1.1% of the blocks 978,262 to 979,261 were over 3 MiB. A
// coinbase rebuilt from the stored coinbases (outside the raw buffer) over
// it, and a JSON over it, is a 404 that says so.
//
// The UTXO set (docs/utxo-set-spec.md, "Address record" and Stage 1's
// "Routes it unlocks"): the address and scripthash routes and the
// outspends read it, while it can be read; else they answer 503 with why:
// there is no set, it is loading the snapshot, it halted (a reorg below
// its window), or it is in transition (a block is being undone after a
// reorg, or the newest applied block isn't canonical). The header, txid
// and status routes keep working. The set lags the header tip by the raw
// upload, thousands of blocks during the catch-up; between the calls of
// one block it holds the newest applied block plus a prefix of the next
// (`status` reports both).
//   - Addresses and scripthashes: the set keeps the unspent outputs, not
//     the history. So `chain_stats` has `funded_txo_count` = the UTXO
//     count, `funded_txo_sum` = the balance, `spent_txo_count` =
//     `spent_txo_sum` = 0 and `tx_count` null; funded - spent is the
//     balance, as with electrs. An address with no UTXOs answers zeros.
//     `mempool_stats` is the mempool's part (step 2e, below), zeros without
//     a mempool. The scripthash is the script's plain SHA-256, not reversed
//     (as Esplora's).
//   - UTXO lists, as the mempool leaves them, like electrs: without the
//     set's UTXOs that a mempool transaction spends, and with the outputs
//     mempool transactions pay the script (but those another one spends),
//     `"status":{"confirmed":false}`. Only by the transactions the ranking
//     counts: electrs's node holds one version of a conflict, ours
//     several. Also by those in a block the set hasn't applied yet (its
//     txids are complete): what they pay is listed with that block, so
//     the list doesn't change when the raw upload applies it, nor while
//     it does (a transaction applied in part counts with the rest), but
//     for transactions the mempool never had. A read of the mempool over the
//     routes' instructions is a 503, as the view's below.
//   - Their order is ours (electrs: the confirmed in none, then the
//     unconfirmed): newest first, so the unconfirmed, the last admitted
//     first, then the confirmed, the last in the chain first; of one
//     transaction, the highest vout first.
//   - Their paging too (electrs has none and refuses over 500): `limit` of
//     them (UTXO_LIMIT, the default and the most), and with
//     `after=<txid>:<vout>`, the last of the page before, from the one
//     after it (the colon may come as `%3A`: the query's names and values
//     are percent-decoded). The cursor is a place in the order: it works
//     on if its output has been spent in the mempool since, or its
//     transaction outranked. It's a 400 (start over) once a block spent
//     the output, or its transaction left the mempool unmined.
//     What comes in between two pages goes to the front, so a later page
//     doesn't have it. A block between them changes nothing after a
//     confirmed cursor. After an unconfirmed one it does: what it mined
//     moves behind the cursor, or the cursor itself moves, and outputs
//     may repeat or be missed. So if a page ends in an unconfirmed output
//     and the tip has moved before the next, start over.
//   - Outspends say whether an output is unspent, not who spent it: a
//     spent output is `{"spent":true}` without txid, vin and status. Where
//     the transaction's bytes are stored (the raw buffer's blocks, and
//     every canonical coinbase), its outputs are known: an unspendable one
//     is unspent (as Esplora has it) and a vout past the last a 404.
//     Otherwise an output not in the set is `{"spent":true}`: spent,
//     unspendable, or no such output; and `/outspends` is a 404, since the
//     output count isn't known. A transaction the set hasn't applied yet
//     (above the newest applied block, or in the block in progress at or
//     after its cursor) is a 503. An unknown txid is unspent for
//     `/outspend` and a 404 for `/outspends`, as electrs.
//
// The mempool (step 2c, Mempool.mo; `handleWith` takes it as a `Pool`):
// transactions admitted first-seen and not yet in a block whose txids the
// explorer has (those are confirmed: the routes answer them from the
// chain):
//   GET /api/tx/:txid                     -> json, status {confirmed:false}
//   GET /api/tx/:txid/status              -> json {confirmed:false}
//   GET /api/tx/:txid/hex, /raw           -> text, bytes
//   GET /api/tx/:txid/outspend/:vout      -> json; a mempool transaction's
//   GET /api/tx/:txid/outspends              outputs, and a confirmed
//                                            output's mempool spender, as
//                                            {spent:true, txid, vin, status}
//                                            (confirmed while a block whose
//                                            txids are complete holds it and
//                                            the raw upload hasn't applied it)
//   GET /api/mempool/txids                -> json [txid, ...] (a 404 over
//                                            10,000 in the store)
//   GET /api/mempool/recent               -> json [{txid, fee, vsize,
//                                            value}, ...], the 10 newest
//
// Conflicts kept (step 2d): a conflicting version is admitted beside the
// others, ranked in its group; one a block's transaction beats is lost,
// and kept 24 hours (not in the routes above: it was never mined):
//   GET /api/tx/:txid/conflicts           -> json {txid, status, by,
//                                            block_height, via,
//                                            core_would_refuse, replaces,
//                                            replaced_by, versions}, for a
//                                            transaction of the mempool, a
//                                            lost one, or a block's
//   GET /api/mempool/replacements         -> json [{txid, replaces,
//                                            double_spend, ...}, ...], the
//                                            25 latest, newest first
//   GET /api/v1/tx/:txid/rbf              -> json {replacements, replaces},
//                                            mempool.space's tree
//   GET /api/v1/replacements              -> json [tree, ...], mempool.space's
// A version a block double-spent (not one a fee bump replaced, nor a
// descendant) is kept past the 24 hours and across upgrades (step 2d.1):
// /api/tx/:txid/conflicts answers for it, and it's listed:
//   GET /api/mempool/double-spends        -> json [{txid, by, block_height,
//                                            status, first_seen, fee,
//                                            vsize, value, was_confirmed},
//                                            ...], 25, newest first; status
//                                            double-spent, or confirmed
//                                            (a block holds it), or
//                                            pending (none holds its
//                                            winner: block_height null)
//   GET /api/mempool/double-spends/:last_seen_txid
//                                         -> the 25 after that one (a
//                                            record kept again keeps its
//                                            place)
//   GET /api/mempool/double-spends/reorged[/:last_seen_txid]
//                                         -> only those a block had
//                                            confirmed until a reorg undid
//                                            it (step 2d.2): was_confirmed
//                                            {block_hash, block_height,
//                                            confirmations}, null in the
//                                            others; /conflicts has it too
//
// The mempool view (step 2e), by package fee rate (a transaction with its
// ancestors in the mempool), over the transactions the ranking counts and
// no block whose txids are complete holds:
//   GET /api/mempool                      -> json {count, vsize, total_fee,
//                                            fee_histogram}, as electrs's
//   GET /api/fee-estimates                -> json {"1": sat/vB, ...,
//                                            "1008": ...}: 1 to 3 from the
//                                            projected blocks, the others
//                                            from the ranking's depth
//   GET /api/address/:address,            -> mempool_stats: what the
//       /api/scripthash/:hash                mempool's transactions pay the
//                                            script and spend of it
//   GET /api/address/:address/txs/mempool -> json [tx, ...], the newest 50,
//   GET /api/scripthash/:hash/txs/mempool    newest first
//   and /utxo of both (see "UTXO lists" above).
// Each a 503 where its read of the view went over the instructions the
// routes give it (main.mo: the typed query's, Query.INSTRUCTIONS), rather
// than past a query's limit.
//
// Not implemented (would require full tx / address history):
//   /tx/:txid and /block/:hash/txs below the undo log's window (but
//   coinbases), /address/:address/txs[/chain[/...]],
//   /scripthash/:hash/txs[/chain[/...]], POST /tx, /asset/...

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Option "mo:core/Option";
import Text "mo:core/Text";

import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";

import Errors "mo:esplora/Errors";
import Json "mo:esplora/Json";
import Parse "mo:esplora/Parse";
import Types "mo:esplora/Types";

import Sha256 "mo:sha2/Sha256";

import Address "mo:bitcoin-primitives/Address";
import Header "mo:bitcoin-primitives/Header";
import MerkleBlock "mo:bitcoin-primitives/MerkleBlock";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import AddressType "AddressType";
import BlockEngine "BlockEngine";
import DeletionIndex "DeletionIndex";
import SpentOutputs "SpentOutputs";
import UndoLog "UndoLog";
import Chain "Chain";
import Coinbases "Coinbases";
import RawBlocks "RawBlocks";
import HeaderValue "HeaderValue";
import TxRecords "TxRecords";
import UtxoKey "UtxoKey";
import UtxoSet "UtxoSet";

module {

  public type Request = {
    method : Text;
    url : Text;
    headers : [(Text, Text)];
    body : Blob;
  };

  // A route's answer. `next`: the body goes on in pieces (see "Bodies over
  // a reply" below), the token for the next one.
  public type Response = {
    status_code : Nat16;
    headers : [(Text, Text)];
    body : Blob;
    next : ?Token;
  };

  // Bodies over a reply. A canister's reply is at most 3 MiB, so the
  // bytes of `/block/:hash/raw`, `/tx/:txid/raw` and `/tx/:txid/hex` over
  // MAX_BODY go out in pieces, as the IC's HTTP gateway streams them: the
  // reply carries the first piece and a token, and the gateway calls the
  // callback (main.mo's `http_request_streaming_callback`, `piece` here)
  // with it for each next piece, until the token is null. A piece is
  // MAX_BODY bytes (`/hex`: MAX_BODY of hex, half as many bytes). Only
  // bytes the raw buffer holds stream; a piece is read from the buffer
  // again, and if the block has left it since (the ring overwrote it), the
  // callback traps and the gateway ends the body short.
  //   `route`: "block" (`/block/:hash/raw`), "raw" or "hex" (`/tx/:txid/...`);
  //   `hash`: the block (internal byte order); `pos`: the transaction's
  //   position in it (0 for "block"); `size`: the bytes' size, checked on
  //   each piece; `offset`: the next piece's first byte.
  public type Token = {
    route : Text;
    hash : Blob;
    pos : Nat;
    size : Nat;
    offset : Nat;
  };

  public type StreamingCallbackResponse = {
    body : Blob;
    token : ?Token;
  };

  public type StreamingStrategy = {
    #Callback : {
      callback : shared query Token -> async StreamingCallbackResponse;
      token : Token;
    };
  };

  // `http_request`'s reply, as the HTTP gateway reads it.
  public type HttpResponse = {
    status_code : Nat16;
    headers : [(Text, Text)];
    body : Blob;
    streaming_strategy : ?StreamingStrategy;
  };

  // A route's answer as `http_request`'s reply: with the callback for a
  // body in pieces, and the instructions the query took up to here
  // (`x-instructions`), so that a route's cost can be read on mainnet.
  public func toHttp(r : Response, callback : shared query Token -> async StreamingCallbackResponse, instructions : Nat64) : HttpResponse = {
    status_code = r.status_code;
    headers = r.headers.concat([("x-instructions", instructions.toText())]);
    body = r.body;
    streaming_strategy = switch (r.next) {
      case (?token) ?#Callback { callback; token };
      case null null;
    };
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
    next = null;
  };

  func plain(status : Nat16, body : Text) : Response = bytes(status, "text/plain; charset=utf-8", body.encodeUtf8());

  func json(status : Nat16, body : Text) : Response = bytes(status, "application/json", body.encodeUtf8());

  func notFound(msg : Text) : Response = plain(404, msg);

  // The largest body served: a reply is at most 3 MiB (3,145,728 bytes),
  // headers and Candid included, and one over it traps (IC0504), which the
  // gateway passes on as a 5xx. 1 KiB is left for the rest of the reply
  // (about 190 bytes).
  public let MAX_BODY : Nat = 3_144_704; // 3,145,728 - 1,024

  // What the raw buffer keeps, in the texts of what it no longer holds:
  // its 512 MiB (RawBlocks.RING_BYTES) hold about 280 blocks at 2026's
  // average of 1.9 MB, and 100 of the largest (4 MB). Blocks a reorg
  // displaced keep their bytes until the ring wraps over them, so the
  // text names no floor.
  let RAW_KEPT = "the raw buffer keeps the newest 512 MiB of blocks: about 280 at 1.9 MB a block, fewer after a reorg";

  func tooLarge(what : Text, size : Nat) : Response = notFound(what # " too large to serve: " # size.toText() # " bytes, over the 3 MiB limit of a canister's reply");

  // The pieces of a body over a reply (see `Token`). `piece` answers the
  // callback: #err for a token that names no stored bytes of that size,
  // or a piece past their end.
  func step(route : Text) : Nat = if (route == "hex") MAX_BODY / 2 else MAX_BODY;

  public func piece(raw : RawBlocks.State, t : Token) : { #ok : StreamingCallbackResponse; #err : Text } {
    if (t.route != "block" and t.route != "raw" and t.route != "hex") return #err("no such route: " # t.route);
    let pos = if (t.route == "block") null else ?t.pos;
    if (raw.sizeOf(t.hash, pos) != ?t.size) return #err("the bytes have left the raw buffer");
    if (t.offset >= t.size) return #err("past the end");
    let n = Nat.min(step(t.route), t.size - t.offset : Nat);
    let bytes_ = switch (raw.rangeOf(t.hash, pos, t.offset, n)) {
      case (?b) b;
      case null return #err("the bytes have left the raw buffer");
    };
    #ok {
      body = if (t.route == "hex") Header.bytesToHex(bytes_).encodeUtf8() else bytes_;
      token = if (t.offset + n < t.size) ?{ t with offset = t.offset + n } else null;
    };
  };

  // The first piece of bytes over a reply, as a 200, the rest to follow.
  func streamed(raw : RawBlocks.State, contentType : Text, t : Token) : Response {
    switch (piece(raw, t)) {
      case (#ok p) ({ bytes(200, contentType, p.body) with next = p.token });
      case (#err why) notFound(why);
    };
  };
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
  //
  // The fee fields (step 1f) also come from the record, for blocks above
  // the snapshot's height S: those the set applied. The records from H0 + 1
  // to S hold no fees (written before the set, or with none since 1d's
  // restart). And from `ratesFrom` (main.mo): the blocks applied before the
  // rates followed Core's getblockstats, as mempool.space's block API, hold
  // other rates (by vsize and by count), so they have no `extras`. A fork block has no record (it would be another block's),
  // and the records follow the canonical chain through reorgs: those above
  // the fork point are dropped, and the block being undone hides its own
  // (RawBlocks.hideMarked).
  //
  // The rates are Core's, in whole sat/vB: the record's rounded down (see
  // BlockEngine.feeRate). `exactBlockOf` has them as the record does, for
  // the typed query (Query.summaryOf).
  public func blockOf(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, b : Chain.StoredBlock) : Types.Block {
    let x = exactBlockOf(chain, raw, set, b);
    let fees : ?Types.BlockFees = switch (x.fees) {
      case (?f) ?{ f with feeRange = f.feeRange.map(func(r : Nat) : Nat = r / 1000 * 1000) };
      case null null;
    };
    { x with fees };
  };

  public func exactBlockOf(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, b : Chain.StoredBlock) : Types.Block {
    let v = b.value;
    let record = recordOf(raw, b);
    let fees : ?Types.BlockFees = switch (record, set) {
      case (?r, ?en) if (b.height > en.state.pin.height and b.height >= en.ratesFrom) ?{ totalFees = r.fees; feeRange = r.feeRates } else null;
      case _ null;
    };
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
      fees;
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
  func blocksList(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, startHeight : Nat) : Text {
    let n : Nat = if (startHeight + 1 < 10) startHeight + 1 else 10;
    var i : Nat = 0;
    Json.blocks({
      next = func() : ?Types.Block {
        while (i < n) {
          let h : Nat = startHeight - i;
          i += 1;
          switch (chain.canonicalAt(h)) {
            case (?b) return ?blockOf(chain, raw, set, b);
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
  public func rawTx(chain : Chain.State, raw : RawBlocks.State, b : Chain.StoredBlock, pos : Nat) : { #ok : Blob; #err : Text } {
    switch (raw.txBytes(b.hash, pos)) {
      case (?tx) return #ok(tx);
      case null {};
    };
    if (pos != 0) return #err("Raw transaction not stored (" # RAW_KEPT # ")");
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
  // The UTXO set (step 1f).
  // ------------------------------------------------------------------

  // The most UTXOs a page of `/address/:address/utxo` lists, and the
  // default: electrs's cap (it refuses a longer list), so an address with
  // up to 500 UTXOs gets all of them at once, as from electrs. A UTXO costs
  // a few page reads (its entry, its txid, its block), so a page stays far
  // under a query's instruction limit. Those the mempool spends are read
  // too and don't count: the routes' stop bounds them (Pool's `stopped`).
  public let UTXO_LIMIT : Nat = 500;

  // The most outputs `/tx/:txid/outspends` answers for: each is a lookup
  // in the UTXO map, about 2.5 page reads (Appendix A), so 10,000 stay
  // well under a query's 5B instructions. The largest vout in the set at
  // 978,844 was 13,106; a transaction with more outputs answers per vout.
  public let MAX_OUTSPENDS : Nat = 10_000;

  // A route that reads the set, while the set can't be read.
  func unavailable(why : Text) : Response = plain(503, "Unavailable: " # why);

  // A route whose read of the mempool view stopped (Pool's `stopped`).
  let VIEW_STOPPED = "the mempool view took more instructions than a query may here";

  // Why a read of the set, the undo log or the raw buffer failed, as the
  // helpers below say it: for the routes, which answer it (`answer`), and
  // for main.mo's typed query (Query.mo), which returns it. `#not_found`:
  // not kept, or no such thing (a 404); `#unavailable`: not now, the set
  // can't be read or hasn't got there yet (a 503); `#too_large`: over a
  // reply (a 404 here); `#internal`: what the canister holds contradicts
  // itself, a bug (a 500).
  public type Failure = {
    #not_found : Text;
    #unavailable : Text;
    #too_large : Text;
    #internal : Text;
  };

  func answer(f : Failure) : Response = switch f {
    case (#not_found t) notFound(t);
    case (#unavailable why) unavailable(why);
    case (#too_large t) notFound(t);
    case (#internal why) internalError(why);
  };

  // ------------------------------------------------------------------
  // The mempool (step 2c, Mempool.mo).
  // ------------------------------------------------------------------

  // What the routes read of the mempool: its transactions that no block
  // whose txids are complete holds (`raw`, `tx`, `outputs`: their bytes,
  // their record with each input's spent output and the fee, their output
  // count; `txids`, null when there are too many to check; `recent`, the
  // last admitted), and the spender of an outpoint in the mempool and its
  // input, which may be confirmed by now. The typed query (Query.mo) reads
  // a transaction's entry (`entry`), with the outputs its inputs spend as
  // they were when it was admitted.
  //
  // Step 2d keeps conflicts: an outpoint may have several spenders in the
  // mempool, and `spender` names the one that ranks first. `gone` is a
  // version lost to a mined conflict, kept for a while (Mempool.LOST_KEPT);
  // `conflicts` a transaction's conflict group and status, `rbf` its
  // replacement tree, `replacements` the latest replacements. Step 2d.1
  // keeps the versions a block double-spent past that while (Mempool.Log):
  // `gone` and `conflicts` answer for them too, and `doubleSpends` lists
  // them.
  public type Pool = {
    raw : (txid : Blob) -> ?Blob;
    tx : (txid : Blob) -> ?PoolTx;
    outputs : (txid : Blob) -> ?Nat;
    spender : (txid : Blob, vout : Nat) -> ?(Blob, Nat);
    txids : () -> ?[Blob];
    recent : () -> [PoolRecent];
    entry : (txid : Blob) -> ?PoolEntry;
    gone : (txid : Blob) -> ?PoolEntry;
    conflicts : (txid : Blob) -> ?Conflicts;
    rbf : (txid : Blob) -> Rbf;
    replacements : () -> [Replacement];
    // Step 2e, the mempool view: `/mempool`, the projected blocks,
    // `/fee-estimates`, a transaction's place, a scripthash's mempool.
    info : () -> MempoolInfo;
    blocks : () -> [ProjectedBlock];
    estimates : () -> [Estimate];
    view : (txid : Blob) -> ?TxView;
    script : (scripthash : Blob) -> ScriptMempool;
    // What it does to a script's unspent outputs (`/utxo`); null if none
    // of its transactions pays the script or spends from it.
    scriptOutputs : (scripthash : Blob) -> ?ScriptOutputs;
    // A read of the view stopped where its budget ran out (the typed
    // query's, or the routes'): what it and every read after it answer is
    // incomplete.
    stopped : () -> Bool;
    doubleSpends : (lastSeen : ?Blob, reorged : Bool) -> ?[DoubleSpend];
    // Step 2f: the record of the transaction at F `f` (TxRecords), and
    // the height of the first block with records (null while there's none).
    record : (f : Nat) -> ?TxRecords.Record;
    recordsFrom : () -> ?Nat;
  };

  public type PoolTx = { tx : BitcoinTx.Tx; prevouts : [?Types.TxOut]; fee : Nat };

  // A transaction as the mempool keeps it: its bytes, its fee, when it was
  // first seen (nanoseconds since the epoch), its vsize as the policy
  // counts it (the sigops' where larger), and the output each input spends,
  // as it was when admitted.
  public type PoolEntry = { raw : Blob; fee : Nat; first_seen : Int; vsize : Nat; prevouts : [Types.TxOut] };

  // ------------------------------------------------------------------
  // The mempool view (step 2e; spec, "The mempool view"). Rates are
  // package fee rates in sat/kvB; what a block whose txids are complete
  // holds is left out, and the transactions the ranking doesn't count.
  // ------------------------------------------------------------------

  // A projected block (Mempool.project): its transactions' vsize, count
  // and fees; the lowest and highest package rate it took; whether it's
  // full (packages were left for the next); the highest rate that didn't
  // fit (`dropped`).
  public type ProjectedBlock = { vsize : Nat; count : Nat; fees : Nat; min_rate : Nat; max_rate : Nat; full : Bool; dropped : ?Nat };

  // A mempool transaction's place: its package (itself with its ancestors
  // in the mempool), whether the ranking counts it, the vsize counted
  // ahead of it (null while more than two blocks wait to be applied, or
  // past a walk of Mempool.IN_FRONT_WALK in its fee-rate band), and
  // its projected block (1 for the next; null past the projected ones, or
  // not counted).
  public type TxView = { package_fee : Nat; package_vsize : Nat; counted : Bool; in_front : ?Nat; projected : ?Nat };

  // `/fee-estimates`: the rate that gets into `target` blocks.
  public type Estimate = { target : Nat; rate : Nat };

  // `/mempool`: count, vsize and fees, and electrs's fee histogram
  // (each bin's lowest rate and its vsize, the highest rates first).
  public type MempoolInfo = { count : Nat; vsize : Nat; fees : Nat; histogram : [(Nat, Nat)] };

  // A scripthash's transactions in the mempool: what they pay it and
  // spend of it, how many, and the newest (Mempool.SCRIPT_TXS), newest
  // first.
  public type ScriptMempool = { funded_count : Nat; funded_sum : Nat; spent_count : Nat; spent_sum : Nat; tx_count : Nat; txids : [Blob] };

  // A script's unspent outputs, as the mempool's live transactions leave
  // them (Mempool.outputsIn): the ones the ranking counts, and those a
  // block the set hasn't applied yet holds. `spender`: the one of them that
  // spends an output, of the set or of the mempool, and its input (one a
  // block holds first); null if none does. `unspent`: the outputs
  // they pay the script that none of them spends, newest first (the
  // unconfirmed ones, the last admitted first, then those such a block
  // holds, the last in the chain first; a transaction's highest vout
  // first), at most `max`: from the newest, or from the one after `after`,
  // an output that a transaction of the store pays the script, whether
  // it's spent or counted now or not. Null if `after` isn't one.
  public type ScriptOutputs = {
    unspent : (after : ?(Blob, Nat), max : Nat) -> ?[PoolOutput];
    spender : (txid : Blob, vout : Nat) -> ?(Blob, Nat);
  };

  public type PoolOutput = { txid : Blob; vout : Nat; value : Nat };

  // A rate in sat/kvB as Esplora's sat/vB (a JSON number).
  func satVb(r : Nat) : Text = decimal(r, 1000, 3);

  // `/api/mempool`, as electrs's.
  func mempoolJson(m : MempoolInfo) : Text {
    var out = "{\"count\":" # m.count.toText() # ",\"vsize\":" # m.vsize.toText() # ",\"total_fee\":" # m.fees.toText() # ",\"fee_histogram\":[";
    for (i in m.histogram.keys()) {
      let (r, v) = m.histogram[i];
      if (i > 0) out #= ",";
      out #= "[" # satVb(r) # "," # v.toText() # "]";
    };
    out # "]}";
  };

  // `/api/fee-estimates`, as electrs's: target -> sat/vB.
  func estimatesJson(es : [Estimate]) : Text {
    var out = "{";
    for (i in es.keys()) {
      if (i > 0) out #= ",";
      out #= "\"" # es[i].target.toText() # "\":" # satVb(es[i].rate);
    };
    out # "}";
  };

  // ------------------------------------------------------------------
  // Conflicts (step 2d; spec, "Conflicts are kept").
  // ------------------------------------------------------------------

  // How another version relates to a transaction, by the outputs (a
  // heuristic): a fee bump pays every script the transaction paid at
  // least as much, except one output that shrank (the change); a
  // double-spend drops a payee or pays it less.
  public type Relation = { #fee_bump; #double_spend };

  // What a transaction lost to: the version `by` that outranks it or was
  // mined, `height` the block holding `by` once a block whose txids are
  // complete does (for good once applied), and `via` the ancestor that
  // lost when the transaction is only its descendant.
  public type Loss = { by : Blob; height : ?Nat; via : ?Blob };

  // A transaction's status: #pending a miner could take it (the first of
  // its conflict group by the ranking, or in none); #replaced or
  // #double_spent it lost to a version that outranks it, or was mined, by
  // the relation of that version to it; #confirmed a block whose txids
  // are complete holds it.
  public type ConflictStatus = {
    #pending;
    #replaced : Loss;
    #double_spent : Loss;
    #confirmed : { height : Nat };
  };

  // Another version of a conflict: #pending it is counted, #outranked it
  // loses to a version that outranks it, #confirmed a block holds it, #lost
  // it lost to a mined one and is kept for a while.
  public type VersionState = { #pending; #outranked; #confirmed : { height : Nat }; #lost };

  // The block that held a transaction before a reorg undid it, and the
  // confirmations the transaction had then (step 2d.2).
  public type Confirmed = { hash : Blob; height : Nat; confirmations : Nat };

  // A version: when first seen (ns), its fee, vsize (the policy's) and what
  // its outputs pay, and its relation to the transaction asked about.
  public type Version = {
    txid : Blob;
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
    value : Nat;
    relation : Relation;
    state : VersionState;
  };

  // A transaction's conflicts: its status; whether Bitcoin Core would have
  // refused it as a replacement of the versions it displaced when it came
  // (its fee rules, see Mempool.coreRefuses); the confirmations it had if
  // a reorg undid its block; the versions it displaced
  // then (`replaces`) and the one that displaced it (`replaced_by`); and
  // the other versions of its conflict group, the first by the ranking
  // first (for a lost one: those lost to the same transaction, and that
  // one if the mempool had it).
  public type Conflicts = {
    status : ConflictStatus;
    core_would_refuse : Bool;
    was_confirmed : ?Confirmed;
    replaces : [Blob];
    replaced_by : ?Blob;
    versions : [Version];
  };

  // A replacement tree, as mempool.space's `/api/v1/tx/:txid/rbf`: each
  // version with those it replaced when it came. `double_spend`: the
  // version that replaced this one pays other payees (false at the root).
  public type RbfNode = {
    txid : Blob;
    fee : Nat;
    weight : Nat;
    value : Nat;
    time : Int; // first seen, ns
    admitted : Int; // when it replaced those below, ns
    rbf : Bool; // signals BIP125
    mined : Bool;
    double_spend : Bool;
    core_would_refuse : Bool;
    replaces : [RbfNode];
  };

  // A transaction's tree, from the latest version that replaced it (null
  // when it replaced none and none replaced it), and the versions it
  // replaced itself.
  public type Rbf = { tree : ?RbfNode; replaces : [Blob] };

  // A replacement: the version that came, those it replaced, and whether
  // any of them it double-spends.
  public type Replacement = {
    txid : Blob;
    replaces : [Blob];
    double_spend : Bool;
    core_would_refuse : Bool;
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
  };

  // A double-spend kept (step 2d.1): the version lost, the transaction
  // that double-spent it and the height of the block that holds that one
  // now, what the lost one is now, its figures, and the confirmations it
  // had if a reorg undid its block (step 2d.2; null: none, as far as the
  // explorer saw).
  public type DoubleSpend = {
    txid : Blob;
    by : Blob;
    block_height : ?Nat;
    status : { #double_spent; #confirmed; #pending };
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
    value : Nat;
    was_confirmed : ?Confirmed;
  };

  // An item of `/mempool/recent`: Esplora's {txid, fee, vsize, value},
  // the value being what the outputs pay, and when it was first seen (the
  // typed query's; the JSON leaves it out).
  public type PoolRecent = { txid : Blob; fee : Nat; vsize : Nat; value : Nat; first_seen : Int };

  // `/mempool/recent`'s JSON.
  func recentJson(rs : [PoolRecent]) : Text {
    var out = "[";
    for (i in rs.keys()) {
      let r = rs[i];
      if (i > 0) out #= ",";
      out #= "{\"txid\":\"" # hashHex(r.txid) # "\",\"fee\":" # r.fee.toText() # ",\"vsize\":" # r.vsize.toText() # ",\"value\":" # r.value.toText() # "}";
    };
    out # "]";
  };

  // ------------------------------------------------------------------
  // Conflicts' JSON (step 2d).
  // ------------------------------------------------------------------

  func optHash(h : ?Blob) : Text = switch h {
    case (?x) "\"" # hashHex(x) # "\"";
    case null "null";
  };

  func optNat(n : ?Nat) : Text = switch n {
    case (?x) x.toText();
    case null "null";
  };

  func hashList(hs : [Blob]) : Text {
    var out = "[";
    for (i in hs.keys()) out #= (if (i > 0) "," else "") # "\"" # hashHex(hs[i]) # "\"";
    out # "]";
  };

  func secs(ns : Int) : Text = (ns / 1_000_000_000).toText();

  func relationText(r : Relation) : Text = switch r {
    case (#fee_bump) "fee-bump";
    case (#double_spend) "double-spend";
  };

  // `/api/tx/:txid/conflicts`: the transaction's status ("pending",
  // "replaced", "double-spent" or "confirmed"), the version it lost to
  // (`by`) and that one's block, or its own block (`block_height`), the
  // ancestor that lost (`via`), whether Core would have refused it as a
  // replacement, what it replaced and what replaced it, and the other
  // versions of its group, each with its relation to it ("fee-bump" or
  // "double-spend") and its own status ("pending", "outranked",
  // "confirmed" or "lost").
  func conflictsJson(txid : Blob, c : Conflicts) : Text {
    let (status, by, height, via) = switch (c.status) {
      case (#pending) ("pending", null, null, null);
      case (#confirmed { height }) ("confirmed", null, ?height, null);
      case (#replaced l) ("replaced", ?l.by, l.height, l.via);
      case (#double_spent l) ("double-spent", ?l.by, l.height, l.via);
    };
    var versions = "[";
    for (i in c.versions.keys()) {
      let v = c.versions[i];
      let (state, h) = switch (v.state) {
        case (#pending) ("pending", null);
        case (#outranked) ("outranked", null);
        case (#confirmed { height }) ("confirmed", ?height);
        case (#lost) ("lost", null);
      };
      versions #= (if (i > 0) "," else "") # "{\"txid\":\"" # hashHex(v.txid) # "\",\"relation\":\"" # relationText(v.relation) # "\",\"status\":\"" # state # "\",\"block_height\":" # optNat(h) # ",\"first_seen\":" # secs(v.first_seen) # ",\"fee\":" # v.fee.toText() # ",\"vsize\":" # v.vsize.toText() # ",\"value\":" # v.value.toText() # "}";
    };
    "{\"txid\":\"" # hashHex(txid) # "\",\"status\":\"" # status # "\",\"by\":" # optHash(by) # ",\"block_height\":" # optNat(height) # ",\"via\":" # optHash(via) # ",\"core_would_refuse\":" # debug_show c.core_would_refuse # ",\"was_confirmed\":" # confirmedJson(c.was_confirmed) # ",\"replaces\":" # hashList(c.replaces) # ",\"replaced_by\":" # optHash(c.replaced_by) # ",\"versions\":" # versions # "]}";
  };

  func confirmedJson(c : ?Confirmed) : Text = switch c {
    case (?x) "{\"block_hash\":\"" # hashHex(x.hash) # "\",\"block_height\":" # x.height.toText() # ",\"confirmations\":" # x.confirmations.toText() # "}";
    case null "null";
  };

  // `/api/mempool/replacements`: the latest replacements, newest first.
  func replacementsJson(rs : [Replacement]) : Text {
    var out = "[";
    for (i in rs.keys()) {
      let r = rs[i];
      out #= (if (i > 0) "," else "") # "{\"txid\":\"" # hashHex(r.txid) # "\",\"replaces\":" # hashList(r.replaces) # ",\"double_spend\":" # debug_show r.double_spend # ",\"core_would_refuse\":" # debug_show r.core_would_refuse # ",\"first_seen\":" # secs(r.first_seen) # ",\"fee\":" # r.fee.toText() # ",\"vsize\":" # r.vsize.toText() # "}";
    };
    out # "]";
  };

  // `/api/mempool/double-spends[/reorged][/:last_seen_txid]`: the
  // double-spends kept, newest first.
  func doubleSpendsJson(ds : [DoubleSpend]) : Text {
    var out = "[";
    for (i in ds.keys()) {
      let d = ds[i];
      out #= (if (i > 0) "," else "") # "{\"txid\":\"" # hashHex(d.txid) # "\",\"by\":\"" # hashHex(d.by) # "\",\"block_height\":" # optNat(d.block_height) # ",\"status\":\"" # (switch (d.status) { case (#double_spent) "double-spent"; case (#confirmed) "confirmed"; case (#pending) "pending" }) # "\",\"first_seen\":" # secs(d.first_seen) # ",\"fee\":" # d.fee.toText() # ",\"vsize\":" # d.vsize.toText() # ",\"value\":" # d.value.toText() # ",\"was_confirmed\":" # confirmedJson(d.was_confirmed) # "}";
    };
    out # "]";
  };

  // `n` / `d` in decimals, at most `places`, trailing zeros dropped (a
  // JSON number).
  public func decimal(n : Nat, d : Nat, places : Nat) : Text {
    if (d == 0) return "0";
    let whole = n / d;
    var rest = n % d;
    var frac = "";
    var i = 0;
    while (i < places and rest > 0) {
      rest *= 10;
      frac #= (rest / d).toText();
      rest %= d;
      i += 1;
    };
    // Trailing zeros can't come: the digits stop once the rest is 0.
    if (frac == "") whole.toText() else whole.toText() # "." # frac;
  };

  // A replacement tree node as mempool.space's `RbfTree`: `tx` with its
  // vsize (weight / 4, as mempool.space has it) and fee rate in sat/vB,
  // times in seconds, `interval` from it to when the version that
  // replaced it came (that one's first-seen time, or later when it came
  // again after an undo),
  // `fullRbf` when a version it replaced (or one below) didn't signal
  // BIP125, `mined` when a block holds it. Ours: `doubleSpend`, the
  // version that replaced it pays other payees; `coreWouldRefuse`.
  func rbfJson(n : RbfNode, replacedAt : ?Int) : (Text, Bool) {
    var kids = "[";
    var full = false;
    for (i in n.replaces.keys()) {
      let (t, f) = rbfJson(n.replaces[i], ?n.admitted);
      kids #= (if (i > 0) "," else "") # t;
      if (f or not n.replaces[i].rbf) full := true;
    };
    kids #= "]";
    let mined = if (n.mined) ",\"mined\":true" else "";
    let tx = "{\"txid\":\"" # hashHex(n.txid) # "\",\"fee\":" # n.fee.toText() # ",\"vsize\":" # decimal(n.weight, 4, 2) # ",\"value\":" # n.value.toText() # ",\"rate\":" # decimal(4 * n.fee, n.weight, 8) # ",\"time\":" # secs(n.time) # ",\"rbf\":" # debug_show n.rbf # (if (n.replaces.size() > 0) ",\"fullRbf\":" # debug_show full else "") # mined # "}";
    let interval = switch replacedAt {
      case (?p) ",\"interval\":" # secs(p - n.time);
      case null "";
    };
    ("{\"tx\":" # tx # ",\"time\":" # secs(n.time) # interval # ",\"fullRbf\":" # debug_show full # mined # ",\"replaces\":" # kids # ",\"doubleSpend\":" # debug_show n.double_spend # ",\"coreWouldRefuse\":" # debug_show n.core_would_refuse # "}", full);
  };

  // `/api/v1/tx/:txid/rbf`, as mempool.space's: the tree from the latest
  // version, and the versions this one replaced; each null when none.
  func rbfRouteJson(r : Rbf) : Text {
    let tree = switch (r.tree) {
      case (?t) rbfJson(t, null).0;
      case null "null";
    };
    "{\"replacements\":" # tree # ",\"replaces\":" # (if (r.replaces.size() == 0) "null" else hashList(r.replaces)) # "}";
  };

  // `/api/v1/replacements`, as mempool.space's: the trees of the latest
  // replacements, newest first, each tree once.
  func rbfTreesJson(pool : Pool) : Text {
    let roots = List.empty<Blob>();
    var out = "[";
    for (r in pool.replacements().values()) switch (pool.rbf(r.txid).tree) {
      case (?t) if (roots.find(func(x : Blob) : Bool = x == t.txid) == null) {
        roots.add(t.txid);
        out #= (if (roots.size() > 1) "," else "") # rbfJson(t, null).0;
      };
      case null {};
    };
    out # "]";
  };

  // An output's outspend with the mempool: an output unspent in the set
  // but spent in the mempool names its spender, with its status: a block
  // whose txids are complete may hold it, until the raw upload applies it.
  func withPool(chain : Chain.State, pool : ?Pool, txid : Blob, vout : Nat, o : Types.Outspend) : Types.Outspend {
    switch (o, pool) {
      case (#unspent, ?p) switch (p.spender(txid, vout)) {
        case (?(s, vin)) #spent(?{ txid = s; vin; status = txStatusOf(chain, chain.indexedTxLocation(s)) });
        case null #unspent;
      };
      case _ o;
    };
  };

  func isCanonical(chain : Chain.State, hash : Blob) : Bool = switch (chain.byHashInternal(hash)) {
    case (?b) b.isCanonical;
    case null false;
  };

  // The set, if it can be read (spec "Reorgs", "In transition"; "Initial
  // fill": loading; "Reorgs deeper than the window": halted), or why
  // not (a 503). In transition: the mark is set, or the newest log
  // (the newest applied block, or the block in progress) isn't canonical;
  // both checked after the set-aware sync, which sets the mark in the
  // query's copy.
  public func readySet(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine) : { #ok : BlockEngine.Engine; #err : Failure } {
    let ?en = set else return #err(#unavailable("this canister has no UTXO set"));
    let e = en.state;
    switch (e.halted) {
      case (?why) return #err(#unavailable("the UTXO set halted: " # why));
      case null {};
    };
    if (raw.halted) return #err(#unavailable("the UTXO set halted: a reorg went below the raw upload's start height"));
    if (e.loading()) return #err(#unavailable("the UTXO set is loading its snapshot (" # e.loaded.toText() # " of " # e.pin.count.toText() # " chunks loaded)"));
    let transition = switch (en.log.undoing) {
      case (?h) ?h;
      case null switch (en.log.newest()) {
        case (?l) if (isCanonical(chain, l.hash)) null else ?l.hash;
        case null null;
      };
    };
    switch transition {
      case (?h) #err(#unavailable("the UTXO set is in transition after a reorg (block " # hashHex(h) # " is being undone)"));
      case null #ok en;
    };
  };

  // Whether the set holds what transaction `l` did: its block is applied
  // (at or below the newest applied block, which while the set can be read
  // is canonical and is the newest stored block), or it is the block in
  // progress and the transaction lies before the cursor. A transaction the
  // cursor is in is applied in part, so not yet.
  func isApplied(raw : RawBlocks.State, en : BlockEngine.Engine, l : Chain.TxCanonLoc) : Bool = appliedAt(raw, en, l.height, l.position);

  public func appliedAt(raw : RawBlocks.State, en : BlockEngine.Engine, height : Nat, position : Nat) : Bool {
    switch (raw.newest) {
      case (?(_, c)) if (height <= c) return true;
      case null return false;
    };
    switch (en.state.block) {
      case (?b) b.height == height and position < b.applied;
      case null false;
    };
  };

  func notApplied(raw : RawBlocks.State, l : Chain.TxCanonLoc) : Failure = notAppliedAt(raw, l.height);

  public func notAppliedAt(raw : RawBlocks.State, height : Nat) : Failure {
    let c = switch (raw.newest) { case (?(_, c)) c.toText(); case null "none" };
    #unavailable("the UTXO set hasn't applied this transaction yet (block " # height.toText() # "; the newest applied block is " # c # ")");
  };

  // The output scripts of the transaction at `pos` in canonical block `b`,
  // if its bytes are stored: in the raw buffer, or for a coinbase its
  // stored bytes (stripped of the witness, which outputs don't need).
  func outputsOf(chain : Chain.State, raw : RawBlocks.State, b : Chain.StoredBlock, pos : Nat) : ?[Blob] {
    let bytes_ = switch (raw.txBytes(b.hash, pos)) {
      case (?t) t;
      case null if (pos == 0) switch (chain.getCanonicalCoinbase(b.height)) {
        case (?cb) cb;
        case null return null;
      } else return null;
    };
    switch (BlockEngine.parseIO(bytes_)) {
      case (?io) ?io.outputs.map<(Nat, Blob), Blob>(func((_, script)) = script);
      case null null;
    };
  };

  // Output `vout` of the transaction at F `f`, by the set alone.
  func outspendInSet(en : BlockEngine.Engine, f : Nat, vout : Nat) : Types.Outspend = if (en.state.set.has(f, vout)) #unspent else #spent null;

  // An output whose script is known: an unspendable one never enters the
  // set and is unspent, as Esplora has it.
  public func outspendOf(en : BlockEngine.Engine, f : Nat, vout : Nat, script : Blob) : Types.Outspend {
    if (AddressType.classify(script) == #unspendable) #unspent else outspendInSet(en, f, vout);
  };

  // The `name=value` pairs of a URL's query string (after '?'), in order,
  // each name and value percent-decoded.
  func queryParams(url : Text) : [(Text, Text)] {
    let parts = url.split(#char '?');
    ignore parts.next();
    let q = Text.join(parts, "?");
    let out = List.empty<(Text, Text)>();
    for (pair in q.split(#char '&')) {
      if (pair.size() > 0) {
        let kv = pair.split(#char '=');
        let k = switch (kv.next()) { case (?k) k; case null "" };
        let v = Text.join(kv, "=");
        out.add((unescape(k), unescape(v)));
      };
    };
    out.toArray();
  };

  func hexValue(b : Nat8) : ?Nat8 {
    if (b >= 0x30 and b <= 0x39) ?(b - 0x30) else if (b >= 0x61 and b <= 0x66) ?(b - 0x57) else if (b >= 0x41 and b <= 0x46) ?(b - 0x37) else null;
  };

  // A query name or value as sent percent-encoded, decoded: `%3A` is ':'
  // (URLSearchParams encodes the cursor's colon so), and '+' a space, as
  // forms encode it. A malformed escape stays as it is, and so does the
  // whole text if the decoded bytes aren't UTF-8: the parameter's own
  // parsing then refuses it.
  func unescape(t : Text) : Text {
    if (not t.contains(#char '%') and not t.contains(#char '+')) return t;
    let bytes = t.encodeUtf8().toArray();
    let out = List.empty<Nat8>();
    var i = 0;
    while (i < bytes.size()) {
      let b = bytes[i];
      i += 1;
      if (b == 0x2b) out.add(0x20 : Nat8) else if (b == 0x25 and i + 1 < bytes.size()) {
        switch (hexValue(bytes[i]), hexValue(bytes[i + 1])) {
          case (?h, ?l) { out.add(h * 16 + l); i += 2 };
          case _ out.add(b);
        };
      } else out.add(b);
    };
    switch (out.toArray().toBlob().decodeUtf8()) {
      case (?d) d;
      case null t;
    };
  };

  func param(params : [(Text, Text)], name : Text) : ?Text {
    for ((k, v) in params.values()) if (k == name) return ?v;
    null;
  };

  // The script's summary (`/address/:address`, `/scripthash/:hash`): its
  // UTXOs as everything it was paid, nothing spent, no transaction count
  // (see "The UTXO set" above); the mempool's as electrs's (step 2e: the
  // counted transactions, what a block whose txids are complete holds left
  // out).
  func summaryOf(key : { #address : Text; #scripthash : Text }, r : ?UtxoSet.Record, mp : ?ScriptMempool) : Types.ScriptSummary {
    let (count, balance) = switch r { case (?r) (r.count, r.balance); case null (0, 0) };
    {
      key;
      chainStats = { fundedTxoCount = count; fundedTxoSum = balance; spentTxoCount = 0; spentTxoSum = 0; txCount = null };
      mempoolStats = switch mp {
        case (?m) ({ fundedTxoCount = m.funded_count; fundedTxoSum = m.funded_sum; spentTxoCount = m.spent_count; spentTxoSum = m.spent_sum; txCount = ?m.tx_count });
        case null ({ fundedTxoCount = 0; fundedTxoSum = 0; spentTxoCount = 0; spentTxoSum = 0; txCount = ?0 });
      };
    };
  };

  // `.../utxo`: a page of a script's unspent outputs, newest first (see
  // "The UTXO set" above): `limit` (at most UTXO_LIMIT) from the newest, or
  // from the one after `after=<txid>:<vout>`. First the mempool's, then
  // record `r`'s in the set, those the mempool spends left out.
  func utxoPage(chain : Chain.State, en : BlockEngine.Engine, r : ?UtxoSet.Record, pool : ?Pool, hash : Blob, url : Text) : Response {
    let params = queryParams(url);
    let limit = switch (param(params, "limit")) {
      case (?t) switch (Parse.nat(t)) {
        case (?n) Nat.min(n, UTXO_LIMIT);
        case null return error(#invalidNumber);
      };
      case null UTXO_LIMIT;
    };
    // Null without a mempool, or if it doesn't touch the script: then the
    // list is the set's alone.
    let mp = do ? { pool!.scriptOutputs(hash)! };
    // The set's UTXOs of the script after the one at key `k` (null: all);
    // null if it has none there.
    func inSet(k : ?Blob) : ?Iter.Iter<UtxoSet.Listed> = switch r {
      case (?rec) en.state.set.newest(rec, k);
      case null if (k == null) ?Iter.empty() else null;
    };
    // What the page reads: the mempool's outputs (`ahead`), then the set's.
    // A cursor in the set has all of the mempool's before it; one that
    // isn't is the mempool's, with all of the set's after it, or gone
    // (spent by a block since, its transaction out of the mempool, or never
    // this address's).
    let (ahead, confirmed) : ([PoolOutput], Iter.Iter<UtxoSet.Listed>) = switch (param(params, "after")) {
      case null (
        switch mp { case (?m) m.unspent(null, limit).get([]); case null [] },
        inSet(null).get(Iter.empty()),
      );
      case (?t) {
        let bad = badRequest("Invalid after: expected <txid>:<vout>, the last UTXO of the page before");
        let parts = t.split(#char ':');
        let ?txid = do ? { Parse.hash(parts.next()!)! } else return bad;
        let ?vout = do ? { Parse.vout(parts.next()!)! } else return bad;
        if (parts.next() != null) return bad;
        let older = do ? {
          let (f, _) = chain.txIndexOf(txid)!;
          if (vout > UtxoKey.MAX_VOUT7.toNat()) null!;
          inSet(?UtxoSet.keyOf(f, vout))!;
        };
        switch older {
          case (?us) ([], us);
          case null {
            let ?outs = do ? { mp!.unspent(?(txid, vout), limit)! } else return badRequest("after=" # t # " is not an unspent output of this address (spent since the page before?): start over");
            (outs, inSet(null).get(Iter.empty()));
          };
        };
      };
    };
    func stopped() : Bool = switch pool { case (?p) p.stopped(); case null false };
    // The block of the last UTXO's height, for the next one: a page's UTXOs
    // are in (F, vout) order, so neighbors often share a block.
    var cached : ?Chain.StoredBlock = null;
    var n = 0;
    let body = Json.utxos({
      next = func() : ?Types.Utxo {
        if (n >= limit) return null;
        if (n < ahead.size()) {
          let o = ahead[n];
          n += 1;
          return ?{ txid = o.txid; vout = o.vout; status = txStatusOf(chain, chain.indexedTxLocation(o.txid)); value = o.value };
        };
        loop {
          let ?u = confirmed.next() else return null;
          let (txid, height) = switch (chain.txidAtIndex(u.f)) {
            case (?x) x;
            case null return ?{ txid = ""; vout = u.vout; status = #unconfirmed; value = u.amount }; // unreachable while the set can be read
          };
          let spent = switch mp { case (?m) m.spender(txid, u.vout) != null; case null false };
          if (stopped()) return null;
          if (not spent) {
            n += 1;
            let b = switch cached {
              case (?b) if (b.height == height) ?b else chain.canonicalAt(height);
              case null chain.canonicalAt(height);
            };
            cached := b;
            let status : Types.TxStatus = switch b {
              case (?b) #confirmed { blockHeight = height; blockHash = b.hash; blockTime = HeaderValue.timeOf(b.value) };
              case null #unconfirmed;
            };
            return ?{ txid; vout = u.vout; status; value = u.amount };
          };
        };
      };
    });
    if (stopped()) return unavailable(VIEW_STOPPED);
    json(200, body);
  };

  // `/api/address/:address[/utxo|/txs/mempool]` and
  // `/api/scripthash/:hash[/utxo|/txs/mempool]` (p: the path after /api).
  func scriptRoute(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, pool : ?Pool, sha : Sha256.Digest, p : [Text], url : Text) : Response {
    // Parse errors first, then the set, then the lookup: electrs's order.
    let byAddress = p[0] == "address";
    let lookup : { #script : Blob; #scripthash : Blob } = if (byAddress) switch (Parse.address(Address.MAINNET, p[1])) {
      case (#script s) #script s;
      case (#otherNetwork) return error(#addressOnInvalidNetwork);
      case (#invalid) return error(#invalidAddress);
    } else switch (Parse.scripthash(p[1])) {
      case (?h) #scripthash h;
      case null return error(#invalidScripthash);
    };
    let hash = switch lookup {
      case (#script s) {
        sha.reset();
        sha.writeBlob(s);
        sha.sum();
      };
      case (#scripthash h) h;
    };
    // The mempool's transactions (step 2e): the set isn't read.
    if (p.size() == 4) {
      let ?pl = pool else return notFound(HISTORY_NOT_KEPT # p[0] # "/:" # p[0] # "/txs/mempool is not served");
      let m = pl.script(hash);
      if (pl.stopped()) return unavailable(VIEW_STOPPED);
      return mempoolTxs(pl, m.txids);
    };
    let en = switch (readySet(chain, raw, set)) {
      case (#ok en) en;
      case (#err f) return answer(f);
    };
    let r = switch lookup {
      case (#script s) en.state.set.addressOf(sha, s);
      case (#scripthash h) en.state.set.recordOfScripthash(sha, h);
    };
    if (p.size() == 2) {
      let key = if (byAddress) #address(p[1]) else #scripthash(p[1]);
      let mp = switch pool {
        case (?pl) {
          let m = pl.script(hash);
          if (pl.stopped()) return unavailable(VIEW_STOPPED);
          ?m;
        };
        case null null;
      };
      return json(200, Json.scriptSummary(summaryOf(key, r, mp)));
    };
    utxoPage(chain, en, r, pool, hash, url);
  };

  let HISTORY_NOT_KEPT = "Address history is not kept (the explorer keeps the unspent outputs only): /";

  // Mempool transactions' JSON, as `/tx/:txid` has each (unconfirmed);
  // one gone since is left out.
  func mempoolTxs(pl : Pool, txids : [Blob]) : Response {
    var out = "[";
    var first = true;
    var size = 1;
    for (txid in txids.values()) switch (pl.tx(txid)) {
      case (?m) {
        let body = Json.tx(Address.MAINNET, { txid; tx = m.tx; prevouts = m.prevouts; fee = m.fee; status = #unconfirmed });
        size += body.size() + 1;
        if (size > MAX_BODY) return tooLarge("Transactions JSON", size);
        if (not first) out #= ",";
        out #= body;
        first := false;
      };
      case null {};
    };
    json(200, out # "]");
  };

  // `/api/tx/:txid/outspend/:vout` and `/api/tx/:txid/outspends` (p: the
  // path after /api).
  func outspendRoute(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, pool : ?Pool, p : [Text]) : Response {
    let one = p.size() == 4;
    let txid = switch (Parse.hash(p[1])) {
      case (?t) t;
      case null return error(#invalidHex);
    };
    let vout = if (one) switch (Parse.vout(p[3])) {
      case (?v) v;
      case null return error(#invalidNumber);
    } else 0;
    let en = switch (readySet(chain, raw, set)) {
      case (#ok en) en;
      case (#err f) return answer(f);
    };
    // An unknown txid: electrs answers that its outputs are unspent, and
    // has no outspends for it.
    let l = switch (chain.indexedTxLocation(txid), pool) {
      case (?l, _) l;
      // A mempool transaction: its outputs are spent in the mempool or
      // not at all.
      case (null, ?pl) switch (pl.outputs(txid)) {
        case (?n) {
          if (one) {
            if (vout >= n) return notFound("Transaction output not found");
            return json(200, Json.outspend(withPool(chain, pool, txid, vout, #unspent)));
          };
          var v = 0;
          return json(
            200,
            Json.outspends({
              next = func() : ?Types.Outspend {
                if (v >= n) return null;
                let o = withPool(chain, pool, txid, v, #unspent);
                v += 1;
                ?o;
              };
            }),
          );
        };
        case null return if (one) json(200, Json.outspend(#unspent)) else error(#txNotFound);
      };
      case (null, null) return if (one) json(200, Json.outspend(#unspent)) else error(#txNotFound);
    };
    if (not isApplied(raw, en, l)) return answer(notApplied(raw, l));
    let b = switch (chain.canonicalAt(l.height)) {
      case (?b) b;
      case null return error(#txNotFound);
    };
    let scripts = outputsOf(chain, raw, b, l.position);
    if (one) {
      let o = switch scripts {
        case (?s) {
          if (vout >= s.size()) return notFound("Transaction output not found");
          outspendOf(en, l.index, vout, s[vout]);
        };
        // Not stored: the set alone (see "The UTXO set" above).
        case null outspendInSet(en, l.index, vout);
      };
      return json(200, Json.outspend(withPool(chain, pool, txid, vout, o)));
    };
    let s = switch scripts {
      case (?s) s;
      case null return notFound("Outspends not available: the transaction's bytes aren't stored (" # RAW_KEPT # "), so its output count isn't known; /tx/:txid/outspend/:vout answers per output");
    };
    if (s.size() > MAX_OUTSPENDS) return notFound("Outspends not available for over " # MAX_OUTSPENDS.toText() # " outputs (this transaction has " # s.size().toText() # "); /tx/:txid/outspend/:vout answers per output");
    var v = 0;
    json(
      200,
      Json.outspends({
        next = func() : ?Types.Outspend {
          if (v >= s.size()) return null;
          let o = withPool(chain, pool, txid, v, outspendOf(en, l.index, v, s[v]));
          v += 1;
          ?o;
        };
      }),
    );
  };

  // ------------------------------------------------------------------
  // Transactions with their spent outputs (step 1g).
  // ------------------------------------------------------------------

  // A page of `/block/:hash/txs`: electrs's CHAIN_TXS_PER_PAGE.
  public let TXS_PER_PAGE : Nat = 25;

  // What the log holds isn't what applying the block logged: a bug.
  func internalError(why : Text) : Response = plain(500, "Internal error: " # why);

  // What the spent outputs of a block's transactions are read with: the
  // set, the block's log, and a reader of the deletion index.
  public type Spending = { en : BlockEngine.Engine; log : UndoLog.BlockLog; reader : DeletionIndex.Reader };

  // The spent outputs of canonical block `b`'s transactions up to `last`
  // (not the coinbase), if they can be read (see "Transactions" above), or
  // why not: #not_found (a 404) for a block below the window or one the
  // deletion index doesn't cover, #unavailable (a 503) while the set can't
  // be read or hasn't applied them. `what` names the answer in the
  // #not_found texts.
  public func spendingOf(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, b : Chain.StoredBlock, last : Nat, what : Text) : { #ok : Spending; #err : Failure } {
    let ?en0 = set else return #err(#unavailable("this canister has no UTXO set"));
    let floor = en0.log.floor;
    if (b.height <= floor) return #err(#not_found(what # " not available: block " # b.height.toText() # " is older than the last blocks the UTXO set applied (its undo log's window, blocks " # (floor + 1).toText() # " and up), whose spent outputs are kept; coinbases are served at any height"));
    let en = switch (readySet(chain, raw, set)) {
      case (#ok en) en;
      case (#err f) return #err f;
    };
    if (not appliedAt(raw, en, b.height, last)) return #err(notAppliedAt(raw, b.height));
    switch (en.index.coveredFrom(en.log)) {
      case (?from) if (b.height < from) return #err(#not_found(what # " not available: block " # b.height.toText() # " is older than the deletion index, which covers blocks " # from.toText() # " and up (it began at step 1g's upgrade, and covers the whole window 100 blocks later)"));
      case null return #err(#not_found(what # " not available: the deletion index covers no block yet (it began at step 1g's upgrade, with the next block the UTXO set applies)"));
    };
    let ?log = en.log.at(b.height) else return #err(#internal("no log at height " # b.height.toText() # ", within the window"));
    if (log.hash != b.hash) return #err(#internal("the log at height " # b.height.toText() # " is another block's"));
    #ok { en; log; reader = en.index.reader(en.log) };
  };

  // The transaction at `pos` of canonical block `b`, parsed, and a lower
  // bound on its JSON's length (leastJson): a coinbase's spends nothing.
  func parsedTx(chain : Chain.State, raw : RawBlocks.State, b : Chain.StoredBlock, pos : Nat) : { #ok : (BitcoinTx.Tx, Nat); #err : Failure } {
    let bytes_ = switch (rawTx(chain, raw, b, pos)) {
      case (#ok t) t;
      case (#err why) return #err(#not_found(why));
    };
    switch (BitcoinTx.parse(bytes_)) {
      case (#ok t) #ok(t, leastJson(t, pos > 0));
      case (#err e) #err(#not_found("Transaction not parsed: " # e));
    };
  };

  // JSON over a reply is refused before the spent outputs are read
  // (`least`, a lower bound on its length): so a query's work is bounded by
  // the inputs a reply can hold, about 13,000. Their scripts' hex counts
  // too, as they are read (txRecord).
  func overLimit(what : Text, least : Nat) : ?Failure = if (least > MAX_BODY) ?#too_large(what # " too large to serve: over " # least.toText() # " bytes, over the 3 MiB limit of a canister's reply") else null;

  // The outputs `tx`, the transaction at `pos` (not the coinbase) of
  // canonical block `b`, spent, read with `sp`, one per input in input
  // order, and its fee. Each input's outpoint is checked against what the
  // log says it spent (SpentOutputs), and the fee against the outputs.
  // `budget` bounds the spent scripts' hex (twice their bytes): past it,
  // `#over` with the hex's length so far, the scripts read no further.
  public func spentOf(chain : Chain.State, b : Chain.StoredBlock, pos : Nat, tx : BitcoinTx.Tx, sp : Spending, budget : Nat) : {
    #ok : ([SpentOutputs.Spent], Nat);
    #over : Nat;
    #err : Failure;
  } {
    let outpoints = List.empty<(Nat, Nat)>();
    for (input in tx.inputs.values()) {
      let ?(f, _) = chain.txIndexOf(input.prevTxid) else return #err(#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " spends a transaction the txid index doesn't have"));
      outpoints.add((f, input.prevVout.toNat()));
    };
    let spent = switch (SpentOutputs.of(sp.en, sp.reader, sp.log, pos, outpoints.toArray(), budget)) {
      case (#ok x) x;
      case (#err e) return #err(#internal(e));
      case (#over hex) return #over hex;
    };
    var inSum = 0;
    for (o in spent.values()) inSum += o.amount;
    var outSum = 0;
    for (o in tx.outputs.values()) outSum += o.value.toNat();
    if (inSum < outSum) return #err(#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " pays out more than it spends"));
    #ok(spent, inSum - outSum : Nat);
  };

  // Esplora's record of `tx`, the transaction at `pos` of canonical block
  // `b`, `txid`: its spent outputs and fee read with `sp` (spentOf), or
  // none for a coinbase (null), which spends none; and the length of the
  // spent scripts' hex. `least` is a lower bound on the length of the
  // answer's JSON so far (`what`'s), without those scripts: with them over
  // a reply, the answer is refused as they are read, before the JSON is
  // built.
  func txRecord(chain : Chain.State, b : Chain.StoredBlock, pos : Nat, txid : Blob, tx : BitcoinTx.Tx, status : Types.TxStatus, sp : ?Spending, what : Text, least : Nat) : { #ok : (Types.Tx, Nat); #err : Failure } {
    let s = switch sp {
      case (?s) s;
      case null return #ok({ txid; tx; prevouts = []; fee = 0; status }, 0);
    };
    let (spent, fee) = switch (spentOf(chain, b, pos, tx, s, MAX_BODY - least : Nat)) {
      case (#ok x) x;
      case (#err f) return #err f;
      case (#over hex) switch (overLimit(what, least + hex)) {
        case (?f) return #err f;
        case null return #err(#internal("a budget passed under the limit"));
      };
    };
    var hex = 0;
    for (o in spent.values()) hex += 2 * o.script.size();
    #ok(
      {
        txid;
        tx;
        prevouts = spent.map<SpentOutputs.Spent, ?Types.TxOut>(func(o) = ?{ value = o.amount; script = o.script });
        fee;
        status;
      },
      hex,
    );
  };

  // A lower bound on the length of `tx`'s JSON (Json.tx), from the parts
  // whose length is known before it's built: per input its txid's hex and
  // the fixed text (160), its scriptSig's hex, and its prevout's fixed text
  // (77, with `spends`) or `null`; per witness item its hex and quotes; per
  // output its script's hex and fixed text (77).
  func leastJson(tx : BitcoinTx.Tx, spends : Bool) : Nat {
    var n = 0;
    for (input in tx.inputs.values()) n += 160 + 2 * input.scriptSig.size() + (if spends 77 else 4);
    for (stack in tx.witnesses.values()) for (item in stack.values()) n += 2 * item.size() + 3;
    for (output in tx.outputs.values()) n += 77 + 2 * output.script.size();
    n;
  };

  // electrs's start index: a u32 as Rust parses one (a leading '+' is
  // allowed), and 0 for anything else.
  func startIndex(t : Text) : Nat {
    let digits = switch (t.stripStart(#char '+')) { case (?d) d; case null t };
    switch (Parse.vout(digits)) { case (?n) n; case null 0 };
  };

  // `/api/block/:hash/txs[/:start_index]` of stored block `b`: the page of
  // TXS_PER_PAGE transactions from `start`, with their spent outputs.
  // electrs's checks in its order, then ours (see "Transactions" above).
  func blockTxs(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, b : Chain.StoredBlock, start : Nat) : Response {
    if (start % TXS_PER_PAGE != 0) return badRequest("start index must be a multiple of " # TXS_PER_PAGE.toText());
    let ?n = chain.txCountOf(b) else return notFound("Block transactions not indexed");
    if (start >= n) return badRequest("start index out of range");
    if (not Chain.isOnCanonical(b)) return notFound("Block transactions are served for the best chain's blocks only");
    let count = Nat.min(TXS_PER_PAGE, n - start : Nat);
    let last = start + count - 1 : Nat;
    let sp = if (last == 0) null else switch (spendingOf(chain, raw, set, b, last, "Block transactions")) {
      case (#ok s) ?s;
      case (#err f) return answer(f);
    };
    let txids = chain.blockTxidsOf(b, start, count);
    let status : Types.TxStatus = #confirmed {
      blockHeight = b.height;
      blockHash = b.hash;
      blockTime = HeaderValue.timeOf(b.value);
    };
    // Parsed and bounded first, all of them, then their spent outputs.
    let parsed = List.empty<BitcoinTx.Tx>();
    var least = 0;
    for (i in txids.keys()) {
      let (tx, n) = switch (parsedTx(chain, raw, b, start + i)) {
        case (#ok x) x;
        case (#err f) return answer(f);
      };
      least += n;
      switch (overLimit("Block transactions JSON", least)) { case (?f) return answer(f); case null {} };
      parsed.add(tx);
    };
    let page = List.empty<Types.Tx>();
    for (i in txids.keys()) {
      let pos = start + i;
      let (t, hex) = switch (txRecord(chain, b, pos, txids[i], parsed.at(i), status, if (pos == 0) null else sp, "Block transactions JSON", least)) {
        case (#ok x) x;
        case (#err f) return answer(f);
      };
      least += hex;
      page.add(t);
    };
    let body = Json.txs(Address.MAINNET, page.values());
    if (body.size() > MAX_BODY) return tooLarge("Block transactions JSON", body.size());
    json(200, body);
  };

  // ------------------------------------------------------------------
  // Router.
  // ------------------------------------------------------------------

  // `metricsBody` is the prerendered Prometheus exposition (called
  // lazily by main.mo when the route matches `/metrics`). Passing a
  // thunk avoids the cost when serving Esplora routes.
  //
  // `set` is the UTXO set with its undo log (null without one), and `sha`
  // a digest for the address routes' hashing.
  public func handle(
    chain : Chain.State,
    raw : RawBlocks.State,
    set : ?BlockEngine.Engine,
    sha : Sha256.Digest,
    metricsBody : () -> Text,
    req : Request,
  ) : Response = handleWith(chain, raw, set, null, sha, metricsBody, req);

  // The routes with the mempool (step 2c): `/tx/:txid`, its `/hex` and
  // `/raw` for a mempool transaction no block whose txids are complete
  // holds, unconfirmed; outspends naming a spender in the mempool;
  // `/mempool/txids` and `/mempool/recent`.
  public func handleWith(
    chain : Chain.State,
    raw : RawBlocks.State,
    set : ?BlockEngine.Engine,
    pool : ?Pool,
    sha : Sha256.Digest,
    metricsBody : () -> Text,
    req : Request,
  ) : Response {
    if (req.method == "OPTIONS") return plain(204, "");
    if (req.method != "GET") return badRequest("method not allowed");
    // The set-aware sync first: it sets the mark (or a halt) that an update
    // would store, which the set's routes and the metrics read. Then, while
    // a block is undone, its record is left out (hideMarked), also after a
    // switch back to its branch before the undo is done. Then the records
    // must match the header chain: while a block above the fork point is
    // still applied, the set-unaware sync rolls the records back to the
    // fork point, so the routes show the canonical chain's records only.
    // In a query what this changes is discarded.
    raw.syncSet(chain, set);
    raw.hideMarked(set);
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
      return json(200, blocksList(chain, raw, set, start));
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
        case 3 route == "header" or route == "status" or route == "txids" or route == "raw" or route == "txs";
        case 4 route == "txid" or route == "txs";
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
      if (route == "txs") return blockTxs(chain, raw, set, b, if (p.size() == 4) startIndex(p[3]) else 0);
      if (route == "") return json(200, Json.block(blockOf(chain, raw, set, b)));
      if (route == "raw") return switch (raw.sizeOf(b.hash, null)) {
        case (?size) if (size > MAX_BODY) streamed(raw, "application/octet-stream", { route = "block"; hash = b.hash; pos = 0; size; offset = 0 }) else switch (raw.blockBytes(b.hash)) {
          case (?bytes_) bytes(200, "application/octet-stream", bytes_);
          case null notFound("Raw block not stored (" # RAW_KEPT # ")");
        };
        case null notFound("Raw block not stored (" # RAW_KEPT # ")");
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

    // /api/address/:address[/utxo], /api/scripthash/:hash[/utxo], their
    // /txs/mempool (step 2e)
    if (p[0] == "address" or p[0] == "scripthash") {
      if (p.size() == 2 or (p.size() == 3 and p[2] == "utxo") or (p.size() == 4 and p[2] == "txs" and p[3] == "mempool")) return scriptRoute(chain, raw, set, pool, sha, p, req.url);
      if (p.size() >= 3 and p[2] == "txs") return notFound(HISTORY_NOT_KEPT # p[0] # "/:" # p[0] # "/txs is not served" # (switch pool { case null ""; case (?_) "; its /txs/mempool is" }));
      return notFound("not found");
    };

    // /api/mempool, /api/fee-estimates (step 2e)
    if (p.size() == 1 and (p[0] == "mempool" or p[0] == "fee-estimates")) {
      let ?pl = pool else return notFound("not found");
      let body = if (p[0] == "mempool") mempoolJson(pl.info()) else estimatesJson(pl.estimates());
      if (pl.stopped()) return unavailable(VIEW_STOPPED);
      return json(200, body);
    };

    // /api/mempool/double-spends[/reorged][/:last_seen_txid] (steps 2d.1
    // and 2d.2)
    if (p[0] == "mempool" and p.size() >= 2 and p.size() <= 4 and p[1] == "double-spends" and (p.size() < 4 or p[2] == "reorged")) {
      let ?pl = pool else return notFound("not found");
      let reorged = p.size() > 2 and p[2] == "reorged";
      let at = if reorged 3 else 2;
      let lastSeen = if (p.size() == at) null else switch (Parse.hash(p[at])) {
        case (?t) ?t;
        case null return error(#invalidHex);
      };
      let ?ds = pl.doubleSpends(lastSeen, reorged) else return badRequest("last_seen_txid=" # p[at] # " is not a double-spend the explorer keeps" # (if reorged ", of those a block had confirmed" else ""));
      return json(200, doubleSpendsJson(ds));
    };

    // /api/mempool/txids, /api/mempool/recent (step 2c),
    // /api/mempool/replacements (2d)
    if (p[0] == "mempool" and p.size() == 2 and (p[1] == "txids" or p[1] == "recent" or p[1] == "replacements")) {
      let ?pl = pool else return notFound("not found");
      if (p[1] == "recent") return json(200, recentJson(pl.recent()));
      if (p[1] == "replacements") return json(200, replacementsJson(pl.replacements()));
      let ?ids = pl.txids() else return notFound("The mempool holds over 10,000 transactions, too many to check against the chain here; the Candid query mempool_txids pages them");
      return bytes(200, "application/json", Json.txids(ids));
    };

    // /api/tx/:txid/outspend/:vout, /api/tx/:txid/outspends
    if (p[0] == "tx" and ((p.size() == 4 and p[2] == "outspend") or (p.size() == 3 and p[2] == "outspends"))) {
      return outspendRoute(chain, raw, set, pool, p);
    };

    // /api/tx/:txid/conflicts (step 2d): its status and its conflict
    // group's versions; a transaction a block holds without any is
    // "confirmed", one in the mempool without any "pending".
    if (p[0] == "tx" and p.size() == 3 and p[2] == "conflicts") {
      let txid = switch (Parse.hash(p[1])) {
        case (?t) t;
        case null return error(#invalidHex);
      };
      let ?pl = pool else return notFound("not found");
      switch (pl.conflicts(txid)) {
        case (?c) return json(200, conflictsJson(txid, c));
        case null {};
      };
      let none = { core_would_refuse = false; was_confirmed = null; replaces = []; replaced_by = null; versions = [] };
      switch (chain.indexedTxLocation(txid)) {
        case (?l) return json(200, conflictsJson(txid, { none with status = #confirmed { height = l.height } }));
        case null {};
      };
      if (pl.entry(txid) != null) return json(200, conflictsJson(txid, { none with status = #pending }));
      return error(#txNotFound);
    };

    // /api/v1/tx/:txid/rbf, /api/v1/replacements (step 2d), as
    // mempool.space's.
    if (p[0] == "v1" and p.size() == 4 and p[1] == "tx" and p[3] == "rbf") {
      let txid = switch (Parse.hash(p[2])) {
        case (?t) t;
        case null return error(#invalidHex);
      };
      let ?pl = pool else return notFound("not found");
      return json(200, rbfRouteJson(pl.rbf(txid)));
    };
    if (p[0] == "v1" and p.size() == 2 and p[1] == "replacements") {
      let ?pl = pool else return notFound("not found");
      return json(200, rbfTreesJson(pl));
    };

    // /api/tx/:txid: a coinbase's JSON, or a window transaction's with
    // its spent outputs.
    if (p[0] == "tx" and p.size() == 2) {
      let txid = switch (Parse.hash(p[1])) {
        case (?t) t;
        case null return error(#invalidHex);
      };
      let l = switch (chain.indexedTxLocation(txid), pool) {
        case (?l, _) l;
        case (null, ?pl) switch (pl.tx(txid)) {
          case (?m) {
            let body = Json.tx(Address.MAINNET, { txid; tx = m.tx; prevouts = m.prevouts; fee = m.fee; status = #unconfirmed });
            if (body.size() > MAX_BODY) return tooLarge("Transaction JSON", body.size());
            return json(200, body);
          };
          case null return error(#txNotFound);
        };
        case (null, null) return error(#txNotFound);
      };
      let b = switch (chain.canonicalAt(l.height)) {
        case (?b) b;
        case null return error(#txNotFound);
      };
      let sp = if (l.position == 0) null else switch (spendingOf(chain, raw, set, b, l.position, "Transaction JSON")) {
        case (#ok s) ?s;
        case (#err f) return answer(f);
      };
      let (tx, least) = switch (parsedTx(chain, raw, b, l.position)) {
        case (#ok x) x;
        case (#err f) return answer(f);
      };
      switch (overLimit("Transaction JSON", least)) { case (?f) return answer(f); case null {} };
      let (t, _) = switch (txRecord(chain, b, l.position, txid, tx, txStatusOf(chain, ?l), sp, "Transaction JSON", least)) {
        case (#ok x) x;
        case (#err f) return answer(f);
      };
      let body = Json.tx(Address.MAINNET, t);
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
        case null {
          if (route == "hex" or route == "raw") switch (pool) {
            case (?pl) switch (pl.raw(txid)) {
              case (?tx) return if (route == "hex") plain(200, Header.bytesToHex(tx)) else bytes(200, "application/octet-stream", tx);
              case null {};
            };
            case null {};
          };
          return error(if (route == "hex" or route == "raw") #txNotFound else #txNotFoundOrUnconfirmed);
        };
      };
      let b = switch (chain.canonicalAt(l.height)) {
        case (?b) b;
        case null return error(#txNotFoundOrUnconfirmed);
      };

      if (route == "hex" or route == "raw") {
        // Over a reply, from the raw buffer: in pieces.
        switch (raw.sizeOf(b.hash, ?l.position)) {
          case (?size) if (size > step(route)) {
            let token = { route; hash = b.hash; pos = l.position; size; offset = 0 };
            return streamed(raw, if (route == "hex") "text/plain; charset=utf-8" else "application/octet-stream", token);
          };
          case _ {};
        };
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
