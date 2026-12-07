// Esplora's JSON: the records of `Types` in electrs's field order and
// number formats, and the long lists written straight into one buffer.
//
// The reference is electrs (Blockstream/electrs, branch new-index,
// src/rest.rs) as blockstream.info serves it. Hashes are written in
// display hex (the internal bytes reversed), lower case.
//
// Small objects are built as Text: Motoko concatenates Text lazily, so a
// writer costs about one allocation per piece. A list that can be long
// (`txids`, over 10,000 entries for a large block) is written into one
// byte buffer of its exact size instead.

import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Header "mo:bitcoin-primitives/Header";

import Types "Types";

module {

  // ---------------------------------------------------------------------
  // Hashes and numbers.
  // ---------------------------------------------------------------------

  let HEX_DIGITS : Blob = "0123456789abcdef";

  // The display hex of a 32-byte hash in internal order.
  func hashHex(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));

  // Write the 64-digit display hex of the 32-byte hash `h` (internal order,
  // so the bytes are written last to first) into `buf` from `at`.
  func writeHashHex(buf : [var Nat8], at : Nat, h : Blob) {
    var i = 0;
    var j = at;
    while (i < 32) {
      let b = h[31 - i : Nat];
      buf[j] := HEX_DIGITS[(b >> 4).toNat()];
      buf[j + 1] := HEX_DIGITS[(b & 0x0f).toNat()];
      i += 1;
      j += 2;
    };
  };

  func quoted(t : Text) : Text = "\"" # t # "\"";

  // A block's `difficulty` from its compact target `bits`: the proof-of-work
  // limit's target over the block's, as a JSON number with exactly 8
  // decimals, rounded down ("1.00000000" at the limit). A zero target gives
  // "0.00000000". electrs writes the f64 instead (14484.162361225399 where
  // this writes 14484.16236122).
  public func difficulty(bits : Nat32) : Text {
    let target = Header.nBitsToTarget(bits);
    let x1e8 = if (target == 0) 0 else Header.POW_LIMIT_TARGET * 100_000_000 / target;
    let whole = x1e8 / 100_000_000;
    let frac = x1e8 % 100_000_000;
    var fracStr = frac.toText();
    while (fracStr.size() < 8) fracStr := "0" # fracStr;
    whole.toText() # "." # fracStr;
  };

  // ---------------------------------------------------------------------
  // Blocks.
  // ---------------------------------------------------------------------

  // `/block/:hash`: electrs's BlockValue, in its field order. A null
  // `txCount`, `size`, `weight` or `previousBlockHash` leaves the field out
  // (see `Types.Block`).
  public func block(b : Types.Block) : Text {
    var out = "{";
    out #= quoted("id") # ":" # quoted(hashHex(b.id)) # ",";
    out #= quoted("height") # ":" # b.height.toText() # ",";
    out #= quoted("version") # ":" # b.version.toText() # ",";
    out #= quoted("timestamp") # ":" # b.timestamp.toText() # ",";
    switch (b.txCount) {
      case (?n) out #= quoted("tx_count") # ":" # n.toText() # ",";
      case null {};
    };
    switch (b.size) {
      case (?n) out #= quoted("size") # ":" # n.toText() # ",";
      case null {};
    };
    switch (b.weight) {
      case (?n) out #= quoted("weight") # ":" # n.toText() # ",";
      case null {};
    };
    out #= quoted("merkle_root") # ":" # quoted(hashHex(b.merkleRoot)) # ",";
    switch (b.previousBlockHash) {
      case (?h) out #= quoted("previousblockhash") # ":" # quoted(hashHex(h)) # ",";
      case null {};
    };
    out #= quoted("mediantime") # ":" # b.mediantime.toText() # ",";
    out #= quoted("nonce") # ":" # b.nonce.toText() # ",";
    out #= quoted("bits") # ":" # b.bits.toText() # ",";
    out #= quoted("difficulty") # ":" # difficulty(b.bits);
    out #= "}";
    out;
  };

  // `/blocks` and `/blocks/:start_height`: the blocks as a JSON array, in
  // the order given (electrs lists them newest first). The records are
  // taken one at a time, so the caller can build each as it goes.
  public func blocks(bs : Iter.Iter<Types.Block>) : Text {
    var out = "[";
    var first = true;
    for (b in bs) {
      if (not first) out #= ",";
      out #= block(b);
      first := false;
    };
    out #= "]";
    out;
  };

  // `/block/:hash/status`: electrs's BlockStatus. `next_best` only if
  // given.
  public func blockStatus(s : Types.BlockStatus) : Text {
    var out = "{";
    out #= quoted("in_best_chain") # ":" # (if (s.inBestChain) "true" else "false") # ",";
    out #= quoted("height") # ":" # s.height.toText();
    switch (s.nextBest) {
      case (?h) out #= "," # quoted("next_best") # ":" # quoted(hashHex(h));
      case null {};
    };
    out #= "}";
    out;
  };

  // `/block/:hash/txids`: `["<txid>",...]` in display hex, written into one
  // byte buffer of the exact size (2 + 66 bytes per txid + the commas): a
  // large block has over 10,000 txids, and Text concatenation per txid
  // would cost several times more. UTF-8 (ASCII) JSON.
  public func txids(ids : [Blob]) : Blob {
    let n = ids.size();
    let size = if (n == 0) 2 else 2 + 66 * n + (n - 1 : Nat);
    let buf = VarArray.repeat<Nat8>(0, size);
    buf[0] := 0x5b; // [
    var j = 1;
    for (i in ids.keys()) {
      if (i > 0) { buf[j] := 0x2c; j += 1 }; // ,
      buf[j] := 0x22; // "
      writeHashHex(buf, j + 1, ids[i]);
      buf[j + 65] := 0x22;
      j += 66;
    };
    buf[j] := 0x5d; // ]
    buf.toBlob();
  };

  // ---------------------------------------------------------------------
  // Transactions.
  // ---------------------------------------------------------------------

  // `/tx/:txid/status`: electrs's TransactionStatus, `{"confirmed":false}`
  // or the block's height, hash and time in that order.
  public func txStatus(s : Types.TxStatus) : Text {
    switch (s) {
      case (#unconfirmed) "{" # quoted("confirmed") # ":false}";
      case (#confirmed c) {
        var out = "{" # quoted("confirmed") # ":true,";
        out #= quoted("block_height") # ":" # c.blockHeight.toText() # ",";
        out #= quoted("block_hash") # ":" # quoted(hashHex(c.blockHash)) # ",";
        out #= quoted("block_time") # ":" # c.blockTime.toText();
        out # "}";
      };
    };
  };

  // `/tx/:txid/merkle-proof`: `{"block_height":..,"merkle":[..],"pos":..}`,
  // the siblings in display hex.
  public func merkleProof(p : Types.MerkleProof) : Text {
    var out = "{" # quoted("block_height") # ":" # p.blockHeight.toText() # ",";
    out #= quoted("merkle") # ":[";
    for (i in p.merkle.keys()) {
      if (i > 0) out #= ",";
      out #= quoted(hashHex(p.merkle[i]));
    };
    out #= "]," # quoted("pos") # ":" # p.pos.toText() # "}";
    out;
  };

};
