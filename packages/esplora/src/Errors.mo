// Esplora's error answers: the status code and the plain-text body.
//
// The reference is electrs (Blockstream/electrs, branch new-index,
// src/rest.rs) as blockstream.info serves it. A malformed hash or number
// is a 400 with the text of the parse error's conversion into an
// HttpError; a lookup that finds nothing is a 404 with the route's own
// text. electrs parses every parameter of a route before it looks
// anything up, so a route with a malformed parameter is a 400 even if the
// block or transaction doesn't exist.

module {

  public type Error = {
    #invalidHex; // 400: a hash isn't 64 hex digits
    #invalidNumber; // 400: a number isn't decimal digits
    #blockNotFound; // 404: no block with that hash or at that height
    #txNotFound; // 404: `/tx/:txid/hex`, `/raw` for an unknown txid
    #txNotFoundOrUnconfirmed; // 404: the Merkle proofs of an unknown or unconfirmed txid
    #txIndexOutOfRange; // 404: `/block/:hash/txid/:index` past the last
  };

  public func status(e : Error) : Nat16 = switch (e) {
    case (#invalidHex or #invalidNumber) 400;
    case (#blockNotFound or #txNotFound or #txNotFoundOrUnconfirmed or #txIndexOutOfRange) 404;
  };

  public func text(e : Error) : Text = switch (e) {
    case (#invalidHex) "Invalid hex string";
    case (#invalidNumber) "Invalid number";
    case (#blockNotFound) "Block not found";
    case (#txNotFound) "Transaction not found";
    case (#txNotFoundOrUnconfirmed) "Transaction not found or is unconfirmed";
    case (#txIndexOutOfRange) "tx index out of range";
  };

};
