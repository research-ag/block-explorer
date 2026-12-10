// The raw upload's per-block types (RawBlocks.mo): a block's bytes in the
// raw-transaction buffer, and how far its upload has got. In a module of
// their own so that BlockEngine.Engine can carry the blocks stored ahead
// of the one being applied ("Storing apart from applying" in
// docs/utxo-set-spec.md) without importing RawBlocks, which imports
// BlockEngine. The types are RawBlocks' as before; moving them changes no
// stable type.

module {

  // A block's bytes in the ring: its header and transaction count, then
  // its transactions, as in a serialized block. Positions are absolute
  // (bytes written since the ring was created); the ring offset is the
  // position mod the ring's size.
  public type BufEntry = {
    start : Nat64;
    // offsets[i]: where transaction i starts, from `start`. offsets[0] is
    // the length of the header and the count; offsets[i + 1] is set once
    // transaction i's length is known.
    offsets : [var Nat32];
    var complete : Nat; // transactions [0, complete) are in the ring
  };

  // A transaction longer than a piece (RawBlocks.PIECE), between its tail
  // and its head.
  public type Big = {
    length : Nat;
    next : Nat; // the next piece expected, back to front; 0 is the head
    trusted : Blob; // the midstate before piece `next + 1`
    // The locktime, the transaction's last 4 bytes. A tail of 1 to 3 bytes
    // holds only its end; the piece before the tail gives the rest.
    locktime : Blob;
    slot : Nat64; // absolute position of the transaction's first byte
  };

  // A block the raw upload stores: the block in progress (c + 1), or one
  // stored ahead of it.
  public type Progress = {
    hash : Blob;
    height : Nat;
    firstTx : Nat; // the index of its coinbase in the txid trie
    txCount : Nat;
    committed : Bool; // the coinbase has a witness commitment
    w : Blob;
    reserved : Blob;
    entry : BufEntry;
    var pos : Nat; // the next transaction expected
    var big : ?Big;
    var size : Nat; // sums over the transactions so far
    var stripped : Nat;
    var inputs : Nat; // the coinbase's input isn't counted
    var outputs : Nat;
  };

};
