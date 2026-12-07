// What Esplora's routes return, as plain records: a block
// (`/block/:hash`, `/blocks`), a block's status (`/block/:hash/status`), a
// transaction (`/tx/:txid`, for a coinbase), its status
// (`/tx/:txid/status`) and a Merkle proof (`/tx/:txid/merkle-proof`).
// `Json` writes them in Esplora's form.
//
// The reference is electrs (Blockstream/electrs, branch new-index,
// src/rest.rs) as blockstream.info serves it. Fields are named after
// Esplora's, in lowerCamelCase.
//
// All hashes are 32 bytes in Bitcoin's internal byte order; the writers
// turn them into display hex.

import BitcoinTx "mo:bitcoin-primitives/Tx";

module {

  // `/block/:hash`, electrs's BlockValue, in its field order. `difficulty`
  // isn't a field: the writer derives it from `bits`.
  //
  // Where this differs from blockstream.info: electrs always writes
  // `tx_count`, `size` and `weight`, and writes `"previousblockhash":null`
  // for genesis. Here a null leaves the field out: a server that doesn't
  // know a block's body or size yet says nothing rather than a wrong
  // number, and genesis has no `previousblockhash`.
  public type Block = {
    id : Blob; // the block hash
    height : Nat;
    version : Nat32;
    timestamp : Nat32;
    txCount : ?Nat;
    size : ?Nat;
    weight : ?Nat;
    merkleRoot : Blob;
    previousBlockHash : ?Blob;
    mediantime : Nat32;
    nonce : Nat32;
    bits : Nat32;
  };

  // `/block/:hash/status`, electrs's BlockStatus. `nextBest` is the next
  // block of the best chain, for a block in it that isn't the tip.
  public type BlockStatus = {
    inBestChain : Bool;
    height : Nat;
    nextBest : ?Blob;
  };

  // `/tx/:txid/status`, electrs's TransactionStatus: confirmed with the
  // block's height, hash and time, or not.
  public type TxStatus = {
    #unconfirmed;
    #confirmed : { blockHeight : Nat; blockHash : Blob; blockTime : Nat32 };
  };

  // `/tx/:txid`, electrs's TransactionValue: the transaction as
  // bitcoin-primitives parses it (`Tx.parse`), its txid, its fee and its
  // status. `Json.tx` derives the rest: each script's disassembly, an
  // output's `scriptpubkey_type` and address, whether an input is a
  // coinbase's.
  //
  // For a coinbase only, for now: its input spends nothing, so its
  // `prevout` is null and its fee 0. For any other transaction electrs
  // writes each input's spent output as `prevout` (and, for P2SH and P2WSH
  // spends, the inner scripts), and the fee from the spent amounts; that
  // needs the spent outputs, which this record doesn't carry yet.
  public type Tx = {
    txid : Blob;
    tx : BitcoinTx.Tx;
    fee : Nat;
    status : TxStatus;
  };

  // `/tx/:txid/merkle-proof`, Electrum's `blockchain.transaction.get_merkle`:
  // the sibling of each ancestor of the leaf at `pos`, lowest first (empty
  // for a block of one transaction).
  public type MerkleProof = {
    blockHeight : Nat;
    merkle : [Blob];
    pos : Nat;
  };

};
