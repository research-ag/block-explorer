// Gate A: the types of block_explorer's Esplora.mo that Mempool.mo uses,
// copied as they are (origin/claude/mempool-hash-index, 529b159). The
// routes themselves aren't part of the prototype.
import Types "mo:esplora/Types";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import TxRecords "TxRecords";

module {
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
    // A read of the view stopped where the typed query's budget ran out:
    // what it and every read after it answer is incomplete (never, for
    // the routes).
    stopped : () -> Bool;
    doubleSpends : (lastSeen : ?Blob) -> ?[DoubleSpend];
    // Step 2f: the record of the transaction at F `f` (TxRecords), and
    // the height of the first block with records (null while there's none).
    record : (f : Nat) -> ?TxRecords.Record;
    recordsFrom : () -> ?Nat;
  };

  public type PoolTx = { tx : BitcoinTx.Tx; prevouts : [?Types.TxOut]; fee : Nat };

  public type PoolEntry = { raw : Blob; fee : Nat; first_seen : Int; vsize : Nat; prevouts : [Types.TxOut] };

  public type ProjectedBlock = { vsize : Nat; count : Nat; fees : Nat; min_rate : Nat; max_rate : Nat; full : Bool; dropped : ?Nat };

  public type TxView = { package_fee : Nat; package_vsize : Nat; counted : Bool; in_front : ?Nat; projected : ?Nat };

  public type Estimate = { target : Nat; rate : Nat };

  public type MempoolInfo = { count : Nat; vsize : Nat; fees : Nat; histogram : [(Nat, Nat)] };

  public type ScriptMempool = { funded_count : Nat; funded_sum : Nat; spent_count : Nat; spent_sum : Nat; tx_count : Nat; txids : [Blob] };

  public type Relation = { #fee_bump; #double_spend };

  public type Loss = { by : Blob; height : ?Nat; via : ?Blob };

  public type ConflictStatus = {
    #pending;
    #replaced : Loss;
    #double_spent : Loss;
    #confirmed : { height : Nat };
  };

  public type VersionState = { #pending; #outranked; #confirmed : { height : Nat }; #lost };

  public type Version = {
    txid : Blob;
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
    value : Nat;
    relation : Relation;
    state : VersionState;
  };

  public type Conflicts = {
    status : ConflictStatus;
    core_would_refuse : Bool;
    replaces : [Blob];
    replaced_by : ?Blob;
    versions : [Version];
  };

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

  public type Rbf = { tree : ?RbfNode; replaces : [Blob] };

  public type Replacement = {
    txid : Blob;
    replaces : [Blob];
    double_spend : Bool;
    core_would_refuse : Bool;
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
  };

  public type DoubleSpend = {
    txid : Blob;
    by : Blob;
    block_height : ?Nat;
    status : { #double_spent; #confirmed; #pending };
    first_seen : Int;
    fee : Nat;
    vsize : Nat;
    value : Nat;
  };

  public type PoolRecent = { txid : Blob; fee : Nat; vsize : Nat; value : Nat; first_seen : Int };
};
