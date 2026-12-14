import type { Principal } from '@icp-sdk/core/principal';
import type { ActorMethod } from '@icp-sdk/core/agent';
import type { IDL } from '@icp-sdk/core/candid';

export interface Applying {
  'last_error' : [] | [{ 'time' : bigint, 'message' : string }],
  'running_since' : [] | [bigint],
  'steps' : bigint,
  'work_pending' : boolean,
  'last_failed_check' : [] | [{ 'time' : bigint, 'message' : string }],
  'last_step' : [] | [bigint],
}
export interface Band { 'vsize' : bigint, 'count' : bigint, 'rate' : bigint }
export interface BatchPushResult {
  'last_error' : [] | [string],
  'tip_height' : bigint,
  'accepted' : bigint,
}
export interface BlockDetail {
  'txs' : [] | [{ 'ok' : TxPage } | { 'err' : Error }],
  'info' : BlockInfo,
  'siblings' : Array<BlockInfo>,
  'summary' : BlockSummary,
  'mediantime' : number,
}
export type BlockId = { 'tip' : null } |
  { 'height' : bigint } |
  { 'hash' : Uint8Array | number[] };
export interface BlockInfo {
  'height' : bigint,
  'difficulty_x1e8' : bigint,
  'prev_hash_be_hex' : string,
  'hash_be_hex' : string,
  'bits' : number,
  'time' : number,
  'is_canonical' : boolean,
  'witness' : BlockWitness,
  'coinbase_scriptsig' : [] | [Uint8Array | number[]],
  'version' : number,
  'nonce' : number,
  'first_seen' : number,
  'merkle_root_be_hex' : string,
  'uploader' : Principal,
  'cum_work' : bigint,
}
export interface BlockSummary {
  'weight' : [] | [bigint],
  'height' : bigint,
  'fees' : [] | [Fees],
  'hash' : Uint8Array | number[],
  'size' : [] | [bigint],
  'time' : number,
  'tx_count' : [] | [bigint],
}
export type BlockWitness = { 'none' : null } |
  {
    'committed' : {
      'w' : Uint8Array | number[],
      'reserved' : Uint8Array | number[],
    }
  } |
  { 'uncommitted' : null };
export interface BodyBatchResult {
  'last_error' : [] | [string],
  'duplicate' : bigint,
  'accepted' : bigint,
}
export interface BodyChunkOk {
  'height' : bigint,
  'offset' : bigint,
  'complete' : boolean,
  'first_tx_index' : bigint,
}
export interface BodyInfo {
  'height' : bigint,
  'canonical_indexed' : boolean,
  'tx_count' : bigint,
  'first_tx_index' : bigint,
}
export interface ChainInfo {
  'tip' : BlockInfo,
  'forks' : Array<Fork>,
  'txids' : TxidStatus,
  'txid_tip' : TxidTip,
  'total_blocks' : bigint,
}
export interface ChainView {
  'tip' : BlockInfo,
  'forks' : Array<Fork>,
  'siblings' : Array<BlockInfo>,
  'block' : [] | [BlockInfo],
  'total_blocks' : bigint,
}
export type Check = {
    'ecdsa' : {
      'key' : Uint8Array | number[],
      'sig' : Uint8Array | number[],
      'sighash' : Uint8Array | number[],
    }
  } |
  {
    'schnorr' : {
      'key' : Uint8Array | number[],
      'sig' : Uint8Array | number[],
      'sighash' : Uint8Array | number[],
    }
  } |
  {
    'taptweak' : {
      'odd' : boolean,
      'output' : Uint8Array | number[],
      'tweak' : Uint8Array | number[],
      'internal' : Uint8Array | number[],
    }
  } |
  {
    'multisig' : {
      'keys' : Array<Uint8Array | number[]>,
      'sigs' : Array<Signed>,
    }
  };
export interface CheckPage {
  'errs' : Array<string>,
  'next' : bigint,
  'walk' : [] | [Walk],
  'leaves' : bigint,
  'flagged' : bigint,
  'listed' : bigint,
}
export type ChunkStart = { 'offset' : bigint } |
  { 'coinbase_tx' : Uint8Array | number[] };
export interface CoinbaseBackfillStatus {
  'canonical_tip' : bigint,
  'cursor' : bigint,
  'region_bytes' : bigint,
  'complete' : boolean,
}
export type ConflictStatus = { 'replaced' : Loss } |
  { 'pending' : null } |
  { 'double_spent' : Loss } |
  { 'confirmed' : { 'height' : bigint } };
export interface Conflicts {
  'status' : ConflictStatus,
  'replaces' : Array<Uint8Array | number[]>,
  'core_would_refuse' : boolean,
  'replaced_by' : [] | [Uint8Array | number[]],
  'versions' : Array<Version>,
}
export interface Cursor { 'input' : bigint, 'position' : bigint }
export interface DoubleSpend {
  'by' : Uint8Array | number[],
  'fee' : bigint,
  'status' : { 'pending' : null } |
    { 'double_spent' : null } |
    { 'confirmed' : null },
  'value' : bigint,
  'vsize' : bigint,
  'txid' : Uint8Array | number[],
  'first_seen' : bigint,
  'block_height' : [] | [bigint],
}
export interface DumpEntry {
  'script' : Uint8Array | number[],
  'txid' : Uint8Array | number[],
  'vout' : bigint,
  'amount' : bigint,
}
export type Entry = { 'mempool' : null } |
  { 'head' : Uint8Array | number[] } |
  {
    'middle' : {
      'bytes' : Uint8Array | number[],
      'midstate' : Uint8Array | number[],
    }
  } |
  {
    'tail' : {
      'length' : bigint,
      'bytes' : Uint8Array | number[],
      'midstate' : Uint8Array | number[],
    }
  } |
  { 'whole' : Uint8Array | number[] };
export type Error = { 'internal' : string } |
  { 'invalid' : string } |
  { 'not_found' : string } |
  { 'too_large' : string } |
  { 'unavailable' : string };
export interface Estimate { 'rate' : bigint, 'target' : bigint }
export interface Expected { 'raw' : RawNext, 'wtxids' : WtxidsNext }
export interface Fees { 'total' : bigint, 'rates' : Array<bigint> }
export interface Fork {
  'branch_hash_be_hex' : string,
  'tip_height' : bigint,
  'tip_hash_be_hex' : string,
  'length' : bigint,
  'branch_height' : bigint,
}
export interface HeldBitmap {
  'held' : Uint8Array | number[],
  'instructions' : bigint,
}
export interface HttpResponse {
  'body' : Uint8Array | number[],
  'headers' : Array<[string, string]>,
  'streaming_strategy' : [] | [StreamingStrategy],
  'status_code' : number,
}
export interface Info {
  'fee' : bigint,
  'weight' : bigint,
  'status' : { 'pending' : null } |
    { 'confirmed' : { 'height' : bigint, 'same_witness' : [] | [boolean] } },
  'vsize' : bigint,
  'size' : bigint,
  'txid' : Uint8Array | number[],
  'view' : [] | [TxView],
  'children' : Array<Uint8Array | number[]>,
  'conflicts' : [] | [Conflicts],
  'first_seen' : bigint,
  'wtxid' : Uint8Array | number[],
  'parents' : Array<Uint8Array | number[]>,
}
export interface Input {
  'result' : { 'ok' : Array<Check> } |
    { 'err' : string },
  'kind' : string,
  'instructions' : bigint,
}
export interface Input__1 {
  'prevout' : [] | [TxOut],
  'script_sig' : Uint8Array | number[],
  'prev_txid' : Uint8Array | number[],
  'prev_vout' : number,
  'witness' : Array<Uint8Array | number[]>,
  'sequence' : number,
}
export interface LoadOk {
  'next' : bigint,
  'coins' : bigint,
  'count' : bigint,
  'complete' : boolean,
}
export interface Loss {
  'by' : Uint8Array | number[],
  'via' : [] | [Uint8Array | number[]],
  'height' : [] | [bigint],
}
export interface Mempool { 'count' : bigint, 'recent' : Array<Recent> }
export interface MempoolBlocks {
  'blocks' : Array<ProjectedBlock>,
  'estimates' : Array<Estimate>,
}
export interface MempoolStatus {
  'cap' : bigint,
  'dropped' : bigint,
  'returning' : bigint,
  'expired' : bigint,
  'trimmed' : bigint,
  'vsize' : bigint,
  'calls' : bigint,
  'admitted' : bigint,
  'fees' : bigint,
  'gone' : bigint,
  'count' : bigint,
  'evicted' : bigint,
  'reentry' : {
    'last_error' : [] | [{ 'time' : bigint, 'message' : string }],
    'held' : boolean,
  },
  'returning_untried' : bigint,
  'gone_bytes' : bigint,
  'rejected' : bigint,
  'double_spends_dropped' : bigint,
  'bytes' : bigint,
  'double_spends_bytes' : bigint,
  'reentered' : bigint,
  'removed' : bigint,
  'double_spends' : bigint,
}
export interface Minute { 'vsize' : bigint, 'count' : bigint, 'start' : bigint }
export interface Outpoint { 'txid' : Uint8Array | number[], 'vout' : number }
export interface Output {
  'value' : bigint,
  'script' : Uint8Array | number[],
  'spent' : [] | [boolean],
  'spender' : [] | [Spender],
}
export interface Page {
  'total' : bigint,
  'rows' : Array<Row>,
  'offset' : bigint,
}
export type Pending = { 'seconds' : bigint } |
  { 'longer' : null } |
  { 'not_seen' : null };
export interface Pin {
  'height' : bigint,
  'hash' : Uint8Array | number[],
  'count' : bigint,
  'root' : Uint8Array | number[],
}
export interface ProjectedBlock {
  'dropped' : [] | [bigint],
  'max_rate' : bigint,
  'vsize' : bigint,
  'fees' : bigint,
  'full' : boolean,
  'count' : bigint,
  'min_rate' : bigint,
}
export interface PushBodyOk {
  'height' : bigint,
  'canonical_indexed' : boolean,
  'duplicate' : boolean,
  'tx_count' : bigint,
  'first_tx_index' : bigint,
}
export interface PushOk {
  'height' : bigint,
  'hash' : Uint8Array | number[],
  'is_canonical' : boolean,
  'reorg_depth' : bigint,
}
export interface PushOkHex {
  'height' : bigint,
  'hash_be_hex' : string,
  'is_canonical' : boolean,
  'reorg_depth' : bigint,
}
export interface QueryRequest {
  'mempool_page' : [] | [
    {
      'descending' : boolean,
      'sort' : Sort,
      'offset' : bigint,
      'limit' : bigint,
    }
  ],
  'txs' : [] | [Array<Uint8Array | number[]>],
  'mempool' : [] | [null],
  'chain' : [] | [null],
  'script' : [] | [
    {
      'max' : [] | [bigint],
      'after' : [] | [Outpoint],
      'script' : Uint8Array | number[],
    }
  ],
  'sync' : [] | [null],
  'uploaders' : [] | [bigint],
  'blocks' : [] | [{ 'from' : [] | [bigint], 'count' : bigint }],
  'mempool_summary' : [] | [null],
  'block' : [] | [
    { 'id' : BlockId, 'txs' : [] | [{ 'max' : bigint, 'start' : bigint }] }
  ],
  'mempool_blocks' : [] | [null],
  'double_spends' : [] | [{ 'after' : [] | [Uint8Array | number[]] }],
}
export interface QueryResponse {
  'mempool_page' : [] | [Page],
  'tip' : {
    'height' : bigint,
    'hash' : Uint8Array | number[],
    'time' : number,
  },
  'txs' : [] | [{ 'ok' : Array<Tx> } | { 'err' : Error }],
  'mempool' : [] | [Mempool],
  'chain' : [] | [ChainInfo],
  'script' : [] | [{ 'ok' : ScriptUtxos } | { 'err' : Error }],
  'sync' : [] | [SyncInfo],
  'uploaders' : [] | [Array<UploaderEntry>],
  'blocks' : [] | [Array<BlockSummary>],
  'mempool_summary' : [] | [Summary],
  'block' : [] | [{ 'ok' : BlockDetail } | { 'err' : Error }],
  'mempool_blocks' : [] | [MempoolBlocks],
  'state_time' : bigint,
  'double_spends' : [] | [{ 'ok' : Array<DoubleSpend> } | { 'err' : Error }],
}
export type RawNext = {
    'raw' : {
      'pos' : bigint,
      'hash' : Uint8Array | number[],
      'piece' : [] | [bigint],
    }
  } |
  { 'loading' : { 'chunk' : bigint, 'count' : bigint } } |
  { 'undo' : { 'hash' : Uint8Array | number[] } } |
  { 'invalidBlock' : { 'hash' : Uint8Array | number[] } } |
  { 'halted' : null } |
  {
    'waiting' : {
      'reason' : { 'txids' : null } |
        { 'applying' : null } |
        { 'start' : null } |
        { 'wtxids' : null } |
        { 'coinbase' : null } |
        { 'depth' : null },
    }
  };
export interface RawOk {
  'pos' : bigint,
  'height' : bigint,
  'complete' : boolean,
  'piece' : [] | [bigint],
}
export interface Recent {
  'fee' : bigint,
  'value' : bigint,
  'vsize' : bigint,
  'txid' : Uint8Array | number[],
  'first_seen' : bigint,
}
export type Relation = { 'double_spend' : null } |
  { 'fee_bump' : null };
export interface ReorgEvent {
  'time' : bigint,
  'old_tip_height' : bigint,
  'old_tip_hash_be_hex' : string,
  'fork_length' : bigint,
  'new_tip_height' : bigint,
  'common_height' : bigint,
  'new_tip_hash_be_hex' : string,
  'displaced' : bigint,
}
export interface Reply {
  'txs' : Array<TxChecks>,
  'height' : bigint,
  'flags' : number,
  'hash' : Uint8Array | number[],
  'next' : [] | [Cursor],
}
export interface Request {
  'tx' : { 'txid' : Uint8Array | number[] } |
    { 'block' : { 'id' : BlockId, 'max' : bigint, 'position' : bigint } },
  'flags' : [] | [number],
  'input' : bigint,
}
export interface Request__1 {
  'url' : string,
  'method' : string,
  'body' : Uint8Array | number[],
  'headers' : Array<[string, string]>,
}
export type Response = { 'ok' : Reply } |
  { 'err' : Error };
export type Result = { 'ok' : WtxidOk } |
  { 'err' : string };
export type Result_1 = { 'ok' : RawOk } |
  { 'err' : string };
export type Result_10 = { 'ok' : BodyBatchResult } |
  { 'err' : string };
export type Result_11 = { 'ok' : LoadOk } |
  { 'err' : string };
export type Result_2 = { 'ok' : Array<Verdict> } |
  { 'err' : string };
export type Result_3 = { 'ok' : BatchPushResult } |
  { 'err' : string };
export type Result_4 = { 'ok' : PushOkHex } |
  { 'err' : string };
export type Result_5 = { 'ok' : PushOk } |
  { 'err' : string };
export type Result_6 = { 'ok' : null } |
  { 'err' : string };
export type Result_7 = { 'ok' : { 'accepted' : bigint } } |
  { 'err' : string };
export type Result_8 = { 'ok' : BodyChunkOk } |
  { 'err' : string };
export type Result_9 = { 'ok' : PushBodyOk } |
  { 'err' : string };
export interface Row {
  'fee' : bigint,
  'value' : bigint,
  'vsize' : bigint,
  'txid' : Uint8Array | number[],
  'first_seen' : bigint,
  'block' : [] | [bigint],
}
export interface ScriptMempool {
  'funded_sum' : bigint,
  'txids' : Array<Uint8Array | number[]>,
  'funded_count' : bigint,
  'spent_sum' : bigint,
  'tx_count' : bigint,
  'spent_count' : bigint,
}
export interface ScriptUtxos {
  'height' : bigint,
  'balance' : bigint,
  'mempool' : [] | [ScriptMempool],
  'in_progress' : [] | [bigint],
  'next' : [] | [Outpoint],
  'count' : bigint,
  'utxos' : Array<Utxo>,
}
export interface SetStatus {
  'lag' : bigint,
  'log' : Status__1,
  'pin' : Pin,
  'set' : Stats,
  'loading' : [] | [{ 'next' : bigint, 'count' : bigint }],
  'applying' : Applying,
  'outputs_applied' : bigint,
  'in_progress' : [] | [
    {
      'height' : bigint,
      'output' : [] | [bigint],
      'hash' : Uint8Array | number[],
      'applied' : bigint,
      'tx_count' : bigint,
      'input' : [] | [bigint],
    }
  ],
  'halted' : [] | [string],
  'inputs_applied' : bigint,
  'blocks_applied' : bigint,
  'loaded_coins' : bigint,
}
export interface Signed {
  'sig' : Uint8Array | number[],
  'sighash' : Uint8Array | number[],
}
export type Sort = { 'vsize' : null } |
  { 'fee_rate' : null } |
  { 'first_seen' : null };
export interface Spender {
  'vin' : bigint,
  'height' : [] | [bigint],
  'txid' : Uint8Array | number[],
}
export interface StableTrieStats {
  'byte_size' : bigint,
  'node_count' : bigint,
  'leaf_count' : bigint,
}
export interface Stats {
  'high' : bigint,
  'large' : bigint,
  'addressesOther' : bigint,
  'utxos' : bigint,
  'addresses20' : bigint,
  'allocPages' : bigint,
}
export interface Status {
  'set' : [] | [SetStatus],
  'wtxid_blocks' : bigint,
  'stored' : [] | [{ 'height' : bigint, 'hash' : Uint8Array | number[] }],
  'start_height' : bigint,
  'buffered_blocks' : bigint,
  'mempool' : [] | [MempoolStatus],
  'records' : bigint,
  'in_progress' : [] | [
    {
      'pos' : bigint,
      'height' : bigint,
      'hash' : Uint8Array | number[],
      'tx_count' : bigint,
      'piece' : [] | [bigint],
    }
  ],
  'newest' : [] | [{ 'height' : bigint, 'hash' : Uint8Array | number[] }],
  'invalid_block' : [] | [Uint8Array | number[]],
  'halted' : boolean,
  'ring_position' : bigint,
}
export interface Status__1 {
  'floor' : bigint,
  'window_bytes' : bigint,
  'window' : bigint,
  'blocks_undone' : bigint,
  'blocks_dropped' : bigint,
  'pending_frees' : bigint,
  'undoing' : [] | [Uint8Array | number[]],
}
export interface StreamingCallbackResponse {
  'token' : [] | [Token],
  'body' : Uint8Array | number[],
}
export type StreamingStrategy = {
    'Callback' : { 'token' : Token, 'callback' : [Principal, string] }
  };
export interface Summary {
  'incoming' : Array<Minute>,
  'vsize' : bigint,
  'fees' : bigint,
  'count' : bigint,
  'bands' : Array<Band>,
  'bytes' : bigint,
  'oldest' : [] | [bigint],
}
export interface SyncInfo {
  'status' : Status,
  'expected' : Expected,
  'spent_index_from' : [] | [bigint],
  'cycles' : bigint,
  'records_from' : [] | [bigint],
  'rates_from' : [] | [bigint],
}
export interface Token {
  'pos' : bigint,
  'hash' : Uint8Array | number[],
  'size' : bigint,
  'offset' : bigint,
  'route' : string,
}
export interface Tx {
  'fee' : [] | [bigint],
  'forks' : Array<TxBlock>,
  'mempool' : [] | [Unconfirmed],
  'prevouts_missing' : [] | [Error],
  'body' : { 'ok' : TxBody } |
    { 'err' : Error },
  'txid' : Uint8Array | number[],
  'conflicts' : [] | [Conflicts],
  'spent_missing' : [] | [Error],
  'block' : [] | [TxBlock],
  'index' : [] | [bigint],
  'record' : [] | [{ 'ok' : TxRecord } | { 'err' : Error }],
}
export interface TxBlock {
  'height' : bigint,
  'hash' : Uint8Array | number[],
  'time' : number,
  'position' : bigint,
}
export interface TxBody {
  'weight' : bigint,
  'size' : bigint,
  'version' : number,
  'inputs' : Array<Input__1>,
  'locktime' : number,
  'outputs' : Array<Output>,
}
export interface TxChecks {
  'weight' : bigint,
  'input_count' : bigint,
  'context' : bigint,
  'read' : bigint,
  'size' : bigint,
  'txid' : Uint8Array | number[],
  'start' : bigint,
  'inputs' : Array<Input>,
  'position' : bigint,
}
export interface TxLocation {
  'canonical_height' : [] | [bigint],
  'fork_block_hashes_be' : Array<string>,
}
export interface TxOccurrence {
  'height' : bigint,
  'block_time' : number,
  'is_canonical' : boolean,
  'position' : bigint,
  'block_hash_be_hex' : string,
}
export interface TxOut { 'value' : bigint, 'script' : Uint8Array | number[] }
export interface TxPage {
  'txs' : Array<Tx>,
  'next' : [] | [bigint],
  'start' : bigint,
}
export interface TxRecord {
  'rbf' : boolean,
  'replaced' : bigint,
  'pending' : Pending,
  'double_spend' : boolean,
  'other_witness' : boolean,
}
export interface TxView {
  'package_fee' : bigint,
  'counted' : boolean,
  'package_vsize' : bigint,
  'in_front' : [] | [bigint],
  'projected' : [] | [bigint],
}
export interface TxView__1 {
  'txid_be_hex' : string,
  'occurrences' : Array<TxOccurrence>,
  'canonical_index' : [] | [bigint],
}
export interface TxidStatus {
  'txid_tip_time' : [] | [number],
  'total_txids' : bigint,
  'txid_height' : [] | [bigint],
}
export interface TxidTip { 'height' : bigint, 'offset' : bigint }
export interface Unconfirmed {
  'vsize' : bigint,
  'view' : [] | [TxView],
  'first_seen' : bigint,
}
export interface UploaderEntry { 'count' : bigint, 'uploader' : Principal }
export interface Utxo {
  'height' : bigint,
  'value' : bigint,
  'txid' : Uint8Array | number[],
  'vout' : number,
}
export interface Verdict {
  'txid' : Uint8Array | number[],
  'outcome' : { 'ok' : bigint } |
    { 'admitted' : null } |
    { 'rejected' : string } |
    { 'known' : null },
}
export interface Version {
  'fee' : bigint,
  'value' : bigint,
  'relation' : Relation,
  'vsize' : bigint,
  'txid' : Uint8Array | number[],
  'state' : VersionState,
  'first_seen' : bigint,
}
export type VersionState = { 'outranked' : null } |
  { 'pending' : null } |
  { 'lost' : null } |
  { 'confirmed' : { 'height' : bigint } };
export interface Walk {
  'sum' : bigint,
  'last' : [] | [[bigint, bigint]],
  'link' : number,
  'walked' : bigint,
}
export interface WtxidOk {
  'height' : bigint,
  'offset' : bigint,
  'complete' : boolean,
}
export type WtxidStart = {
    'first' : {
      'w' : Uint8Array | number[],
      'reserved' : Uint8Array | number[],
    }
  } |
  { 'offset' : bigint };
export type WtxidsNext = {
    'loading' : { 'chunk' : bigint, 'count' : bigint }
  } |
  { 'wtxids' : { 'hash' : Uint8Array | number[], 'offset' : bigint } } |
  { 'halted' : null } |
  {
    'waiting' : {
      'reason' : { 'txids' : null } |
        { 'ahead' : null } |
        { 'start' : null } |
        { 'coinbase' : null },
    }
  };
export interface _SERVICE {
  'block_txids' : ActorMethod<[string, bigint, bigint], Array<string>>,
  'blocks_by_uploader' : ActorMethod<
    [Principal, bigint, bigint],
    Array<BlockInfo>
  >,
  'bodies_next_height' : ActorMethod<[], bigint>,
  'check_page' : ActorMethod<[boolean, bigint, bigint, [] | [Walk]], CheckPage>,
  'check_totals' : ActorMethod<[bigint, bigint], Array<string>>,
  'coinbase_backfill_status' : ActorMethod<[], CoinbaseBackfillStatus>,
  'cycles_balance' : ActorMethod<[], bigint>,
  'dump_page' : ActorMethod<
    [boolean, bigint, bigint, bigint],
    { 'next' : bigint, 'entries' : Array<DumpEntry>, 'leaves' : bigint }
  >,
  'expected_next' : ActorMethod<[], Expected>,
  'find_tx' : ActorMethod<[string], [] | [TxView__1]>,
  'get' : ActorMethod<[QueryRequest], QueryResponse>,
  'get_body' : ActorMethod<[bigint], [] | [BodyInfo]>,
  'get_by_hash' : ActorMethod<[string], [] | [BlockInfo]>,
  'get_coinbase' : ActorMethod<[bigint], [] | [Uint8Array | number[]]>,
  'get_fork_coinbase' : ActorMethod<[string], [] | [Uint8Array | number[]]>,
  'get_view' : ActorMethod<[[] | [bigint]], ChainView>,
  'have_hashes' : ActorMethod<[Array<string>], Array<boolean>>,
  'header_db_memory_stats' : ActorMethod<[], StableTrieStats>,
  'http_request' : ActorMethod<[Request__1], HttpResponse>,
  'http_request_streaming_callback' : ActorMethod<
    [Token],
    StreamingCallbackResponse
  >,
  'load_chunk' : ActorMethod<
    [bigint, Uint8Array | number[], Array<Uint8Array | number[]>],
    Result_11
  >,
  'lookup_txid' : ActorMethod<[Uint8Array | number[]], TxLocation>,
  'mempool_entry' : ActorMethod<[Uint8Array | number[]], [] | [Info]>,
  'mempool_inspect' : ActorMethod<
    [Array<Uint8Array | number[]>],
    { 'instructions' : bigint, 'passes' : boolean }
  >,
  'mempool_precheck' : ActorMethod<[Array<Uint8Array | number[]>], Result_2>,
  'mempool_txids' : ActorMethod<
    [[] | [Uint8Array | number[]], bigint],
    {
      'txids' : Array<Uint8Array | number[]>,
      'next' : [] | [Uint8Array | number[]],
    }
  >,
  'push_bodies' : ActorMethod<
    [
      Array<
        [
          Uint8Array | number[],
          Array<Uint8Array | number[]>,
          Uint8Array | number[],
        ]
      >,
    ],
    Result_10
  >,
  'push_body' : ActorMethod<
    [
      Uint8Array | number[],
      Array<Uint8Array | number[]>,
      Uint8Array | number[],
    ],
    Result_9
  >,
  'push_body_chunk' : ActorMethod<
    [
      Uint8Array | number[],
      ChunkStart,
      Array<Uint8Array | number[]>,
      Array<Uint8Array | number[]>,
    ],
    Result_8
  >,
  'push_coinbases_backfill' : ActorMethod<
    [bigint, Array<Uint8Array | number[]>],
    Result_7
  >,
  'push_fork_coinbase' : ActorMethod<
    [Uint8Array | number[], Uint8Array | number[]],
    Result_6
  >,
  'push_header' : ActorMethod<[Uint8Array | number[]], Result_5>,
  'push_header_hex' : ActorMethod<[string], Result_4>,
  'push_headers' : ActorMethod<[Array<Uint8Array | number[]>], Result_3>,
  'push_mempool' : ActorMethod<[Array<Uint8Array | number[]>], Result_2>,
  'push_raw' : ActorMethod<
    [Uint8Array | number[], bigint, Array<Entry>],
    Result_1
  >,
  'push_wtxids' : ActorMethod<
    [
      Uint8Array | number[],
      WtxidStart,
      Array<Uint8Array | number[]>,
      Array<Uint8Array | number[]>,
    ],
    Result
  >,
  'raw_held' : ActorMethod<[Uint8Array | number[]], [] | [HeldBitmap]>,
  'rehash' : ActorMethod<[bigint, bigint], [] | [Uint8Array | number[]]>,
  'reorg_log' : ActorMethod<[bigint, bigint], Array<ReorgEvent>>,
  'resume' : ActorMethod<[], boolean>,
  'script_checks' : ActorMethod<[Request], Response>,
  'status' : ActorMethod<[], Status>,
  'total_indexed_txids' : ActorMethod<[], bigint>,
  'tx_count_of' : ActorMethod<[bigint], [] | [bigint]>,
  'tx_count_of_hash' : ActorMethod<[string], [] | [bigint]>,
  'txid_at_index' : ActorMethod<[bigint], [] | [string]>,
  'txid_status' : ActorMethod<[], TxidStatus>,
  'txid_tip' : ActorMethod<[], TxidTip>,
  'uploader_leaderboard' : ActorMethod<[bigint], Array<UploaderEntry>>,
}
export declare const idlFactory: IDL.InterfaceFactory;
export declare const init: (args: { IDL: typeof IDL }) => IDL.Type[];
