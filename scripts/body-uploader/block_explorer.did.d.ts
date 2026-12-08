import type { Principal } from '@icp-sdk/core/principal';
import type { ActorMethod } from '@icp-sdk/core/agent';
import type { IDL } from '@icp-sdk/core/candid';

export interface BatchPushResult {
  'last_error' : [] | [string],
  'tip_height' : bigint,
  'accepted' : bigint,
}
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
export interface ChainView {
  'tip' : BlockInfo,
  'forks' : Array<Fork>,
  'siblings' : Array<BlockInfo>,
  'block' : [] | [BlockInfo],
  'total_blocks' : bigint,
}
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
export interface DumpEntry {
  'script' : Uint8Array | number[],
  'txid' : Uint8Array | number[],
  'vout' : bigint,
  'amount' : bigint,
}
export type Entry = { 'head' : Uint8Array | number[] } |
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
export interface Expected { 'raw' : RawNext, 'wtxids' : WtxidsNext }
export interface Fork {
  'branch_hash_be_hex' : string,
  'tip_height' : bigint,
  'tip_hash_be_hex' : string,
  'length' : bigint,
  'branch_height' : bigint,
}
export interface HttpResponse {
  'body' : Uint8Array | number[],
  'headers' : Array<[string, string]>,
  'streaming_strategy' : [] | [StreamingStrategy],
  'status_code' : number,
}
export interface LoadOk {
  'next' : bigint,
  'coins' : bigint,
  'count' : bigint,
  'complete' : boolean,
}
export interface Pin {
  'height' : bigint,
  'hash' : Uint8Array | number[],
  'count' : bigint,
  'root' : Uint8Array | number[],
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
export type RawNext = {
    'raw' : {
      'pos' : bigint,
      'hash' : Uint8Array | number[],
      'piece' : [] | [bigint],
    }
  } |
  { 'loading' : { 'chunk' : bigint, 'count' : bigint } } |
  { 'continue' : null } |
  { 'undo' : { 'hash' : Uint8Array | number[] } } |
  { 'invalidBlock' : { 'hash' : Uint8Array | number[] } } |
  { 'halted' : null } |
  {
    'waiting' : {
      'reason' : { 'txids' : null } |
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
export interface Request {
  'url' : string,
  'method' : string,
  'body' : Uint8Array | number[],
  'headers' : Array<[string, string]>,
}
export type Result = { 'ok' : WtxidOk } |
  { 'err' : string };
export type Result_1 = { 'ok' : RawOk } |
  { 'err' : string };
export type Result_10 = { 'ok' : LoadOk } |
  { 'err' : string };
export type Result_2 = { 'ok' : BatchPushResult } |
  { 'err' : string };
export type Result_3 = { 'ok' : PushOkHex } |
  { 'err' : string };
export type Result_4 = { 'ok' : PushOk } |
  { 'err' : string };
export type Result_5 = { 'ok' : null } |
  { 'err' : string };
export type Result_6 = { 'ok' : { 'accepted' : bigint } } |
  { 'err' : string };
export type Result_7 = { 'ok' : BodyChunkOk } |
  { 'err' : string };
export type Result_8 = { 'ok' : PushBodyOk } |
  { 'err' : string };
export type Result_9 = { 'ok' : BodyBatchResult } |
  { 'err' : string };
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
  'set' : [] | [Status__1],
  'wtxid_blocks' : bigint,
  'start_height' : bigint,
  'buffered_blocks' : bigint,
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
  'lag' : bigint,
  'log' : Status__2,
  'pin' : Pin,
  'set' : Stats,
  'loading' : [] | [{ 'next' : bigint, 'count' : bigint }],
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
export interface Status__2 {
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
export interface Token {
  'pos' : bigint,
  'hash' : Uint8Array | number[],
  'size' : bigint,
  'offset' : bigint,
  'route' : string,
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
export interface TxView {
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
export interface UploaderEntry { 'count' : bigint, 'uploader' : Principal }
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
  'continue_raw' : ActorMethod<[], Result_1>,
  'cycles_balance' : ActorMethod<[], bigint>,
  'dump_page' : ActorMethod<
    [boolean, bigint, bigint, bigint],
    { 'next' : bigint, 'entries' : Array<DumpEntry>, 'leaves' : bigint }
  >,
  'expected_next' : ActorMethod<[], Expected>,
  'find_tx' : ActorMethod<[string], [] | [TxView]>,
  'get_body' : ActorMethod<[bigint], [] | [BodyInfo]>,
  'get_by_hash' : ActorMethod<[string], [] | [BlockInfo]>,
  'get_coinbase' : ActorMethod<[bigint], [] | [Uint8Array | number[]]>,
  'get_fork_coinbase' : ActorMethod<[string], [] | [Uint8Array | number[]]>,
  'get_view' : ActorMethod<[[] | [bigint]], ChainView>,
  'have_hashes' : ActorMethod<[Array<string>], Array<boolean>>,
  'header_db_memory_stats' : ActorMethod<[], StableTrieStats>,
  'http_request' : ActorMethod<[Request], HttpResponse>,
  'http_request_streaming_callback' : ActorMethod<
    [Token],
    StreamingCallbackResponse
  >,
  'load_chunk' : ActorMethod<
    [bigint, Uint8Array | number[], Array<Uint8Array | number[]>],
    Result_10
  >,
  'lookup_txid' : ActorMethod<[Uint8Array | number[]], TxLocation>,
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
    Result_9
  >,
  'push_body' : ActorMethod<
    [
      Uint8Array | number[],
      Array<Uint8Array | number[]>,
      Uint8Array | number[],
    ],
    Result_8
  >,
  'push_body_chunk' : ActorMethod<
    [
      Uint8Array | number[],
      ChunkStart,
      Array<Uint8Array | number[]>,
      Array<Uint8Array | number[]>,
    ],
    Result_7
  >,
  'push_coinbases_backfill' : ActorMethod<
    [bigint, Array<Uint8Array | number[]>],
    Result_6
  >,
  'push_fork_coinbase' : ActorMethod<
    [Uint8Array | number[], Uint8Array | number[]],
    Result_5
  >,
  'push_header' : ActorMethod<[Uint8Array | number[]], Result_4>,
  'push_header_hex' : ActorMethod<[string], Result_3>,
  'push_headers' : ActorMethod<[Array<Uint8Array | number[]>], Result_2>,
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
  'rehash' : ActorMethod<[bigint, bigint], [] | [Uint8Array | number[]]>,
  'reorg_log' : ActorMethod<[bigint, bigint], Array<ReorgEvent>>,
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
