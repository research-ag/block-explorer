export const idlFactory = ({ IDL }) => {
  const BlockWitness = IDL.Variant({
    'none' : IDL.Null,
    'committed' : IDL.Record({
      'w' : IDL.Vec(IDL.Nat8),
      'reserved' : IDL.Vec(IDL.Nat8),
    }),
    'uncommitted' : IDL.Null,
  });
  const BlockInfo = IDL.Record({
    'height' : IDL.Nat,
    'difficulty_x1e8' : IDL.Nat,
    'prev_hash_be_hex' : IDL.Text,
    'hash_be_hex' : IDL.Text,
    'bits' : IDL.Nat32,
    'time' : IDL.Nat32,
    'is_canonical' : IDL.Bool,
    'witness' : BlockWitness,
    'coinbase_scriptsig' : IDL.Opt(IDL.Vec(IDL.Nat8)),
    'version' : IDL.Nat32,
    'nonce' : IDL.Nat32,
    'first_seen' : IDL.Nat32,
    'merkle_root_be_hex' : IDL.Text,
    'uploader' : IDL.Principal,
    'cum_work' : IDL.Nat,
  });
  const Walk = IDL.Record({
    'sum' : IDL.Nat,
    'last' : IDL.Opt(IDL.Tuple(IDL.Nat, IDL.Nat)),
    'link' : IDL.Nat32,
    'walked' : IDL.Nat,
  });
  const CheckPage = IDL.Record({
    'errs' : IDL.Vec(IDL.Text),
    'next' : IDL.Nat,
    'walk' : IDL.Opt(Walk),
    'leaves' : IDL.Nat,
    'flagged' : IDL.Nat,
    'listed' : IDL.Nat,
  });
  const CoinbaseBackfillStatus = IDL.Record({
    'canonical_tip' : IDL.Nat,
    'cursor' : IDL.Nat,
    'region_bytes' : IDL.Nat64,
    'complete' : IDL.Bool,
  });
  const DumpEntry = IDL.Record({
    'script' : IDL.Vec(IDL.Nat8),
    'txid' : IDL.Vec(IDL.Nat8),
    'vout' : IDL.Nat,
    'amount' : IDL.Nat,
  });
  const RawNext = IDL.Variant({
    'raw' : IDL.Record({
      'pos' : IDL.Nat,
      'hash' : IDL.Vec(IDL.Nat8),
      'piece' : IDL.Opt(IDL.Nat),
    }),
    'loading' : IDL.Record({ 'chunk' : IDL.Nat, 'count' : IDL.Nat }),
    'undo' : IDL.Record({ 'hash' : IDL.Vec(IDL.Nat8) }),
    'invalidBlock' : IDL.Record({ 'hash' : IDL.Vec(IDL.Nat8) }),
    'halted' : IDL.Null,
    'waiting' : IDL.Record({
      'reason' : IDL.Variant({
        'txids' : IDL.Null,
        'applying' : IDL.Null,
        'start' : IDL.Null,
        'wtxids' : IDL.Null,
        'coinbase' : IDL.Null,
        'depth' : IDL.Null,
      }),
    }),
  });
  const WtxidsNext = IDL.Variant({
    'loading' : IDL.Record({ 'chunk' : IDL.Nat, 'count' : IDL.Nat }),
    'wtxids' : IDL.Record({ 'hash' : IDL.Vec(IDL.Nat8), 'offset' : IDL.Nat }),
    'halted' : IDL.Null,
    'waiting' : IDL.Record({
      'reason' : IDL.Variant({
        'txids' : IDL.Null,
        'ahead' : IDL.Null,
        'start' : IDL.Null,
        'coinbase' : IDL.Null,
      }),
    }),
  });
  const Expected = IDL.Record({ 'raw' : RawNext, 'wtxids' : WtxidsNext });
  const TxOccurrence = IDL.Record({
    'height' : IDL.Nat,
    'block_time' : IDL.Nat32,
    'is_canonical' : IDL.Bool,
    'position' : IDL.Nat,
    'block_hash_be_hex' : IDL.Text,
  });
  const TxView__1 = IDL.Record({
    'txid_be_hex' : IDL.Text,
    'occurrences' : IDL.Vec(TxOccurrence),
    'canonical_index' : IDL.Opt(IDL.Nat),
  });
  const Sort = IDL.Variant({
    'vsize' : IDL.Null,
    'fee_rate' : IDL.Null,
    'first_seen' : IDL.Null,
  });
  const Outpoint = IDL.Record({
    'txid' : IDL.Vec(IDL.Nat8),
    'vout' : IDL.Nat32,
  });
  const BlockId = IDL.Variant({
    'tip' : IDL.Null,
    'height' : IDL.Nat,
    'hash' : IDL.Vec(IDL.Nat8),
  });
  const QueryRequest = IDL.Record({
    'mempool_page' : IDL.Opt(
      IDL.Record({
        'descending' : IDL.Bool,
        'sort' : Sort,
        'offset' : IDL.Nat,
        'limit' : IDL.Nat,
      })
    ),
    'txs' : IDL.Opt(IDL.Vec(IDL.Vec(IDL.Nat8))),
    'mempool' : IDL.Opt(IDL.Null),
    'chain' : IDL.Opt(IDL.Null),
    'script' : IDL.Opt(
      IDL.Record({
        'max' : IDL.Opt(IDL.Nat),
        'after' : IDL.Opt(Outpoint),
        'script' : IDL.Vec(IDL.Nat8),
      })
    ),
    'sync' : IDL.Opt(IDL.Null),
    'uploaders' : IDL.Opt(IDL.Nat),
    'blocks' : IDL.Opt(
      IDL.Record({ 'from' : IDL.Opt(IDL.Nat), 'count' : IDL.Nat })
    ),
    'mempool_summary' : IDL.Opt(IDL.Null),
    'block' : IDL.Opt(
      IDL.Record({
        'id' : BlockId,
        'txs' : IDL.Opt(IDL.Record({ 'max' : IDL.Nat, 'start' : IDL.Nat })),
      })
    ),
    'mempool_blocks' : IDL.Opt(IDL.Null),
    'double_spends' : IDL.Opt(
      IDL.Record({ 'after' : IDL.Opt(IDL.Vec(IDL.Nat8)) })
    ),
  });
  const Row = IDL.Record({
    'fee' : IDL.Nat,
    'value' : IDL.Nat,
    'vsize' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'first_seen' : IDL.Int,
    'block' : IDL.Opt(IDL.Nat),
  });
  const Page = IDL.Record({
    'total' : IDL.Nat,
    'rows' : IDL.Vec(Row),
    'offset' : IDL.Nat,
  });
  const TxBlock = IDL.Record({
    'height' : IDL.Nat,
    'hash' : IDL.Vec(IDL.Nat8),
    'time' : IDL.Nat32,
    'position' : IDL.Nat,
  });
  const TxView = IDL.Record({
    'package_fee' : IDL.Nat,
    'counted' : IDL.Bool,
    'package_vsize' : IDL.Nat,
    'in_front' : IDL.Opt(IDL.Nat),
    'projected' : IDL.Opt(IDL.Nat),
  });
  const Unconfirmed = IDL.Record({
    'vsize' : IDL.Nat,
    'view' : IDL.Opt(TxView),
    'first_seen' : IDL.Int,
  });
  const Error = IDL.Variant({
    'internal' : IDL.Text,
    'invalid' : IDL.Text,
    'not_found' : IDL.Text,
    'too_large' : IDL.Text,
    'unavailable' : IDL.Text,
  });
  const TxOut = IDL.Record({
    'value' : IDL.Nat64,
    'script' : IDL.Vec(IDL.Nat8),
  });
  const Input__1 = IDL.Record({
    'prevout' : IDL.Opt(TxOut),
    'script_sig' : IDL.Vec(IDL.Nat8),
    'prev_txid' : IDL.Vec(IDL.Nat8),
    'prev_vout' : IDL.Nat32,
    'witness' : IDL.Vec(IDL.Vec(IDL.Nat8)),
    'sequence' : IDL.Nat32,
  });
  const Spender = IDL.Record({
    'vin' : IDL.Nat,
    'height' : IDL.Opt(IDL.Nat),
    'txid' : IDL.Vec(IDL.Nat8),
  });
  const Output = IDL.Record({
    'value' : IDL.Nat64,
    'script' : IDL.Vec(IDL.Nat8),
    'spent' : IDL.Opt(IDL.Bool),
    'spender' : IDL.Opt(Spender),
  });
  const TxBody = IDL.Record({
    'weight' : IDL.Nat,
    'size' : IDL.Nat,
    'version' : IDL.Nat32,
    'inputs' : IDL.Vec(Input__1),
    'locktime' : IDL.Nat32,
    'outputs' : IDL.Vec(Output),
  });
  const Loss = IDL.Record({
    'by' : IDL.Vec(IDL.Nat8),
    'via' : IDL.Opt(IDL.Vec(IDL.Nat8)),
    'height' : IDL.Opt(IDL.Nat),
  });
  const ConflictStatus = IDL.Variant({
    'replaced' : Loss,
    'pending' : IDL.Null,
    'double_spent' : Loss,
    'confirmed' : IDL.Record({ 'height' : IDL.Nat }),
  });
  const Relation = IDL.Variant({
    'double_spend' : IDL.Null,
    'fee_bump' : IDL.Null,
  });
  const VersionState = IDL.Variant({
    'outranked' : IDL.Null,
    'pending' : IDL.Null,
    'lost' : IDL.Null,
    'confirmed' : IDL.Record({ 'height' : IDL.Nat }),
  });
  const Version = IDL.Record({
    'fee' : IDL.Nat,
    'value' : IDL.Nat,
    'relation' : Relation,
    'vsize' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'state' : VersionState,
    'first_seen' : IDL.Int,
  });
  const Conflicts = IDL.Record({
    'status' : ConflictStatus,
    'replaces' : IDL.Vec(IDL.Vec(IDL.Nat8)),
    'core_would_refuse' : IDL.Bool,
    'replaced_by' : IDL.Opt(IDL.Vec(IDL.Nat8)),
    'versions' : IDL.Vec(Version),
  });
  const Pending = IDL.Variant({
    'seconds' : IDL.Nat,
    'longer' : IDL.Null,
    'not_seen' : IDL.Null,
  });
  const TxRecord = IDL.Record({
    'rbf' : IDL.Bool,
    'replaced' : IDL.Nat,
    'pending' : Pending,
    'double_spend' : IDL.Bool,
    'other_witness' : IDL.Bool,
  });
  const Tx = IDL.Record({
    'fee' : IDL.Opt(IDL.Nat),
    'forks' : IDL.Vec(TxBlock),
    'mempool' : IDL.Opt(Unconfirmed),
    'prevouts_missing' : IDL.Opt(Error),
    'body' : IDL.Variant({ 'ok' : TxBody, 'err' : Error }),
    'txid' : IDL.Vec(IDL.Nat8),
    'conflicts' : IDL.Opt(Conflicts),
    'spent_missing' : IDL.Opt(Error),
    'block' : IDL.Opt(TxBlock),
    'index' : IDL.Opt(IDL.Nat),
    'record' : IDL.Opt(IDL.Variant({ 'ok' : TxRecord, 'err' : Error })),
  });
  const Recent = IDL.Record({
    'fee' : IDL.Nat,
    'value' : IDL.Nat,
    'vsize' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'first_seen' : IDL.Int,
  });
  const Mempool = IDL.Record({ 'count' : IDL.Nat, 'recent' : IDL.Vec(Recent) });
  const Fork = IDL.Record({
    'branch_hash_be_hex' : IDL.Text,
    'tip_height' : IDL.Nat,
    'tip_hash_be_hex' : IDL.Text,
    'length' : IDL.Nat,
    'branch_height' : IDL.Nat,
  });
  const TxidStatus = IDL.Record({
    'txid_tip_time' : IDL.Opt(IDL.Nat32),
    'total_txids' : IDL.Nat,
    'txid_height' : IDL.Opt(IDL.Nat),
  });
  const TxidTip = IDL.Record({ 'height' : IDL.Nat, 'offset' : IDL.Nat });
  const ChainInfo = IDL.Record({
    'tip' : BlockInfo,
    'forks' : IDL.Vec(Fork),
    'txids' : TxidStatus,
    'txid_tip' : TxidTip,
    'total_blocks' : IDL.Nat,
  });
  const ScriptMempool = IDL.Record({
    'funded_sum' : IDL.Nat,
    'txids' : IDL.Vec(IDL.Vec(IDL.Nat8)),
    'funded_count' : IDL.Nat,
    'spent_sum' : IDL.Nat,
    'tx_count' : IDL.Nat,
    'spent_count' : IDL.Nat,
  });
  const Utxo = IDL.Record({
    'height' : IDL.Nat,
    'value' : IDL.Nat64,
    'txid' : IDL.Vec(IDL.Nat8),
    'vout' : IDL.Nat32,
  });
  const ScriptUtxos = IDL.Record({
    'height' : IDL.Nat,
    'balance' : IDL.Nat,
    'mempool' : IDL.Opt(ScriptMempool),
    'in_progress' : IDL.Opt(IDL.Nat),
    'next' : IDL.Opt(Outpoint),
    'count' : IDL.Nat,
    'utxos' : IDL.Vec(Utxo),
  });
  const Status__1 = IDL.Record({
    'floor' : IDL.Nat,
    'window_bytes' : IDL.Nat,
    'window' : IDL.Nat,
    'blocks_undone' : IDL.Nat,
    'blocks_dropped' : IDL.Nat,
    'pending_frees' : IDL.Nat,
    'undoing' : IDL.Opt(IDL.Vec(IDL.Nat8)),
  });
  const Pin = IDL.Record({
    'height' : IDL.Nat,
    'hash' : IDL.Vec(IDL.Nat8),
    'count' : IDL.Nat,
    'root' : IDL.Vec(IDL.Nat8),
  });
  const Stats = IDL.Record({
    'high' : IDL.Nat,
    'large' : IDL.Nat,
    'addressesOther' : IDL.Nat,
    'utxos' : IDL.Nat,
    'addresses20' : IDL.Nat,
    'allocPages' : IDL.Nat,
  });
  const Applying = IDL.Record({
    'last_error' : IDL.Opt(
      IDL.Record({ 'time' : IDL.Int, 'message' : IDL.Text })
    ),
    'running_since' : IDL.Opt(IDL.Int),
    'steps' : IDL.Nat,
    'work_pending' : IDL.Bool,
    'last_failed_check' : IDL.Opt(
      IDL.Record({ 'time' : IDL.Int, 'message' : IDL.Text })
    ),
    'last_step' : IDL.Opt(IDL.Int),
  });
  const SetStatus = IDL.Record({
    'lag' : IDL.Nat,
    'log' : Status__1,
    'pin' : Pin,
    'set' : Stats,
    'loading' : IDL.Opt(IDL.Record({ 'next' : IDL.Nat, 'count' : IDL.Nat })),
    'applying' : Applying,
    'outputs_applied' : IDL.Nat,
    'in_progress' : IDL.Opt(
      IDL.Record({
        'height' : IDL.Nat,
        'output' : IDL.Opt(IDL.Nat),
        'hash' : IDL.Vec(IDL.Nat8),
        'applied' : IDL.Nat,
        'tx_count' : IDL.Nat,
        'input' : IDL.Opt(IDL.Nat),
      })
    ),
    'halted' : IDL.Opt(IDL.Text),
    'inputs_applied' : IDL.Nat,
    'blocks_applied' : IDL.Nat,
    'loaded_coins' : IDL.Nat,
  });
  const MempoolStatus = IDL.Record({
    'cap' : IDL.Nat,
    'dropped' : IDL.Nat,
    'returning' : IDL.Nat,
    'expired' : IDL.Nat,
    'trimmed' : IDL.Nat,
    'vsize' : IDL.Nat,
    'calls' : IDL.Nat,
    'admitted' : IDL.Nat,
    'fees' : IDL.Nat,
    'gone' : IDL.Nat,
    'count' : IDL.Nat,
    'evicted' : IDL.Nat,
    'reentry' : IDL.Record({
      'last_error' : IDL.Opt(
        IDL.Record({ 'time' : IDL.Int, 'message' : IDL.Text })
      ),
      'held' : IDL.Bool,
    }),
    'returning_untried' : IDL.Nat,
    'gone_bytes' : IDL.Nat,
    'rejected' : IDL.Nat,
    'double_spends_dropped' : IDL.Nat,
    'bytes' : IDL.Nat,
    'double_spends_bytes' : IDL.Nat,
    'reentered' : IDL.Nat,
    'removed' : IDL.Nat,
    'double_spends' : IDL.Nat,
  });
  const Status = IDL.Record({
    'set' : IDL.Opt(SetStatus),
    'wtxid_blocks' : IDL.Nat,
    'stored' : IDL.Opt(
      IDL.Record({ 'height' : IDL.Nat, 'hash' : IDL.Vec(IDL.Nat8) })
    ),
    'start_height' : IDL.Nat,
    'buffered_blocks' : IDL.Nat,
    'mempool' : IDL.Opt(MempoolStatus),
    'records' : IDL.Nat,
    'in_progress' : IDL.Opt(
      IDL.Record({
        'pos' : IDL.Nat,
        'height' : IDL.Nat,
        'hash' : IDL.Vec(IDL.Nat8),
        'tx_count' : IDL.Nat,
        'piece' : IDL.Opt(IDL.Nat),
      })
    ),
    'newest' : IDL.Opt(
      IDL.Record({ 'height' : IDL.Nat, 'hash' : IDL.Vec(IDL.Nat8) })
    ),
    'invalid_block' : IDL.Opt(IDL.Vec(IDL.Nat8)),
    'halted' : IDL.Bool,
    'ring_position' : IDL.Nat64,
  });
  const SyncInfo = IDL.Record({
    'status' : Status,
    'expected' : Expected,
    'spent_index_from' : IDL.Opt(IDL.Nat),
    'cycles' : IDL.Nat,
    'records_from' : IDL.Opt(IDL.Nat),
    'rates_from' : IDL.Opt(IDL.Nat),
  });
  const UploaderEntry = IDL.Record({
    'count' : IDL.Nat,
    'uploader' : IDL.Principal,
  });
  const Fees = IDL.Record({ 'total' : IDL.Nat, 'rates' : IDL.Vec(IDL.Nat) });
  const BlockSummary = IDL.Record({
    'weight' : IDL.Opt(IDL.Nat),
    'height' : IDL.Nat,
    'fees' : IDL.Opt(Fees),
    'hash' : IDL.Vec(IDL.Nat8),
    'size' : IDL.Opt(IDL.Nat),
    'time' : IDL.Nat32,
    'tx_count' : IDL.Opt(IDL.Nat),
  });
  const Minute = IDL.Record({
    'vsize' : IDL.Nat,
    'count' : IDL.Nat,
    'start' : IDL.Int,
  });
  const Band = IDL.Record({
    'vsize' : IDL.Nat,
    'count' : IDL.Nat,
    'rate' : IDL.Nat,
  });
  const Summary = IDL.Record({
    'incoming' : IDL.Vec(Minute),
    'vsize' : IDL.Nat,
    'fees' : IDL.Nat,
    'count' : IDL.Nat,
    'bands' : IDL.Vec(Band),
    'bytes' : IDL.Nat,
    'oldest' : IDL.Opt(IDL.Int),
  });
  const TxPage = IDL.Record({
    'txs' : IDL.Vec(Tx),
    'next' : IDL.Opt(IDL.Nat),
    'start' : IDL.Nat,
  });
  const BlockDetail = IDL.Record({
    'txs' : IDL.Opt(IDL.Variant({ 'ok' : TxPage, 'err' : Error })),
    'info' : BlockInfo,
    'siblings' : IDL.Vec(BlockInfo),
    'summary' : BlockSummary,
    'mediantime' : IDL.Nat32,
  });
  const ProjectedBlock = IDL.Record({
    'dropped' : IDL.Opt(IDL.Nat),
    'max_rate' : IDL.Nat,
    'vsize' : IDL.Nat,
    'fees' : IDL.Nat,
    'full' : IDL.Bool,
    'count' : IDL.Nat,
    'min_rate' : IDL.Nat,
  });
  const Estimate = IDL.Record({ 'rate' : IDL.Nat, 'target' : IDL.Nat });
  const MempoolBlocks = IDL.Record({
    'blocks' : IDL.Vec(ProjectedBlock),
    'estimates' : IDL.Vec(Estimate),
  });
  const DoubleSpend = IDL.Record({
    'by' : IDL.Vec(IDL.Nat8),
    'fee' : IDL.Nat,
    'status' : IDL.Variant({
      'pending' : IDL.Null,
      'double_spent' : IDL.Null,
      'confirmed' : IDL.Null,
    }),
    'value' : IDL.Nat,
    'vsize' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'first_seen' : IDL.Int,
    'block_height' : IDL.Opt(IDL.Nat),
  });
  const QueryResponse = IDL.Record({
    'mempool_page' : IDL.Opt(Page),
    'tip' : IDL.Record({
      'height' : IDL.Nat,
      'hash' : IDL.Vec(IDL.Nat8),
      'time' : IDL.Nat32,
    }),
    'txs' : IDL.Opt(IDL.Variant({ 'ok' : IDL.Vec(Tx), 'err' : Error })),
    'mempool' : IDL.Opt(Mempool),
    'chain' : IDL.Opt(ChainInfo),
    'script' : IDL.Opt(IDL.Variant({ 'ok' : ScriptUtxos, 'err' : Error })),
    'sync' : IDL.Opt(SyncInfo),
    'uploaders' : IDL.Opt(IDL.Vec(UploaderEntry)),
    'blocks' : IDL.Opt(IDL.Vec(BlockSummary)),
    'mempool_summary' : IDL.Opt(Summary),
    'block' : IDL.Opt(IDL.Variant({ 'ok' : BlockDetail, 'err' : Error })),
    'mempool_blocks' : IDL.Opt(MempoolBlocks),
    'state_time' : IDL.Nat64,
    'double_spends' : IDL.Opt(
      IDL.Variant({ 'ok' : IDL.Vec(DoubleSpend), 'err' : Error })
    ),
  });
  const BodyInfo = IDL.Record({
    'height' : IDL.Nat,
    'canonical_indexed' : IDL.Bool,
    'tx_count' : IDL.Nat,
    'first_tx_index' : IDL.Nat,
  });
  const ChainView = IDL.Record({
    'tip' : BlockInfo,
    'forks' : IDL.Vec(Fork),
    'siblings' : IDL.Vec(BlockInfo),
    'block' : IDL.Opt(BlockInfo),
    'total_blocks' : IDL.Nat,
  });
  const StableTrieStats = IDL.Record({
    'byte_size' : IDL.Nat,
    'node_count' : IDL.Nat,
    'leaf_count' : IDL.Nat,
  });
  const Request__1 = IDL.Record({
    'url' : IDL.Text,
    'method' : IDL.Text,
    'body' : IDL.Vec(IDL.Nat8),
    'headers' : IDL.Vec(IDL.Tuple(IDL.Text, IDL.Text)),
  });
  const Token = IDL.Record({
    'pos' : IDL.Nat,
    'hash' : IDL.Vec(IDL.Nat8),
    'size' : IDL.Nat,
    'offset' : IDL.Nat,
    'route' : IDL.Text,
  });
  const StreamingCallbackResponse = IDL.Record({
    'token' : IDL.Opt(Token),
    'body' : IDL.Vec(IDL.Nat8),
  });
  const StreamingStrategy = IDL.Variant({
    'Callback' : IDL.Record({
      'token' : Token,
      'callback' : IDL.Func([Token], [StreamingCallbackResponse], ['query']),
    }),
  });
  const HttpResponse = IDL.Record({
    'body' : IDL.Vec(IDL.Nat8),
    'headers' : IDL.Vec(IDL.Tuple(IDL.Text, IDL.Text)),
    'streaming_strategy' : IDL.Opt(StreamingStrategy),
    'status_code' : IDL.Nat16,
  });
  const LoadOk = IDL.Record({
    'next' : IDL.Nat,
    'coins' : IDL.Nat,
    'count' : IDL.Nat,
    'complete' : IDL.Bool,
  });
  const Result_11 = IDL.Variant({ 'ok' : LoadOk, 'err' : IDL.Text });
  const TxLocation = IDL.Record({
    'canonical_height' : IDL.Opt(IDL.Nat),
    'fork_block_hashes_be' : IDL.Vec(IDL.Text),
  });
  const Info = IDL.Record({
    'fee' : IDL.Nat,
    'weight' : IDL.Nat,
    'status' : IDL.Variant({
      'pending' : IDL.Null,
      'confirmed' : IDL.Record({
        'height' : IDL.Nat,
        'same_witness' : IDL.Opt(IDL.Bool),
      }),
    }),
    'vsize' : IDL.Nat,
    'size' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'view' : IDL.Opt(TxView),
    'children' : IDL.Vec(IDL.Vec(IDL.Nat8)),
    'conflicts' : IDL.Opt(Conflicts),
    'first_seen' : IDL.Int,
    'wtxid' : IDL.Vec(IDL.Nat8),
    'parents' : IDL.Vec(IDL.Vec(IDL.Nat8)),
  });
  const Verdict = IDL.Record({
    'txid' : IDL.Vec(IDL.Nat8),
    'outcome' : IDL.Variant({
      'ok' : IDL.Nat,
      'admitted' : IDL.Null,
      'rejected' : IDL.Text,
      'known' : IDL.Null,
    }),
  });
  const Result_2 = IDL.Variant({ 'ok' : IDL.Vec(Verdict), 'err' : IDL.Text });
  const BodyBatchResult = IDL.Record({
    'last_error' : IDL.Opt(IDL.Text),
    'duplicate' : IDL.Nat,
    'accepted' : IDL.Nat,
  });
  const Result_10 = IDL.Variant({ 'ok' : BodyBatchResult, 'err' : IDL.Text });
  const PushBodyOk = IDL.Record({
    'height' : IDL.Nat,
    'canonical_indexed' : IDL.Bool,
    'duplicate' : IDL.Bool,
    'tx_count' : IDL.Nat,
    'first_tx_index' : IDL.Nat,
  });
  const Result_9 = IDL.Variant({ 'ok' : PushBodyOk, 'err' : IDL.Text });
  const ChunkStart = IDL.Variant({
    'offset' : IDL.Nat,
    'coinbase_tx' : IDL.Vec(IDL.Nat8),
  });
  const BodyChunkOk = IDL.Record({
    'height' : IDL.Nat,
    'offset' : IDL.Nat,
    'complete' : IDL.Bool,
    'first_tx_index' : IDL.Nat,
  });
  const Result_8 = IDL.Variant({ 'ok' : BodyChunkOk, 'err' : IDL.Text });
  const Result_7 = IDL.Variant({
    'ok' : IDL.Record({ 'accepted' : IDL.Nat }),
    'err' : IDL.Text,
  });
  const Result_6 = IDL.Variant({ 'ok' : IDL.Null, 'err' : IDL.Text });
  const PushOk = IDL.Record({
    'height' : IDL.Nat,
    'hash' : IDL.Vec(IDL.Nat8),
    'is_canonical' : IDL.Bool,
    'reorg_depth' : IDL.Nat,
  });
  const Result_5 = IDL.Variant({ 'ok' : PushOk, 'err' : IDL.Text });
  const PushOkHex = IDL.Record({
    'height' : IDL.Nat,
    'hash_be_hex' : IDL.Text,
    'is_canonical' : IDL.Bool,
    'reorg_depth' : IDL.Nat,
  });
  const Result_4 = IDL.Variant({ 'ok' : PushOkHex, 'err' : IDL.Text });
  const BatchPushResult = IDL.Record({
    'last_error' : IDL.Opt(IDL.Text),
    'tip_height' : IDL.Nat,
    'accepted' : IDL.Nat,
  });
  const Result_3 = IDL.Variant({ 'ok' : BatchPushResult, 'err' : IDL.Text });
  const Entry = IDL.Variant({
    'mempool' : IDL.Null,
    'head' : IDL.Vec(IDL.Nat8),
    'middle' : IDL.Record({
      'bytes' : IDL.Vec(IDL.Nat8),
      'midstate' : IDL.Vec(IDL.Nat8),
    }),
    'tail' : IDL.Record({
      'length' : IDL.Nat,
      'bytes' : IDL.Vec(IDL.Nat8),
      'midstate' : IDL.Vec(IDL.Nat8),
    }),
    'whole' : IDL.Vec(IDL.Nat8),
  });
  const RawOk = IDL.Record({
    'pos' : IDL.Nat,
    'height' : IDL.Nat,
    'complete' : IDL.Bool,
    'piece' : IDL.Opt(IDL.Nat),
  });
  const Result_1 = IDL.Variant({ 'ok' : RawOk, 'err' : IDL.Text });
  const WtxidStart = IDL.Variant({
    'first' : IDL.Record({
      'w' : IDL.Vec(IDL.Nat8),
      'reserved' : IDL.Vec(IDL.Nat8),
    }),
    'offset' : IDL.Nat,
  });
  const WtxidOk = IDL.Record({
    'height' : IDL.Nat,
    'offset' : IDL.Nat,
    'complete' : IDL.Bool,
  });
  const Result = IDL.Variant({ 'ok' : WtxidOk, 'err' : IDL.Text });
  const HeldBitmap = IDL.Record({
    'held' : IDL.Vec(IDL.Nat8),
    'instructions' : IDL.Nat,
  });
  const ReorgEvent = IDL.Record({
    'time' : IDL.Int,
    'old_tip_height' : IDL.Nat,
    'old_tip_hash_be_hex' : IDL.Text,
    'fork_length' : IDL.Nat,
    'new_tip_height' : IDL.Nat,
    'common_height' : IDL.Nat,
    'new_tip_hash_be_hex' : IDL.Text,
    'displaced' : IDL.Nat,
  });
  const Request = IDL.Record({
    'tx' : IDL.Variant({
      'txid' : IDL.Vec(IDL.Nat8),
      'block' : IDL.Record({
        'id' : BlockId,
        'max' : IDL.Nat,
        'position' : IDL.Nat,
      }),
    }),
    'flags' : IDL.Opt(IDL.Nat32),
    'input' : IDL.Nat,
  });
  const Signed = IDL.Record({
    'sig' : IDL.Vec(IDL.Nat8),
    'sighash' : IDL.Vec(IDL.Nat8),
  });
  const Check = IDL.Variant({
    'ecdsa' : IDL.Record({
      'key' : IDL.Vec(IDL.Nat8),
      'sig' : IDL.Vec(IDL.Nat8),
      'sighash' : IDL.Vec(IDL.Nat8),
    }),
    'schnorr' : IDL.Record({
      'key' : IDL.Vec(IDL.Nat8),
      'sig' : IDL.Vec(IDL.Nat8),
      'sighash' : IDL.Vec(IDL.Nat8),
    }),
    'taptweak' : IDL.Record({
      'odd' : IDL.Bool,
      'output' : IDL.Vec(IDL.Nat8),
      'tweak' : IDL.Vec(IDL.Nat8),
      'internal' : IDL.Vec(IDL.Nat8),
    }),
    'multisig' : IDL.Record({
      'keys' : IDL.Vec(IDL.Vec(IDL.Nat8)),
      'sigs' : IDL.Vec(Signed),
    }),
  });
  const Input = IDL.Record({
    'result' : IDL.Variant({ 'ok' : IDL.Vec(Check), 'err' : IDL.Text }),
    'kind' : IDL.Text,
    'instructions' : IDL.Nat64,
  });
  const TxChecks = IDL.Record({
    'weight' : IDL.Nat,
    'input_count' : IDL.Nat,
    'context' : IDL.Nat64,
    'read' : IDL.Nat64,
    'size' : IDL.Nat,
    'txid' : IDL.Vec(IDL.Nat8),
    'start' : IDL.Nat,
    'inputs' : IDL.Vec(Input),
    'position' : IDL.Nat,
  });
  const Cursor = IDL.Record({ 'input' : IDL.Nat, 'position' : IDL.Nat });
  const Reply = IDL.Record({
    'txs' : IDL.Vec(TxChecks),
    'height' : IDL.Nat,
    'flags' : IDL.Nat32,
    'hash' : IDL.Vec(IDL.Nat8),
    'next' : IDL.Opt(Cursor),
  });
  const Response = IDL.Variant({ 'ok' : Reply, 'err' : Error });
  return IDL.Service({
    'block_txids' : IDL.Func(
        [IDL.Text, IDL.Nat, IDL.Nat],
        [IDL.Vec(IDL.Text)],
        ['query'],
      ),
    'blocks_by_uploader' : IDL.Func(
        [IDL.Principal, IDL.Nat, IDL.Nat],
        [IDL.Vec(BlockInfo)],
        ['query'],
      ),
    'bodies_next_height' : IDL.Func([], [IDL.Nat], ['query']),
    'check_page' : IDL.Func(
        [IDL.Bool, IDL.Nat, IDL.Nat, IDL.Opt(Walk)],
        [CheckPage],
        ['query'],
      ),
    'check_totals' : IDL.Func(
        [IDL.Nat, IDL.Nat],
        [IDL.Vec(IDL.Text)],
        ['query'],
      ),
    'coinbase_backfill_status' : IDL.Func(
        [],
        [CoinbaseBackfillStatus],
        ['query'],
      ),
    'cycles_balance' : IDL.Func([], [IDL.Nat], ['query']),
    'dump_page' : IDL.Func(
        [IDL.Bool, IDL.Nat, IDL.Nat, IDL.Nat],
        [
          IDL.Record({
            'next' : IDL.Nat,
            'entries' : IDL.Vec(DumpEntry),
            'leaves' : IDL.Nat,
          }),
        ],
        ['query'],
      ),
    'expected_next' : IDL.Func([], [Expected], ['query']),
    'find_tx' : IDL.Func([IDL.Text], [IDL.Opt(TxView__1)], ['query']),
    'get' : IDL.Func([QueryRequest], [QueryResponse], ['query']),
    'get_body' : IDL.Func([IDL.Nat], [IDL.Opt(BodyInfo)], ['query']),
    'get_by_hash' : IDL.Func([IDL.Text], [IDL.Opt(BlockInfo)], ['query']),
    'get_coinbase' : IDL.Func(
        [IDL.Nat],
        [IDL.Opt(IDL.Vec(IDL.Nat8))],
        ['query'],
      ),
    'get_fork_coinbase' : IDL.Func(
        [IDL.Text],
        [IDL.Opt(IDL.Vec(IDL.Nat8))],
        ['query'],
      ),
    'get_view' : IDL.Func([IDL.Opt(IDL.Nat)], [ChainView], ['query']),
    'have_hashes' : IDL.Func(
        [IDL.Vec(IDL.Text)],
        [IDL.Vec(IDL.Bool)],
        ['query'],
      ),
    'header_db_memory_stats' : IDL.Func([], [StableTrieStats], ['query']),
    'http_request' : IDL.Func([Request__1], [HttpResponse], ['query']),
    'http_request_streaming_callback' : IDL.Func(
        [Token],
        [StreamingCallbackResponse],
        ['query'],
      ),
    'load_chunk' : IDL.Func(
        [IDL.Nat, IDL.Vec(IDL.Nat8), IDL.Vec(IDL.Vec(IDL.Nat8))],
        [Result_11],
        [],
      ),
    'lookup_txid' : IDL.Func([IDL.Vec(IDL.Nat8)], [TxLocation], ['query']),
    'mempool_entry' : IDL.Func([IDL.Vec(IDL.Nat8)], [IDL.Opt(Info)], ['query']),
    'mempool_inspect' : IDL.Func(
        [IDL.Vec(IDL.Vec(IDL.Nat8))],
        [IDL.Record({ 'instructions' : IDL.Nat, 'passes' : IDL.Bool })],
        ['query'],
      ),
    'mempool_precheck' : IDL.Func(
        [IDL.Vec(IDL.Vec(IDL.Nat8))],
        [Result_2],
        ['query'],
      ),
    'mempool_txids' : IDL.Func(
        [IDL.Opt(IDL.Vec(IDL.Nat8)), IDL.Nat],
        [
          IDL.Record({
            'txids' : IDL.Vec(IDL.Vec(IDL.Nat8)),
            'next' : IDL.Opt(IDL.Vec(IDL.Nat8)),
          }),
        ],
        ['query'],
      ),
    'push_bodies' : IDL.Func(
        [
          IDL.Vec(
            IDL.Tuple(
              IDL.Vec(IDL.Nat8),
              IDL.Vec(IDL.Vec(IDL.Nat8)),
              IDL.Vec(IDL.Nat8),
            )
          ),
        ],
        [Result_10],
        [],
      ),
    'push_body' : IDL.Func(
        [IDL.Vec(IDL.Nat8), IDL.Vec(IDL.Vec(IDL.Nat8)), IDL.Vec(IDL.Nat8)],
        [Result_9],
        [],
      ),
    'push_body_chunk' : IDL.Func(
        [
          IDL.Vec(IDL.Nat8),
          ChunkStart,
          IDL.Vec(IDL.Vec(IDL.Nat8)),
          IDL.Vec(IDL.Vec(IDL.Nat8)),
        ],
        [Result_8],
        [],
      ),
    'push_coinbases_backfill' : IDL.Func(
        [IDL.Nat, IDL.Vec(IDL.Vec(IDL.Nat8))],
        [Result_7],
        [],
      ),
    'push_fork_coinbase' : IDL.Func(
        [IDL.Vec(IDL.Nat8), IDL.Vec(IDL.Nat8)],
        [Result_6],
        [],
      ),
    'push_header' : IDL.Func([IDL.Vec(IDL.Nat8)], [Result_5], []),
    'push_header_hex' : IDL.Func([IDL.Text], [Result_4], []),
    'push_headers' : IDL.Func([IDL.Vec(IDL.Vec(IDL.Nat8))], [Result_3], []),
    'push_mempool' : IDL.Func([IDL.Vec(IDL.Vec(IDL.Nat8))], [Result_2], []),
    'push_raw' : IDL.Func(
        [IDL.Vec(IDL.Nat8), IDL.Nat, IDL.Vec(Entry)],
        [Result_1],
        [],
      ),
    'push_wtxids' : IDL.Func(
        [
          IDL.Vec(IDL.Nat8),
          WtxidStart,
          IDL.Vec(IDL.Vec(IDL.Nat8)),
          IDL.Vec(IDL.Vec(IDL.Nat8)),
        ],
        [Result],
        [],
      ),
    'raw_held' : IDL.Func(
        [IDL.Vec(IDL.Nat8)],
        [IDL.Opt(HeldBitmap)],
        ['query'],
      ),
    'rehash' : IDL.Func(
        [IDL.Nat, IDL.Nat],
        [IDL.Opt(IDL.Vec(IDL.Nat8))],
        ['query'],
      ),
    'reorg_log' : IDL.Func(
        [IDL.Nat, IDL.Nat],
        [IDL.Vec(ReorgEvent)],
        ['query'],
      ),
    'resume' : IDL.Func([], [IDL.Bool], []),
    'script_checks' : IDL.Func([Request], [Response], ['query']),
    'status' : IDL.Func([], [Status], ['query']),
    'total_indexed_txids' : IDL.Func([], [IDL.Nat], ['query']),
    'tx_count_of' : IDL.Func([IDL.Nat], [IDL.Opt(IDL.Nat)], ['query']),
    'tx_count_of_hash' : IDL.Func([IDL.Text], [IDL.Opt(IDL.Nat)], ['query']),
    'txid_at_index' : IDL.Func([IDL.Nat], [IDL.Opt(IDL.Text)], ['query']),
    'txid_status' : IDL.Func([], [TxidStatus], ['query']),
    'txid_tip' : IDL.Func([], [TxidTip], ['query']),
    'uploader_leaderboard' : IDL.Func(
        [IDL.Nat],
        [IDL.Vec(UploaderEntry)],
        ['query'],
      ),
  });
};
export const init = ({ IDL }) => { return []; };
