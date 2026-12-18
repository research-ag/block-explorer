// Vanilla-JS Internet Computer client for the BlockExplorer canister.
// Uses @icp-sdk/core (the agent, formerly @dfinity/agent) loaded from
// esm.sh — no build step required.
//
// Every view is one call of the canister's typed query, `get(req)`: the
// request's optional fields name the parts the view needs (the header
// chain, the sync status, blocks, a block and a page of its transactions,
// transactions by txid, a script's UTXOs), and the reply holds those parts,
// read from one state. So a view costs one round trip, and its parts can't
// come from replicas at different heights. The canister answers with raw
// bytes; bitcoin.js derives addresses, script types and hashes as shown.
// See docs/utxo-set-spec.md, "After Stage 1: the typed query".

import { Actor, HttpAgent } from "https://esm.sh/@icp-sdk/core@6.1.4/agent";
import { safeGetCanisterEnv } from "https://esm.sh/@icp-sdk/core@6.1.4/agent/canister-env";
import { Principal } from "https://esm.sh/@icp-sdk/core@6.1.4/principal";
import { addressToScript, classifyScript, hashToHex, hexToHash, printable, toHex } from "./bitcoin.js";
import { NO_ORDER, POLL_BUSY_MS, POLL_IDLE_MS, askFresh, blockStages, isOlder, pollDelay } from "./stages.js";

// ---------------------------------------------------------------------------
// The API host the agent sends its queries to.
// ---------------------------------------------------------------------------

function deriveHost() {
  const { protocol, hostname, port } = window.location;
  if (hostname.endsWith("localhost")) {
    return `${protocol}//localhost${port ? ":" + port : ""}`;
  }
  // On the IC-served subdomains (`<id>.icp0.io`, `<id>.ic0.app`), strip
  // the canister-id label to get the API host (`icp0.io`, `ic0.app`).
  // On any other hostname — including custom domains like
  // `bitcoin.ic0.info` — there's no canister-id label to strip, so
  // hard-code the IC mainnet HTTP gateway.
  if (hostname.endsWith(".icp0.io") || hostname.endsWith(".ic0.app")) {
    const dot = hostname.indexOf(".");
    const base = hostname.slice(dot + 1);
    return `${protocol}//${base}${port ? ":" + port : ""}`;
  }
  return "https://icp0.io";
}

// ---------------------------------------------------------------------------
// Candid IDL for the BlockExplorer canister: the typed query, and the two
// other queries the page calls (a txid by its index, an uploader's blocks).
// `gate`: Gate's (experiments/gate-a, the wasm32 mempool canister), whose
// typed query answers the mempool's parts only, in the same types.
// ---------------------------------------------------------------------------

const idlFactoryFor = (gate) => ({ IDL }) => {
  const Blob = IDL.Vec(IDL.Nat8);
  // W (internal byte order) and the witness reserved value, from the
  // block's raw-upload record. `none` when the block has no record (not
  // canonical, at or below the raw start height, or not stored yet).
  const BlockWitness = IDL.Variant({
    none: IDL.Null,
    uncommitted: IDL.Null,
    committed: IDL.Record({ w: Blob, reserved: Blob }),
  });
  const BlockInfo = IDL.Record({
    height: IDL.Nat,
    version: IDL.Nat32,
    prev_hash_be_hex: IDL.Text,
    merkle_root_be_hex: IDL.Text,
    time: IDL.Nat32,
    bits: IDL.Nat32,
    nonce: IDL.Nat32,
    hash_be_hex: IDL.Text,
    difficulty_x1e8: IDL.Nat,
    cum_work: IDL.Nat,
    is_canonical: IDL.Bool,
    first_seen: IDL.Nat32,
    uploader: IDL.Principal,
    // The coinbase scriptSig: 2-100 bytes of miner-controlled payload
    // (BIP34 height varint + often a readable pool tag + extra nonce).
    // null when the canister hasn't yet stored this block's coinbase.
    coinbase_scriptsig: IDL.Opt(Blob),
    witness: IDL.Opt(BlockWitness),
  });
  const Fork = IDL.Record({
    tip_height: IDL.Nat,
    tip_hash_be_hex: IDL.Text,
    length: IDL.Nat,
    branch_height: IDL.Nat,
    branch_hash_be_hex: IDL.Text,
  });
  const UploaderEntry = IDL.Record({ uploader: IDL.Principal, count: IDL.Nat });
  const TxidStatus = IDL.Record({
    total_txids: IDL.Nat,
    txid_height: IDL.Opt(IDL.Nat),
    txid_tip_time: IDL.Opt(IDL.Nat32),
  });

  // The typed query's parts (src/block_explorer/Query.mo).
  const Error = IDL.Variant({
    not_found: IDL.Text,
    unavailable: IDL.Text,
    too_large: IDL.Text,
    invalid: IDL.Text,
    internal: IDL.Text,
  });
  const BlockId = IDL.Variant({ tip: IDL.Null, height: IDL.Nat, hash: Blob });
  const Outpoint = IDL.Record({ txid: Blob, vout: IDL.Nat32 });
  const Fees = IDL.Record({ total: IDL.Nat, rates: IDL.Vec(IDL.Nat) });
  const BlockSummary = IDL.Record({
    height: IDL.Nat,
    hash: Blob,
    time: IDL.Nat32,
    tx_count: IDL.Opt(IDL.Nat),
    size: IDL.Opt(IDL.Nat),
    weight: IDL.Opt(IDL.Nat),
    fees: IDL.Opt(Fees),
  });
  const TxBlock = IDL.Record({ hash: Blob, height: IDL.Nat, time: IDL.Nat32, position: IDL.Nat });
  const TxOut = IDL.Record({ value: IDL.Nat64, script: Blob });
  const Input = IDL.Record({
    prev_txid: Blob,
    prev_vout: IDL.Nat32,
    sequence: IDL.Nat32,
    script_sig: Blob,
    witness: IDL.Vec(Blob),
    prevout: IDL.Opt(TxOut),
  });
  const Spender = IDL.Record({ txid: Blob, vin: IDL.Nat, height: IDL.Opt(IDL.Nat) });
  const Output = IDL.Record({ value: IDL.Nat64, script: Blob, spent: IDL.Opt(IDL.Bool), spender: IDL.Opt(Spender) });
  const TxBody = IDL.Record({
    version: IDL.Nat32,
    locktime: IDL.Nat32,
    size: IDL.Nat,
    weight: IDL.Nat,
    inputs: IDL.Vec(Input),
    outputs: IDL.Vec(Output),
  });
  // Step 2d: a transaction's conflicts (Esplora.Conflicts). Optional, so
  // an older canister's answer, without it, decodes.
  const Loss = IDL.Record({ by: Blob, height: IDL.Opt(IDL.Nat), via: IDL.Opt(Blob) });
  // Step 2d.2: the block that held a transaction before a reorg undid it,
  // and the confirmations it had then. Optional in itself, so an older
  // canister's answer decodes.
  const WasConfirmed = IDL.Opt(IDL.Record({ hash: Blob, height: IDL.Nat, confirmations: IDL.Nat }));
  const Conflicts = IDL.Record({
    status: IDL.Variant({ pending: IDL.Null, replaced: Loss, double_spent: Loss, confirmed: IDL.Record({ height: IDL.Nat }) }),
    core_would_refuse: IDL.Bool,
    was_confirmed: WasConfirmed,
    replaces: IDL.Vec(Blob),
    replaced_by: IDL.Opt(Blob),
    versions: IDL.Vec(
      IDL.Record({
        txid: Blob,
        first_seen: IDL.Int,
        fee: IDL.Nat,
        vsize: IDL.Nat,
        value: IDL.Nat,
        relation: IDL.Variant({ fee_bump: IDL.Null, double_spend: IDL.Null }),
        state: IDL.Variant({ pending: IDL.Null, outranked: IDL.Null, confirmed: IDL.Record({ height: IDL.Nat }), lost: IDL.Null }),
      }),
    ),
  });
  // A mempool transaction's place (step 2e): its package (itself with its
  // unconfirmed ancestors), whether the ranking counts it, the vsize ahead
  // of it, its projected block (1 to 3).
  const TxView = IDL.Record({
    package_fee: IDL.Nat,
    package_vsize: IDL.Nat,
    counted: IDL.Bool,
    in_front: IDL.Opt(IDL.Nat),
    projected: IDL.Opt(IDL.Nat),
  });
  // A confirmed transaction's record (step 2f): seconds pending before its
  // block (or longer than 3 bytes hold, or not seen before it), and its
  // history.
  const TxRecord = IDL.Record({
    pending: IDL.Variant({ seconds: IDL.Nat, longer: IDL.Null, not_seen: IDL.Null }),
    replaced: IDL.Nat,
    double_spend: IDL.Bool,
    other_witness: IDL.Bool,
    rbf: IDL.Bool,
  });
  const Tx = IDL.Record({
    txid: Blob,
    block: IDL.Opt(TxBlock),
    index: IDL.Opt(IDL.Nat),
    forks: IDL.Vec(TxBlock),
    body: IDL.Variant({ ok: TxBody, err: Error }),
    fee: IDL.Opt(IDL.Nat),
    prevouts_missing: IDL.Opt(Error),
    spent_missing: IDL.Opt(Error),
    mempool: IDL.Opt(IDL.Record({ first_seen: IDL.Int, vsize: IDL.Nat, view: IDL.Opt(TxView) })),
    conflicts: IDL.Opt(Conflicts),
    record: IDL.Opt(IDL.Variant({ ok: TxRecord, err: Error })),
  });
  const Recent = IDL.Record({ txid: Blob, fee: IDL.Nat, vsize: IDL.Nat, value: IDL.Nat, first_seen: IDL.Int });
  const Mempool = IDL.Record({ count: IDL.Nat, recent: IDL.Vec(Recent) });
  const Band = IDL.Record({ rate: IDL.Nat, count: IDL.Nat, vsize: IDL.Nat });
  const Minute = IDL.Record({ start: IDL.Int, count: IDL.Nat, vsize: IDL.Nat });
  const MempoolSummary = IDL.Record({
    count: IDL.Nat,
    bytes: IDL.Nat,
    vsize: IDL.Nat,
    fees: IDL.Nat,
    oldest: IDL.Opt(IDL.Int),
    bands: IDL.Vec(Band),
    incoming: IDL.Vec(Minute),
  });
  const MempoolSort = IDL.Variant({ first_seen: IDL.Null, fee_rate: IDL.Null, vsize: IDL.Null });
  const MempoolRow = IDL.Record({
    txid: Blob,
    first_seen: IDL.Int,
    fee: IDL.Nat,
    vsize: IDL.Nat,
    value: IDL.Nat,
    block: IDL.Opt(IDL.Nat),
  });
  const MempoolPage = IDL.Record({ total: IDL.Nat, offset: IDL.Nat, rows: IDL.Vec(MempoolRow) });
  // The projected blocks and the fee estimates (step 2e), rates in sat/kvB.
  const ProjectedBlock = IDL.Record({
    vsize: IDL.Nat,
    count: IDL.Nat,
    fees: IDL.Nat,
    min_rate: IDL.Nat,
    max_rate: IDL.Nat,
    full: IDL.Bool,
    dropped: IDL.Opt(IDL.Nat),
  });
  const Estimate = IDL.Record({ target: IDL.Nat, rate: IDL.Nat });
  const MempoolBlocks = IDL.Record({ blocks: IDL.Vec(ProjectedBlock), estimates: IDL.Vec(Estimate) });
  // A double-spend the explorer keeps (step 2d.1): the version lost, the
  // transaction that double-spent it and the height of the block that holds
  // that one now, what the lost one is now, its figures, and the
  // confirmations it had before a reorg (step 2d.2).
  const DoubleSpend = IDL.Record({
    txid: Blob,
    by: Blob,
    block_height: IDL.Opt(IDL.Nat),
    status: IDL.Variant({ double_spent: IDL.Null, confirmed: IDL.Null, pending: IDL.Null }),
    first_seen: IDL.Int,
    fee: IDL.Nat,
    vsize: IDL.Nat,
    value: IDL.Nat,
    was_confirmed: WasConfirmed,
  });
  const TxPage = IDL.Record({ start: IDL.Nat, txs: IDL.Vec(Tx), next: IDL.Opt(IDL.Nat) });
  // A UTXO of the set, and its spender in the mempool.
  const Utxo = IDL.Record({ txid: Blob, vout: IDL.Nat32, value: IDL.Nat64, height: IDL.Nat, spender: IDL.Opt(Spender) });
  // An output the mempool pays a script and doesn't spend: unconfirmed, or
  // in a block the set hasn't applied yet (`height`).
  const MempoolUtxo = IDL.Record({ txid: Blob, vout: IDL.Nat32, value: IDL.Nat64, height: IDL.Opt(IDL.Nat) });
  // A script's transactions in the mempool (step 2e), and the outputs they
  // pay it that none of them spends (at most 50, `more` past them).
  const ScriptMempool = IDL.Record({
    funded_count: IDL.Nat,
    funded_sum: IDL.Nat,
    spent_count: IDL.Nat,
    spent_sum: IDL.Nat,
    tx_count: IDL.Nat,
    txids: IDL.Vec(Blob),
    utxos: IDL.Vec(MempoolUtxo),
    more: IDL.Bool,
  });
  const ScriptUtxos = IDL.Record({
    count: IDL.Nat,
    balance: IDL.Nat,
    utxos: IDL.Vec(Utxo),
    next: IDL.Opt(Outpoint),
    height: IDL.Nat,
    in_progress: IDL.Opt(IDL.Nat),
    mempool: IDL.Opt(ScriptMempool),
  });

  // `status` (RawBlocks.Status with the set's BlockEngine.Status).
  const Pin = IDL.Record({ root: Blob, count: IDL.Nat, height: IDL.Nat, hash: Blob });
  const LogStatus = IDL.Record({
    floor: IDL.Nat,
    window: IDL.Nat,
    window_bytes: IDL.Nat,
    undoing: IDL.Opt(Blob),
    pending_frees: IDL.Nat,
    blocks_undone: IDL.Nat,
    blocks_dropped: IDL.Nat,
  });
  const SetStats = IDL.Record({
    utxos: IDL.Nat,
    high: IDL.Nat,
    large: IDL.Nat,
    addresses20: IDL.Nat,
    addressesOther: IDL.Nat,
    allocPages: IDL.Nat,
  });
  // The chain that applies (main.mo's Applying).
  const Event = IDL.Record({ time: IDL.Int, message: IDL.Text });
  const Applying = IDL.Record({
    running_since: IDL.Opt(IDL.Int),
    work_pending: IDL.Bool,
    steps: IDL.Nat,
    last_step: IDL.Opt(IDL.Int),
    last_error: IDL.Opt(Event),
    last_failed_check: IDL.Opt(Event),
  });
  // Optional here: a canister from before it leaves it out (null).
  const SetStatus = IDL.Record({
    pin: Pin,
    applying: IDL.Opt(Applying),
    lag: IDL.Nat,
    log: LogStatus,
    loading: IDL.Opt(IDL.Record({ next: IDL.Nat, count: IDL.Nat })),
    loaded_coins: IDL.Nat,
    halted: IDL.Opt(IDL.Text),
    blocks_applied: IDL.Nat,
    inputs_applied: IDL.Nat,
    outputs_applied: IDL.Nat,
    in_progress: IDL.Opt(
      IDL.Record({
        hash: Blob,
        height: IDL.Nat,
        applied: IDL.Nat,
        tx_count: IDL.Nat,
        input: IDL.Opt(IDL.Nat),
        output: IDL.Opt(IDL.Nat),
      }),
    ),
    set: SetStats,
  });
  const Status = IDL.Record({
    start_height: IDL.Nat,
    newest: IDL.Opt(IDL.Record({ hash: Blob, height: IDL.Nat })),
    stored: IDL.Opt(IDL.Record({ hash: Blob, height: IDL.Nat })),
    in_progress: IDL.Opt(
      IDL.Record({ hash: Blob, height: IDL.Nat, pos: IDL.Nat, piece: IDL.Opt(IDL.Nat), tx_count: IDL.Nat }),
    ),
    invalid_block: IDL.Opt(Blob),
    halted: IDL.Bool,
    records: IDL.Nat,
    ring_position: IDL.Nat64,
    buffered_blocks: IDL.Nat,
    wtxid_blocks: IDL.Nat,
    set: IDL.Opt(SetStatus),
    // The mempool's status: of its fields, what the double-spends page
    // shows (step 2d.1's log; `double_spends_reorged` from 2d.2 on).
    mempool: IDL.Opt(
      IDL.Record({ double_spends: IDL.Nat, double_spends_bytes: IDL.Nat, double_spends_dropped: IDL.Nat, double_spends_reorged: IDL.Opt(IDL.Nat) }),
    ),
  });
  const Loading = IDL.Record({ chunk: IDL.Nat, count: IDL.Nat });
  const WtxidsNext = IDL.Variant({
    wtxids: IDL.Record({ hash: Blob, offset: IDL.Nat }),
    waiting: IDL.Record({
      reason: IDL.Variant({ start: IDL.Null, txids: IDL.Null, coinbase: IDL.Null, ahead: IDL.Null }),
    }),
    loading: Loading,
    halted: IDL.Null,
  });
  const RawNext = IDL.Variant({
    raw: IDL.Record({ hash: Blob, pos: IDL.Nat, piece: IDL.Opt(IDL.Nat) }),
    undo: IDL.Record({ hash: Blob }),
    waiting: IDL.Record({
      reason: IDL.Variant({
        start: IDL.Null,
        txids: IDL.Null,
        coinbase: IDL.Null,
        wtxids: IDL.Null,
        depth: IDL.Null,
        applying: IDL.Null,
      }),
    }),
    invalidBlock: IDL.Record({ hash: Blob }),
    loading: Loading,
    halted: IDL.Null,
  });
  const Expected = IDL.Record({ wtxids: WtxidsNext, raw: RawNext });

  // Where the next txid upload goes: the block at `height`, from
  // transaction `offset` (0 unless a chunked upload is under way).
  const TxidTip = IDL.Record({ height: IDL.Nat, offset: IDL.Nat });
  // `txid_tip` and the reply's `state_time` are optional here: a canister
  // from before them leaves them out (null).
  const ChainInfo = IDL.Record({
    tip: BlockInfo,
    total_blocks: IDL.Nat,
    forks: IDL.Vec(Fork),
    txids: TxidStatus,
    txid_tip: IDL.Opt(TxidTip),
  });
  const SyncInfo = IDL.Record({
    status: Status,
    expected: Expected,
    cycles: IDL.Nat,
    spent_index_from: IDL.Opt(IDL.Nat),
    rates_from: IDL.Opt(IDL.Nat),
    records_from: IDL.Opt(IDL.Nat),
  });
  const BlockDetail = IDL.Record({
    info: BlockInfo,
    siblings: IDL.Vec(BlockInfo),
    summary: BlockSummary,
    mediantime: IDL.Nat32,
    txs: IDL.Opt(IDL.Variant({ ok: TxPage, err: Error })),
  });
  const QueryRequest = IDL.Record({
    chain: IDL.Opt(IDL.Null),
    sync: IDL.Opt(IDL.Null),
    uploaders: IDL.Opt(IDL.Nat),
    blocks: IDL.Opt(IDL.Record({ from: IDL.Opt(IDL.Nat), count: IDL.Nat })),
    block: IDL.Opt(
      IDL.Record({ id: BlockId, txs: IDL.Opt(IDL.Record({ start: IDL.Nat, max: IDL.Nat })) }),
    ),
    txs: IDL.Opt(IDL.Vec(Blob)),
    script: IDL.Opt(IDL.Record({ script: Blob, after: IDL.Opt(Outpoint), max: IDL.Opt(IDL.Nat) })),
    mempool: IDL.Opt(IDL.Null),
    mempool_summary: IDL.Opt(IDL.Null),
    mempool_page: IDL.Opt(IDL.Record({ sort: MempoolSort, descending: IDL.Bool, offset: IDL.Nat, limit: IDL.Nat })),
    mempool_blocks: IDL.Opt(IDL.Null),
    double_spends: IDL.Opt(IDL.Record({ after: IDL.Opt(Blob), reorged: IDL.Opt(IDL.Bool) })),
  });
  const QueryResponse = IDL.Record({
    state_time: IDL.Opt(IDL.Nat64),
    tip: IDL.Record({ height: IDL.Nat, hash: Blob, time: IDL.Nat32 }),
    chain: IDL.Opt(ChainInfo),
    sync: IDL.Opt(SyncInfo),
    uploaders: IDL.Opt(IDL.Vec(UploaderEntry)),
    blocks: IDL.Opt(IDL.Vec(BlockSummary)),
    block: IDL.Opt(IDL.Variant({ ok: BlockDetail, err: Error })),
    txs: IDL.Opt(IDL.Variant({ ok: IDL.Vec(Tx), err: Error })),
    script: IDL.Opt(IDL.Variant({ ok: ScriptUtxos, err: Error })),
    mempool: IDL.Opt(Mempool),
    mempool_summary: IDL.Opt(MempoolSummary),
    mempool_page: IDL.Opt(MempoolPage),
    mempool_blocks: IDL.Opt(MempoolBlocks),
    double_spends: IDL.Opt(IDL.Variant({ ok: IDL.Vec(DoubleSpend), err: Error })),
  });

  if (gate) {
    const GateRequest = IDL.Record({
      mempool: IDL.Opt(IDL.Null),
      mempool_summary: IDL.Opt(IDL.Null),
      mempool_page: IDL.Opt(IDL.Record({ sort: MempoolSort, descending: IDL.Bool, offset: IDL.Nat, limit: IDL.Nat })),
      mempool_blocks: IDL.Opt(IDL.Null),
    });
    const GateResponse = IDL.Record({
      state_time: IDL.Nat64,
      tip: IDL.Record({ height: IDL.Nat, hash: Blob, time: IDL.Nat32 }),
      mempool: IDL.Opt(Mempool),
      mempool_summary: IDL.Opt(MempoolSummary),
      mempool_page: IDL.Opt(MempoolPage),
      mempool_blocks: IDL.Opt(MempoolBlocks),
    });
    return IDL.Service({ get: IDL.Func([GateRequest], [GateResponse], ["query"]) });
  }
  return IDL.Service({
    get: IDL.Func([QueryRequest], [QueryResponse], ["query"]),
    txid_at_index: IDL.Func([IDL.Nat], [IDL.Opt(IDL.Text)], ["query"]),
    block_txids: IDL.Func([IDL.Text, IDL.Nat, IDL.Nat], [IDL.Vec(IDL.Text)], ["query"]),
    blocks_by_uploader: IDL.Func([IDL.Principal, IDL.Nat, IDL.Nat], [IDL.Vec(BlockInfo)], ["query"]),
  });
};

// ---------------------------------------------------------------------------
// Bootstrap actor.
// ---------------------------------------------------------------------------

// The canister id and the network's root key, from the `ic_env` cookie the
// asset canister sets (PUBLIC_CANISTER_ID:block_explorer=<id>&
// ic_root_key=<hex>&...): undefined without it, or without the root key.
const env = safeGetCanisterEnv() ?? {};
const canisterId = env["PUBLIC_CANISTER_ID:block_explorer"];
if (!canisterId) {
  document.body.innerHTML =
    "<p style='color:#ff7b72;padding:2rem'>Could not find " +
    "<code>PUBLIC_CANISTER_ID:block_explorer</code> in the <code>ic_env</code> " +
    "cookie. Make sure the frontend is served from the asset canister and " +
    "that <code>icp deploy</code> has been run.</p>";
  throw new Error("missing canister id");
}

// The root key comes with the cookie, the mainnet's on the IC and a local
// network's locally, so the agent needn't fetch one.
const agent = await HttpAgent.create({
  host: deriveHost(),
  rootKey: env.IC_ROOT_KEY,
});

const actor = Actor.createActor(idlFactoryFor(false), { agent, canisterId });

// ---------------------------------------------------------------------------
// The mempool's backend (the ⚙ button): block_explorer answers every part
// of a view, or Gate answers the mempool's parts (home's mempool card, the
// Mempool page) and block_explorer the rest. Gate keeps the UTXO set,
// recent headers and the mempool only, so blocks, transactions, addresses
// and the double-spends (Gate has no list of them) stay with
// block_explorer either way. The choice is kept in this browser.
// ---------------------------------------------------------------------------

const GATE_CANISTER_ID = env["PUBLIC_CANISTER_ID:gate"] ?? "zq5ia-6qaaa-aaaag-azl3a-cai";
// How long Gate gets to answer (askSplit). Its agent is its own, with
// requests that end by then too: those of a Gate that hangs don't pile up,
// a few more at each poll, beside block_explorer's.
const GATE_WAIT_MS = 10_000;
const gateAgent = await HttpAgent.create({
  host: deriveHost(),
  rootKey: env.IC_ROOT_KEY,
  fetch: (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(GATE_WAIT_MS) }),
});
const gateActor = Actor.createActor(idlFactoryFor(true), { agent: gateAgent, canisterId: GATE_CANISTER_ID });
const GATE_PARTS = ["mempool", "mempool_summary", "mempool_page", "mempool_blocks"];
const BACKEND_KEY = "mempoolBackend";
// This page's choice: the stored one when the page loads, then what's
// picked here. Another tab's switch changes only the stored one: this page
// would otherwise ask the other backend under its own badge and order.
let backendChosen = "block_explorer";
try {
  if (localStorage.getItem(BACKEND_KEY) === "gate") backendChosen = "gate";
} catch {
  // No storage (a private window's setting).
}
const backend = () => backendChosen;
// What the badge shows: Gate's tip at its last answer (and how it stands
// to block_explorer's), or its failure, from the reply at `gateSeenOrder`.
let gateSeen = null;
let gateSeenOrder = NO_ORDER;
// The page's choice of mempool backend, counted: each switch is a new
// generation, and a reply sent before it is older than any after
// (`isOlder`), so a poll still out at the switch shows nothing.
let backendGen = 0;
// "the canister" or "Gate", for the mempool's texts.
const mempoolCanister = () => (backend() === "gate" ? "Gate" : "the canister");
const mempoolOwner = () => (backend() === "gate" ? "Gate's" : "the canister's");

// ---------------------------------------------------------------------------
// The typed query. `parts` names what a view needs:
//   { chain, sync, uploaders: n, blocks: { from, count },
//     block: { id, txs: { start, max } }, txs: [txid], script: { script, after, max },
//     mempool }
// ---------------------------------------------------------------------------

// The canister's limits (src/block_explorer/Query.mo), shown where they bite.
const LIMITS = {
  replyBytes: "2.5 MiB",
  instructions: "4B",
  pageTxs: 1000,
  blocks: 100,
  utxos: 1000,
  txids: 100,
};

const RECENT_BLOCKS = 10;
const TX_PAGE = 25;
const ADDR_PAGE = 25;
const LEADERBOARD_TOP = 10;

function natOpt(x) {
  return x === undefined || x === null ? [] : [BigInt(x)];
}

// A view's load and the poll overlap, and each query may be answered by a
// replica behind the one that answered the last. So a reply from an older
// state than the newest seen (`newestState`) is asked again (askFresh in
// stages.js), and each reply keeps its place (`orderOf`: its state's time,
// then the order sent): the parts both render (the tip, the header chain,
// the sync status, home's list) are rendered from the newest.
// With Gate as the mempool's backend, its parts are ordered and kept fresh
// by Gate's own state time (`gate_state_time`, `newestGate`,
// `mempoolOrderOf`). A reply Gate failed (`gate_failed`) has no state of
// its: only when it was sent orders it (time 0n), never block_explorer's
// clock, which could keep the failure over Gate's next answer.
let askSeq = 0;
let newestState = 0n;
let newestGate = 0n;
const askOrder = new WeakMap();
const gateOrder = new WeakMap();
const orderOf = (r) => askOrder.get(r) ?? NO_ORDER;
const mempoolOrderOf = (r) => gateOrder.get(r) ?? orderOf(r);
async function ask(parts) {
  const seq = ++askSeq;
  const gen = backendGen;
  // The badge, in the order of the parts it stands for: an older reply
  // (a poll's that fails after a view's answered) leaves it.
  const seeGate = (r, time) => {
    const order = { time, seq, gen };
    gateOrder.set(r, order);
    if (gen !== backendGen || isOlder(order, gateSeenOrder)) return;
    gateSeen = r.gate_seen;
    gateSeenOrder = order;
    renderBackend();
  };
  const { r, time } = await askFresh(
    () => askGet(parts),
    (r) => opt(r.state_time) ?? 0n,
    () => newestState,
    (r) => r.gate_state_time === undefined || r.gate_state_time >= newestGate,
  ).catch((e) => {
    if (e.gateReply) seeGate(e.gateReply, 0n);
    throw e;
  });
  if (time > newestState) newestState = time;
  askOrder.set(r, { time, seq, gen });
  if (r.gate_state_time !== undefined) {
    if (r.gate_state_time > newestGate) newestGate = r.gate_state_time;
    seeGate(r, r.gate_state_time);
  } else if (r.gate_failed) seeGate(r, 0n);
  return r;
}
function askGet(parts) {
  const req = requestOf(parts);
  if (backend() !== "gate" || !GATE_PARTS.some((k) => parts[k])) return actor.get(req);
  return askSplit(req);
}

// Gate's mempool parts in block_explorer's reply, which keeps its own
// state_time and tip; Gate's state time comes with them
// (`gate_state_time`, which orders them: `mempoolOrderOf`). Where Gate
// doesn't answer, its parts are null: the views say it didn't answer
// them. So too where it hasn't answered in GATE_WAIT_MS: the rest of the
// reply, and the poll's next turn, don't wait for it any longer. For the
// badge (`gate_seen`), the two tips compared: Gate behind, or at the same
// height with another hash (another branch). Where block_explorer fails,
// so does the request; if Gate did too, the error says so (`gateReply`),
// for the mempool's views and the badge.
async function askSplit(req) {
  const none = Object.fromEntries(GATE_PARTS.map((k) => [k, []]));
  const [be, g] = await Promise.all([
    actor.get({ ...req, ...none }).then((r) => ({ r }), (e) => ({ failed: e })),
    within(GATE_WAIT_MS, gateActor.get(Object.fromEntries(GATE_PARTS.map((k) => [k, req[k]])))).catch((e) => ({ failed: e })),
  ]);
  const gateReply = g.failed && { ...none, gate_failed: true, gate_seen: { error: String(g.failed.message || g.failed) } };
  if (be.failed) throw Object.assign(be.failed, { gateReply });
  const r = be.r;
  if (gateReply) return { ...r, ...gateReply };
  const gate_seen = {
    height: g.tip.height,
    behind: r.tip.height > g.tip.height ? r.tip.height - g.tip.height : 0n,
    otherBranch: r.tip.height === g.tip.height && hashToHex(r.tip.hash) !== hashToHex(g.tip.hash),
  };
  return { ...r, ...Object.fromEntries(GATE_PARTS.map((k) => [k, g[k]])), gate_state_time: g.state_time, gate_seen };
}

// `promise`, or an error if it isn't settled in `ms`.
function within(ms, promise) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`no answer in ${ms / 1000} s`)), ms);
  });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}

function requestOf(parts) {
  return {
    chain: parts.chain ? [null] : [],
    sync: parts.sync ? [null] : [],
    uploaders: natOpt(parts.uploaders),
    blocks: parts.blocks ? [{ from: natOpt(parts.blocks.from), count: BigInt(parts.blocks.count) }] : [],
    block: parts.block
      ? [
          {
            id: parts.block.id,
            txs: parts.block.txs ? [{ start: BigInt(parts.block.txs.start), max: BigInt(parts.block.txs.max) }] : [],
          },
        ]
      : [],
    txs: parts.txs ? [parts.txs] : [],
    script: parts.script
      ? [{ script: parts.script.script, after: parts.script.after ? [parts.script.after] : [], max: natOpt(parts.script.max) }]
      : [],
    mempool: parts.mempool ? [null] : [],
    mempool_summary: parts.mempool_summary ? [null] : [],
    mempool_page: parts.mempool_page
      ? [
          {
            sort: { [parts.mempool_page.sort]: null },
            descending: parts.mempool_page.descending,
            offset: BigInt(parts.mempool_page.offset),
            limit: BigInt(parts.mempool_page.limit),
          },
        ]
      : [],
    mempool_blocks: parts.mempool_blocks ? [null] : [],
    double_spends: parts.double_spends ? [{ after: parts.double_spends.after ? [parts.double_spends.after] : [], reorged: [parts.double_spends.reorged] }] : [],
  };
}

// Candid's shapes: an opt is [] or [x]; a variant an object of one key.
const opt = (o) => (o && o.length ? o[0] : null);
const variant = (v) => {
  const k = Object.keys(v)[0];
  return [k, v[k]];
};

const ERROR_LABELS = {
  not_found: "not available",
  unavailable: "not available now",
  too_large: "too large for this query",
  invalid: "invalid",
  internal: "internal error",
};

function errorText(e) {
  const [k, text] = variant(e);
  return `${ERROR_LABELS[k] ?? k}: ${text}`;
}

// ---------------------------------------------------------------------------
// UI helpers.
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null) continue;
    if (k === "class") e.className = v;
    else if (k === "onclick") {
      e.addEventListener("click", v);
      e.classList.add("linkish");
    } else if (k === "colspan") e.colSpan = v;
    else e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    e.append(kid instanceof Node ? kid : String(kid));
  }
  return e;
}

function fmtNat(n) {
  return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, "_");
}

// "1 block", "2 blocks": n is a number or a BigInt.
function plural(n, word, words = word + "s") {
  return `${fmtNat(n)} ${BigInt(n) === 1n ? word : words}`;
}

// "transactions 3–9", or "transaction 3" when the range holds one.
function range(word, first, last, words = word + "s") {
  return BigInt(first) === BigInt(last) ? `${word} ${fmtNat(first)}` : `${words} ${fmtNat(first)}–${fmtNat(last)}`;
}

function fmtTime(unixSecs) {
  const d = new Date(Number(unixSecs) * 1000);
  return d.toISOString().replace("T", " ").replace(".000Z", "");
}

// Relative age of a unix-seconds timestamp, e.g. "(5:03 min. ago)" when
// under an hour, "(1:05:03 ago)" otherwise. Clamped to zero for timestamps
// that are (slightly) in the future, e.g. due to clock skew.
function fmtAge(unixSecs) {
  const totalSecs = Math.max(0, Math.floor(Date.now() / 1000 - Number(unixSecs)));
  const h = Math.floor(totalSecs / 3600);
  const m = Math.floor((totalSecs % 3600) / 60);
  const s = totalSecs % 60;
  if (h === 0) {
    return `(${m}:${String(s).padStart(2, "0")} min. ago)`;
  }
  return `(${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")} ago)`;
}

// A short age for tables and tiles: "40 s ago", "5 min ago", "2 h 5 min
// ago", "3 days ago".
function fmtAgo(unixSecs) {
  const t = Math.max(0, Math.floor(Date.now() / 1000 - Number(unixSecs)));
  if (t < 60) return `${t} s ago`;
  if (t < 3600) return `${Math.floor(t / 60)} min ago`;
  if (t < 86400) return `${Math.floor(t / 3600)} h ${Math.floor((t % 3600) / 60)} min ago`;
  return plural(Math.floor(t / 86400), "day") + " ago";
}

// Bytes, short: "1.23 MB", "512.0 kB", "300 B".
function fmtBytesShort(n) {
  const x = Number(n);
  return x >= 1e6 ? `${(x / 1e6).toFixed(2)} MB` : x >= 1e3 ? `${(x / 1e3).toFixed(1)} kB` : `${x} B`;
}

// A hash cut to its ends, for tables: the link's title has it whole.
const shortHex = (hex) => `${hex.slice(0, 8)}…${hex.slice(-8)}`;

function fmtDifficulty(x1e8) {
  const whole = x1e8 / 100000000n;
  const frac = x1e8 % 100000000n;
  const fracStr = frac.toString().padStart(8, "0").slice(0, 4);
  return `${fmtNat(whole)}.${fracStr}`;
}

// Abbreviated difficulty for the tip header bar: 5 significant figures
// plus an SI-style suffix (K/M/G/T/P/E). Full precision is still shown in
// the per-block details.
function fmtDifficultyShort(x1e8) {
  const whole = x1e8 / 100000000n;
  const n = Number(whole);
  if (!isFinite(n) || n < 1000) return `${n}`;
  const units = ["", "K", "M", "G", "T", "P", "E"];
  let u = 0;
  let v = n;
  while (v >= 1000 && u < units.length - 1) {
    v /= 1000;
    u += 1;
  }
  const digits = v >= 100 ? 2 : v >= 10 ? 3 : 4;
  return `${v.toFixed(digits)} ${units[u]}`;
}

function fmtBits(bits) {
  return "0x" + Number(bits).toString(16).padStart(8, "0");
}

// Satoshis as BTC, all 8 decimals.
function fmtBtc(sats) {
  const s = BigInt(sats);
  return `${fmtNat(s / 100_000_000n)}.${(s % 100_000_000n).toString().padStart(8, "0")}`;
}

function fmtSats(sats) {
  return `${fmtNat(BigInt(sats))} sat`;
}

// A rate in milli-sat/vB as sat/vB, exactly.
function fmtRate(milli) {
  const n = Number(milli) / 1000;
  return Number.isInteger(n) ? `${n}` : n.toFixed(3).replace(/0+$/, "");
}

// A block's seven fee rates (milli-sat/vB) as sat/vB, to 0.1. A whole rate
// is shown without a decimal, as it may be one of those block_explorer
// rounded down before it kept decimals (a "2" that is 2 to 3, not 2.0):
// all of an older block's, some of the block applied across the upgrade.
function fmtBlockRates(fees) {
  return fees.rates.map((r) => {
    if (r % 1000n === 0n) return `${r / 1000n}`;
    const tenths = (r + 50n) / 100n; // rounded in integers: 1.15 is 1.2, not toFixed's 1.1
    return `${tenths / 10n}.${tenths % 10n}`;
  });
}

function vsizeOf(weight) {
  return (BigInt(weight) + 3n) / 4n;
}

function feeRate(fee, weight) {
  return (Number(fee) / Number(vsizeOf(weight))).toFixed(2);
}

function fmtBytes(n) {
  const x = Number(n);
  const unit = x >= 1e6 ? ` (${(x / 1e6).toFixed(2)} MB)` : x >= 1e3 ? ` (${(x / 1e3).toFixed(1)} kB)` : "";
  return `${fmtNat(n)} B${unit}`;
}

function fmtCycles(n) {
  return `${(Number(n) / 1e12).toFixed(3)} T cycles`;
}

function subsidyAt(height) {
  const halvings = BigInt(height) / 210_000n;
  return halvings >= 64n ? 0n : 5_000_000_000n >> halvings;
}

function setStatus(el_, text, kind) {
  el_.textContent = text;
  el_.className = "status" + (kind ? " " + kind : "");
}

// A cell's text with a muted note, e.g. "—" and why.
function missing(note) {
  return el("span", { class: "muted" }, "— ", note ? `(${note})` : "");
}

function setCell(id, ...content) {
  $(id).replaceChildren(
    ...content.filter((x) => x !== null && x !== undefined && x !== false).map((x) => (x instanceof Node ? x : document.createTextNode(String(x)))),
  );
}

// ---------------------------------------------------------------------------
// Copy-to-clipboard support. Buttons opt in via class="copy-btn" plus
// either data-copy-target="<id>" or data-copy-text="<literal>".
// Delegated at document level so dynamically inserted buttons work too.
// ---------------------------------------------------------------------------

function makeCopyBtn(text, title = "Copy") {
  const btn = document.createElement("button");
  btn.className = "copy-btn";
  btn.dataset.copyText = text;
  btn.title = title;
  btn.textContent = "⎘";
  return btn;
}

async function copyToClipboard(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Fallback for non-secure contexts.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } finally {
      document.body.removeChild(ta);
    }
  }
  if (btn) {
    btn.classList.add("copied");
    const prev = btn.textContent;
    btn.textContent = "✓";
    setTimeout(() => {
      btn.classList.remove("copied");
      btn.textContent = prev;
    }, 900);
  }
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest(".copy-btn");
  if (!btn) return;
  e.stopPropagation();
  let text = btn.dataset.copyText;
  if (!text && btn.dataset.copyTarget) {
    const target = document.getElementById(btn.dataset.copyTarget);
    if (target) text = target.textContent.trim();
  }
  if (text) copyToClipboard(text, btn);
});

// ---------------------------------------------------------------------------
// Navigation. Each view has a URL hash: "" (home: recent blocks and the
// tip), #h=<height>, #hash=<block hash>, #tx=<txid>, #address=<address>,
// #mempool, #status.
// Links set the hash; the hashchange handler loads the view.
// ---------------------------------------------------------------------------

function go(hash) {
  if (location.hash === hash || (hash === "" && (location.hash === "" || location.hash === "#"))) loadFromUrl().catch(queryFailed);
  else location.hash = hash;
}

// The view on screen and the URL its loader gave it. A pager acts on that
// view only while the URL still names it: not while a link's view loads,
// nor after that load failed and left the old view up.
let shownUrl = null;
let shownKind = null;
const urlNamesShown = () => location.hash === shownUrl;

// The URL of the view shown, without loading it again: in place of the
// one that asked for it, or (`push`) as a new history entry.
function setUrl(hash, push = false) {
  shownUrl = hash;
  if (location.hash === hash) return;
  if (push) history.pushState(null, "", hash || location.pathname);
  else history.replaceState(null, "", hash || location.pathname);
}

// Links are anchors, so Tab and Enter reach them; the hashchange handler
// loads their view.
const link = (hash, title, text, cls) => el("a", { class: cls ? `${cls} linkish` : "linkish", href: hash, title }, text);
const blockLink = (hashInternal, text) => {
  const hex = hashToHex(hashInternal);
  return link(`#hash=${hex}`, "View block", text ?? hex, "hash");
};
const heightLink = (height) => link(`#h=${height}`, "View block", fmtNat(height));
const txLink = (txidInternal, text) => {
  const hex = hashToHex(txidInternal);
  return link(`#tx=${hex}`, "View transaction", text ?? hex, "hash");
};
const addressLink = (address) => link(`#address=${address}`, "View address", address, "hash");

// Which cards a view shows.
function show(kind) {
  shownKind = kind;
  $("status-page").style.display = kind === "status" ? "" : "none";
  $("mempool-page").style.display = kind === "mempool" ? "" : "none";
  $("ds-page").style.display = kind === "double-spends" ? "" : "none";
  $("nav-status").classList.toggle("active", kind === "status");
  $("nav-mempool").classList.toggle("active", kind === "mempool" || kind === "double-spends");
  $("nav-explorer").classList.toggle("active", kind !== "status" && kind !== "mempool" && kind !== "double-spends");
  $("recent-card").style.display = kind === "home" ? "" : "none";
  $("mempool-card").style.display = kind === "home" ? "" : "none";
  $("block-card").style.display = kind === "home" || kind === "block" ? "" : "none";
  $("tx-view-card").style.display = kind === "tx" ? "" : "none";
  $("address-card").style.display = kind === "address" ? "" : "none";
  if (kind !== "home" && kind !== "block") $("siblings-card").style.display = "none";
}

// A view's loads are numbered; a reply for an older one is dropped, and so
// is one whose URL changed while it was on its way (a link or Back whose
// hashchange hasn't run yet: the load that starts is the newer one).
// `startNav()` numbers a load and returns whether it is still current.
// `stillShown()` does the same for what a view asks after its URL is set
// (a fork block's page), without starting a load.
let navSeq = 0;
function stillShown() {
  const seq = navSeq;
  const at = location.hash;
  return () => seq === navSeq && location.hash === at;
}
function startNav() {
  ++navSeq;
  return stillShown();
}

// A view's query: its reply, or null once a newer load took over. A
// failure then is dropped too, so it isn't shown on the newer view.
async function askView(current, parts) {
  try {
    const r = await ask(parts);
    return current() ? r : null;
  } catch (e) {
    if (!current()) return null;
    throw e;
  }
}

// The parts each view asks for besides its own: the header chain and the
// sync status (a block's notes read the raw start and the fee heights from
// it). The poll below keeps them current between views.
const VIEW = { chain: true, sync: true };

// ---------------------------------------------------------------------------
// Parts every view gets: the tip and the header chain, the sync status.
// ---------------------------------------------------------------------------

let tipHeight = 0n;
let tipTimeSecs = null;
let txidTipTimeSecs = null;
let sync = null; // the last SyncInfo

// Returns whether it rendered `r`: not when a newer reply (orderOf)
// already did.
let commonOrder = NO_ORDER;
function renderCommon(r) {
  const o = orderOf(r);
  if (isOlder(o, commonOrder)) return false;
  commonOrder = o;
  tipHeight = r.tip.height;
  const tipLink = $("tip-height");
  tipLink.textContent = fmtNat(r.tip.height);
  tipLink.href = `#h=${r.tip.height}`;
  tipTimeSecs = Number(r.tip.time);
  $("tip-age").textContent = `mined ${fmtAgo(tipTimeSecs)}`;
  const chain = opt(r.chain);
  if (chain) {
    renderTip(chain.tip, chain.total_blocks);
    renderTxidStatus(chain.txids);
    renderForks(chain.forks);
  }
  const s = opt(r.sync);
  if (s) {
    sync = s;
    renderSync(s, r.tip.height, chain ? opt(chain.txids.txid_height) : null);
  }
  const u = opt(r.uploaders);
  if (u) renderLeaderboard(u);
  return true;
}

// The tip line's difficulty, and the Canister page's header chain.
function renderTip(tip, totalBlocks) {
  $("tip-difficulty").textContent = fmtDifficultyShort(tip.difficulty_x1e8);
  $("st-tip-height").replaceChildren(heightLink(tip.height));
  $("st-tip-time").textContent = `${fmtTime(tip.time)} UTC ${fmtAge(tip.time)}`;
  $("tip-hash").textContent = tip.hash_be_hex;
  $("tip-stored").textContent = fmtNat(totalBlocks);
}

function renderTxidStatus(s) {
  $("tip-txids").textContent = fmtNat(s.total_txids);
  const h = opt(s.txid_height);
  $("tip-txid-height").replaceChildren(h !== null ? heightLink(h) : "—");
  txidTipTimeSecs = s.txid_tip_time.length ? Number(s.txid_tip_time[0]) : null;
  $("tip-txid-time").textContent = txidTipTimeSecs !== null ? `${fmtTime(txidTipTimeSecs)} UTC ${fmtAge(txidTipTimeSecs)}` : "";
}

// Ticks the tip's age once a second from the timestamp already rendered;
// torn down on page unload.
function setupAgeTicker() {
  const tick = () => {
    if (tipTimeSecs !== null) $("tip-age").textContent = `mined ${fmtAgo(tipTimeSecs)}`;
  };
  const id = setInterval(tick, 1000);
  window.addEventListener("pagehide", () => clearInterval(id));
}
setupAgeTicker();

// ---------------------------------------------------------------------------
// The UTXO set and sync panel (the `sync` part: `status`, what the uploads
// wait for, cycles, and what the canister serves from where).
// ---------------------------------------------------------------------------

// What the uploads wait for, in words, with the heights they wait on.
// `ctx`: the header tip (`tip`), the txid height (`txidHeight`, null if
// unknown), the newest applied block (`newest`, null before the start;
// without the set, the newest stored), the newest stored whole
// (`stored`), the raw upload's start height, the set's `lag` and whether
// a block is being undone. The canister's `#waiting #txids` covers the idle state too: the
// next block not mined yet. So the tip says which it is.

// The wtxid upload runs up to this many blocks ahead of the newest
// applied block (RawBlocks.AHEAD), the raw upload up to RAW_AHEAD.
const AHEAD = 6n;
const RAW_AHEAD = 2n;

// The set's check against Bitcoin Core (deployed/MANIFEST.md, the e66dd27
// deploy): built from the snapshot pinned at `pin`, its coins were Core's
// `dumptxoutset` at `at`, bucket for bucket. Said only of a set with that pin.
const SET_CHECKED = { pin: 979_170n, at: 979_264n };

function caughtUp(height) {
  return [el("span", { class: "ok" }, "caught up"), `: waiting for block ${fmtNat(height)} to be mined`];
}

function waitTxids(height, ctx) {
  if (ctx.tip < height) return caughtUp(height);
  const txids = ctx.txidHeight !== null ? `, txids at ${fmtNat(ctx.txidHeight)}` : "";
  return [`waiting for block ${fmtNat(height)}'s txids (headers are at ${fmtNat(ctx.tip)}${txids})`];
}

// The start wait ends when the header chain holds the start height H0
// (RawBlocks.syncSet fixes the block there); the raw upload starts at H0 + 1.
function waitStart(ctx) {
  return [
    `waiting for the header chain to reach the start height, block ${fmtNat(ctx.startHeight)}; the raw upload starts after it, ` +
      `at ${fmtNat(ctx.startHeight + 1n)} (headers are at ${fmtNat(ctx.tip)})`,
  ];
}

function describeWtxids(w, ctx) {
  const [k, v] = variant(w);
  // The wtxid upload's first block: above the newest applied one.
  const next = ctx.newest !== null ? ctx.newest + 1n : ctx.startHeight + 1n;
  switch (k) {
    case "wtxids":
      return ["block ", blockLink(v.hash), `, from wtxid ${fmtNat(v.offset)}`];
    case "waiting":
      switch (variant(v.reason)[0]) {
        case "start":
          return waitStart(ctx);
        case "txids": {
          // It waits at the first block whose txids aren't complete: the
          // one above the txid height, at least `next`.
          const h = ctx.txidHeight !== null && ctx.txidHeight + 1n > next ? ctx.txidHeight + 1n : next;
          return waitTxids(h, ctx);
        }
        case "coinbase":
          return [`waiting for the coinbase of a block from ${fmtNat(next)} on (it's stored with the block's body), to read its witness commitment`];
        case "ahead":
          return ctx.undoing
            ? ["waiting while the set undoes a block (a reorg)"]
            : [`waiting: ${AHEAD} blocks ahead of the set (blocks ${fmtNat(next)} to ${fmtNat(next + AHEAD - 1n)} are done), which applies block ${fmtNat(next)} next`];
        default:
          return ["waiting"];
      }
    case "loading":
      return [`the snapshot load (chunk ${fmtNat(v.chunk)} of ${fmtNat(v.count)})`];
    default:
      return ["halted (a reorg went below the undo log's window)"];
  }
}

function describeRaw(r, ctx) {
  const [k, v] = variant(r);
  // The raw upload's next block: above the newest stored whole.
  const top = ctx.stored ?? ctx.newest;
  const next = top !== null ? top + 1n : ctx.startHeight + 1n;
  switch (k) {
    case "raw": {
      const piece = opt(v.piece);
      return ["block ", blockLink(v.hash), `, transaction ${fmtNat(v.pos)}`, piece !== null ? `, piece ${fmtNat(piece)}` : ""];
    }
    case "undo":
      return ["waiting while the set undoes block ", blockLink(v.hash)];
    case "waiting":
      switch (variant(v.reason)[0]) {
        case "applying": {
          const a = ctx.newest !== null ? ctx.newest + 1n : ctx.startHeight + 1n;
          return [`waiting: ${RAW_AHEAD} blocks stored ahead of the set (blocks ${fmtNat(a)} to ${fmtNat(next - 1n)}), which applies block ${fmtNat(a)} next`];
        }
        case "start":
          return waitStart(ctx);
        case "txids":
          return waitTxids(next, ctx);
        case "coinbase":
          return [`waiting for block ${fmtNat(next)}'s coinbase (it's stored with the block's body)`];
        case "wtxids":
          return [`waiting for block ${fmtNat(next)}'s wtxids from the wtxid upload`];
        case "depth":
          return [
            `waiting for block ${fmtNat(next)} to have ${plural(ctx.lag, "header")} above it, as the set requires ` +
              `(headers are at ${fmtNat(ctx.tip)}, ${fmtNat(next + ctx.lag)} needed)`,
          ];
        default:
          return ["waiting"];
      }
    case "invalidBlock":
      return ["stopped before block ", blockLink(v.hash), ", which failed a check"];
    case "loading":
      return [`the snapshot load: chunk ${fmtNat(v.chunk)} of ${fmtNat(v.count)}`];
    default:
      return ["halted (a reorg went below the undo log's window)"];
  }
}

// The chain of self-calls that applies what's stored (set.applying): it
// runs, or it stopped, with the last trap and the last failed check.
function describeChain(a) {
  const since = opt(a.running_since);
  const last = opt(a.last_step);
  const err = opt(a.last_error);
  const failed = opt(a.last_failed_check);
  const at = (t) => fmtAgo(t / 1_000_000_000n);
  return [
    since !== null
      ? `running, since ${at(since)}`
      : a.work_pending
        ? el("span", { class: "warn" }, "stopped with work left (resume() starts it again)")
        : "not running (nothing to apply)",
    `; ${plural(a.steps, "step")} since the canister started`,
    last !== null ? `, the last ${at(last)}` : "",
    err !== null ? ["; ", el("span", { class: "warn" }, `a chain stopped early ${at(err.time)}: ${err.message}`)] : "",
    failed !== null ? ["; the last failed check ", at(failed.time), `: ${failed.message}`] : "",
  ];
}

function kvTable(rows) {
  return el(
    "table",
    { class: "block-table" },
    el(
      "tbody",
      {},
      rows.filter(Boolean).map(([k, ...v]) => el("tr", {}, el("th", {}, k), el("td", {}, ...v))),
    ),
  );
}

function renderSync(s, tip, txidHeight) {
  const st = s.status;
  const set = opt(st.set);
  const newest = opt(st.newest);
  // A canister from before `stored` stored and applied as one.
  const stored = opt(st.stored) ?? newest;
  const waitCtx = {
    tip,
    txidHeight,
    newest: newest ? newest.height : null,
    stored: stored ? stored.height : null,
    startHeight: st.start_height,
    lag: set ? set.lag : 0n,
    undoing: set ? opt(set.log.undoing) !== null : false,
  };
  const rawProgress = opt(st.in_progress);
  const spentFrom = opt(s.spent_index_from);
  const ratesFrom = opt(s.rates_from);
  const recordsFrom = opt(s.records_from);

  // The one-line summary next to the heading.
  let state;
  if (!set) state = "no UTXO set";
  else if (opt(set.halted) !== null) state = "the UTXO set is halted";
  else state = `the UTXO set holds ${fmtNat(set.set.utxos)} unspent outputs`;
  $("sync-summary").textContent = ` — ${state}` + (newest ? `, at block ${fmtNat(newest.height)}` : "");

  const body = [];
  if (set) {
    const halted = opt(set.halted);
    const applying = opt(set.in_progress);
    const checked = set.pin.height === SET_CHECKED.pin;
    body.push(
      el("h3", {}, "The UTXO set"),
      kvTable([
        ["State", halted !== null ? el("span", { class: "warn" }, `halted: ${halted}`) : "following the tip"],
        [
          "Built from",
          "Bitcoin Core's UTXO snapshot at block ",
          heightLink(set.pin.height),
          ", then applied block by block",
          checked ? ["; matched Bitcoin Core's set at block ", heightLink(SET_CHECKED.at)] : "",
        ],
        ["Unspent outputs", fmtNat(set.set.utxos), el("span", { class: "muted" }, ` (of them with a vout of 65,536 or more: ${fmtNat(set.set.high)})`)],
        [
          "Address records",
          fmtNat(set.set.addresses20 + set.set.addressesOther),
          el("span", { class: "muted" }, ` (20-byte keys: ${fmtNat(set.set.addresses20)}; other: ${fmtNat(set.set.addressesOther)}, the long scripts' among them)`),
        ],
        [
          "Long scripts",
          `${plural(set.set.allocPages, "page")} of 64 KiB, ${fmtBytes(set.set.allocPages * 65536n)}`,
          el("span", { class: "muted" }, " (scripts of 33 to 10,000 bytes with no short form, such as bare multisig and uncompressed-key P2PK, stored whole)"),
        ],
        applying && [
          "Applying",
          "block ",
          heightLink(applying.height),
          `: ${fmtNat(applying.applied)} of ${plural(applying.tx_count, "transaction")}`,
          opt(applying.input) !== null || opt(applying.output) !== null
            ? `, inside the next at input ${opt(applying.input) ?? "—"}, output ${opt(applying.output) ?? "—"}`
            : "",
        ],
        opt(set.applying) && ["The chain that applies", ...describeChain(opt(set.applying))],
        set.lag > 0n && ["Lag", `a block is applied once ${fmtNat(set.lag)} headers are above it`],
      ]),
      el("h3", {}, "The undo log"),
      kvTable([
        ["Window", `${plural(set.log.window, "block")} (${fmtBytes(set.log.window_bytes)}), the block in progress included`],
        ["Floor", heightLink(set.log.floor), el("span", { class: "muted" }, " (the set can undo down to this block: a reorg that replaces it halts the set)")],
        ["Blocks undone", fmtNat(set.log.blocks_undone)],
        ["Blocks dropped", fmtNat(set.log.blocks_dropped)],
        ["Pending frees", fmtNat(set.log.pending_frees)],
        opt(set.log.undoing) && ["Undoing", blockLink(opt(set.log.undoing))],
      ]),
    );
  } else {
    body.push(el("p", { class: "muted" }, "The canister has no UTXO set yet."));
  }
  body.push(
    el("h3", {}, "Raw blocks"),
    kvTable([
      ["Start height", fmtNat(st.start_height), el("span", { class: "muted" }, " (raw blocks are uploaded from the next height on)")],
      ["Newest stored", ...(stored ? [heightLink(stored.height), " ", blockLink(stored.hash)] : ["—"])],
      set && ["Newest applied", ...(newest ? [heightLink(newest.height), " ", blockLink(newest.hash)] : ["—"])],
      rawProgress && [
        "Uploading",
        "block ",
        heightLink(rawProgress.height),
        `: transaction ${fmtNat(rawProgress.pos)} of ${fmtNat(rawProgress.tx_count)}`,
        opt(rawProgress.piece) !== null ? `, piece ${fmtNat(opt(rawProgress.piece))}` : "",
      ],
      st.halted && ["Halted", el("span", { class: "warn" }, "yes")],
      opt(st.invalid_block) && ["Invalid block", blockLink(opt(st.invalid_block))],
    ]),
    el("h3", {}, "What the uploads wait for"),
    kvTable([
      ["Wtxid upload", ...describeWtxids(s.expected.wtxids, waitCtx)],
      ["Raw upload", ...describeRaw(s.expected.raw, waitCtx)],
    ]),
    el("h3", {}, "What the canister serves"),
    kvTable([
      [
        "Prevouts and fees",
        ...(spentFrom !== null
          ? ["transactions of blocks ", heightLink(spentFrom), " and up (the deletion index's coverage, inside the undo log's window); coinbases at every height"]
          : ["none yet (the deletion index covers no block yet); coinbases at every height"]),
      ],
      [
        "Transaction bytes",
        newest
          ? `the raw buffer's last ${plural(st.buffered_blocks, "block")}, up to ${fmtNat(newest.height)}; every canonical coinbase`
          : "every canonical coinbase",
      ],
      ["Spent or unspent", "while the set can be read; not which confirmed transaction spent an output, only a spender in the mempool"],
      [
        "Mempool",
        "what the mempool uploader sent and the canister admitted; unconfirmed transactions, their spends, the last admitted; conflicting versions side by side, 25 a group, and those lost to a mined one for 24 hours (",
        link("#double-spends", "The double-spends the explorer keeps", "those it double-spent for good"),
        ")",
      ],
      ["Address balances", "unspent outputs only, with what the mempool pays and spends of them: no history"],
      ["Block size and weight", `canonical blocks above height ${fmtNat(st.start_height)}`],
      ["Block fees", ...(ratesFrom !== null ? ["blocks ", heightLink(ratesFrom), " and up, as the set applies them"] : ["none yet"])],
      [
        "Time pending",
        ...(recordsFrom !== null
          ? ["transactions of blocks ", heightLink(recordsFrom), " and up: how long each was in the mempool before its block, and its replacement history"]
          : ["none yet (from the first block applied after the records began)"]),
      ],
      [
        "One query",
        `at most ${LIMITS.replyBytes} of transactions and UTXOs and ${LIMITS.instructions} instructions: a page ends early where they run out; ` +
          `${LIMITS.txids} txids, ${fmtNat(LIMITS.pageTxs)} transactions a page, ${fmtNat(LIMITS.utxos)} UTXOs a page, ${LIMITS.blocks} blocks a list`,
      ],
      ["Cycles", fmtCycles(s.cycles)],
    ]),
  );
  $("sync-body").replaceChildren(...body);
}

// ---------------------------------------------------------------------------
// Home: the recent blocks, and the tip.
// ---------------------------------------------------------------------------

let recentLowest = null; // the lowest height listed
let recentList = 0; // which list is shown: an Older reply for one replaced since is dropped

// Each view's loader says whether it showed what was asked: true, false
// (it shows the error instead), or null (a newer load took over).
async function loadHome() {
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, {
    ...VIEW,
    blocks: { count: RECENT_BLOCKS },
    block: { id: { tip: null }, txs: { start: 0, max: TX_PAGE } },
    mempool: true,
  });
  if (!r) return null;
  renderCommon(r);
  showRecent(opt(r.blocks) ?? [], orderOf(r));
  renderMempool(opt(r.mempool), mempoolOrderOf(r));
  const [k, d] = variant(opt(r.block));
  if (k === "ok") renderBlock(d, r.tip.height);
  show("home");
  setUrl("");
  setStatus($("search-status"), "");
  return true;
}

// Home's list from its newest page, as loadHome and the poll get it, from
// a reply at `order` (orderOf): one older than the list's (Refresh
// answered after a poll sent later, or by a replica behind) leaves it.
// `recentSig` is what the rows show, so the poll rebuilds them only when
// that changed: a new block, a block's txids, raw transactions or fees
// arriving, an age's text.
let recentOrder = NO_ORDER;
let recentSig = null;
const recentSigOf = (blocks) =>
  blocks.map((b) => [hashToHex(b.hash), opt(b.tx_count), opt(b.size), opt(b.fees)?.total, fmtAgo(b.time)].join()).join("|");
function showRecent(blocks, order) {
  if (isOlder(order, recentOrder)) return;
  recentOrder = order;
  recentList++;
  $("recent-body").replaceChildren();
  recentLowest = null;
  appendRecent(blocks);
  recentSig = recentSigOf(blocks);
}

// Whether the poll refreshes home's list: while it is shown with its
// newest page only (not once Older added one, nor while Older adds one).
let recentOlderBusy = false;
const recentLive = () =>
  shownKind === "home" && urlNamesShown() && !recentOlderBusy && $("recent-body").children.length <= RECENT_BLOCKS;

function appendRecent(blocks) {
  const body = $("recent-body");
  for (const b of blocks) {
    const fees = opt(b.fees);
    const rates = fees ? fmtBlockRates(fees) : null;
    const txCount = opt(b.tx_count);
    const size = opt(b.size);
    const weight = opt(b.weight);
    // Core's strippedsize: weight = 3 × stripped + size.
    const stripped = size !== null && weight !== null ? (weight - size) / 3n : null;
    body.append(
      el(
        "tr",
        {},
        el("td", {}, heightLink(b.height)),
        el("td", { title: `${fmtTime(b.time)} UTC` }, fmtAgo(b.time)),
        el("td", {}, txCount !== null ? fmtNat(txCount) : "—"),
        el(
          "td",
          { title: size !== null ? `${fmtBytes(size)}${weight !== null ? `, ${fmtNat(weight)} WU` : ""}` : null },
          size !== null ? fmtBytesShort(size) : "—",
        ),
        el("td", { title: stripped !== null ? `${fmtBytes(stripped)} without witnesses` : null }, stripped !== null ? fmtBytesShort(stripped) : "—"),
        el("td", {}, fees ? fmtBtc(fees.total) : "—"),
        el(
          "td",
          { title: rates ? `${rates[0]} – ${rates[6]} sat/vB` : null },
          rates ? `${rates[3]} sat/vB` : "—",
        ),
        el("td", {}, blockLink(b.hash, shortHex(hashToHex(b.hash)))),
      ),
    );
    recentLowest = b.height;
  }
  const n = body.children.length;
  $("recent-shown").textContent = n ? `${plural(n, "block")} shown` : "";
  $("recent-older").disabled = recentLowest === null || recentLowest === 0n;
}

$("recent-older").addEventListener("click", async () => {
  if (recentLowest === null || recentLowest === 0n || !urlNamesShown()) return;
  const btn = $("recent-older");
  btn.disabled = true;
  const list = recentList;
  const shown = stillShown();
  recentOlderBusy = true;
  try {
    const r = await ask({ blocks: { from: recentLowest - 1n, count: RECENT_BLOCKS } });
    if (list !== recentList) return;
    appendRecent(opt(r.blocks) ?? []);
  } catch (e) {
    if (list !== recentList) return;
    btn.disabled = false;
    // The status line is the view's: a view opened since keeps its own.
    if (shown()) setStatus($("search-status"), `Query failed: ${e.message || e}`, "error");
  } finally {
    recentOlderBusy = false;
  }
});

// Home's "Recent in the mempool": how many transactions the canister's
// mempool holds, and the last it admitted that no block whose txids are
// complete holds, newest first (step 2c; its fee rates are step 2e's).
// From a reply at `order` (orderOf), as loadHome and the poll get it; an
// older one leaves it. A reply that asked for it and has none (a canister
// without the part) clears it.
let mempoolOrder = NO_ORDER;
const nsToSecs = (ns) => Number(BigInt(ns) / 1_000_000_000n);
function renderMempool(m, order) {
  if (isOlder(order, mempoolOrder)) return;
  mempoolOrder = order;
  if (!m) {
    $("mempool-count").textContent = `${mempoolCanister()} didn't answer it`;
    $("mempool-body").replaceChildren();
    $("mempool-empty").style.display = "none";
    return;
  }
  $("mempool-count").textContent = `${plural(m.count, "transaction")} in ${mempoolOwner()} mempool`;
  $("mempool-body").replaceChildren(
    ...m.recent.map((t) => {
      const seen = nsToSecs(t.first_seen);
      return el(
        "tr",
        {},
        el("td", {}, txLink(t.txid, shortHex(hashToHex(t.txid)))),
        el("td", { title: `${fmtTime(seen)} UTC` }, fmtAgo(seen)),
        el("td", {}, fmtBtc(t.value)),
        el("td", {}, fmtSats(t.fee)),
        el("td", {}, `${fmtNat(t.vsize)} vB`),
      );
    }),
  );
  $("mempool-empty").style.display = m.recent.length ? "none" : "";
}

// ---------------------------------------------------------------------------
// The Mempool page (step 2c): the canister's mempool as a whole (its count,
// vsize and fees, the oldest, what came in per minute, the vsize per
// fee-rate band) and a live, paged list of all of it, sorted by first seen,
// fee rate or vsize. The poll keeps it current while it's shown; paused,
// the list holds still and the rest goes on. Each transaction's own fee
// rate in the histogram and the list; step 2e adds the next block and the
// two after it, by package fee rate (a transaction with its unconfirmed
// ancestors), with the fee estimates, and their ends as lines over the
// histogram.
// ---------------------------------------------------------------------------

const MP_PAGE = 50;
const MINUTE_NS = 60_000_000_000n;
const INCOMING_WINDOW = 5n; // minutes, the current one with them
const INCOMING_MINUTES = 30n;
const mp = { sort: "first_seen", descending: true, offset: 0, paused: false };
const mpKey = () => `${mp.sort}:${mp.descending}:${mp.offset}`;
const mpPart = () => ({ sort: mp.sort, descending: mp.descending, offset: mp.offset, limit: MP_PAGE });
let mpSummaryOrder = NO_ORDER;
let mpBlocksOrder = NO_ORDER;
let mpShown = null; // the list on screen: its key and the reply's order
// The histogram's columns on screen (their bands' rates, sat/kvB) and the
// rates where the full projected blocks end: the lines over it.
let mpHistRates = [];
let mpBlockEnds = [];

async function loadMempool() {
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const key = mpKey();
  const r = await askView(current, { ...VIEW, mempool_summary: true, mempool_blocks: true, mempool_page: mpPart() });
  if (!r) return null;
  renderCommon(r);
  renderMempoolSummary(opt(r.mempool_summary), r, mempoolOrderOf(r));
  renderNextBlock(opt(r.mempool_blocks), mempoolOrderOf(r));
  // A load shows its rows as they are; the poll's new ones slide in.
  renderMempoolList(opt(r.mempool_page), key, mempoolOrderOf(r), false);
  show("mempool");
  setUrl("#mempool");
  setStatus($("search-status"), "");
  return true;
}

// Virtual bytes, short: "12.35 MvB", "512.0 kvB", "300 vB".
function fmtVb(n) {
  const x = Number(n);
  return x >= 1e6 ? `${(x / 1e6).toFixed(2)} MvB` : x >= 1e3 ? `${(x / 1e3).toFixed(1)} kvB` : `${x} vB`;
}

// A fee rate's color, sat/vB: green at the min relay fee (0.1), through
// yellow and red, to purple at 2,000.
function rateColor(rate) {
  const t = Math.min(1, Math.max(0, Math.log10(Math.max(rate, 0.1) / 0.1) / Math.log10(20_000)));
  return `hsl(${Math.round((140 - 200 * t + 360) % 360)}, 70%, 55%)`;
}

// The page's parts are redrawn only when what they show changed: the poll
// comes every second, and a rebuilt part flickers even when it's the same.
function changed(node, sig) {
  if (node.dataset.sig === sig) return false;
  node.dataset.sig = sig;
  return true;
}

function setText(id, text) {
  const node = $(id);
  if (node.textContent !== text) node.textContent = text;
}

function tileValue(id, text, sub, title) {
  const node = $(id);
  if (changed(node, `${text}\u0000${sub ?? ""}\u0000${title ?? ""}`))
    node.replaceChildren(...[el("span", { title }, text), sub ? el("span", { class: "sub" }, sub) : null].filter(Boolean));
}

// Bars from `specs` ({ cls, height, title }), the ones there updated in place
// (their heights move by the CSS transition), rebuilt only when their number
// changed.
function setBars(node, specs) {
  if (node.children.length !== specs.length) {
    node.replaceChildren(...specs.map(() => el("span", {})));
    delete node.dataset.sig;
  }
  specs.forEach((s, i) => {
    const b = node.children[i];
    if (b.className !== (s.cls ?? "")) b.className = s.cls ?? "";
    if (b.style.height !== s.height) b.style.height = s.height;
    if (b.title !== s.title) b.title = s.title;
  });
}

// The summary from a reply at `order` (orderOf); an older one leaves it.
// A reply that asked for it and has none (a canister without the part)
// clears it.
function renderMempoolSummary(m, r, order) {
  if (isOlder(order, mpSummaryOrder)) return;
  mpSummaryOrder = order;
  const tiles = ["mp-count", "mp-vsize", "mp-fees", "mp-oldest", "mp-incoming"];
  if (!m) {
    for (const id of tiles) {
      $(id).textContent = "—";
      delete $(id).dataset.sig;
    }
    for (const id of ["mp-spark", "mp-minutes", "mp-bands", "mp-hist"]) {
      $(id).replaceChildren();
      delete $(id).dataset.sig;
    }
    $("mp-hist-note").textContent = "";
    $("mp-hist-empty").style.display = "none";
    $("mp-note").textContent = `${mempoolCanister()} didn't answer it`;
    mpHistRates = [];
    renderHistLines();
    return;
  }
  setText("mp-note", "");
  tileValue("mp-count", fmtNat(m.count), `${fmtBytesShort(m.bytes)} raw`);
  tileValue("mp-vsize", fmtVb(m.vsize), `≈ ${(Number(m.vsize) / 1e6).toFixed(2)} blocks`);
  tileValue(
    "mp-fees",
    `${fmtBtc(m.fees)} BTC`,
    m.vsize > 0n ? `${(Number(m.fees) / Number(m.vsize)).toFixed(2)} sat/vB on average` : null,
  );
  const oldest = opt(m.oldest);
  if (oldest === null) tileValue("mp-oldest", "—");
  else tileValue("mp-oldest", fmtAgo(nsToSecs(oldest)), `${fmtTime(nsToSecs(oldest))} UTC`);
  // Incoming: the last INCOMING_WINDOW minutes, from their start to the
  // state's time (Gate's, for Gate's summary); a bar per minute.
  const now = r.gate_state_time ?? opt(r.state_time) ?? BigInt(Date.now()) * 1_000_000n;
  const minute = (now / MINUTE_NS) * MINUTE_NS;
  const from = minute - (INCOMING_WINDOW - 1n) * MINUTE_NS;
  let count = 0n;
  let vsize = 0n;
  for (const b of m.incoming)
    if (b.start >= from) {
      count += b.count;
      vsize += b.vsize;
    }
  const secs = Number(now - from) / 1e9;
  tileValue("mp-incoming", `${Math.round(Number(vsize) / secs)} vB/s`, `${(Number(count) / (secs / 60)).toFixed(1)} tx/min, last 5 min`);
  const byStart = new Map(m.incoming.map((b) => [b.start, b]));
  const bars = [];
  let max = 0n;
  for (let i = INCOMING_MINUTES - 1n; i >= 0n; i--) {
    const b = byStart.get(minute - i * MINUTE_NS);
    bars.push([minute - i * MINUTE_NS, b]);
    if (b && b.vsize > max) max = b.vsize;
  }
  setBars(
    $("mp-spark"),
    bars.map(([start, b]) => ({
      cls: start === minute ? "now" : null,
      height: `${max > 0n && b ? Number((b.vsize * 1000n) / max) / 10 : 0}%`,
      title: `${fmtTime(nsToSecs(start)).slice(11, 16)} UTC${start === minute ? " (so far)" : ""}: ${b ? `${plural(b.count, "transaction")}, ${fmtVb(b.vsize)}` : "none"}`,
    })),
  );
  // The same as a table, the newest minute first (the details under it).
  const minutesSig = bars.map(([start, b]) => `${start}:${b ? `${b.count}:${b.vsize}` : ""}`).join() + `|${minute}`;
  if (changed($("mp-minutes"), minutesSig))
    $("mp-minutes").replaceChildren(
      ...bars
        .map(([start, b]) =>
          el(
            "tr",
            {},
            el("td", {}, `${fmtTime(nsToSecs(start)).slice(11, 16)} UTC${start === minute ? " (so far)" : ""}`),
            el("td", {}, fmtNat(b ? b.count : 0n)),
            el("td", {}, fmtVb(b ? b.vsize : 0n)),
          ),
        )
        .reverse(),
    );
  renderHistogram(m.bands);
}

// The fee-rate bands, from the lowest that holds a transaction to the
// highest; each column's height its vsize.
function renderHistogram(bands) {
  const used = bands.flatMap((b, i) => (b.count > 0n ? [i] : []));
  $("mp-hist-empty").style.display = used.length ? "none" : "";
  if (!used.length) {
    for (const id of ["mp-hist", "mp-bands"]) {
      $(id).replaceChildren();
      delete $(id).dataset.sig;
    }
    $("mp-hist-note").textContent = "";
    mpHistRates = [];
    renderHistLines();
    return;
  }
  const lo = used[0];
  const hi = used[used.length - 1];
  const shown = bands.slice(lo, hi + 1);
  const max = shown.reduce((x, b) => (b.vsize > x ? b.vsize : x), 0n);
  // A label every few columns, so that they don't overlap: about 30 px
  // each.
  const every = Math.max(1, Math.ceil((30 * shown.length) / Math.max(1, $("mp-hist").clientWidth)));
  setText("mp-hist-note", `the tallest ${fmtVb(max)}`);
  const spanOf = (b, j) => {
    const next = bands[lo + j + 1];
    return next ? `${fmtRate(b.rate)}–${fmtRate(next.rate)} sat/vB` : `${fmtRate(b.rate)} sat/vB and more`;
  };
  // The same as a table, the highest rates first (the details under it).
  if (changed($("mp-bands"), shown.map((b) => `${b.count}:${b.vsize}`).join() + `|${lo}`))
    $("mp-bands").replaceChildren(
      ...shown
        .map((b, j) => el("tr", {}, el("td", {}, spanOf(b, j)), el("td", {}, fmtNat(b.count)), el("td", {}, fmtVb(b.vsize))))
        .reverse(),
    );
  // The columns are rebuilt only when the bands they span or their labels
  // change; otherwise each one's height and title are updated in place, and
  // the height moves by the CSS transition.
  const hist = $("mp-hist");
  if (changed(hist, `${lo}:${hi}:${every}`))
    hist.replaceChildren(
      ...shown.map((b, j) =>
        el(
          "div",
          { class: "hist-col" },
          el("div", { class: "plot" }, el("div", { class: "fill", style: `background: ${rateColor(Number(b.rate) / 1000)}` })),
          el("div", { class: "tick" }, j % every === 0 ? fmtRate(b.rate) : ""),
        ),
      ),
    );
  shown.forEach((b, j) => {
    const col = hist.children[j];
    const title = `${spanOf(b, j)}: ${plural(b.count, "transaction")}, ${fmtVb(b.vsize)}`;
    if (col.title !== title) col.title = title;
    const fill = col.querySelector(".fill");
    const height = `${max > 0n ? Number((b.vsize * 1000n) / max) / 10 : 0}%`;
    if (fill.style.height !== height) fill.style.height = height;
  });
  mpHistRates = shown.map((b) => Number(b.rate));
  renderHistLines();
}

// The projected blocks and the fee estimates (step 2e) from a reply at
// `order`; an older one leaves them. Rates are package fee rates in
// sat/kvB. A reply without them (a canister before 2e) says so.
function renderNextBlock(m, order) {
  if (isOlder(order, mpBlocksOrder)) return;
  mpBlocksOrder = order;
  const tiles = ["nb-rate", "nb-vsize", "nb-fees", "nb-2", "nb-3"];
  if (!m) {
    for (const id of tiles) tileValue(id, "—");
    $("nb-estimates").replaceChildren();
    delete $("nb-estimates").dataset.sig;
    setText("nb-note", `${mempoolCanister()} didn't answer it`);
    mpBlockEnds = [];
    renderHistLines();
    return;
  }
  setText("nb-note", "");
  const range = (lo, hi) => (lo === hi ? `${fmtRate(lo)} sat/vB` : `${fmtRate(lo)}–${fmtRate(hi)} sat/vB`);
  const [b1, b2, b3] = m.blocks;
  if (!b1) {
    tileValue("nb-rate", `≥ ${fmtRate(MIN_RELAY_KVB)} sat/vB`, "no transactions left to project");
    tileValue("nb-vsize", "—");
    tileValue("nb-fees", "—");
  } else {
    const dropped = opt(b1.dropped);
    if (b1.full)
      tileValue(
        "nb-rate",
        range(b1.min_rate, dropped !== null && dropped > b1.min_rate ? dropped : b1.min_rate),
        "the lowest taken – the highest left out",
      );
    else tileValue("nb-rate", `≥ ${fmtRate(MIN_RELAY_KVB)} sat/vB`, "room for everything");
    tileValue("nb-vsize", fmtVb(b1.vsize), plural(b1.count, "transaction"));
    tileValue("nb-fees", `${fmtBtc(b1.fees)} BTC`, range(b1.min_rate, b1.max_rate));
  }
  for (const [b, id] of [
    [b2, "nb-2"],
    [b3, "nb-3"],
  ])
    if (b) tileValue(id, range(b.min_rate, b.max_rate), `${fmtVb(b.vsize)}, ${plural(b.count, "transaction")}`);
    else tileValue(id, "—", "nothing left for it");
  const within = (n) => (n === 1n ? "the next block" : n === 144n ? "144 blocks (a day)" : n === 504n ? "504 blocks (3.5 days)" : n === 1008n ? "1,008 blocks (a week)" : `${n} blocks`);
  if (changed($("nb-estimates"), m.estimates.map((e) => `${e.target}:${e.rate}`).join()))
    $("nb-estimates").replaceChildren(...m.estimates.map((e) => el("tr", {}, el("td", {}, within(e.target)), el("td", {}, `${fmtRate(e.rate)} sat/vB`))));
  mpBlockEnds = m.blocks.flatMap((b, i) => (b.full ? [[i + 1, Number(b.min_rate)]] : []));
  renderHistLines();
}

// The minimum relay fee (Mempool.MIN_RELAY_FEE), sat/kvB.
const MIN_RELAY_KVB = 100n;

// A dashed line over the histogram where each full projected block ends,
// at its lowest package rate: between its band's column's edges, by where
// the rate falls in the band. Moved in place, rebuilt only when their
// number changes.
function renderHistLines() {
  const node = $("mp-hist-lines");
  const rates = mpHistRates;
  const specs = rates.length
    ? mpBlockEnds.map(([n, r]) => {
        let j = rates.length - 1;
        while (j > 0 && rates[j] > r) j--;
        const lo = rates[j];
        const hi = j + 1 < rates.length ? rates[j + 1] : null;
        const frac = r < lo ? 0 : hi === null ? 0.5 : Math.min(1, (r - lo) / (hi - lo));
        return { n, left: `${((100 * (j + frac)) / rates.length).toFixed(2)}%`, title: `block ${n} ends at ${fmtRate(r)} sat/vB` };
      })
    : [];
  if (node.children.length !== specs.length)
    node.replaceChildren(...specs.map(() => el("div", { class: "hist-line" }, el("span", {}))));
  specs.forEach((s, i) => {
    const line = node.children[i];
    if (line.style.left !== s.left) line.style.left = s.left;
    const label = s.n === 1 ? "next block" : `block ${s.n}`;
    if (line.firstChild.textContent !== label) line.firstChild.textContent = label;
    // A label a line lower each, so that close lines' labels don't overlap.
    const top = `${(s.n - 1) * 1.1}rem`;
    if (line.firstChild.style.top !== top) line.firstChild.style.top = top;
    if (line.title !== s.title) line.title = s.title;
  });
}

// The list's rows on screen, by txid hex, so that a poll changes only what
// changed: a row's age and its block badge. Nothing else of a row changes,
// and a row that stays isn't rebuilt.
//
// On the live view (the first page, newest first), rows newer than any on
// screen don't come in all at once with the poll. They wait in `mpQueue`,
// oldest first, and come in one at a time, spread over about the next
// poll's interval: each grows in at the top while the last row leaves.
// The queue holds while the list is paused or the pointer is over it.
// Past MP_TRICKLE_MAX waiting, about two seconds of rows at the shortest
// gap, they come in at once: after the uploader's full send, a long pause
// or a long hover. It's below MP_PAGE, since only the reply's page can
// wait.
const mpRows = new Map(); // hex -> { hex, tr, seenNs, block, txCell, ageCell }
let mpQueue = []; // [{ t, hex }], oldest first
let mpTimer = null;
let mpHover = false;
const MP_TRICKLE_MAX = 25;

// A cell's content sits in a div, so that a new row can grow from nothing.
const mpCell = (props, ...kids) => el("td", props, el("div", {}, ...kids));
const mpTxKids = (t, hex, block) => [
  txLink(t.txid, shortHex(hex)),
  block !== null
    ? link(`#h=${block}`, "In this block, whose transactions the canister hasn't applied yet", `in block ${fmtNat(block)}`, "badge inblock")
    : null,
];

// The row of `t`, the one on screen updated, or a new one.
function mpRecord({ t, hex }) {
  const block = opt(t.block);
  const had = mpRows.get(hex);
  if (had) {
    if (had.block !== block) {
      had.block = block;
      had.txCell.firstChild.replaceChildren(...mpTxKids(t, hex, block));
    }
    // A new first seen: the mempool was dropped (an upgrade) and the
    // transaction sent again.
    if (had.seenNs !== t.first_seen) {
      had.seenNs = t.first_seen;
      had.ageCell.title = `${fmtTime(nsToSecs(t.first_seen))} UTC`;
    }
    return had;
  }
  const seen = nsToSecs(t.first_seen);
  const rate = Number(t.fee) / Number(t.vsize);
  const txCell = mpCell({}, ...mpTxKids(t, hex, block));
  const ageCell = mpCell({ title: `${fmtTime(seen)} UTC` }, fmtAgo(seen));
  const tr = el(
    "tr",
    {},
    txCell,
    ageCell,
    mpCell({}, fmtBtc(t.value)),
    mpCell({}, fmtSats(t.fee)),
    mpCell({}, `${fmtNat(t.vsize)} vB`),
    mpCell({ style: `color: ${rateColor(rate)}` }, rate.toFixed(2)),
  );
  tr.dataset.hex = hex;
  // A row grows in once: the class goes when its glow ends, so that a later
  // move (a sort, a page) doesn't play it again.
  tr.addEventListener("animationend", (e) => {
    if (e.target === tr) tr.classList.remove("row-in");
  });
  const r = { hex, tr, seenNs: t.first_seen, block, txCell, ageCell };
  mpRows.set(hex, r);
  return r;
}

// The body holds exactly `list`, in order, moving only rows that moved.
function mpPlace(list) {
  const body = $("mp-body");
  const want = new Set(list.map((r) => r.tr));
  for (const tr of [...body.children]) if (!want.has(tr)) tr.remove();
  let at = body.firstElementChild;
  for (const r of list) {
    if (r.tr === at) at = at.nextElementSibling;
    else body.insertBefore(r.tr, at);
  }
  const keep = new Set(list.map((r) => r.hex));
  for (const h of [...mpRows.keys()]) if (!keep.has(h)) mpRows.delete(h);
}

function mpAges() {
  for (const r of mpRows.values()) {
    const text = fmtAgo(nsToSecs(r.seenNs));
    const div = r.ageCell.firstChild;
    if (div.textContent !== text) div.textContent = text;
  }
}

function mpStopTrickle() {
  clearTimeout(mpTimer);
  mpTimer = null;
  mpQueue = [];
  for (const r of mpRows.values()) r.tr.classList.remove("row-in");
}

// One waiting row in at the top; the last leaves past a page.
function mpInsert(q, animate) {
  const body = $("mp-body");
  const r = mpRecord(q);
  r.tr.classList.toggle("row-in", animate);
  body.insertBefore(r.tr, body.firstElementChild);
  while (body.children.length > MP_PAGE) {
    const last = body.lastElementChild;
    mpRows.delete(last.dataset.hex);
    last.remove();
  }
}

function mpFlush() {
  clearTimeout(mpTimer);
  mpTimer = null;
  for (const q of mpQueue) mpInsert(q, false);
  mpQueue = [];
  mpAges();
}

// The next waiting row, after a gap that spreads the queue over about a
// poll's interval.
function mpSchedule() {
  if (mpTimer !== null || mpQueue.length === 0) return;
  const gap = Math.min(700, Math.max(80, POLL_BUSY_MS / mpQueue.length));
  mpTimer = setTimeout(() => {
    mpTimer = null;
    if (mp.paused || mpHover || shownKind !== "mempool") return; // resumed by the pointer leaving or ▶
    const q = mpQueue.shift();
    if (q) mpInsert(q, true);
    mpSchedule();
  }, gap);
}

// The live view's rows from a reply: what's on screen stays in place,
// updated; rows newer than any on screen or waiting join the queue; rows
// that left the mempool leave; older rows the page now reaches are placed
// at once. Rows pushed off the page by rows still waiting stay at the
// bottom until those come in.
function mpTrickle(rows) {
  // What still waits takes the reply's data (a block badge, say), in its
  // place in the queue.
  const byHex = new Map(rows.map((r) => [r.hex, r]));
  mpQueue = mpQueue.filter((q) => byHex.has(q.hex)).map((q) => byHex.get(q.hex));
  const queued = new Set(mpQueue.map((q) => q.hex));
  let head = null; // the newest first-seen on screen or waiting
  for (const r of mpRows.values()) if (head === null || r.seenNs > head) head = r.seenNs;
  for (const q of mpQueue) if (head === null || q.t.first_seen > head) head = q.t.first_seen;
  const fresh = [];
  const settled = [];
  for (const r of rows) {
    if (queued.has(r.hex)) continue;
    if (!mpRows.has(r.hex) && head !== null && r.t.first_seen > head) fresh.push(r);
    else settled.push(mpRecord(r));
  }
  // Rows older than the reply's last stay at the bottom only as many as
  // wait: those the waiting rows pushed off the page. With none waiting,
  // the list is the reply's rows, so rows a block took leave.
  const last = rows.length ? rows[rows.length - 1].t.first_seen : null;
  let room = mpQueue.length + fresh.length;
  for (const tr of $("mp-body").children) {
    if (room === 0 || settled.length >= MP_PAGE) break;
    const r = mpRows.get(tr.dataset.hex);
    if (r && !byHex.has(r.hex) && last !== null && r.seenNs < last) {
      settled.push(r);
      room--;
    }
  }
  mpPlace(settled);
  mpQueue.push(...fresh.reverse());
  mpGo();
}

// What waits goes on: at once past MP_TRICKLE_MAX, else one at a time.
// Nothing comes in while the list is paused or under the mouse.
function mpGo() {
  if (mp.paused || mpHover) return;
  if (mpQueue.length > MP_TRICKLE_MAX) mpFlush();
  else mpSchedule();
}

// The list from a reply at `order` that asked for page `key` (mpKey): one
// for another page (the sort or the offset changed since) is dropped, and
// so is one asked of the other backend before a switch, whatever the page
// shown meanwhile, and one older than the list's for the same page. With `animate`, on the
// live view, new rows trickle in (mpTrickle); otherwise, and on a load, the
// rows are placed as they are.
function renderMempoolList(p, key, order, animate = true) {
  if (key !== mpKey() || (order.gen ?? 0) !== backendGen) return;
  const same = mpShown !== null && mpShown.key === key;
  if (same && isOlder(order, mpShown.order)) return;
  for (const b of document.querySelectorAll("#mempool-page button.sort")) {
    b.classList.toggle("active", b.dataset.sort === mp.sort);
    b.classList.toggle("asc", b.dataset.sort === mp.sort && !mp.descending);
  }
  if (!p) {
    mpShown = { key, order };
    mpStopTrickle();
    mpPlace([]);
    $("mp-empty").style.display = "none";
    $("mp-range").textContent = `${mempoolCanister()} didn't answer it`;
    for (const id of ["mp-first", "mp-prev", "mp-next"]) $(id).disabled = true;
    return;
  }
  const live = mp.sort === "first_seen" && mp.descending && mp.offset === 0;
  const rows = p.rows.map((t) => ({ t, hex: hashToHex(t.txid) }));
  if (animate && same && live && mpRows.size > 0) mpTrickle(rows);
  else {
    mpStopTrickle();
    mpPlace(rows.map(mpRecord));
  }
  mpAges();
  mpShown = { key, order };
  const offset = Number(p.offset);
  $("mp-empty").style.display = p.rows.length ? "none" : "";
  setText(
    "mp-range",
    p.rows.length
    ? `${range("row", offset + 1, offset + p.rows.length)} of ${fmtNat(p.total)}`
    : `none from ${fmtNat(offset + 1)}, of ${fmtNat(p.total)}`,
  );
  $("mp-first").disabled = offset === 0;
  $("mp-prev").disabled = offset === 0;
  $("mp-next").disabled = offset + p.rows.length >= Number(p.total);
}

// The list's controls load its page at once (paused, too).
function mpLoad() {
  loadMempool().catch(queryFailed);
}
for (const b of document.querySelectorAll("#mempool-page button.sort"))
  b.addEventListener("click", () => {
    if (mp.sort === b.dataset.sort) mp.descending = !mp.descending;
    else {
      mp.sort = b.dataset.sort;
      mp.descending = true;
    }
    mp.offset = 0;
    mpLoad();
  });
$("mp-first").addEventListener("click", () => {
  mp.offset = 0;
  mpLoad();
});
$("mp-prev").addEventListener("click", () => {
  mp.offset = Math.max(0, mp.offset - MP_PAGE);
  mpLoad();
});
$("mp-next").addEventListener("click", () => {
  mp.offset += MP_PAGE;
  mpLoad();
});
$("mp-pause").addEventListener("click", () => {
  mp.paused = !mp.paused;
  const btn = $("mp-pause");
  btn.textContent = mp.paused ? "▶ resume" : "⏸ pause";
  btn.setAttribute("aria-pressed", String(mp.paused));
  $("mp-shown").textContent = mp.paused ? "paused" : "";
  if (!mp.paused) {
    poll();
    mpGo();
  }
});
// A mouse over the list holds what waits, so that no row moves under it;
// leaving lets the queue go on. A touch doesn't hold it: no leave follows a
// tap until one outside the list.
$("mp-body").addEventListener("pointerenter", (e) => {
  if (e.pointerType === "mouse") mpHover = true;
});
$("mp-body").addEventListener("pointerleave", () => {
  mpHover = false;
  mpGo();
});

// ---------------------------------------------------------------------------
// The double-spends the explorer keeps (step 2d.1): the versions of a
// transaction the mempool had that a block double-spent, and transactions
// double-spent after a reorg undid their block (step 2d.2), kept across
// upgrades. Newest first, DS_PAGE a page; an older page is asked for after
// the last txid of the one before, as the address page's, so the page
// number lives here, not in the URL.
// ---------------------------------------------------------------------------

const DS_PAGE = 25; // Mempool.DOUBLE_SPENDS_PAGE
const DS_CEILING = 100_000_000; // Mempool.LOG_CAP_BYTES
let dsReorged = false; // only those double-spent after a confirmation (#double-spends=reorged)
let dsPage = 0; // the page shown
let dsCursors = [null]; // the cursor each page shown was asked with
let dsNext = null; // the last txid shown, when the page was full

const DS_STATUS = {
  double_spent: ["double-spent", "A block holds the transaction that double-spent it"],
  pending: ["pending", "No block holds the transaction that double-spent it now: a reorg undid its block"],
  confirmed: ["confirmed", "A block holds this version itself now, after a reorg"],
};

async function loadDoubleSpends(page = 0, after = null) {
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, { ...VIEW, double_spends: { after, reorged: dsReorged } });
  if (!r) return null;
  renderCommon(r);
  show("double-spends");
  setUrl(dsReorged ? "#double-spends=reorged" : "#double-spends");
  setStatus($("search-status"), "");
  const sync = opt(r.sync);
  const log = sync ? opt(sync.status.mempool) : null;
  setCell("ds-count", log ? fmtNat(log.double_spends) : "—");
  setCell(
    "ds-bytes",
    log ? fmtBytesShort(log.double_spends_bytes) : "—",
    log ? el("span", { class: "sub" }, `of ${fmtBytesShort(DS_CEILING)}`) : null,
  );
  setCell("ds-dropped", log ? fmtNat(log.double_spends_dropped) : "—");
  const reorged = log ? opt(log.double_spends_reorged) : null;
  setCell("ds-reorged", reorged !== null ? fmtNat(reorged) : "—");
  $("ds-filter").href = dsReorged ? "#double-spends" : "#double-spends=reorged";
  $("ds-filter").textContent = dsReorged ? "show all" : "only after a confirmation";
  const part = opt(r.double_spends);
  const fail = (text) => {
    $("ds-body").replaceChildren();
    $("ds-empty").style.display = "none";
    $("ds-shown").textContent = "";
    dsNext = null;
    $("ds-newest").disabled = page === 0;
    $("ds-newer").disabled = true;
    $("ds-older").disabled = true;
    setStatus($("ds-status"), text, "error");
    return false;
  };
  // An older module would answer with the whole list.
  if (!part || (dsReorged && reorged === null)) return fail("The canister doesn't answer this part yet (an older module).");
  const [k, v] = variant(part);
  // A cursor the log no longer keeps (the ceiling dropped it): only
  // Newest is left.
  if (k === "err") return fail(`Double-spends ${errorText(v)}`);
  dsCursors = [...dsCursors.slice(0, page), after];
  dsPage = page;
  dsNext = v.length === DS_PAGE ? v[v.length - 1].txid : null;
  setStatus($("ds-status"), "");
  $("ds-body").replaceChildren(...v.map(dsRow));
  $("ds-empty").style.display = v.length || page > 0 ? "none" : "";
  $("ds-empty").textContent = dsReorged ? "None double-spent after a confirmation yet." : "No double-spends yet.";
  const total = log ? fmtNat(dsReorged ? reorged : log.double_spends) : null;
  $("ds-shown").textContent = v.length
    ? page === 0
      ? `${range("double-spend", 1, v.length)}${total ? ` of ${total}` : ""}, newest first`
      : `page ${fmtNat(page + 1)}: ${plural(v.length, "double-spend")} older than the page before${total ? `, of ${total}` : ""}`
    : page > 0
      ? "none older"
      : "";
  $("ds-newest").disabled = page === 0;
  $("ds-newer").disabled = page === 0;
  $("ds-older").disabled = dsNext === null;
  return true;
}

function dsRow(d) {
  const hex = hashToHex(d.txid);
  const byHex = hashToHex(d.by);
  const seen = nsToSecs(d.first_seen);
  const [label, title] = DS_STATUS[variant(d.status)[0]] ?? [variant(d.status)[0], ""];
  const height = opt(d.block_height);
  const rate = Number(d.fee) / Number(d.vsize);
  const was = opt(d.was_confirmed);
  return el(
    "tr",
    {},
    el("td", {}, height !== null ? heightLink(height) : "—"),
    el("td", {}, link(`#tx=${hex}`, `View transaction ${hex}`, shortHex(hex), "hash")),
    el("td", { title }, label),
    was
      ? el("td", { title: `Block ${fmtNat(was.height)} (${hashToHex(was.hash)}) held it, until a reorg undid that block` }, el("span", { class: "bad" }, fmtNat(was.confirmations)))
      : el("td", { title: "None recorded: double-spent from the mempool, or before the explorer recorded confirmations" }, "—"),
    el("td", {}, link(`#tx=${byHex}`, `View transaction ${byHex}`, shortHex(byHex), "hash")),
    el("td", { title: `${fmtTime(seen)} UTC` }, fmtAgo(seen)),
    el("td", {}, fmtBtc(d.value)),
    el("td", {}, fmtSats(d.fee)),
    el("td", { style: `color: ${rateColor(rate)}` }, rate.toFixed(2)),
  );
}

$("ds-newest").addEventListener("click", () => urlNamesShown() && loadDoubleSpends(0).catch(queryFailed));
$("ds-newer").addEventListener("click", () => {
  if (dsPage > 0 && urlNamesShown()) loadDoubleSpends(dsPage - 1, dsCursors[dsPage - 1]).catch(queryFailed);
});
$("ds-older").addEventListener("click", () => {
  if (dsNext !== null && urlNamesShown()) loadDoubleSpends(dsPage + 1, dsNext).catch(queryFailed);
});

// ---------------------------------------------------------------------------
// A block: its header fields, size, weight and fees, and a page of its
// transactions with their fees.
// ---------------------------------------------------------------------------

let currentHeight = null;
let currentHash = null; // internal byte order

// `push`: the URL the block's view gets is a new history entry (the view
// that asked isn't a block's URL, e.g. Jump to tip). `home`: the block is
// home's tip, paged there. Home stays, with its URL, while the block is
// still in the best chain: its recent blocks are the block's ancestors, so
// they are too. One a reorg made a fork block since gets its own view.
async function loadBlock(id, txStart = 0, push = false, home = false) {
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, { ...VIEW, block: { id, txs: { start: txStart, max: TX_PAGE } } });
  if (!r) return null;
  renderCommon(r);
  const [k, d] = variant(opt(r.block));
  if (k === "err") {
    setStatus($("search-status"), `Block ${errorText(d)}`, "error");
    return false;
  }
  renderBlock(d, r.tip.height, txStart);
  if (home && d.info.is_canonical) {
    show("home");
    setUrl("");
  } else {
    show("block");
    setUrl(d.info.is_canonical ? `#h=${d.info.height}` : `#hash=${d.info.hash_be_hex}`, push || home);
  }
  setStatus($("search-status"), "");
  loadForkPage();
  return true;
}

// `tip`: the tip's height in the reply `d` came from. A view's reply can
// be older than the tip shown above it (renderCommon keeps the newest):
// its confirmations count from its own.
function renderBlock(d, tip, txStart = 0) {
  const bi = d.info;
  const sum = d.summary;
  currentHeight = bi.height;
  currentHash = sum.hash;
  $("block-title").textContent = fmtNat(bi.height);
  $("bi-hash").textContent = bi.hash_be_hex;
  $("bi-prev").textContent = bi.prev_hash_be_hex;
  $("bi-merkle").textContent = bi.merkle_root_be_hex;
  setCell("bi-time", fmtTime(bi.time), el("span", { class: "sub" }, fmtAgo(bi.time)));
  $("bi-time").title = `unix ${bi.time}`;
  $("bi-mediantime").textContent = fmtTime(d.mediantime);
  setCell("bi-confirmations", bi.is_canonical ? fmtNat(tip - bi.height + 1n) : missing("not in the best chain"));
  $("bi-version").textContent = "0x" + Number(bi.version).toString(16);
  $("bi-bits").textContent = fmtBits(bi.bits);
  $("bi-difficulty").textContent = fmtDifficulty(bi.difficulty_x1e8);
  $("bi-nonce").textContent = "0x" + Number(bi.nonce).toString(16).padStart(8, "0");
  $("bi-cum-work").textContent = fmtNat(bi.cum_work);
  $("bi-first-seen").textContent = Number(bi.first_seen) === 0 ? "—" : fmtTime(bi.first_seen);
  $("bi-uploader").textContent = bi.uploader.toText();
  const can = $("bi-canonical");
  can.textContent = bi.is_canonical ? "best chain" : "fork block";
  can.className = bi.is_canonical ? "badge ok" : "badge warn";

  const txCount = opt(sum.tx_count);
  setCell("bi-tx-count", txCount !== null ? fmtNat(txCount) : missing("its txids aren't indexed"));
  const startHeight = sync ? sync.status.start_height : null;
  const rawNote = !bi.is_canonical
    ? "kept for the best chain's blocks only"
    : startHeight !== null && bi.height <= startHeight
      ? `raw blocks are kept from height ${fmtNat(startHeight + 1n)} on`
      : "not uploaded yet";
  const size = opt(sum.size);
  const weight = opt(sum.weight);
  setCell("bi-size", size !== null ? fmtBytesShort(size) : missing(rawNote));
  $("bi-size").title = size !== null ? fmtBytes(size) + (weight !== null ? `, ${fmtNat(weight)} WU (${fmtNat(vsizeOf(weight))} vB)` : "") : "";
  setCell("bi-weight", weight !== null ? `${fmtNat(weight)} WU (${fmtNat(vsizeOf(weight))} vB)` : missing(rawNote));

  const subsidy = subsidyAt(bi.height);
  setCell("bi-subsidy", `${fmtBtc(subsidy)} BTC`);
  const fees = opt(sum.fees);
  if (fees) {
    setCell("bi-fees", `${fmtBtc(fees.total)} BTC`);
    setCell("bi-reward", `${fmtBtc(subsidy + fees.total)} BTC`, el("span", { class: "muted" }, " (subsidy + fees)"));
    const [mn, p10, p25, p50, p75, p90, mx] = fmtBlockRates(fees);
    setCell("bi-median-rate", `${p50} sat/vB`);
    $("bi-median-rate").title = `${mn} – ${mx} sat/vB; by weight: 10th ${p10}, 25th ${p25}, 75th ${p75}, 90th ${p90}`;
    setCell(
      "bi-fee-range",
      `${mn} – ${mx} sat/vB`,
      el("span", { class: "muted" }, ` (percentiles by weight: 10th ${p10}, 25th ${p25}, 50th ${p50}, 75th ${p75}, 90th ${p90})`),
    );
  } else {
    const note = feesNote(bi);
    setCell("bi-fees", missing(note));
    setCell("bi-reward", missing("subsidy + fees; the fees aren't known"));
    setCell("bi-median-rate", missing(note));
    $("bi-median-rate").title = "";
    setCell("bi-fee-range", missing(note));
  }

  renderCoinbaseScriptSig(bi.coinbase_scriptsig, bi.height);
  renderWitness(bi.witness);
  renderSiblings(d.siblings, bi.hash_be_hex);
  renderTxPage(d, txCount, txStart);
}

// Why a block has no fee fields.
function feesNote(bi) {
  if (!bi.is_canonical) return "fees are read for the best chain's blocks only";
  const ratesFrom = sync ? opt(sync.rates_from) : null;
  if (ratesFrom === null) return "the UTXO set serves no fee fields yet";
  if (bi.height < ratesFrom) return `served for blocks ${fmtNat(ratesFrom)} and up, as the UTXO set applies them`;
  return "the UTXO set hasn't applied this block yet";
}

// Mainnet activation height for BIP34 (height-in-coinbase soft fork).
// From this block onward, the coinbase scriptSig MUST start with a push
// of the block height — we strip that prefix for display so the user
// sees only the miner-controlled bytes (extra nonce + pool tag).
const BIP34_ACTIVATION_HEIGHT = 227_836n;

// Pretty-print the coinbase scriptSig: ASCII decoding on the first line
// (non-printable bytes shown as `·`), full hex on the second.
function renderCoinbaseScriptSig(o, height) {
  const cell = $("bi-coinbase-scriptsig");
  cell.replaceChildren();
  let bytes = opt(o);
  if (!bytes) {
    cell.textContent = "—";
    cell.className = "muted";
    return;
  }
  if (BigInt(height) >= BIP34_ACTIVATION_HEIGHT && bytes.length >= 1) {
    // BIP34 pushes the height via a direct push: first byte is the push
    // length N (0x01..0x4b), followed by N bytes of little-endian height.
    const n = bytes[0];
    if (n >= 0x01 && n <= 0x4b && bytes.length >= 1 + n) bytes = bytes.slice(1 + n);
  }
  cell.append(el("div", { class: "hash" }, bytesToPrintableAscii(bytes)), el("div", { class: "hash muted" }, toHex(bytes)));
  cell.className = "";
}

function bytesToPrintableAscii(bytes) {
  let s = "";
  for (const b of bytes) s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "·";
  return s;
}

// The W and reserved-value cells: hex in serialization order; "N/A" when
// the block has no raw-upload record, "none" when it has one but no
// witness commitment, "—" when the canister doesn't send the field.
function renderWitness(o) {
  const cells = [$("bi-witness-root"), $("bi-witness-reserved")];
  const fill = (texts, cls) =>
    cells.forEach((c, i) => {
      c.textContent = texts[i];
      c.className = cls;
    });
  const v = opt(o);
  if (!v) fill(["—", "—"], "muted");
  else if ("committed" in v) fill([toHex(v.committed.w), toHex(v.committed.reserved)], "hash");
  else if ("uncommitted" in v) fill(["none (no witness commitment)", "none (no witness commitment)"], "muted");
  else fill(["N/A", "N/A"], "muted");
}

function renderSiblings(siblings, currentHex) {
  const tbody = $("siblings-body");
  tbody.replaceChildren();
  if (siblings.length <= 1) {
    $("siblings-card").style.display = "none";
    return;
  }
  $("siblings-card").style.display = "";
  for (const s of siblings) {
    const tr = el(
      "tr",
      { class: "clickable" + (s.hash_be_hex === currentHex ? " selected" : "") },
      el("td", {}, s.is_canonical ? "★" : ""),
      el("td", {}, link(`#hash=${s.hash_be_hex}`, "View block", s.hash_be_hex, "hash")),
      el("td", {}, fmtTime(s.time)),
    );
    // The hash is the link (Tab and Enter); the rest of the row is a
    // pointer's shortcut to it.
    tr.addEventListener("click", (e) => e.target.closest("a") || go(`#hash=${s.hash_be_hex}`));
    tbody.append(tr);
  }
}

// The block's page of transactions.
let pageStart = 0;
let pageNext = null;

// The page starts shown for the current block, ascending, the shown one
// last: Previous goes back to the one before it, as a page that ended
// early (the budget) is shorter than TX_PAGE.
let txStarts = { block: null, starts: [] };

function acceptPage(blockHex, start) {
  if (txStarts.block !== blockHex) txStarts = { block: blockHex, starts: [] };
  const s = txStarts.starts;
  if (!s.includes(start)) {
    s.push(start);
    s.sort((a, b) => a - b);
  }
  s.length = s.indexOf(start) + 1;
}

function prevStart() {
  const s = txStarts.starts;
  const i = s.indexOf(pageStart);
  return i > 0 ? s[i - 1] : Math.max(0, pageStart - TX_PAGE);
}

// The pager for a page of `n` from `start`; `next` where the next starts.
function showPager(blockHex, start, n, next, txCount) {
  pageStart = start;
  pageNext = next;
  acceptPage(blockHex, start);
  $("tx-list-table").style.display = "";
  $("tx-list-pager").style.display = "";
  const total = txCount !== null ? ` of ${fmtNat(txCount)}` : "";
  $("tx-list-shown").textContent = n ? range("transaction", start, start + n - 1) + total : "";
  $("tx-list-first").disabled = start === 0;
  $("tx-list-prev").disabled = start === 0;
  $("tx-list-next").disabled = next === null;
}

function renderTxPage(d, txCount, txStart) {
  forkPage = null;
  const wrap = $("tx-list-wrap");
  const body = $("tx-list-body");
  const limits = $("tx-list-limits");
  body.replaceChildren();
  limits.replaceChildren();
  const t = opt(d.txs);
  if (!t) {
    wrap.style.display = "none";
    return;
  }
  wrap.style.display = "";
  const [k, page] = variant(t);
  if (k !== "ok") {
    $("tx-list-table").style.display = "none";
    $("tx-list-pager").style.display = "none";
    $("tx-list-note").textContent = `Transactions ${errorText(page)}`;
    if (!d.info.is_canonical && txCount !== null) forkPage = { hashHex: d.info.hash_be_hex, start: txStart, txCount };
    return;
  }
  const start = Number(page.start);
  const n = page.txs.length;
  $("tx-list-note").textContent =
    "In block order, with each transaction's fee where the canister reads its prevouts. Click a txid to view the transaction.";
  const notes = new Map(); // distinct reasons a piece is missing
  const note = (what, e) => notes.set(`${what}: ${errorText(e)}`, true);
  page.txs.forEach((tx, i) => {
    const [bk, b] = variant(tx.body);
    const fee = opt(tx.fee);
    const pm = opt(tx.prevouts_missing);
    const sm = opt(tx.spent_missing);
    if (bk === "err") note("Transaction bytes", b);
    if (pm) note("Prevouts and fees", pm);
    if (sm) note("Spent flags", sm);
    let outTotal = null;
    if (bk === "ok") {
      outTotal = 0n;
      for (const o of b.outputs) outTotal += o.value;
    }
    const isCoinbase = start + i === 0;
    body.append(
      el(
        "tr",
        {},
        el("td", {}, fmtNat(start + i)),
        el("td", {}, txLink(tx.txid)),
        el("td", {}, bk === "ok" ? `${b.inputs.length} → ${b.outputs.length}` : "—"),
        el("td", {}, outTotal !== null ? fmtBtc(outTotal) : "—"),
        el("td", {}, isCoinbase ? el("span", { class: "muted" }, "coinbase") : fee !== null ? fmtNat(fee) : "—"),
        el("td", {}, fee !== null && bk === "ok" ? feeRate(fee, b.weight) : "—"),
        el("td", {}, bk === "ok" ? fmtNat(vsizeOf(b.weight)) : "—"),
      ),
    );
  });
  const next = opt(page.next);
  showPager(d.info.hash_be_hex, start, n, next, txCount);
  const lines = [...notes.keys()];
  if (n < TX_PAGE && next !== null) {
    lines.unshift(
      `This page ends after ${plural(n, "transaction")}: their bytes, prevouts and spent flags took what one query may read ` +
        `(${LIMITS.replyBytes} of reply, ${LIMITS.instructions} instructions). "next" continues at ${fmtNat(next)}.`,
    );
  }
  limits.replaceChildren(...lines.map((l) => el("div", {}, l)));
}

// A fork block's page. The typed query reads the best chain's blocks
// only; a fork block's txids come from `block_txids`, out of the fork
// body the canister stored, without their bytes, fees or spent flags.
// renderTxPage notes the page (`forkPage`); the view asks for it once its
// URL is set, and its reply or failure counts only while that view is
// still shown.
let forkPage = null;

function loadForkPage() {
  if (forkPage === null) return;
  const p = forkPage;
  forkPage = null;
  loadForkTxids(p, stillShown());
}

async function loadForkTxids({ hashHex, start, txCount }, shown) {
  let txids;
  try {
    txids = await actor.block_txids(hashHex, BigInt(start), BigInt(TX_PAGE));
  } catch (e) {
    if (shown()) queryFailed(e);
    return;
  }
  if (!shown() || txids.length === 0) return;
  const n = txids.length;
  $("tx-list-note").textContent =
    "A fork block: the canister reads transactions in the best chain only, so these are the txids of the block's stored body, " +
    "without their bytes, fees or spent flags. Click a txid to view the transaction.";
  $("tx-list-body").replaceChildren(
    ...txids.map((hex, i) =>
      el(
        "tr",
        {},
        el("td", {}, fmtNat(start + i)),
        el("td", {}, link(`#tx=${hex}`, "View transaction", hex, "hash")),
        ...[1, 2, 3, 4, 5].map(() => el("td", {}, "—")),
      ),
    ),
  );
  showPager(hashHex, start, n, BigInt(start + n) < txCount ? BigInt(start + n) : null, txCount);
}

// Pages are asked for by hash: after a reorg, `next` still means this block.
function loadTxPage(start) {
  if (currentHash === null || !urlNamesShown()) return;
  loadBlock({ hash: currentHash }, Math.max(0, start), false, shownKind === "home").catch(queryFailed);
}

$("tx-list-first").addEventListener("click", () => loadTxPage(0));
$("tx-list-prev").addEventListener("click", () => loadTxPage(prevStart()));
$("tx-list-next").addEventListener("click", () => pageNext !== null && loadTxPage(Number(pageNext)));

$("bi-prev").addEventListener("click", () => {
  const h = $("bi-prev").textContent.trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(h) && !/^0+$/.test(h)) go(`#hash=${h}`);
});

// ---------------------------------------------------------------------------
// A transaction: its block, fee and fee rate, sizes, inputs with their
// prevouts, outputs spent or not.
// ---------------------------------------------------------------------------

async function loadTx(txidHex) {
  const id = hexToHash(txidHex);
  if (!id) {
    setStatus($("search-status"), "A transaction id is 64 hex characters.", "error");
    return false;
  }
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, { ...VIEW, txs: [id] });
  if (!r) return null;
  renderCommon(r);
  const [k, v] = variant(opt(r.txs));
  if (k === "err") {
    setStatus($("search-status"), `Transaction ${errorText(v)}`, "error");
    return false;
  }
  renderTx(v[0], r.tip.height);
  show("tx");
  setUrl(`#tx=${txidHex}`);
  setStatus($("search-status"), "");
  // A txid in no indexed block nor the mempool shows as not found: the
  // view's error.
  return opt(v[0].block) !== null || v[0].forks.length > 0 || opt(v[0].mempool) !== null;
}

const COINBASE_VOUT = 0xffffffff;
const isNullHash = (h) => h.every((b) => b === 0);

function txBlockCell(b) {
  return [heightLink(b.height), `, position ${fmtNat(b.position)}, `, fmtTime(b.time), " UTC — ", blockLink(b.hash)];
}

// Step 2f: a confirmed transaction's time pending before its block, by
// its record: our first-seen time of the block minus its own. Null when
// there's no record.
function pendingText(record) {
  if (!record) return null;
  const [k, r] = variant(record);
  if (k !== "ok") return null;
  const [pk, secs] = variant(r.pending);
  if (pk === "not_seen") return "not seen before its block";
  if (pk === "longer") return "pending over 194 days before its block";
  // 0: the header's first-seen time is in whole seconds.
  if (secs === 0n) return "seen within a second of its block's header, or after it";
  return `pending ${fmtDuration(secs)} before its block`;
}

// "40 s", "5 min 3 s", "2 h 5 min", "3 days 4 h".
function fmtDuration(secs) {
  const t = Number(secs);
  if (t < 60) return `${t} s`;
  if (t < 3600) return `${Math.floor(t / 60)} min ${t % 60} s`;
  if (t < 86400) return `${Math.floor(t / 3600)} h ${Math.floor((t % 3600) / 60)} min`;
  return `${plural(Math.floor(t / 86400), "day")} ${Math.floor((t % 86400) / 3600)} h`;
}

// Step 2f: a confirmed transaction's history, by its record: what it
// replaced, whether a double-spend, another witness, its replaceability;
// or why there's no record.
function historyCell(record) {
  const [k, r] = variant(record);
  if (k !== "ok") return [missing(errorText(r))];
  const parts = [];
  if (r.replaced > 0n) parts.push(`replaced ${plural(r.replaced, "earlier version")}${r.replaced >= 15n ? " or more" : ""}`);
  if (r.double_spend) parts.push(el("span", { class: "warn" }, "replaced or beat a double-spend"));
  if (r.other_witness) parts.push("mined with another witness than first seen");
  parts.push(r.rbf ? "signaled replaceability (BIP125)" : "didn't signal replaceability");
  return parts.flatMap((p, i) => (i ? ["; ", p] : [p]));
}

// `tip` as renderBlock's.
// A mempool transaction's place (step 2e): its projected block (1 for the
// next, of 3), by its package fee rate (with its unconfirmed ancestors),
// and the vsize ranked ahead of it. Not counted: a conflicting version
// ranks first (or its ancestor's does).
function placeOf(v) {
  if (!v) return null;
  const rate = `package ${fmtRate((v.package_fee * 1000n) / (v.package_vsize || 1n))} sat/vB`;
  if (!v.counted) return { text: "in the mempool, not counted", sub: `${rate}; a conflicting version ranks first` };
  const proj = opt(v.projected);
  const ahead = opt(v.in_front);
  return {
    text: proj === null ? "in the mempool, past the next 3 blocks" : proj === 1n ? "projected for the next block" : `projected for block ${proj}`,
    sub: `${rate}${ahead !== null ? `, ${fmtVb(ahead)} ahead of it` : ""}`,
  };
}

function renderTx(tx, tip) {
  const card = $("tx-view-card");
  $("tx-view-id").textContent = hashToHex(tx.txid);
  const block = opt(tx.block);
  const pool = opt(tx.mempool);
  const [bk, body] = variant(tx.body);
  const conflicts = opt(tx.conflicts);
  const [ck, loss] = conflicts ? variant(conflicts.status) : ["pending", null];
  const losing = ck === "replaced" || ck === "double_spent";
  // Step 2f: a confirmed transaction's record.
  const record = opt(tx.record);
  // Lost to a mined transaction: kept a while, never mined itself, or only
  // in a block that a reorg undid (step 2d.2).
  const lostAt = losing ? opt(loss.height) : null;
  const was = conflicts ? opt(conflicts.was_confirmed) : null;

  if (pool && lostAt !== null) {
    const seen = nsToSecs(pool.first_seen);
    setCell("tx-view-status-cell", el("span", { class: "bad" }, ck === "replaced" ? "replaced" : "double-spent"), el("span", { class: "sub" }, was ? ` after ${plural(was.confirmations, "confirmation")}` : " never mined"));
    setCell("tx-view-block", missing("lost to a mined transaction"), el("span", { class: "sub" }, ` first seen ${fmtAgo(seen)}, ${fmtTime(seen)} UTC`));
    setCell("tx-view-block-hash", "—");
  } else if (pool) {
    // In the canister's mempool, in no block whose txids are complete:
    // where the ranking has it (step 2e).
    const seen = nsToSecs(pool.first_seen);
    setCell(
      "tx-view-status-cell",
      el("span", { class: "warn" }, "unconfirmed"),
      losing ? el("span", { class: "sub" }, ck === "replaced" ? " replaced" : " double-spent") : null,
    );
    const place = placeOf(opt(pool.view));
    setCell(
      "tx-view-block",
      place ? place.text : "in the mempool",
      el("span", { class: "sub" }, place ? place.sub : null),
      el("span", { class: "sub" }, `first seen ${fmtAgo(seen)}, ${fmtTime(seen)} UTC`),
    );
    setCell("tx-view-block-hash", "—");
  } else if (block) {
    setCell("tx-view-status-cell", el("span", { class: "ok" }, `${plural(tip - block.height + 1n, "confirmation")}`));
    // A coinbase is never pending: no line, no history.
    const pending = block.position === 0n ? null : pendingText(record);
    setCell(
      "tx-view-block",
      heightLink(block.height),
      el("span", { class: "sub" }, `transaction ${fmtNat(block.position)}, ${fmtAgo(block.time)}`),
      pending ? el("span", { class: "sub" }, pending) : null,
    );
    setCell("tx-view-block-hash", blockLink(block.hash));
  } else {
    setCell("tx-view-status-cell", el("span", { class: "warn" }, bk === "err" ? errorText(body) : "not in the best chain"));
    setCell("tx-view-block", missing(tx.forks.length ? "only in fork blocks" : "not in an indexed block"));
    setCell("tx-view-block-hash", "—");
  }
  const index = opt(tx.index);
  setCell("tx-view-index", index !== null ? fmtNat(index) : "—");
  $("tx-view-forks-row").style.display = tx.forks.length ? "" : "none";
  setCell("tx-view-forks", ...tx.forks.flatMap((f, i) => [i ? el("br") : null, ...txBlockCell(f)]));
  const history = record && !pool && block && block.position !== 0n;
  $("tx-view-history-row").style.display = history ? "" : "none";
  if (history) setCell("tx-view-history", ...historyCell(record));
  renderConflicts(conflicts, ck, loss);

  const limits = [];
  for (const e of card.querySelectorAll(".body-only")) e.style.display = bk === "err" ? "none" : "";
  if (bk === "err") {
    $("tx-view-body").style.display = "none";
    if (block || pool) setStatus($("tx-view-status"), `Transaction bytes ${errorText(body)}`, "error");
    else setStatus($("tx-view-status"), "");
    card.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  $("tx-view-body").style.display = "";
  setStatus($("tx-view-status"), "");

  const isCoinbase = body.inputs.length === 1 && isNullHash(body.inputs[0].prev_txid) && body.inputs[0].prev_vout === COINBASE_VOUT;
  const pm = opt(tx.prevouts_missing);
  const sm = opt(tx.spent_missing);
  const fee = opt(tx.fee);
  let outTotal = 0n;
  for (const o of body.outputs) outTotal += o.value;
  let inTotal = null;
  if (!isCoinbase && body.inputs.every((i) => opt(i.prevout))) {
    inTotal = 0n;
    for (const i of body.inputs) inTotal += opt(i.prevout).value;
  }
  if (isCoinbase) {
    setCell("tx-view-fee", missing("a coinbase pays no fee: it takes the block's subsidy and fees"));
    setCell("tx-view-feerate", "—");
    setCell("tx-view-in-total", missing("a coinbase spends nothing"));
  } else if (fee !== null) {
    setCell("tx-view-fee", `${fmtSats(fee)} (${fmtBtc(fee)} BTC)`);
    setCell("tx-view-feerate", `${feeRate(fee, body.weight)} sat/vB`);
    setCell("tx-view-in-total", inTotal !== null ? `${fmtBtc(inTotal)} BTC` : "—");
  } else {
    const why = pm ? errorText(pm) : "not read";
    setCell("tx-view-fee", missing(why));
    setCell("tx-view-feerate", missing("needs the fee"));
    setCell("tx-view-in-total", missing("needs the prevouts"));
  }
  if (pm) limits.push(`Prevouts and fee ${errorText(pm)}`);
  if (sm) limits.push(`Spent flags ${errorText(sm)}`);
  setCell("tx-view-out-total", `${fmtBtc(outTotal)} BTC`);
  setCell("tx-view-size", fmtBytes(body.size));
  setCell("tx-view-vsize", `${fmtNat(vsizeOf(body.weight))} vB`);
  setCell("tx-view-weight", `${fmtNat(body.weight)} WU`);
  setCell("tx-view-version", String(body.version));
  const lt = Number(body.locktime);
  setCell(
    "tx-view-locktime",
    lt === 0 ? "0 (none)" : lt < 500_000_000 ? `${fmtNat(lt)} (a block height)` : `${lt} (${fmtTime(lt)} UTC)`,
  );
  $("tx-view-limits").replaceChildren(...limits.map((l) => el("div", {}, l)));

  // Inputs.
  $("tx-view-in-count").textContent = fmtNat(body.inputs.length);
  $("tx-view-inputs").replaceChildren(
    ...body.inputs.map((input, k) => {
      const prevout = opt(input.prevout);
      let source;
      let who;
      if (isCoinbase) {
        source = el("span", { class: "muted" }, "coinbase (new coins)");
        who = el("span", { class: "hash" }, bytesToPrintableAscii(input.script_sig));
      } else {
        source = txLink(input.prev_txid, `${hashToHex(input.prev_txid)}:${input.prev_vout}`);
        who = prevout ? scriptCell(prevout.script) : el("span", { class: "muted" }, "—");
      }
      return el(
        "tr",
        {},
        el("td", {}, String(k)),
        el("td", {}, source),
        el("td", {}, who),
        el("td", {}, prevout ? fmtBtc(prevout.value) : "—"),
        el("td", {}, inputDetails(input)),
      );
    }),
  );

  // Outputs.
  $("tx-view-out-count").textContent = fmtNat(body.outputs.length);
  $("tx-view-outputs").replaceChildren(
    ...body.outputs.map((o, v) => {
      return el(
        "tr",
        {},
        el("td", {}, String(v)),
        el("td", {}, scriptCell(o.script)),
        el("td", {}, fmtBtc(o.value)),
        el("td", {}, spentCell(o)),
        el("td", {}, collapsible("script", toHex(o.script))),
      );
    }),
  );
  card.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Step 2d: a transaction's conflicts. What it lost to, or what an ancestor
// lost to; what it replaced and what replaced it; whether Bitcoin Core
// would have refused it as a replacement; and every other version of its
// conflict group, each as this one sees it (a fee bump pays its payees as
// much, a double-spend drops one or pays it less), with how it ranks.
function renderConflicts(c, ck, loss) {
  $("tx-view-conflicts").style.display = c ? "" : "none";
  if (!c) return;
  const notes = [];
  // `loss` names a winner only for these two; for `confirmed` it holds the
  // height alone.
  const losing = ck === "replaced" || ck === "double_spent";
  if (losing) {
    const h = opt(loss.height);
    const via = opt(loss.via);
    const how = ck === "replaced" ? "Replaced by " : "Double-spent by ";
    // Step 2d.1: a version a block double-spent is kept for good (till an
    // upgrade discards the log); a replaced one, or a descendant, 24 hours.
    const kept =
      ck === "double_spent" && !via
        ? link("#double-spends", "The double-spends the explorer keeps", "kept as a double-spend")
        : "kept 24 hours from that block";
    const at = h !== null ? [" in block ", heightLink(h), ": lost, and ", kept] : [", which a miner takes in its place: outranked"];
    if (via) notes.push(el("div", {}, "Its ancestor ", txLink(via, shortHex(hashToHex(via))), " lost: ", how.toLowerCase(), txLink(loss.by, shortHex(hashToHex(loss.by))), ...at, "."));
    else notes.push(el("div", {}, how, txLink(loss.by, shortHex(hashToHex(loss.by))), ...at, "."));
  }
  const was = opt(c.was_confirmed);
  if (was) notes.push(el("div", {}, `It had ${plural(was.confirmations, "confirmation")}, in block `, blockLink(was.hash), ` at height ${fmtNat(was.height)}, which a reorg undid.`));
  const by = opt(c.replaced_by);
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  if (by && !(losing && same(by, loss.by))) notes.push(el("div", {}, "Replaced, when it came, by ", txLink(by, shortHex(hashToHex(by))), "."));
  if (c.replaces.length)
    notes.push(el("div", {}, "Replaced ", ...c.replaces.flatMap((t, i) => [i ? ", " : null, txLink(t, shortHex(hashToHex(t)))]), " when it came."));
  if (c.core_would_refuse)
    notes.push(el("div", { class: "warn" }, "Bitcoin Core would have refused it as a replacement: it pays less than what it displaces, or not more by 0.1 sat/vB on its own size, or at a lower fee rate."));
  const pendingDs = c.versions.filter((v) => variant(v.relation)[0] === "double_spend" && ["pending", "outranked"].includes(variant(v.state)[0]));
  if (pendingDs.length) notes.push(el("div", { class: "warn" }, `${plural(pendingDs.length, "pending double-spend")} of it: a version that doesn't pay its payees as much.`));
  $("tx-view-conflict-notes").replaceChildren(...notes);
  $("tx-view-conflict-count").textContent = fmtNat(c.versions.length);
  $("tx-view-versions-wrap").style.display = c.versions.length ? "" : "none";
  $("tx-view-versions").replaceChildren(
    ...c.versions.map((v) => {
      const [rk] = variant(v.relation);
      const [sk, sv] = variant(v.state);
      const seen = nsToSecs(v.first_seen);
      const state =
        sk === "pending"
          ? el("span", { class: "warn" }, "pending")
          : sk === "outranked"
            ? el("span", { class: "muted" }, "outranked")
            : sk === "confirmed"
              ? el("span", { class: "ok" }, "mined in block ", heightLink(sv.height))
              : el("span", { class: "muted" }, "lost");
      return el(
        "tr",
        {},
        el("td", {}, txLink(v.txid, shortHex(hashToHex(v.txid)))),
        el("td", {}, rk === "fee_bump" ? "fee bump" : el("span", { class: "bad" }, "double-spend")),
        el("td", {}, state),
        el("td", {}, `${fmtAgo(seen)}`),
        el("td", {}, fmtSats(v.fee)),
        el("td", {}, `${(Number(v.fee) / Math.max(1, Number(v.vsize))).toFixed(2)} sat/vB`),
        el("td", {}, fmtBtc(v.value)),
      );
    }),
  );
}

// An output's spender in the mempool: unconfirmed, or in a block whose
// transactions the set hasn't applied yet.
function spentBy(spender) {
  const h = opt(spender.height);
  return el(
    "span",
    {},
    el("span", { class: "warn" }, "spent"),
    " by ",
    txLink(spender.txid, `${shortHex(hashToHex(spender.txid))}:${spender.vin}`),
    " ",
    h !== null ? el("span", { class: "sub" }, "in block ", heightLink(h), ", not applied yet") : el("span", { class: "sub" }, "unconfirmed"),
  );
}

// An output's spent cell: spent or unspent in the UTXO set, and where the
// set has it unspent, its spender in the mempool (`spentBy`).
function spentCell(o) {
  const spender = opt(o.spender);
  if (spender) return spentBy(spender);
  const spent = opt(o.spent);
  return spent === null
    ? el("span", { class: "muted" }, "—")
    : spent
      ? el("span", { class: "warn" }, "spent")
      : el("span", { class: "ok" }, "unspent");
}

// A script's address (a link to its view) and type, or its type and what
// it holds.
function scriptCell(script) {
  const c = classifyScript(script);
  if (c.address) return el("span", {}, addressLink(c.address), el("span", { class: "muted" }, ` ${c.name}`));
  return el("span", {}, c.name, c.detail ? el("div", { class: "muted hash" }, c.detail) : null);
}

function collapsible(label, text) {
  if (!text) return el("span", { class: "muted" }, "empty");
  return el("details", {}, el("summary", { class: "muted" }, `${label} (${text.length / 2} bytes)`), el("div", { class: "hash" }, text));
}

function inputDetails(input) {
  const seq = input.sequence >>> 0;
  const parts = [
    el("div", { class: "muted" }, `sequence 0x${seq.toString(16).padStart(8, "0")}${seq < 0xfffffffe ? " (signals RBF)" : ""}`),
  ];
  if (input.script_sig.length) parts.push(collapsible("scriptSig", toHex(input.script_sig)));
  if (input.witness.length) {
    parts.push(
      el(
        "details",
        {},
        el("summary", { class: "muted" }, `witness (${plural(input.witness.length, "item")})`),
        ...input.witness.map((w, i) => el("div", { class: "hash" }, `${i}: `, w.length ? toHex(w) : "(empty)")),
      ),
    );
  }
  return parts;
}

// ---------------------------------------------------------------------------
// An address: its unspent outputs, their count and sum, in pages newest
// first. With the mempool (step 2e): first, on the first page, the
// outputs its transactions pay the address that none of them spends (as
// Esplora's /utxo lists them), and each of the set's that one spends
// marked with its spender. No history.
// ---------------------------------------------------------------------------

let addrText = null;
let addrScript = null;
let addrPage = 0; // the page shown
let addrCursors = [null]; // the cursor each page shown was asked with: null, then the last UTXO of the page before
let addrNext = null;

// Page `page` of the address's UTXOs, after the UTXO `after`. The cursors
// change only when a page is shown, so a failed or doubled request
// leaves them as the page on screen has them.
async function loadAddress(text, page = 0, after = null) {
  const a = addressToScript(text);
  if (a.error) {
    setStatus($("search-status"), `"${text}" is ${a.error}.`, "error");
    return false;
  }
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, { ...VIEW, script: { script: a.script, after, max: ADDR_PAGE } });
  if (!r) return null;
  renderCommon(r);
  addrText = text.trim();
  addrScript = a.script;
  $("addr-text").textContent = addrText;
  setCell("addr-type", a.name);
  $("addr-script").textContent = toHex(a.script);
  const [k, v] = variant(opt(r.script));
  show("address");
  setUrl(`#address=${addrText}`);
  setStatus($("search-status"), "");
  if (k === "err") {
    // A cursor spent since says start over: only Newest is left.
    for (const id of ["addr-count", "addr-balance", "addr-height"]) setCell(id, "—");
    renderAddrMempool(null);
    $("addr-utxos").replaceChildren();
    $("addr-shown").textContent = "";
    addrNext = null;
    $("addr-newest").disabled = page === 0;
    $("addr-newer").disabled = true;
    $("addr-older").disabled = true;
    setStatus($("addr-status"), `Unspent outputs ${errorText(v)}`, "error");
    return false;
  }
  addrCursors = [...addrCursors.slice(0, page), after];
  addrPage = page;
  setStatus($("addr-status"), "");
  setCell("addr-count", fmtNat(v.count));
  setCell("addr-balance", `${fmtBtc(v.balance)} BTC`);
  const m = opt(v.mempool);
  renderAddrMempool(m);
  const inProgress = opt(v.in_progress);
  setCell(
    "addr-height",
    "block ",
    heightLink(v.height),
    inProgress !== null
      ? el("span", { class: "muted" }, `, and the transactions of block ${fmtNat(inProgress)} the set has applied so far`)
      : "",
  );
  addrNext = opt(v.next);
  // The mempool's outputs on the first page, above the set's: unconfirmed,
  // or in a block whose transactions the set hasn't applied yet.
  const pending = page === 0 && m ? m.utxos : [];
  const confirmations = (h) => fmtNat(r.tip.height - h + 1n);
  $("addr-utxos").replaceChildren(
    ...pending.map((o) => {
      const h = opt(o.height);
      return el(
        "tr",
        {},
        el("td", {}, txLink(o.txid, `${hashToHex(o.txid)}:${o.vout}`)),
        el("td", {}, fmtBtc(o.value)),
        el("td", {}, h !== null ? [heightLink(h), el("span", { class: "muted" }, ", not applied yet")] : el("span", { class: "warn" }, "unconfirmed")),
        el("td", {}, h !== null ? confirmations(h) : el("span", { class: "warn" }, "unconfirmed")),
      );
    }),
    ...v.utxos.map((u) => {
      const spender = opt(u.spender);
      return el(
        "tr",
        {},
        el("td", {}, txLink(u.txid, `${hashToHex(u.txid)}:${u.vout}`), spender ? el("div", {}, spentBy(spender)) : null),
        el("td", {}, fmtBtc(u.value)),
        el("td", {}, heightLink(u.height)),
        el("td", {}, confirmations(u.height)),
      );
    }),
  );
  $("addr-shown").textContent = addrShown(page, v, pending, m !== null && m.more);
  $("addr-newest").disabled = page === 0;
  $("addr-newer").disabled = page === 0;
  $("addr-older").disabled = addrNext === null;
  return true;
}

// What the address's page shows: the mempool's outputs, then the set's.
// A cursor names an output, not its rank now: outputs spent since the
// first page shift the ranks, so a later page says its count and the
// current total, not "outputs 26–50".
function addrShown(page, v, pending, more) {
  const spent = v.utxos.filter((u) => opt(u.spender) !== null).length;
  const set =
    (v.utxos.length
      ? page === 0
        ? `${range("output", 1, v.utxos.length)} of ${fmtNat(v.count)}, newest first`
        : `page ${fmtNat(page + 1)}: ${plural(v.utxos.length, "output")} older than the page before, of ${fmtNat(v.count)} unspent now`
      : v.count === 0n
        ? pending.length
          ? "no confirmed ones"
          : "no unspent outputs: an address that spent everything it received shows nothing here"
        : "") + (spent ? `; ${fmtNat(spent)} of them spent in the mempool` : "");
  if (!pending.length) return set;
  const mine = plural(pending.length, "unconfirmed output");
  return `${more ? `the newest ${mine} (more not shown)` : mine}, then ${set}`;
}

// The address's transactions in the mempool (step 2e): how many, what they
// pay it and spend of it, and the newest (at most 50) as links.
function renderAddrMempool(m) {
  if (!m) {
    setCell("addr-mempool", "—");
    $("addr-pending-more").style.display = "none";
    $("addr-pending").replaceChildren();
    return;
  }
  setCell(
    "addr-mempool",
    plural(m.tx_count, "transaction"),
    m.tx_count > 0n ? el("span", { class: "sub" }, `+${fmtBtc(m.funded_sum)} / −${fmtBtc(m.spent_sum)} BTC`) : null,
  );
  $("addr-pending-more").style.display = m.txids.length ? "" : "none";
  $("addr-pending").replaceChildren(...m.txids.map((t) => el("tr", {}, el("td", {}, txLink(t, hashToHex(t))))));
}

$("addr-newest").addEventListener("click", () => addrText && urlNamesShown() && loadAddress(addrText, 0).catch(queryFailed));
$("addr-newer").addEventListener("click", () => {
  if (addrText && addrPage > 0 && urlNamesShown()) loadAddress(addrText, addrPage - 1, addrCursors[addrPage - 1]).catch(queryFailed);
});
$("addr-older").addEventListener("click", () => {
  if (addrText && addrNext !== null && urlNamesShown()) loadAddress(addrText, addrPage + 1, addrNext).catch(queryFailed);
});

// ---------------------------------------------------------------------------
// Search: a height, a block hash or txid (one query asks for both), or an
// address.
// ---------------------------------------------------------------------------

async function search(text) {
  const q = text.trim();
  if (q === "") return;
  // 64 hex digits first: one of only decimal digits is a hash too (a
  // height that long the Go to height box takes).
  if (/^[0-9a-fA-F]{64}$/.test(q)) {
    const hex = q.toLowerCase();
    const id = hexToHash(hex);
    const current = startNav();
    setStatus($("search-status"), "Looking up…");
    const r = await askView(current, { ...VIEW, block: { id: { hash: id }, txs: { start: 0, max: TX_PAGE } }, txs: [id] });
    if (!r) return;
    renderCommon(r);
    const [bk, b] = variant(opt(r.block));
    if (bk === "ok") {
      renderBlock(b, r.tip.height);
      show("block");
      setUrl(b.info.is_canonical ? `#h=${b.info.height}` : `#hash=${hex}`, true);
      setStatus($("search-status"), "");
      loadForkPage();
      return;
    }
    const [tk, ts] = variant(opt(r.txs));
    const tx = tk === "ok" ? ts[0] : null;
    if (tx && (opt(tx.block) || tx.forks.length || opt(tx.mempool))) {
      renderTx(tx, r.tip.height);
      show("tx");
      setUrl(`#tx=${hex}`, true);
      setStatus($("search-status"), "");
      return;
    }
    setStatus(
      $("search-status"),
      "Neither a block nor a transaction the canister knows: blocks need their header uploaded, transactions their block's txids or the mempool uploader.",
      "error",
    );
    return;
  }
  if (/^\d+$/.test(q)) return go(`#h=${BigInt(q)}`);
  return go(`#address=${q}`);
}

$("btn-search").addEventListener("click", () => search($("search-input").value).catch(queryFailed));
$("search-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("btn-search").click();
});

$("btn-find-txindex").addEventListener("click", async () => {
  const v = $("txindex-input").value.trim();
  if (v === "") return;
  let idx;
  try {
    idx = BigInt(v);
  } catch {
    setStatus($("search-status"), "Enter a transaction index (a number).", "error");
    return;
  }
  const current = startNav();
  setStatus($("search-status"), "Looking up…");
  try {
    const o = await actor.txid_at_index(idx);
    if (!current()) return;
    if (o.length === 0) {
      setStatus($("search-status"), "No transaction at that index.", "error");
      return;
    }
    go(`#tx=${o[0]}`);
  } catch (e) {
    if (current()) queryFailed(e);
  }
});
$("txindex-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("btn-find-txindex").click();
});

// ---------------------------------------------------------------------------
// Forks.
// ---------------------------------------------------------------------------

// Cached full forks list; the table is re-rendered on filter/sort changes
// without re-querying the canister.
let allForks = [];
let forksPage = 0;

function cmpBig(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// `forks`: a new list (the poll's, every second or two), shown on the page the
// pager is at, clamped below if the list shrank; without, the list again
// (the filter, sort and pager controls set the page first).
let forksSig = null;
function renderForks(forks) {
  if (forks !== undefined) {
    const sig = forks.map((f) => `${f.tip_hash_be_hex}:${f.length}`).join();
    if (sig === forksSig) return;
    forksSig = sig;
    allForks = forks;
  }
  $("forks-count").textContent = fmtNat(BigInt(allForks.length));
  const tbody = $("forks-body");
  tbody.replaceChildren();
  const pager = $("forks-pager");
  if (allForks.length === 0) {
    $("forks-empty").style.display = "";
    $("forks-shown").textContent = "";
    pager.style.display = "none";
    return;
  }
  $("forks-empty").style.display = "none";

  const filter = $("forks-filter").value.trim().toLowerCase();
  const rows = filter ? allForks.filter((f) => f.tip_hash_be_hex.includes(filter)) : allForks.slice();

  // The canister lists the tips in hash order, so every sort breaks its
  // ties by tip height, newest first, then by hash: most forks are one
  // block long and would otherwise tie in hash order.
  const sort = $("forks-sort").value;
  const byKey = (a, b) => {
    switch (sort) {
      case "length-desc":
        return cmpBig(b.length, a.length);
      case "branchheight-desc":
        return cmpBig(b.branch_height, a.branch_height);
      case "branchheight-asc":
        return cmpBig(a.branch_height, b.branch_height);
    }
    return 0;
  };
  rows.sort(
    (a, b) =>
      byKey(a, b) ||
      cmpBig(b.tip_height, a.tip_height) ||
      (a.tip_hash_be_hex < b.tip_hash_be_hex ? -1 : a.tip_hash_be_hex > b.tip_hash_be_hex ? 1 : 0),
  );

  const pageSize = parseInt($("forks-page-size").value, 10) || 25;
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  if (forksPage >= totalPages) forksPage = totalPages - 1;
  if (forksPage < 0) forksPage = 0;
  const start = forksPage * pageSize;
  const end = Math.min(start + pageSize, rows.length);

  $("forks-shown").textContent =
    rows.length === allForks.length ? `${allForks.length} total` : `${rows.length} of ${allForks.length}`;
  pager.style.display = rows.length > pageSize ? "" : "none";
  $("forks-page-info").textContent = `${start + 1}–${end} of ${rows.length}  ·  page ${forksPage + 1} / ${totalPages}`;
  $("forks-first").disabled = forksPage === 0;
  $("forks-prev").disabled = forksPage === 0;
  $("forks-next").disabled = forksPage >= totalPages - 1;
  $("forks-last").disabled = forksPage >= totalPages - 1;

  for (const f of rows.slice(start, end)) {
    const tr = el(
      "tr",
      { class: "clickable" },
      el("td", {}, fmtNat(f.tip_height)),
      el("td", {}, fmtNat(f.length)),
      el("td", {}, fmtNat(f.branch_height)),
      el("td", {}, link(`#hash=${f.tip_hash_be_hex}`, "View block", f.tip_hash_be_hex, "hash")),
    );
    tr.addEventListener("click", (e) => e.target.closest("a") || go(`#hash=${f.tip_hash_be_hex}`));
    tbody.append(tr);
  }
}

$("forks-filter").addEventListener("input", () => {
  forksPage = 0;
  renderForks();
});
$("forks-sort").addEventListener("change", () => {
  forksPage = 0;
  renderForks();
});
$("forks-page-size").addEventListener("change", () => {
  forksPage = 0;
  renderForks();
});
$("forks-first").addEventListener("click", () => {
  forksPage = 0;
  renderForks();
});
$("forks-prev").addEventListener("click", () => {
  if (forksPage > 0) forksPage -= 1;
  renderForks();
});
$("forks-next").addEventListener("click", () => {
  forksPage += 1;
  renderForks();
});
$("forks-last").addEventListener("click", () => {
  forksPage = Number.MAX_SAFE_INTEGER;
  renderForks();
});

// ---------------------------------------------------------------------------
// Uploader leaderboard (the `uploaders` part, with home's query); a
// principal's blocks are one more query, on click.
// ---------------------------------------------------------------------------

const ANONYMOUS_PRINCIPAL = "2vxsx-fae";
const UPLOADER_PAGE_SIZE = 25n;

// principal text -> { offset: BigInt, expanded: bool, seq: number }
const uploaderPanelState = new Map();
// principal text -> its panel row. A refresh of the leaderboard (each view
// asks for it) puts the same row back, so an open panel keeps its page
// and asks for nothing.
const uploaderPanels = new Map();

function renderLeaderboard(entries) {
  const tbody = $("leaderboard-body");
  tbody.replaceChildren();
  $("leaderboard-shown").textContent = entries.length.toString();
  if (entries.length === 0) {
    $("leaderboard-empty").style.display = "";
    return;
  }
  $("leaderboard-empty").style.display = "none";
  entries.forEach((e, i) => {
    const principalText = e.uploader.toText();
    const isAnon = principalText === ANONYMOUS_PRINCIPAL;

    // The expansion row beneath this leaderboard row, hidden until opened.
    let panelTr = uploaderPanels.get(principalText);
    if (!panelTr) {
      panelTr = el("tr", { class: "uploader-panel-row" }, el("td", { colspan: 3, class: "uploader-panel" }));
      panelTr.style.display = "none";
      uploaderPanels.set(principalText, panelTr);
    }

    const tdPrincipal = el("td", { class: "hash" });
    if (isAnon) {
      tdPrincipal.textContent = principalText + "  (anonymous)";
      tdPrincipal.title = "Anonymous uploader — individual blocks not tracked";
    } else {
      tdPrincipal.append(el("span", { onclick: () => toggleUploaderPanel(principalText, panelTr) }, principalText));
    }
    tdPrincipal.append(makeCopyBtn(principalText, "Copy principal"));
    tbody.append(el("tr", {}, el("td", {}, String(i + 1)), tdPrincipal, el("td", {}, fmtNat(e.count))), panelTr);
  });
}

async function toggleUploaderPanel(principalText, panelTr) {
  const state = uploaderPanelState.get(principalText) ?? { offset: 0n, expanded: false };
  if (state.expanded) {
    panelTr.style.display = "none";
    state.expanded = false;
    uploaderPanelState.set(principalText, state);
    return;
  }
  await openUploaderPanel(principalText, panelTr);
}

async function openUploaderPanel(principalText, panelTr) {
  const state = uploaderPanelState.get(principalText) ?? { offset: 0n, expanded: false };
  state.expanded = true;
  uploaderPanelState.set(principalText, state);
  panelTr.style.display = "";
  await loadUploaderPage(principalText, panelTr);
}

// Refresh asks the open panels again: a reorg since changes their
// Canonical column. Other views put the panel's page back as it was.
function refreshUploaderPanels() {
  for (const [principalText, state] of uploaderPanelState) {
    const panelTr = uploaderPanels.get(principalText);
    if (state.expanded && panelTr && panelTr.isConnected) loadUploaderPage(principalText, panelTr);
  }
}

async function loadUploaderPage(principalText, panelTr) {
  const state = uploaderPanelState.get(principalText);
  const panelTd = panelTr.firstChild;
  const status = el("div", { class: "muted" }, "Loading…");
  panelTd.replaceChildren(status);
  // A reply for a page asked for before the panel's last ask is dropped.
  const seq = (state.seq = (state.seq ?? 0) + 1);

  let blocks;
  try {
    blocks = await actor.blocks_by_uploader(Principal.fromText(principalText), state.offset, UPLOADER_PAGE_SIZE);
  } catch (e) {
    if (seq === state.seq) status.textContent = `Failed: ${e.message || e}`;
    return;
  }
  if (seq !== state.seq) return;
  panelTd.replaceChildren();

  if (blocks.length === 0 && state.offset === 0n) {
    panelTd.append(el("div", { class: "muted" }, "No blocks recorded for this uploader."));
    return;
  }

  const tbody = el(
    "tbody",
    {},
    blocks.map((b) =>
      el(
        "tr",
        {},
        el("td", {}, fmtNat(b.height)),
        el("td", {}, link(`#hash=${b.hash_be_hex}`, "View block", b.hash_be_hex, "hash")),
        el("td", {}, fmtTime(b.time)),
        el("td", { class: b.is_canonical ? "ok" : "warn" }, b.is_canonical ? "yes" : "no"),
      ),
    ),
  );
  panelTd.append(
    el(
      "table",
      { class: "block-table" },
      el("thead", {}, el("tr", {}, el("th", {}, "Height"), el("th", {}, "Hash"), el("th", {}, "Time (UTC)"), el("th", {}, "Canonical"))),
      tbody,
    ),
  );

  // Pager: prev / next, page-relative (we don't know total).
  const btnPrev = el("button", {}, "← Newer");
  btnPrev.disabled = state.offset === 0n;
  btnPrev.addEventListener("click", () => {
    state.offset = state.offset > UPLOADER_PAGE_SIZE ? state.offset - UPLOADER_PAGE_SIZE : 0n;
    loadUploaderPage(principalText, panelTr);
  });
  const btnNext = el("button", {}, "Older →");
  btnNext.disabled = BigInt(blocks.length) < UPLOADER_PAGE_SIZE;
  btnNext.addEventListener("click", () => {
    state.offset += UPLOADER_PAGE_SIZE;
    loadUploaderPage(principalText, panelTr);
  });
  const start = state.offset + 1n;
  const end = state.offset + BigInt(blocks.length);
  panelTd.append(
    el("div", { class: "uploader-pager" }, btnPrev, btnNext, el("span", { class: "muted" }, `${fmtNat(start)}–${fmtNat(end)} (newest first)`)),
  );
}

// ---------------------------------------------------------------------------
// Near the tip: the newest blocks, a bar each, filled by the three uploads
// in turn and then by the set, a quarter each: the txids, the wtxids, the
// raw transactions stored, the block applied (without the set, a third
// each, the last segment hidden). The bar is empty while the canister has
// only the header. Polled.
// ---------------------------------------------------------------------------

const STRIP_BLOCKS = 6;

const pct = (f) => `${Math.floor(f * 100)}%`;

// A block's stages (stages.js), each with its text for the bar's title.
// `ctx` is the poll's view of the uploads.
function stagesOf(b, ctx) {
  const n = opt(b.tx_count);
  const st = blockStages({ height: b.height, txCount: n }, ctx);
  const text = (x, all, part) => (x.f === 1 ? all : x.f > 0 || x.low ? part : "none yet");
  st.txids.text = text(st.txids, n !== null ? `all ${fmtNat(n)}` : "all", st.txids.low ? `${fmtNat(st.txids.offset ?? 0n)} so far, at least ${pct(st.txids.f)}` : "");
  st.wtxids.text = text(st.wtxids, "all", st.wtxids.offset !== undefined && n !== null ? `${fmtNat(st.wtxids.offset)} of ${fmtNat(n)}` : "");
  st.raw.text = text(st.raw, "all", st.raw.pos !== undefined ? `${fmtNat(st.raw.pos)} of ${fmtNat(st.raw.txCount)}` : "");
  if (st.applied) st.applied.text = text(st.applied, "all", st.applied.applied !== undefined ? `${fmtNat(st.applied.applied)} of ${fmtNat(st.applied.txCount)}` : "");
  return { ...st, n, size: opt(b.size) };
}

// The bar's short line: the furthest stage under way. While a reorg is
// undone, the wtxid upload waits (#waiting #ahead) until the undo is done.
function stageLine(st, undoing) {
  const last = st.applied ?? st.raw;
  if (last.f === 1) {
    const parts = [st.n !== null ? plural(st.n, "tx", "txs") : null, st.size !== null ? fmtBytesShort(st.size) : null].filter(Boolean);
    return el("span", { class: "done" }, "✓ ", parts.join(", "));
  }
  if (st.applied && st.applied.f > 0) return `applying: ${st.applied.text} transactions (${pct(st.applied.f)})`;
  if (st.applied && st.raw.f === 1) return `stored; applied ${undoing ? "after the reorg's undo" : "next"}`;
  if (st.raw.f > 0) return `raw transactions ${st.raw.text} (${pct(st.raw.f)})`;
  if (st.wtxids.f === 1) return `wtxids done; raw transactions next`;
  if (st.wtxids.f > 0) return `wtxids ${st.wtxids.text} (${pct(st.wtxids.f)})`;
  if (st.txids.f === 1) return `${st.n !== null ? plural(st.n, "txid") : "txids"} in; wtxids ${undoing ? "after the reorg's undo" : "next"}`;
  if (st.txids.low) return `txids ${st.txids.text}`;
  return el("span", { class: "muted" }, "header only");
}

// Rows by block hash, kept across polls so that a fill grows smoothly.
const stripRows = new Map();

// For the poll's pace (stages.js pollDelay): whether a bar isn't full,
// and when the fills last moved (`stripSig`, the rows and their fills).
let stripIncomplete = false;
let stripSig = null;
let stripMovedAt = 0;

function stripRow(b) {
  const hex = hashToHex(b.hash);
  let row = stripRows.get(hex);
  if (row) return row;
  const seg = (cls) => {
    const fill = el("div", { class: "fill" });
    return [el("div", { class: `seg ${cls}` }, fill), fill];
  };
  const [s1, f1] = seg("txids");
  const [s2, f2] = seg("wtxids");
  const [s3, f3] = seg("raw");
  const [s4, f4] = seg("applied");
  const bar = el("a", { class: "bar", href: `#hash=${hex}` }, s1, s2, s3, s4);
  row = {
    cells: [el("span", { class: "height" }, link(`#hash=${hex}`, "View block", fmtNat(b.height))), bar, el("span", { class: "what" }), el("span", { class: "age" })],
    bar,
    fills: [f1, f2, f3, f4],
    applied: s4,
  };
  stripRows.set(hex, row);
  return row;
}

function renderStrip(r) {
  const blocks = (opt(r.blocks) ?? []).slice(0, STRIP_BLOCKS);
  const s = opt(r.sync);
  const chain = opt(r.chain);
  if (!s || !chain) return;
  const st = s.status;
  const set = opt(st.set);
  const newest = opt(st.newest);
  const stored = opt(st.stored);
  const [wk, wv] = variant(s.expected.wtxids);
  const inProgress = opt(st.in_progress);
  const applying = set ? opt(set.in_progress) : null;
  // A halted raw upload's records no longer follow the header chain: no
  // block counts as stored then (the note says why).
  const ctx = {
    newest: newest && !st.halted ? newest.height : null,
    stored: stored && !st.halted ? stored.height : null,
    hasSet: set !== null,
    applying: applying && !st.halted ? { height: applying.height, applied: applying.applied, txCount: applying.tx_count } : null,
    txidHeight: opt(chain.txids.txid_height),
    txidTip: opt(chain.txid_tip),
    wtxids:
      wk === "wtxids"
        ? { kind: wk, hashHex: hashToHex(wv.hash), offset: wv.offset }
        : wk === "waiting"
          ? { kind: wk, reason: variant(wv.reason)[0] }
          : { kind: wk },
    raw: inProgress && !st.halted ? { height: inProgress.height, pos: inProgress.pos, txCount: inProgress.tx_count } : null,
    undoing: set ? opt(set.log.undoing) !== null : false,
    heightOf: new Map(blocks.map((b) => [hashToHex(b.hash), b.height])),
  };
  const shown = new Set();
  const cells = [];
  const sig = [];
  let incomplete = false;
  for (const b of blocks) {
    const row = stripRow(b);
    shown.add(hashToHex(b.hash));
    const stg = stagesOf(b, ctx);
    const segs = [stg.txids, stg.wtxids, stg.raw, stg.applied ?? { f: 0 }];
    sig.push(hashToHex(b.hash), ...segs.map((x) => x.f));
    if ((stg.applied ?? stg.raw).f < 1) incomplete = true;
    segs.forEach((x, i) => {
      row.fills[i].style.width = `${(x.f * 100).toFixed(1)}%`;
      row.fills[i].classList.toggle("partial", (x.f > 0 && x.f < 1) || Boolean(x.low));
    });
    row.applied.hidden = stg.applied === null;
    row.bar.title =
      `Block ${fmtNat(b.height)} ${hashToHex(b.hash)}\n` +
      `txids: ${stg.txids.text}\nwtxids: ${stg.wtxids.text}\nraw transactions: ${stg.raw.text}` +
      (stg.applied ? `\napplied: ${stg.applied.text}` : "");
    row.cells[2].replaceChildren(stageLine(stg, ctx.undoing));
    row.cells[3].textContent = fmtAgo(b.time);
    cells.push(...row.cells);
  }
  for (const k of [...stripRows.keys()]) if (!shown.has(k)) stripRows.delete(k);
  $("strip").replaceChildren(...cells);
  stripIncomplete = incomplete;
  const sigText = sig.join();
  if (sigText !== stripSig) {
    stripSig = sigText;
    stripMovedAt = Date.now();
  }

  // What holds the uploads up, when it isn't the next block. During a
  // reorg's undo, `get` already rolls `newest` back to the fork point (the
  // records of the displaced blocks are left out), so the bars above are
  // the best chain's; the note names the block the set is taking off, one
  // step of the chain that applies after another.
  const note = $("strip-note");
  const lowest = blocks.length ? blocks[blocks.length - 1].height : null;
  const undoing = set ? opt(set.log.undoing) : null;
  if (st.halted) {
    note.textContent = "the raw upload is halted (see Canister)";
    note.className = "warn";
  } else if (set && opt(set.halted) !== null) {
    note.textContent = "the UTXO set is halted (see Canister)";
    note.className = "warn";
  } else if (undoing) {
    // The mark stays until the undo is done, also if its branch wins back
    // meanwhile: the note says what the set does, not where the block is.
    note.replaceChildren("reorg: the UTXO set is undoing block ", blockLink(undoing, shortHex(hashToHex(undoing))));
    note.className = "warn";
  } else if ((ctx.stored ?? ctx.newest) !== null && lowest !== null && (ctx.stored ?? ctx.newest) + 1n < lowest) {
    const top = ctx.stored ?? ctx.newest;
    note.textContent = `the raw upload is at ${fmtNat(top)}, ${plural(r.tip.height - top, "block")} behind`;
    note.className = "warn";
  } else {
    // The time of the state shown (the browser's clock without it).
    const t = opt(r.state_time);
    const at = t !== null ? new Date(Number(t / 1_000_000n)) : new Date();
    note.textContent = `updated ${at.toISOString().slice(11, 19)} UTC`;
    note.className = "muted";
  }
}

// The poll: the header chain (with the txid upload's position), the
// uploads and the newest blocks while the page is visible: every 2 s between blocks, every second while one near the tip uploads
// (pollDelay), and every second on the Mempool page (a query: no cycles).
// The Canister page's panels are rendered from it too, and home's list of
// the newest blocks.
let pollTimer = null;
let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  clearTimeout(pollTimer);
  // On home, the poll's blocks are its list's too.
  const list = recentLive();
  const parts = { ...VIEW, blocks: { count: list ? RECENT_BLOCKS : STRIP_BLOCKS } };
  if (shownKind === "status") parts.uploaders = LEADERBOARD_TOP;
  if (shownKind === "home") parts.mempool = true;
  // The Mempool page: its summary and projected blocks, and its list
  // unless paused.
  if (shownKind === "mempool") {
    parts.mempool_summary = true;
    parts.mempool_blocks = true;
  }
  const listKey = shownKind === "mempool" && !mp.paused ? mpKey() : null;
  if (listKey !== null) parts.mempool_page = mpPart();
  // Only a reply that asked for it: one sent before home was shown has no
  // mempool part, which would clear the rows.
  const renderMempoolParts = (r) => {
    if (parts.mempool && shownKind === "home") renderMempool(opt(r.mempool), mempoolOrderOf(r));
    if (parts.mempool_summary && shownKind === "mempool") {
      renderMempoolSummary(opt(r.mempool_summary), r, mempoolOrderOf(r));
      renderNextBlock(opt(r.mempool_blocks), mempoolOrderOf(r));
      if (listKey !== null && !mp.paused) renderMempoolList(opt(r.mempool_page), listKey, mempoolOrderOf(r));
    }
  };
  let failed = false;
  try {
    const r = await ask(parts);
    // A newer reply already rendered (a view's load sent after this poll
    // and answered first, or this one from a replica behind even after
    // askFresh's retries): this reply's common parts are dropped.
    if (renderCommon(r)) {
      renderStrip(r);
      const blocks = opt(r.blocks) ?? [];
      if (list && recentLive() && blocks.length) {
        // The rows are this reply's either way: unchanged, they stay.
        if (recentSigOf(blocks) !== recentSig) showRecent(blocks, orderOf(r));
        else if (isOlder(recentOrder, orderOf(r))) recentOrder = orderOf(r);
      }
    }
    // The mempool's parts have an order of their own, Gate's where it
    // answers them: fresh ones may come with an older block_explorer reply.
    renderMempoolParts(r);
  } catch (e) {
    failed = true;
    // Both canisters failed: the mempool's parts say so of Gate, as they do
    // when block_explorer answers.
    if (e.gateReply) renderMempoolParts(e.gateReply);
    const note = $("strip-note");
    note.textContent = `update failed: ${e.message || e}`;
    note.className = "warn";
  } finally {
    polling = false;
    const delay = failed
      ? POLL_IDLE_MS
      : shownKind === "mempool"
        ? POLL_BUSY_MS
        : pollDelay(stripIncomplete, Date.now() - stripMovedAt);
    if (document.visibilityState === "visible") pollTimer = setTimeout(poll, delay);
  }
}
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") poll();
});

// ---------------------------------------------------------------------------
// Wire up controls; load the view the URL names.
// ---------------------------------------------------------------------------

function queryFailed(e) {
  const msg = e && e.message ? e.message : String(e);
  setStatus(
    $("search-status"),
    /has no query method 'get'/i.test(msg)
      ? "The canister doesn't answer the typed query yet (an older module): the page needs it."
      : `Query failed: ${msg}`,
    "error",
  );
}

// What the view's loader says: true, false or null (see loadHome).
async function loadFromUrl() {
  const h = decodeURIComponent(location.hash);
  let m;
  if ((m = h.match(/^#h=(\d+)$/))) return loadBlock({ height: BigInt(m[1]) });
  if ((m = h.match(/^#hash=([0-9a-f]{64})$/i))) return loadBlock({ hash: hexToHash(m[1]) });
  if ((m = h.match(/^#tx=([0-9a-f]{64})$/i))) return loadTx(m[1].toLowerCase());
  if ((m = h.match(/^#address=(.+)$/))) return loadAddress(m[1]);
  if (h === "#status") return loadStatus();
  if (h === "#mempool") return loadMempool();
  if (h === "#double-spends" || h === "#double-spends=reorged") {
    dsReorged = h !== "#double-spends";
    return loadDoubleSpends();
  }
  return loadHome();
}

// The Canister page: the header chain, the UTXO set and the uploads, forks,
// the top uploaders. The poll keeps it current while it's shown.
async function loadStatus() {
  const current = startNav();
  setStatus($("search-status"), "Loading…");
  const r = await askView(current, { ...VIEW, uploaders: LEADERBOARD_TOP });
  if (!r) return null;
  renderCommon(r);
  show("status");
  setUrl("#status");
  setStatus($("search-status"), "");
  return true;
}

// Back and forward between views change the hash too.
window.addEventListener("hashchange", () => loadFromUrl().catch(queryFailed));

function clampHeight(h) {
  if (h < 0n) return 0n;
  if (h > tipHeight) return tipHeight;
  return h;
}

$("btn-prev").addEventListener("click", () => currentHeight !== null && go(`#h=${clampHeight(currentHeight - 1n)}`));
$("btn-next").addEventListener("click", () => currentHeight !== null && go(`#h=${clampHeight(currentHeight + 1n)}`));

$("btn-refresh").addEventListener("click", async () => {
  const status = $("refresh-status");
  const btn = $("btn-refresh");
  btn.disabled = true;
  setStatus(status, "Refreshing…");
  refreshUploaderPanels();
  try {
    // A block on screen is asked for again by hash, not by the height in
    // its URL: one a reorg replaced then shows as the fork block it is.
    const done =
      shownKind === "block" && currentHash !== null && urlNamesShown() ? await loadBlock({ hash: currentHash }) : await loadFromUrl();
    if (done === true) setStatus(status, "Up to date.", "ok");
    else if (done === false) setStatus(status, "Not updated: the view's query answered with an error, shown below.", "error");
    else setStatus(status, "");
  } catch (e) {
    setStatus(status, `Refresh failed: ${e.message || e}`, "error");
  } finally {
    btn.disabled = false;
  }
});

// The backend's panel and badge.
function renderBackend() {
  const gate = backend() === "gate";
  const badge = $("backend-badge");
  badge.style.display = gate ? "" : "none";
  badge.classList.toggle("error", Boolean(gate && gateSeen && (gateSeen.error || gateSeen.otherBranch)));
  badge.textContent = !gateSeen
    ? "mempool: Gate"
    : gateSeen.error
      ? "mempool: Gate didn't answer"
      : `mempool: Gate at ${fmtNat(gateSeen.height)}${gateSeen.otherBranch ? ", another branch" : gateSeen.behind > 0n ? `, ${fmtNat(gateSeen.behind)} behind` : ""}`;
  badge.title =
    gateSeen && gateSeen.error
      ? gateSeen.error
      : gateSeen && gateSeen.otherBranch
        ? "Gate's tip has block_explorer's height and another hash: its mempool is another branch's until its feeder catches up."
        : `The mempool's parts come from Gate (${GATE_CANISTER_ID}), the rest from block_explorer (${canisterId}); Gate's tip at its last answer.`;
  for (const input of document.querySelectorAll('input[name="backend"]')) input.checked = input.value === backend();
}
$("backend-be-id").textContent = canisterId;
$("backend-gate-id").textContent = GATE_CANISTER_ID;
$("btn-backend").addEventListener("click", () => {
  const card = $("backend-card");
  card.style.display = card.style.display === "none" ? "" : "none";
});
$("btn-backend-close").addEventListener("click", () => ($("backend-card").style.display = "none"));
for (const input of document.querySelectorAll('input[name="backend"]')) {
  input.addEventListener("change", () => {
    backendChosen = input.value;
    try {
      localStorage.setItem(BACKEND_KEY, input.value);
    } catch {
      // No storage (a private window's setting): the choice lasts this page.
    }
    // A new generation: what's out (a poll, a load) is older than what
    // comes now, and the mempool's views take only the new backend's.
    backendGen++;
    const floor = { ...NO_ORDER, gen: backendGen };
    mempoolOrder = mpSummaryOrder = mpBlocksOrder = floor;
    mpShown = { key: mpKey(), order: floor };
    // Rows of the old backend still waiting to slide in: none comes.
    mpStopTrickle();
    gateSeen = null;
    renderBackend();
    loadFromUrl().catch(queryFailed);
  });
}
renderBackend();

poll();
await loadFromUrl().catch(queryFailed);
