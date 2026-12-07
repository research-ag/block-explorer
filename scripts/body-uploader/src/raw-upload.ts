/**
 * The wtxid upload and the raw upload of a block, off-chain: what the
 * uploader sends to the canister's push_wtxids and push_raw
 * (src/block_explorer/RawBlocks.mo), built from the serialized block that
 * bitcoind's getblock(hash, 0) returns.
 *
 * The block is checked before anything is built from it: its header hashes
 * to the block hash the canister asked for, its txids to the header's Merkle
 * root, and, for a block with a witness commitment, its wtxids (the
 * coinbase's as zero) and the coinbase's witness reserved value to the
 * commitment. Each chunk is then checked as the canister checks it: a wtxid
 * chunk's proof against W (chunk-proof's `closes`), a raw chunk's cost
 * against the inspect limit, a tail against its wtxid.
 *
 * Hashes are in Bitcoin's internal byte order throughout.
 */

import { createHash } from "node:crypto";

import type { Entry } from "../block_explorer.did.js";

import { buildLevels, closes, proofFor, rootOf, sha256d } from "./chunk-proof.js";
import { midstateAfter, sha256From } from "./sha256-midstate.js";

// The canister's constants (RawBlocks.mo).
export const PIECE = 1_048_576;
export const INSPECT_LIMIT = 190_000_000;
const COST_BASE = 420_000;
const COST_PER_BYTE = 134;
const COST_PER_ENTRY = 21_000;

// The uploader's own bound on a raw chunk's estimated cost, below the
// canister's INSPECT_LIMIT. Inspect's real cost can run past the estimate
// by more than the 10M between INSPECT_LIMIT and the IC's 200M limit for
// one message, and the excess depends on the canister's state, not the
// chunk's: on 2026-12-07 the first chunk of block 979,145 (estimated at
// 190.0M) was rejected with IC0522 for 5 minutes and then accepted
// unchanged, and block 979,163's first chunk was rejected the same way.
// A piece of a large transaction is estimated at about 141M (1 MiB at 134
// per byte), so the bound must stay above that.
export const CHUNK_COST_TARGET = 150_000_000;

// With the UTXO set (step 1c, BlockEngine.mo): applying a chunk is
// estimated too, and must fit APPLY_LIMIT; inspect also counts each whole
// transaction's and head's inputs and outputs. A transaction or head whose
// own estimate is over the limit ends its chunk and counts its bytes only.
export const APPLY_LIMIT = 1_800_000_000;
const APPLY_PER_INPUT = 1_420_000;
const APPLY_PER_OUTPUT = 800_000;
const APPLY_PER_BYTE = 220;
const APPLY_PER_TX = 35_000;
const COUNT_PER_INPUT = 720;
const COUNT_PER_OUTPUT = 640;

// Wtxids per chunk, as the txid upload's chunks: inspect verifies the whole
// chunk.
export const MAX_WTXID_CHUNK = 10_000;

const ZERO32 = new Uint8Array(32);
const COMMITMENT_PREFIX = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

export function toHex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

/** Display hex (byte-reversed) of an internal-order hash. */
export function displayHex(b: Uint8Array): string {
  return toHex(Uint8Array.from(b).reverse());
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

function compactSize(buf: Uint8Array, off: number): [number, number] {
  const b0 = buf[off];
  const len = b0 < 0xfd ? 1 : b0 === 0xfd ? 3 : b0 === 0xfe ? 5 : 9;
  if (off + len > buf.length) throw new Error(`compactSize past the end at ${off}`);
  if (len === 1) return [b0, 1];
  if (len === 3) return [buf[off + 1] | (buf[off + 2] << 8), 3];
  if (len === 5) return [(buf[off + 1] | (buf[off + 2] << 8) | (buf[off + 3] << 16)) + buf[off + 4] * 0x100_0000, 5];
  throw new Error(`compactSize of 8 bytes at ${off}`);
}

export interface Tx {
  raw: Uint8Array; // the full serialization, witness included
  txid: Uint8Array;
  wtxid: Uint8Array; // the txid when there's no witness
  segwit: boolean;
  inputs: number;
  outputsEnd: number; // where the outputs end, in `raw`
  outputs: { script: Uint8Array }[];
}

function sha256dRanges(buf: Uint8Array, ranges: [number, number][]): Uint8Array {
  const h = createHash("sha256");
  for (const [s, e] of ranges) h.update(buf.subarray(s, e));
  return new Uint8Array(createHash("sha256").update(h.digest()).digest());
}

/** The transaction at `buf[start ..]`, and where it ends. */
export function parseTx(buf: Uint8Array, start: number): [Tx, number] {
  let p = start + 4;
  const segwit = buf[p] === 0x00 && buf[p + 1] === 0x01;
  if (segwit) p += 2;
  const [inputs, s1] = compactSize(buf, p);
  p += s1;
  for (let i = 0; i < inputs; i += 1) {
    p += 36;
    const [len, s] = compactSize(buf, p);
    p += s + len + 4;
  }
  const [outputCount, s2] = compactSize(buf, p);
  p += s2;
  const outputs: { script: Uint8Array }[] = [];
  for (let i = 0; i < outputCount; i += 1) {
    p += 8;
    const [len, s] = compactSize(buf, p);
    p += s;
    outputs.push({ script: buf.subarray(p, p + len) });
    p += len;
  }
  const outputsEnd = p;
  if (segwit) {
    for (let i = 0; i < inputs; i += 1) {
      const [items, s] = compactSize(buf, p);
      p += s;
      for (let j = 0; j < items; j += 1) {
        const [len, t] = compactSize(buf, p);
        p += t + len;
      }
    }
  }
  const end = p + 4;
  if (end > buf.length) throw new Error(`transaction at ${start} runs past the end`);
  const raw = buf.subarray(start, end);
  const txid = segwit
    ? sha256dRanges(buf, [[start, start + 4], [start + 6, outputsEnd], [p, end]])
    : sha256d(raw);
  const wtxid = segwit ? sha256d(raw) : txid;
  return [{ raw, txid, wtxid, segwit, inputs, outputsEnd: outputsEnd - start, outputs }, end];
}

export interface Block {
  hash: Uint8Array;
  header: Uint8Array;
  txs: Tx[];
  // For a block with a witness commitment: the commitment, W, the reserved
  // value, and the wtxid tree (the coinbase's wtxid as zero).
  commitment: Uint8Array | null;
  w: Uint8Array | null;
  reserved: Uint8Array | null;
  wtxidLevels: Uint8Array[][] | null;
}

/** The coinbase's witness commitment: its last output that has the form. */
export function witnessCommitment(coinbase: Tx): Uint8Array | null {
  let at: Uint8Array | null = null;
  for (const o of coinbase.outputs) {
    if (o.script.length >= 38 && COMMITMENT_PREFIX.every((b, i) => o.script[i] === b)) at = o.script.subarray(6, 38);
  }
  return at;
}

/**
 * The block, parsed and checked: it hashes to `hash`, its txids to the
 * header's Merkle root and, with a commitment, its wtxids and reserved value
 * to the commitment, with the coinbase's witness as the raw upload requires.
 */
export function parseBlock(raw: Uint8Array, hash: Uint8Array): Block {
  if (raw.length < 81) throw new Error(`block of ${raw.length} bytes`);
  const header = raw.subarray(0, 80);
  if (!equal(sha256d(header), hash)) throw new Error(`the block hashes to ${displayHex(sha256d(header))}, not ${displayHex(hash)}`);
  const [count, s] = compactSize(raw, 80);
  let p = 80 + s;
  const txs: Tx[] = [];
  for (let i = 0; i < count; i += 1) {
    const [tx, end] = parseTx(raw, p);
    txs.push(tx);
    p = end;
  }
  if (p !== raw.length) throw new Error(`the block has ${raw.length - p} bytes after its ${count} transactions`);
  if (count === 0) throw new Error("the block has no transactions");
  const root = rootOf(buildLevels(txs.map((t) => t.txid)));
  if (!equal(root, header.subarray(36, 68))) throw new Error("the txids don't hash to the header's Merkle root");

  const commitment = witnessCommitment(txs[0]);
  if (commitment === null) {
    for (let i = 0; i < count; i += 1) if (txs[i].segwit) throw new Error(`transaction ${i} has a witness, in a block without a commitment`);
    return { hash, header, txs, commitment, w: null, reserved: null, wtxidLevels: null };
  }
  const cb = txs[0];
  // The coinbase's witness: one item, the 32-byte reserved value.
  if (!cb.segwit || cb.raw.length !== cb.outputsEnd + 34 + 4 || cb.raw[cb.outputsEnd] !== 0x01 || cb.raw[cb.outputsEnd + 1] !== 0x20) {
    throw new Error("the coinbase's witness isn't the reserved value alone");
  }
  const reserved = cb.raw.slice(cb.outputsEnd + 2, cb.outputsEnd + 34);
  const wtxidLevels = buildLevels([ZERO32, ...txs.slice(1).map((t) => t.wtxid)]);
  const w = rootOf(wtxidLevels);
  const both = new Uint8Array(64);
  both.set(w, 0);
  both.set(reserved, 32);
  if (!equal(sha256d(both), commitment)) throw new Error("SHA256d(W ‖ reserved) isn't the coinbase's commitment");
  return { hash, header, txs, commitment, w, reserved, wtxidLevels };
}

// ---------------------------------------------------------------------------
// The wtxid upload
// ---------------------------------------------------------------------------

export interface WtxidChunk {
  first: boolean; // carries W and the reserved value
  offset: number;
  end: number;
  wtxids: Uint8Array[];
  proof: Uint8Array[];
}

/** The wtxid chunk from `offset`, of at most `size` wtxids, checked. */
export function wtxidChunk(block: Block, offset: number, size: number = MAX_WTXID_CHUNK): WtxidChunk {
  const levels = block.wtxidLevels;
  if (levels === null) throw new Error("the block has no witness commitment");
  const n = levels[0].length;
  if (offset >= n) throw new Error(`wtxid offset ${offset} of ${n}`);
  const end = Math.min(offset + size, n);
  const proof = end === n ? [] : proofFor(levels, end);
  if (!closes(levels, end, proof)) throw new Error(`the proof for wtxids [${offset}, ${end}) doesn't close`);
  return { first: offset === 0, offset, end, wtxids: levels[0].slice(offset, end), proof };
}

// ---------------------------------------------------------------------------
// The raw upload
// ---------------------------------------------------------------------------

function entryBytes(e: Entry): number {
  if ("whole" in e) return e.whole.length;
  if ("head" in e) return e.head.length;
  if ("middle" in e) return e.middle.bytes.length + 32;
  return e.tail.bytes.length + 32;
}

/** The canister's estimate of a raw chunk's cost in inspect. */
export function chunkCost(entries: Entry[]): number {
  let c = COST_BASE;
  for (const e of entries) c += COST_PER_BYTE * entryBytes(e) + COST_PER_ENTRY;
  return c;
}

function pieceCount(length: number): number {
  return Math.ceil(length / PIECE);
}

function tailOf(tx: Tx): Entry {
  const length = tx.raw.length;
  const tailStart = (pieceCount(length) - 1) * PIECE;
  const midstate = midstateAfter(tx.raw, tailStart);
  const bytes = tx.raw.subarray(tailStart);
  // The canister's check of a tail: it hashes from the midstate to the wtxid.
  const once = sha256From(midstate, tailStart, bytes);
  if (!equal(new Uint8Array(createHash("sha256").update(once).digest()), tx.wtxid)) throw new Error("a tail doesn't hash to its wtxid");
  return { tail: { bytes, midstate, length: BigInt(length) } };
}

export interface RawChunk {
  pos: number; // the transaction the chunk starts at
  piece: number | null; // the piece it starts with, if transaction `pos` is split
  entries: Entry[];
  cost: number;
  bytes: number;
  next: { pos: number; piece: number | null }; // where the next chunk starts
}

/**
 * The canister's counts of a transaction or head of `bytes` bytes (RawBlocks'
 * countIO): its inputs and outputs, counted while its own estimate of
 * applying stays within APPLY_LIMIT, and whether counting stopped there.
 */
export function countIO(tx: Tx, bytes: number): { inputs: number; outputs: number; over: boolean } {
  const base = APPLY_PER_BYTE * bytes + APPLY_PER_TX;
  const nOut = tx.outputs.length;
  const fitIn = Math.max(0, Math.floor((APPLY_LIMIT - base) / APPLY_PER_INPUT));
  if (tx.inputs > fitIn) return { inputs: fitIn, outputs: 0, over: true };
  const fitOut = Math.max(0, Math.floor((APPLY_LIMIT - base - tx.inputs * APPLY_PER_INPUT) / APPLY_PER_OUTPUT));
  if (nOut > fitOut) return { inputs: tx.inputs, outputs: fitOut, over: true };
  return { inputs: tx.inputs, outputs: nOut, over: false };
}

/** The estimated cost of applying a transaction (BlockEngine.cost). */
export function applyCost(inputs: number, outputs: number, bytes: number): number {
  return inputs * APPLY_PER_INPUT + outputs * APPLY_PER_OUTPUT + bytes * APPLY_PER_BYTE + APPLY_PER_TX;
}

/**
 * The raw chunk from transaction `pos` (and `piece`, for a split one), as
 * long as the cost limit allows: whole transactions, a tail last; a middle
 * piece alone; a head first, then whole transactions and maybe a tail.
 * `withSet`: the canister applies blocks to the UTXO set (step 1c), so the
 * chunk must also fit the estimate of applying it.
 */
export function rawChunk(block: Block, pos: number, piece: number | null, limit: number = CHUNK_COST_TARGET, withSet = false): RawChunk {
  const txs = block.txs;
  if (pos >= txs.length) throw new Error(`raw pos ${pos} of ${txs.length}`);
  const entries: Entry[] = [];
  let cost = COST_BASE;
  let apply = 0;
  let ended = false; // an entry over the limit of applying ends the chunk
  let i = pos;
  let next: { pos: number; piece: number | null };
  // `tx`: the transaction of a whole entry or a head.
  const add = (e: Entry, tx: Tx | null): boolean => {
    if (ended) return false;
    const bytes = entryBytes(e);
    let c = COST_PER_BYTE * bytes + COST_PER_ENTRY;
    let a = APPLY_PER_BYTE * bytes;
    let over = false;
    if (withSet && tx !== null) {
      const n = countIO(tx, bytes);
      c += COUNT_PER_INPUT * n.inputs + COUNT_PER_OUTPUT * n.outputs;
      const own = applyCost(n.inputs, n.outputs, bytes);
      if (n.over || own > APPLY_LIMIT) over = true;
      else a = own;
    }
    if (cost + c > limit) return false;
    if (withSet && apply + a > APPLY_LIMIT) return false;
    entries.push(e);
    cost += c;
    apply += a;
    if (over) ended = true;
    return true;
  };

  if (piece !== null) {
    const tx = txs[pos];
    const n = pieceCount(tx.raw.length);
    if (n < 2 || piece > n - 2) throw new Error(`transaction ${pos} of ${tx.raw.length} bytes has no piece ${piece} to send`);
    if (piece > 0) {
      const bytes = tx.raw.subarray(piece * PIECE, (piece + 1) * PIECE);
      if (!add({ middle: { bytes, midstate: midstateAfter(tx.raw, piece * PIECE) } }, null)) throw new Error("a middle piece is over the limit");
      return finish({ pos, piece: piece - 1 });
    }
    if (!add({ head: tx.raw.subarray(0, PIECE) }, tx)) throw new Error("a head is over the limit");
    i = pos + 1;
  }

  next = { pos: i, piece: null };
  while (i < txs.length) {
    const tx = txs[i];
    if (tx.raw.length <= PIECE) {
      if (!add({ whole: tx.raw }, tx)) break;
      i += 1;
      next = { pos: i, piece: null };
    } else {
      if (i === 0) throw new Error("the coinbase is over a piece");
      if (block.commitment === null) throw new Error(`transaction ${i} is over a piece, in a block without a commitment`);
      if (add(tailOf(tx), null)) next = { pos: i, piece: pieceCount(tx.raw.length) - 2 };
      break;
    }
  }
  if (entries.length === 0) throw new Error(`transaction ${pos} doesn't fit a chunk`);
  return finish(next);

  function finish(n: { pos: number; piece: number | null }): RawChunk {
    return { pos, piece, entries, cost, bytes: entries.reduce((s, e) => s + entryBytes(e), 0), next: n };
  }
}

/** The whole raw upload of a block, chunk by chunk (for tests and dry runs). */
export function rawChunks(block: Block, limit: number = CHUNK_COST_TARGET): RawChunk[] {
  const out: RawChunk[] = [];
  let at: { pos: number; piece: number | null } = { pos: 0, piece: null };
  while (at.pos < block.txs.length) {
    const c = rawChunk(block, at.pos, at.piece, limit);
    out.push(c);
    at = c.next;
  }
  return out;
}

/** The transaction without its witness: what its txid hashes. */
export function strippedBytes(t: Tx): Uint8Array {
  if (!t.segwit) return t.raw;
  const out = new Uint8Array(stripTxLen(t));
  out.set(t.raw.subarray(0, 4), 0);
  out.set(t.raw.subarray(6, t.outputsEnd), 4);
  out.set(t.raw.subarray(t.raw.length - 4), t.outputsEnd - 2);
  return out;
}

// The size and weight the canister records for the block.
export function sizeAndWeight(block: Block): { size: number; strippedSize: number; weight: number } {
  const header = 80 + compactSizeLen(block.txs.length);
  let size = header;
  let stripped = header;
  for (const t of block.txs) {
    size += t.raw.length;
    stripped += t.segwit ? stripTxLen(t) : t.raw.length;
  }
  return { size, strippedSize: stripped, weight: 3 * stripped + size };
}

function compactSizeLen(n: number): number {
  return n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffff_ffff ? 5 : 9;
}

function stripTxLen(t: Tx): number {
  // Version, inputs and outputs without the marker and flag, then the locktime.
  return t.outputsEnd - 2 + 4;
}
