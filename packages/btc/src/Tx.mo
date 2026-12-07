// Raw Bitcoin transactions: the serialization of BIP144 (with witness)
// and the legacy one (without), parsed by Bitcoin Core's rules. Pure: no
// state, safe to import from tests.
//
// Layout (BIP144). The marker and flag, and the witnesses, are present only
// when some input has a non-empty witness:
//
//   version   4   uint32 LE
//   marker    1   0x00          } BIP144 only
//   flag      1   0x01          }
//   inputs    CompactSize count, each: prev txid 32, prev vout 4,
//             CompactSize scriptSig length + scriptSig, sequence 4
//   outputs   CompactSize count, each: value 8 (int64 LE),
//             CompactSize script length + script
//   witnesses one stack per input: CompactSize item count, each item
//             CompactSize length + bytes          } BIP144 only
//   locktime  4   uint32 LE
//
// The serialization without witness (the txid preimage) is that without
// the marker, the flag and the witnesses: bytes [0, 4), [6, outputsEnd)
// and the last 4 of a BIP144 transaction, or all of a legacy one.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";

import Bytes "Bytes";

module {

  // Core's MAX_SIZE: no CompactSize (a count or a length) may exceed it
  // (serialize.h, `ReadCompactSize`).
  public let MAX_SIZE : Nat = 0x0200_0000;

  public type Input = {
    prevTxid : Blob; // 32 bytes, internal LE order
    prevVout : Nat32;
    scriptSig : Blob;
    sequence : Nat32;
  };

  public type Output = {
    value : Nat64; // satoshis; consensus keeps it at most 21M BTC
    script : Blob;
  };

  public type Tx = {
    version : Nat32;
    inputs : [Input];
    outputs : [Output];
    // One stack per input, in input order; all empty unless `segwit`.
    witnesses : [[Blob]];
    locktime : Nat32;
    // The marker and flag are present (BIP144 serialization).
    segwit : Bool;
    // Offset just past the last output: the end of the non-witness part
    // before the witnesses.
    outputsEnd : Nat;
    size : Nat; // total size, the full serialization
    strippedSize : Nat; // size without witness
    weight : Nat; // 3 * strippedSize + size (BIP141)
    vsize : Nat; // weight / 4, rounded up
  };

  // What the cheap walk finds (see `scanHead`).
  public type Head = {
    segwit : Bool;
    inputs : Nat;
    outputs : Nat;
    outputsEnd : Nat;
  };

  // ---------------------------------------------------------------------
  // CompactSize.
  // ---------------------------------------------------------------------

  // A strict CompactSize at `offset`: (value, bytes taken). Errors, as
  // Core's `ReadCompactSize` throws, on a non-minimal encoding and on a
  // value above MAX_SIZE; and on running past the end of `b`.
  public func readCompactSize(b : Blob, offset : Nat) : Result.Result<(Nat, Nat), Text> {
    let c = cursorAt(b, offset);
    switch (compactSize(c)) {
      case (?v) #ok(v, c.pos - offset);
      case null #err(c.error);
    };
  };

  // The CompactSize encoding of `n` (minimal, as Core writes it). Traps
  // above 2^64 - 1, which it can't encode.
  public func compactSizeBytes(n : Nat) : Blob {
    if (n > 0xffff_ffff_ffff_ffff) Runtime.trap("compactSizeBytes: " # n.toText() # " is over 2^64 - 1");
    if (n < 0xfd) return [n.toNat8()].toBlob();
    let (prefix, k) : (Nat8, Nat) = if (n <= 0xffff) (0xfd, 2) else if (n <= 0xffff_ffff) (0xfe, 4) else (0xff, 8);
    var x = n;
    Array.tabulate<Nat8>(
      1 + k,
      func(i) {
        if (i == 0) return prefix;
        let byte = (x % 256).toNat8();
        x /= 256;
        byte;
      },
    ).toBlob();
  };

  // ---------------------------------------------------------------------
  // Cursor: a position in a blob, and the reason of the first failure.
  // Readers return null (or false) on failure and set `error`.
  // ---------------------------------------------------------------------

  type Cursor = {
    b : Blob;
    size : Nat;
    var pos : Nat; // invariant: pos <= size
    var error : Text;
  };

  func cursorAt(b : Blob, pos : Nat) : Cursor = {
    b;
    size = b.size();
    var pos = if (pos <= b.size()) pos else b.size();
    var error = if (pos <= b.size()) "" else "truncated";
  };

  func remaining(c : Cursor) : Nat = c.size - c.pos : Nat;

  // Whether `n` more bytes are there; sets the error if not.
  func has(c : Cursor, n : Nat) : Bool {
    if (n <= remaining(c)) return true;
    c.error := "truncated";
    false;
  };

  func compactSize(c : Cursor) : ?Nat {
    if (not has(c, 1)) return null;
    let b0 = c.b[c.pos];
    if (b0 < 0xfd) {
      c.pos += 1;
      return ?b0.toNat();
    };
    let k : Nat = if (b0 == 0xfd) 2 else if (b0 == 0xfe) 4 else 8;
    if (not has(c, 1 + k)) return null;
    let at = c.pos + 1;
    let (v, min) : (Nat, Nat) = switch (k) {
      case 2 (Bytes.readLE16(c.b, at).toNat(), 0xfd);
      case 4 (Bytes.readLE32(c.b, at).toNat(), 0x1_0000);
      case _ (Bytes.readLE64(c.b, at).toNat(), 0x1_0000_0000);
    };
    if (v < min) {
      c.error := "non-minimal CompactSize";
      return null;
    };
    if (v > MAX_SIZE) {
      c.error := "CompactSize above MAX_SIZE";
      return null;
    };
    c.pos := at + k;
    ?v;
  };

  // A count of items that take at least `minItemSize` bytes each: a larger
  // count than the remaining bytes could hold is truncated input, caught
  // before anything is allocated for it.
  func count(c : Cursor, minItemSize : Nat) : ?Nat {
    let ?n = compactSize(c) else return null;
    if (n * minItemSize > remaining(c)) {
      c.error := "truncated";
      return null;
    };
    ?n;
  };

  // A CompactSize length and that many bytes: (start, length).
  func lengthPrefixed(c : Cursor) : ?(Nat, Nat) {
    let ?len = compactSize(c) else return null;
    if (not has(c, len)) return null;
    let start = c.pos;
    c.pos += len;
    ?(start, len);
  };

  // Version, then the input count, through the marker and flag (Core's
  // `UnserializeTransaction` with witnesses allowed): (segwit, input count).
  //
  // A count of 0 is read as the marker. Core then reads the flag:
  //   - 0x00: Core deserializes a transaction without inputs or outputs.
  //     Consensus rejects every such transaction (bad-txns-vin-empty), so
  //     the parser rejects it here.
  //   - 0x01: inputs and outputs follow, then the witnesses.
  //   - anything else: Core throws "Unknown transaction optional data"
  //     (or "Superfluous witness record" first, for odd flags without
  //     witness data). Rejected.
  // Inputs after the marker and flag must be at least one: with none,
  // Core throws one of the two errors above.
  func start(c : Cursor) : ?(Bool, Nat) {
    if (not has(c, 4)) return null;
    c.pos += 4;
    let ?n = count(c, MIN_INPUT) else return null;
    if (n > 0) return ?(false, n);
    if (not has(c, 1)) return null;
    let flag = c.b[c.pos];
    c.pos += 1;
    if (flag == 0) {
      c.error := "no inputs";
      return null;
    };
    if (flag != 1) {
      c.error := "unknown flag";
      return null;
    };
    let ?m = count(c, MIN_INPUT) else return null;
    if (m == 0) {
      c.error := "no inputs";
      return null;
    };
    ?(true, m);
  };

  // Smallest serialized input (outpoint 36, empty scriptSig 1, sequence 4)
  // and output (value 8, empty script 1).
  let MIN_INPUT = 41;
  let MIN_OUTPUT = 9;

  let EMPTY_INPUT : Input = {
    prevTxid = "";
    prevVout = 0;
    scriptSig = "";
    sequence = 0;
  };
  let EMPTY_OUTPUT : Output = { value = 0; script = "" };

  func input(c : Cursor) : ?Input {
    if (not has(c, 36)) return null;
    let at = c.pos;
    c.pos += 36;
    let ?(s, len) = lengthPrefixed(c) else return null;
    if (not has(c, 4)) return null;
    let sequence = Bytes.readLE32(c.b, c.pos);
    c.pos += 4;
    ?{
      prevTxid = Bytes.slice32(c.b, at);
      prevVout = Bytes.readLE32(c.b, at + 32);
      scriptSig = Bytes.slice(c.b, s, len);
      sequence;
    };
  };

  func output(c : Cursor) : ?Output {
    if (not has(c, 8)) return null;
    let value = Bytes.readLE64(c.b, c.pos);
    c.pos += 8;
    let ?(s, len) = lengthPrefixed(c) else return null;
    ?{ value; script = Bytes.slice(c.b, s, len) };
  };

  func witness(c : Cursor) : ?[Blob] {
    let ?n = count(c, 1) else return null;
    var ok = true;
    let items = Array.tabulate<Blob>(
      n,
      func _ {
        if (not ok) return "";
        switch (lengthPrefixed(c)) {
          case (?(s, len)) Bytes.slice(c.b, s, len);
          case null { ok := false; "" };
        };
      },
    );
    if (ok) ?items else null;
  };

  // ---------------------------------------------------------------------
  // Parsing.
  // ---------------------------------------------------------------------

  // Parse a whole raw transaction. Rejects, with a short reason:
  //   - truncated input, and bytes after the locktime;
  //   - a non-minimal CompactSize anywhere (counts, script lengths,
  //     witness item counts and lengths), and one above MAX_SIZE;
  //   - a marker with a flag other than 0x01, or with no inputs (see
  //     `start`);
  //   - a witness flag with every witness stack empty ("superfluous
  //     witness record", as Core).
  public func parse(raw : Blob) : Result.Result<Tx, Text> {
    let c = cursorAt(raw, 0);
    let ?(segwit, nIn) = start(c) else return #err(c.error);

    var ok = true;
    let inputs = Array.tabulate<Input>(
      nIn,
      func _ {
        if (not ok) return EMPTY_INPUT;
        switch (input(c)) {
          case (?i) i;
          case null { ok := false; EMPTY_INPUT };
        };
      },
    );
    if (not ok) return #err(c.error);

    let ?nOut = count(c, MIN_OUTPUT) else return #err(c.error);
    let outputs = Array.tabulate<Output>(
      nOut,
      func _ {
        if (not ok) return EMPTY_OUTPUT;
        switch (output(c)) {
          case (?o) o;
          case null { ok := false; EMPTY_OUTPUT };
        };
      },
    );
    if (not ok) return #err(c.error);
    let outputsEnd = c.pos;

    let witnesses = if (segwit) {
      var any = false;
      let stacks = Array.tabulate<[Blob]>(
        nIn,
        func _ {
          if (not ok) return [];
          switch (witness(c)) {
            case (?w) { if (w.size() > 0) any := true; w };
            case null { ok := false; [] };
          };
        },
      );
      if (not ok) return #err(c.error);
      if (not any) return #err("superfluous witness record");
      stacks;
    } else Array.repeat<[Blob]>([], nIn);

    if (not has(c, 4)) return #err(c.error);
    let locktime = Bytes.readLE32(raw, c.pos);
    c.pos += 4;
    if (c.pos != c.size) return #err("trailing bytes");

    let size = c.size;
    let strippedSize = if (segwit) 4 + (outputsEnd - 6 : Nat) + 4 else size;
    let weight = 3 * strippedSize + size;
    #ok {
      version = Bytes.readLE32(raw, 0);
      inputs;
      outputs;
      witnesses;
      locktime;
      segwit;
      outputsEnd;
      size;
      strippedSize;
      weight;
      vsize = (weight + 3) / 4;
    };
  };

  // The cheap walk, for `inspect_message`: version, marker and flag,
  // inputs and outputs, by the same rules as `parse`, without copying
  // anything. Stops where the outputs end, so `raw` may be just a prefix
  // of the transaction (the head of a big one); the witnesses and the
  // locktime aren't read. On a whole transaction that `parse` accepts it
  // returns the same counts and `outputsEnd`.
  public func scanHead(raw : Blob) : Result.Result<Head, Text> {
    let c = cursorAt(raw, 0);
    let ?(segwit, nIn) = start(c) else return #err(c.error);
    var i = 0;
    while (i < nIn) {
      if (not has(c, 36)) return #err(c.error);
      c.pos += 36;
      if (lengthPrefixed(c) == null) return #err(c.error);
      if (not has(c, 4)) return #err(c.error);
      c.pos += 4;
      i += 1;
    };
    let ?nOut = count(c, MIN_OUTPUT) else return #err(c.error);
    i := 0;
    while (i < nOut) {
      if (not has(c, 8)) return #err(c.error);
      c.pos += 8;
      if (lengthPrefixed(c) == null) return #err(c.error);
      i += 1;
    };
    #ok { segwit; inputs = nIn; outputs = nOut; outputsEnd = c.pos };
  };

  // ---------------------------------------------------------------------
  // Hashing.
  // ---------------------------------------------------------------------

  // The byte ranges [start, end) of a raw transaction of `size` bytes that
  // form its serialization without witness, in order: the txid preimage.
  // `segwit` and `outputsEnd` come from `parse` or `scanHead`.
  public func strippedRanges(segwit : Bool, outputsEnd : Nat, size : Nat) : [(Nat, Nat)] {
    if (segwit) [(0, 4), (6, outputsEnd), (size - 4 : Nat, size)] else [(0, size)];
  };

  // The txid (internal LE order) of the parsed transaction `tx` with raw
  // bytes `raw`: double SHA-256 of the serialization without witness, on a
  // caller-provided engine (reset first, finished after).
  public func txid(d : Sha256.Digest, raw : Blob, tx : Tx) : Blob {
    d.reset();
    for ((s, e) in strippedRanges(tx.segwit, tx.outputsEnd, tx.size).values()) {
      d.writeAccessor(func(i) = raw[i], s, e - s : Nat);
    };
    d.sumDouble();
  };

  // The wtxid (internal LE order): double SHA-256 of the full
  // serialization. A coinbase's wtxid counts as zero in the witness tree
  // (BIP141); this is the hash of its bytes regardless.
  public func wtxid(d : Sha256.Digest, raw : Blob) : Blob {
    d.reset();
    d.writeBlob(raw);
    d.sumDouble();
  };

  // Whether `tx` is a coinbase (Core's `IsCoinBase`): exactly one input,
  // whose outpoint is null (txid zero, vout 0xffffffff).
  public func isCoinbase(tx : Tx) : Bool {
    if (tx.inputs.size() != 1) return false;
    let i = tx.inputs[0];
    if (i.prevVout != 0xffff_ffff) return false;
    for (byte in i.prevTxid.values()) if (byte != 0) return false;
    true;
  };

};
