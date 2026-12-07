// Bitcoin output scripts: the standard templates, Core's rule for outputs
// that never enter the UTXO set, and disassembly in Esplora's form. Pure:
// no state, safe to import from tests.
//
// Templates are byte patterns, as in Core's `Solver` and rust-bitcoin's
// `is_p2pkh` etc.: no key or hash is checked for validity.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Bytes "Bytes";

module {

  // Core's MAX_SCRIPT_SIZE.
  public let MAX_SCRIPT_SIZE : Nat = 10_000;

  public let OP_0 : Nat8 = 0x00;
  public let OP_1 : Nat8 = 0x51;
  public let OP_16 : Nat8 = 0x60;
  public let OP_RETURN : Nat8 = 0x6a;
  public let OP_DUP : Nat8 = 0x76;
  public let OP_EQUAL : Nat8 = 0x87;
  public let OP_EQUALVERIFY : Nat8 = 0x88;
  public let OP_HASH160 : Nat8 = 0xa9;
  public let OP_CHECKSIG : Nat8 = 0xac;

  // ---------------------------------------------------------------------
  // Outputs that never enter the UTXO set.
  // ---------------------------------------------------------------------

  // Core's `CScript::IsUnspendable`, exactly: the script starts with
  // OP_RETURN or is longer than MAX_SCRIPT_SIZE. Core never adds such an
  // output to its UTXO set (`AddCoin`), so neither may we.
  public func isUnspendable(script : Blob) : Bool {
    let n = script.size();
    (n > 0 and script[0] == OP_RETURN) or n > MAX_SCRIPT_SIZE;
  };

  // ---------------------------------------------------------------------
  // Templates.
  // ---------------------------------------------------------------------

  // `76 a9 14 <20> 88 ac`
  public func isP2pkh(s : Blob) : Bool {
    s.size() == 25 and s[0] == OP_DUP and s[1] == OP_HASH160 and s[2] == 0x14 and s[23] == OP_EQUALVERIFY and s[24] == OP_CHECKSIG;
  };

  // `a9 14 <20> 87`
  public func isP2sh(s : Blob) : Bool {
    s.size() == 23 and s[0] == OP_HASH160 and s[1] == 0x14 and s[22] == OP_EQUAL;
  };

  // `00 14 <20>`
  public func isP2wpkh(s : Blob) : Bool {
    s.size() == 22 and s[0] == OP_0 and s[1] == 0x14;
  };

  // `00 20 <32>`
  public func isP2wsh(s : Blob) : Bool {
    s.size() == 34 and s[0] == OP_0 and s[1] == 0x20;
  };

  // `51 20 <32>`
  public func isP2tr(s : Blob) : Bool {
    s.size() == 34 and s[0] == OP_1 and s[1] == 0x20;
  };

  // `21 02 <32> ac` or `21 03 <32> ac`: P2PK with a compressed key. The
  // x-coordinate isn't checked to be on the curve.
  public func isP2pkCompressed(s : Blob) : Bool {
    s.size() == 35 and s[0] == 0x21 and (s[1] == 0x02 or s[1] == 0x03) and s[34] == OP_CHECKSIG;
  };

  // `21 <33> ac` or `41 <65> ac`: P2PK as rust-bitcoin 0.32's `is_p2pk`,
  // any bytes as the key. (Core's `Solver` also wants a key prefix that
  // fits the length: 02/03 for 33 bytes, 04/06/07 for 65.)
  public func isP2pk(s : Blob) : Bool {
    let n = s.size();
    (n == 35 and s[0] == 0x21 and s[34] == OP_CHECKSIG) or (n == 67 and s[0] == 0x41 and s[66] == OP_CHECKSIG);
  };

  // Core's `IsWitnessProgram`: a version opcode (OP_0, OP_1 … OP_16) and a
  // single push of 2 to 40 bytes, nothing else. (version 0–16, program).
  // Version 0 programs other than 20 or 32 bytes are witness programs too,
  // unspendable ones; they have no address.
  public func witnessProgram(s : Blob) : ?(Nat8, Blob) {
    let n = s.size();
    if (n < 4 or n > 42) return null;
    let op = s[0];
    if (op != OP_0 and (op < OP_1 or op > OP_16)) return null;
    if (s[1].toNat() + 2 != n) return null;
    ?(if (op == OP_0) 0 else op - 0x50, Bytes.slice(s, 2, n - 2 : Nat));
  };

  // ---------------------------------------------------------------------
  // Builders.
  // ---------------------------------------------------------------------

  // The P2PKH script for a 20-byte key hash.
  public func p2pkh(hash : Blob) : Blob {
    assert hash.size() == 20;
    Bytes.concat(["\76\a9\14", hash, "\88\ac"]);
  };

  // The P2SH script for a 20-byte script hash.
  public func p2sh(hash : Blob) : Blob {
    assert hash.size() == 20;
    Bytes.concat(["\a9\14", hash, "\87"]);
  };

  // The witness-program script of `version` (0–16) and `program` (2–40
  // bytes).
  public func witness(version : Nat8, program : Blob) : Blob {
    assert version <= 16 and program.size() >= 2 and program.size() <= 40;
    let op : Nat8 = if (version == 0) OP_0 else 0x50 + version;
    Bytes.concat([[op, program.size().toNat8()].toBlob(), program]);
  };

  // The P2PK script `<push key> ac` for a key of 1 to 75 bytes (33 for a
  // compressed key, 65 for an uncompressed one).
  public func p2pk(key : Blob) : Blob {
    assert key.size() >= 1 and key.size() <= 75;
    Bytes.concat([[key.size().toNat8()].toBlob(), key, "\ac"]);
  };

  // ---------------------------------------------------------------------
  // Esplora's type names.
  // ---------------------------------------------------------------------

  // Esplora's `scriptpubkey_type` (electrs, rest.rs, `TxOutValue::new`),
  // the first that applies:
  //   "empty"       the empty script;
  //   "op_return"   OP_RETURN first, any length;
  //   "p2pk"        `isP2pk` (the key isn't checked);
  //   "p2pkh", "p2sh", "v0_p2wpkh", "v0_p2wsh", "v1_p2tr"  the templates;
  //   "unknown"     everything else: bare multisig, P2A, other witness
  //                 programs, scripts over 10,000 bytes.
  // electrs also names "provably_unspendable", behind a second OP_RETURN
  // test that never fires, and "fee", for Liquid only; neither occurs.
  public func esploraType(script : Blob) : Text {
    let n = script.size();
    if (n == 0) return "empty";
    if (script[0] == OP_RETURN) return "op_return";
    if (isP2pk(script)) return "p2pk";
    if (isP2pkh(script)) return "p2pkh";
    if (isP2sh(script)) return "p2sh";
    if (isP2wpkh(script)) return "v0_p2wpkh";
    if (isP2wsh(script)) return "v0_p2wsh";
    if (isP2tr(script)) return "v1_p2tr";
    "unknown";
  };

  // ---------------------------------------------------------------------
  // Disassembly.
  // ---------------------------------------------------------------------

  // The disassembly Esplora returns as `scriptpubkey_asm` (and
  // `scriptsig_asm`): electrs takes rust-bitcoin 0.32's `Debug` of the
  // script without its `Script(` `)` wrapper, which is `bytes_to_asm_fmt`
  // (blockdata/script/mod.rs). Byte for byte:
  //   - opcodes by rust-bitcoin's names, separated by single spaces:
  //     OP_0 for 0x00, OP_PUSHBYTES_n, OP_PUSHNUM_n, OP_CLTV, OP_CSV,
  //     OP_CHECKSIGADD, OP_RETURN_n for 0xbb–0xfe, OP_INVALIDOPCODE;
  //   - a push with data is followed by a space and the data in lowercase
  //     hex; OP_PUSHDATA1/2/4 show their opcode name, not the length;
  //   - a push longer than what is left writes `<push past end>` after the
  //     opcode and stops;
  //   - an OP_PUSHDATA1/2/4 whose length bytes are cut off writes
  //     `<unexpected end>`, with no space and no opcode before it, and
  //     stops.
  // The empty script gives "".
  public func asm(script : Blob) : Text {
    let len = render(script, null);
    let out = VarArray.repeat<Nat8>(0, len);
    ignore render(script, ?out);
    switch (out.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("Script.asm: unreachable (pure ASCII)");
    };
  };

  let HEX : Blob = "0123456789abcdef";
  let UNEXPECTED_END : Blob = "<unexpected end>";
  let PUSH_PAST_END : Blob = "<push past end>";

  // Walk `s` as `bytes_to_asm_fmt` does: measure the output (when `buf` is
  // null) or write it into `buf` (sized by a measuring pass). Returns the
  // output length.
  func render(s : Blob, buf : ?[var Nat8]) : Nat {
    let n = s.size();
    var len = 0;
    func put(bytes : Blob) {
      let k = bytes.size();
      switch (buf) {
        case (?out) {
          var j = 0;
          while (j < k) { out[len + j] := bytes[j]; j += 1 };
        };
        case null {};
      };
      len += k;
    };
    func hex(from : Nat, count : Nat) {
      switch (buf) {
        case (?out) {
          var j = 0;
          while (j < count) {
            let b = s[from + j];
            out[len + 2 * j] := HEX[(b >> 4).toNat()];
            out[len + 2 * j + 1] := HEX[(b & 0x0f).toNat()];
            j += 1;
          };
        };
        case null {};
      };
      len += 2 * count;
    };
    var i = 0;
    var first = true;
    label walk while (i < n) {
      let op = s[i];
      i += 1;
      var dataLen = 0;
      if (op <= 0x4b) {
        dataLen := op.toNat();
      } else if (op <= 0x4e) {
        // OP_PUSHDATA1, 2, 4: a little-endian length of 1, 2 or 4 bytes.
        let k : Nat = if (op == 0x4c) 1 else if (op == 0x4d) 2 else 4;
        if ((n - i : Nat) < k) {
          put(UNEXPECTED_END);
          break walk;
        };
        var j = k;
        while (j > 0) { j -= 1; dataLen := dataLen * 256 + s[i + j].toNat() };
        i += k;
      };
      if (first) first := false else put(" ");
      put(NAMES[op.toNat()]);
      if (dataLen > 0) {
        put(" ");
        if (dataLen > (n - i : Nat)) {
          put(PUSH_PAST_END);
          break walk;
        };
        hex(i, dataLen);
        i += dataLen;
      };
    };
    len;
  };

  // rust-bitcoin 0.32's opcode names (blockdata/opcodes.rs, `all_opcodes!`),
  // by byte, except OP_0 for OP_PUSHBYTES_0 as `bytes_to_asm_fmt` writes it.
  let NAMES : [Blob] = [
    "OP_0", "OP_PUSHBYTES_1", "OP_PUSHBYTES_2", "OP_PUSHBYTES_3",
    "OP_PUSHBYTES_4", "OP_PUSHBYTES_5", "OP_PUSHBYTES_6", "OP_PUSHBYTES_7",
    "OP_PUSHBYTES_8", "OP_PUSHBYTES_9", "OP_PUSHBYTES_10", "OP_PUSHBYTES_11",
    "OP_PUSHBYTES_12", "OP_PUSHBYTES_13", "OP_PUSHBYTES_14", "OP_PUSHBYTES_15",
    "OP_PUSHBYTES_16", "OP_PUSHBYTES_17", "OP_PUSHBYTES_18", "OP_PUSHBYTES_19",
    "OP_PUSHBYTES_20", "OP_PUSHBYTES_21", "OP_PUSHBYTES_22", "OP_PUSHBYTES_23",
    "OP_PUSHBYTES_24", "OP_PUSHBYTES_25", "OP_PUSHBYTES_26", "OP_PUSHBYTES_27",
    "OP_PUSHBYTES_28", "OP_PUSHBYTES_29", "OP_PUSHBYTES_30", "OP_PUSHBYTES_31",
    "OP_PUSHBYTES_32", "OP_PUSHBYTES_33", "OP_PUSHBYTES_34", "OP_PUSHBYTES_35",
    "OP_PUSHBYTES_36", "OP_PUSHBYTES_37", "OP_PUSHBYTES_38", "OP_PUSHBYTES_39",
    "OP_PUSHBYTES_40", "OP_PUSHBYTES_41", "OP_PUSHBYTES_42", "OP_PUSHBYTES_43",
    "OP_PUSHBYTES_44", "OP_PUSHBYTES_45", "OP_PUSHBYTES_46", "OP_PUSHBYTES_47",
    "OP_PUSHBYTES_48", "OP_PUSHBYTES_49", "OP_PUSHBYTES_50", "OP_PUSHBYTES_51",
    "OP_PUSHBYTES_52", "OP_PUSHBYTES_53", "OP_PUSHBYTES_54", "OP_PUSHBYTES_55",
    "OP_PUSHBYTES_56", "OP_PUSHBYTES_57", "OP_PUSHBYTES_58", "OP_PUSHBYTES_59",
    "OP_PUSHBYTES_60", "OP_PUSHBYTES_61", "OP_PUSHBYTES_62", "OP_PUSHBYTES_63",
    "OP_PUSHBYTES_64", "OP_PUSHBYTES_65", "OP_PUSHBYTES_66", "OP_PUSHBYTES_67",
    "OP_PUSHBYTES_68", "OP_PUSHBYTES_69", "OP_PUSHBYTES_70", "OP_PUSHBYTES_71",
    "OP_PUSHBYTES_72", "OP_PUSHBYTES_73", "OP_PUSHBYTES_74", "OP_PUSHBYTES_75",
    "OP_PUSHDATA1", "OP_PUSHDATA2", "OP_PUSHDATA4", "OP_PUSHNUM_NEG1",
    "OP_RESERVED", "OP_PUSHNUM_1", "OP_PUSHNUM_2", "OP_PUSHNUM_3",
    "OP_PUSHNUM_4", "OP_PUSHNUM_5", "OP_PUSHNUM_6", "OP_PUSHNUM_7",
    "OP_PUSHNUM_8", "OP_PUSHNUM_9", "OP_PUSHNUM_10", "OP_PUSHNUM_11",
    "OP_PUSHNUM_12", "OP_PUSHNUM_13", "OP_PUSHNUM_14", "OP_PUSHNUM_15",
    "OP_PUSHNUM_16", "OP_NOP", "OP_VER", "OP_IF",
    "OP_NOTIF", "OP_VERIF", "OP_VERNOTIF", "OP_ELSE",
    "OP_ENDIF", "OP_VERIFY", "OP_RETURN", "OP_TOALTSTACK",
    "OP_FROMALTSTACK", "OP_2DROP", "OP_2DUP", "OP_3DUP",
    "OP_2OVER", "OP_2ROT", "OP_2SWAP", "OP_IFDUP",
    "OP_DEPTH", "OP_DROP", "OP_DUP", "OP_NIP",
    "OP_OVER", "OP_PICK", "OP_ROLL", "OP_ROT",
    "OP_SWAP", "OP_TUCK", "OP_CAT", "OP_SUBSTR",
    "OP_LEFT", "OP_RIGHT", "OP_SIZE", "OP_INVERT",
    "OP_AND", "OP_OR", "OP_XOR", "OP_EQUAL",
    "OP_EQUALVERIFY", "OP_RESERVED1", "OP_RESERVED2", "OP_1ADD",
    "OP_1SUB", "OP_2MUL", "OP_2DIV", "OP_NEGATE",
    "OP_ABS", "OP_NOT", "OP_0NOTEQUAL", "OP_ADD",
    "OP_SUB", "OP_MUL", "OP_DIV", "OP_MOD",
    "OP_LSHIFT", "OP_RSHIFT", "OP_BOOLAND", "OP_BOOLOR",
    "OP_NUMEQUAL", "OP_NUMEQUALVERIFY", "OP_NUMNOTEQUAL", "OP_LESSTHAN",
    "OP_GREATERTHAN", "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL", "OP_MIN",
    "OP_MAX", "OP_WITHIN", "OP_RIPEMD160", "OP_SHA1",
    "OP_SHA256", "OP_HASH160", "OP_HASH256", "OP_CODESEPARATOR",
    "OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKMULTISIG", "OP_CHECKMULTISIGVERIFY",
    "OP_NOP1", "OP_CLTV", "OP_CSV", "OP_NOP4",
    "OP_NOP5", "OP_NOP6", "OP_NOP7", "OP_NOP8",
    "OP_NOP9", "OP_NOP10", "OP_CHECKSIGADD", "OP_RETURN_187",
    "OP_RETURN_188", "OP_RETURN_189", "OP_RETURN_190", "OP_RETURN_191",
    "OP_RETURN_192", "OP_RETURN_193", "OP_RETURN_194", "OP_RETURN_195",
    "OP_RETURN_196", "OP_RETURN_197", "OP_RETURN_198", "OP_RETURN_199",
    "OP_RETURN_200", "OP_RETURN_201", "OP_RETURN_202", "OP_RETURN_203",
    "OP_RETURN_204", "OP_RETURN_205", "OP_RETURN_206", "OP_RETURN_207",
    "OP_RETURN_208", "OP_RETURN_209", "OP_RETURN_210", "OP_RETURN_211",
    "OP_RETURN_212", "OP_RETURN_213", "OP_RETURN_214", "OP_RETURN_215",
    "OP_RETURN_216", "OP_RETURN_217", "OP_RETURN_218", "OP_RETURN_219",
    "OP_RETURN_220", "OP_RETURN_221", "OP_RETURN_222", "OP_RETURN_223",
    "OP_RETURN_224", "OP_RETURN_225", "OP_RETURN_226", "OP_RETURN_227",
    "OP_RETURN_228", "OP_RETURN_229", "OP_RETURN_230", "OP_RETURN_231",
    "OP_RETURN_232", "OP_RETURN_233", "OP_RETURN_234", "OP_RETURN_235",
    "OP_RETURN_236", "OP_RETURN_237", "OP_RETURN_238", "OP_RETURN_239",
    "OP_RETURN_240", "OP_RETURN_241", "OP_RETURN_242", "OP_RETURN_243",
    "OP_RETURN_244", "OP_RETURN_245", "OP_RETURN_246", "OP_RETURN_247",
    "OP_RETURN_248", "OP_RETURN_249", "OP_RETURN_250", "OP_RETURN_251",
    "OP_RETURN_252", "OP_RETURN_253", "OP_RETURN_254", "OP_INVALIDOPCODE",
  ];

};
