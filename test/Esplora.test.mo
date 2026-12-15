// @testmode wasi
// Tests for the Esplora HTTP routes (Esplora.handle) that read block bodies:
// tx_count in the block JSON, /block/:hash/txids and /txid/:index, and
// /tx/:txid (coinbases) and /tx/:txid/{status, merkle-proof,
// merkleblock-proof, hex, raw}.
//
// Real mainnet blocks 100002 (9 txs, so every level of its tree has a node
// that pairs with itself) and 100005 (1 tx), each pushed as the root of a
// chain (so at height 0), pin the exact formats: the expected answers are
// Blockstream's esplora's, verbatim but for the height. Synthetic blocks of
// every size from 1 to 17 check each position's merkle-proof against an
// independent implementation, electrs's create_merkle_branch_and_root, and
// its merkleblock-proof against bitcoin-primitives' MerkleBlock (tested
// there against bitcoind's PartialMerkleTree::ExtractMatches). The JSON writers and
// the parsing are tested in the esplora package (research-ag/esplora).
//
// The UTXO set's routes (step 1f): blocks 100002 and 100003 at heights 0
// and 1, with a set at 100003 that holds the six UTXOs of
// 14xb2HATmkBzrHf4CR2hZczEtjYpTh92d2, answer the address, scripthash, UTXO
// list and outspend routes as Blockstream does, but where the spec differs
// (no tx_count, no spender, our paging). Synthetic worlds (support/World)
// check the rest: the fee fields above the snapshot's height only, a fork
// block, outspends of stored transactions, a block above the newest
// applied one and a block in progress, and the set's states (loading,
// halted, in transition).
//
// Transactions with their spent outputs (step 1g): mainnet block 759,892,
// applied over a set of the outputs it spends, answers `/block/:hash/txs`
// and `/tx/:txid` as Blockstream does, but for the height. Synthetic
// worlds check the rest against what the world knows each input spent:
// pages of 25, the script of a deleted address record whose key another
// script took since (1-byte keys), in later blocks and in the block in
// progress, a reorg, and the blocks the answers stop at (below the window,
// before the index began).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Principal "mo:core/Principal";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";

import Json "mo:esplora/Json";
import Types "mo:esplora/Types";

import Address "mo:bitcoin-primitives/Address";
import Header "mo:bitcoin-primitives/Header";
import MerkleBlock "mo:bitcoin-primitives/MerkleBlock";
import BitcoinTx "mo:bitcoin-primitives/Tx";
import BlockEngine "../src/block_explorer/BlockEngine";
import DeletionIndex "../src/block_explorer/DeletionIndex";
import Chain "../src/block_explorer/Chain";
import Coinbases "../src/block_explorer/Coinbases";
import Esplora "../src/block_explorer/Esplora";
import Headers "../src/block_explorer/Headers";
import HeaderValue "../src/block_explorer/HeaderValue";
import RawBlocks "../src/block_explorer/RawBlocks";
import UndoLog "../src/block_explorer/UndoLog";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import W "support/World";
import F759892 "fixtures/Block759892";

// --- Harness -------------------------------------------------------------

let SHA = Sha256.new(#sha256);
let NOW : Int = 9_999_999_999;
let UPLOADER = Principal.fromText("aaaaa-aa");
let EASY_BITS : Nat32 = 0x1d00ffff;

// No raw blocks here (RawBlocks.test.mo has them): a start height no test
// chain reaches.
let NO_RAW = RawBlocks.newState(1_000_000_000);

func get(c : Chain.State, url : Text) : Esplora.Response = Esplora.handle(
  c,
  NO_RAW,
  null,
  SHA,
  func() = "",
  { method = "GET"; url; headers = []; body = "" },
);

func bodyText(r : Esplora.Response) : Text {
  switch (r.body.decodeUtf8()) {
    case (?t) t;
    case null Runtime.trap("body is not UTF-8");
  };
};

func contentType(r : Esplora.Response) : Text = r.headers[0].1;

// GET `url` and require status `status` and body `body`; traps with both
// sides on a mismatch.
func expect(c : Chain.State, url : Text, status : Nat16, body : Text) {
  let r = get(c, url);
  let t = bodyText(r);
  if (r.status_code != status or t != body) {
    Runtime.trap("GET " # url # "\n  got:      " # r.status_code.toText() # " " # t # "\n  expected: " # status.toText() # " " # body);
  };
};

// GET `url`, require status 200, and return the body.
func ok(c : Chain.State, url : Text) : Text {
  let r = get(c, url);
  let t = bodyText(r);
  if (r.status_code != 200) Runtime.trap("GET " # url # " -> " # r.status_code.toText() # " " # t);
  t;
};

// Display hex <-> internal bytes.
func be(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));
func internal(hex : Text) : Blob = Header.reverse32(Header.hexToBlob(hex));

func dSha(b : Blob) : Blob {
  let d = Sha256.new(#sha256);
  d.writeBlob(b);
  d.sumDouble();
};

func cat(a : Blob, b : Blob) : Blob = Array.tabulate<Nat8>(64, func(i) = if (i < 32) a[i] else b[i - 32]).toBlob();

func writeLE32(buf : [var Nat8], off : Nat, v : Nat32) {
  buf[off] := Nat32.toNat(v & 0xff).toNat8();
  buf[off + 1] := Nat32.toNat((v >> 8) & 0xff).toNat8();
  buf[off + 2] := Nat32.toNat((v >> 16) & 0xff).toNat8();
  buf[off + 3] := Nat32.toNat((v >> 24) & 0xff).toNat8();
};

func writeBlob(buf : [var Nat8], off : Nat, src : Blob) {
  var i = 0;
  while (i < src.size()) { buf[off + i] := src[i]; i += 1 };
};

// An 80-byte header with the given parent, merkle root and nonce.
func mkHeader(prevHash : Blob, merkle : Blob, nonce : Nat32) : Blob {
  let buf = VarArray.repeat<Nat8>(0, 80);
  writeLE32(buf, 0, 1);
  writeBlob(buf, 4, prevHash);
  writeBlob(buf, 36, merkle);
  writeLE32(buf, 68, 1_700_000_000 + nonce);
  writeLE32(buf, 72, EASY_BITS);
  writeLE32(buf, 76, nonce);
  buf.toBlob();
};

func hashOf(raw : Blob) : Blob = Header.headerHashBlob(SHA, raw);

// A synthetic legacy coinbase keyed by `k`: one input (null prevout,
// scriptSig the 4 bytes of `k`), one 50 BTC output (a 25-byte script),
// locktime 0, no witness commitment. 89 bytes: over the 64-byte floor.
func cbTx(k : Nat) : Blob {
  let b = List.empty<Nat8>();
  func add(bytes : [Nat8]) { for (x in bytes.values()) b.add(x) };
  add([1, 0, 0, 0, 1]);
  add(Array.repeat<Nat8>(0, 32));
  add([0xff, 0xff, 0xff, 0xff, 4]);
  add(Array.tabulate<Nat8>(4, func(i) = Nat.toNat8((k / (256 ** i)) % 256)));
  add([0xff, 0xff, 0xff, 0xff, 1]);
  add([0x00, 0xf2, 0x05, 0x2a, 0x01, 0x00, 0x00, 0x00, 25]);
  add(Array.tabulate<Nat8>(25, func(i) = Nat.toNat8((k + i) % 256)));
  add([0, 0, 0, 0]);
  b.toArray().toBlob();
};

// A distinct synthetic txid per `k`.
func tx(k : Nat) : Blob = dSha(Array.tabulate<Nat8>(4, func(i) = Nat.toNat8((k / (256 ** i)) % 256)).toBlob());

type Body = { coinbase : Blob; txids : [Blob]; root : Blob };

// A body of `n` txs: the coinbase keyed by `k`, then txs `k * 1000 + 1..`.
func body(k : Nat, n : Nat) : Body {
  let cb = cbTx(k);
  let txids = Array.tabulate<Blob>(n, func(i) = if (i == 0) dSha(cb) else tx(k * 1000 + i));
  { coinbase = cb; txids; root = Bitcoin.merkleRoot(txids) };
};

func pushHeader(c : Chain.State, raw : Blob) {
  switch (c.pushUnchecked(SHA, raw, NOW, UPLOADER)) {
    case (#ok _) {};
    case (#err e) Runtime.trap("push header: " # e);
  };
};

func pushBody(c : Chain.State, hash : Blob, b : Body) {
  switch (c.pushBody(hash, b.txids, b.coinbase)) {
    case (#ok _) {};
    case (#err e) Runtime.trap("push body: " # e);
  };
};

// The real genesis coinbase: `emptyForTest` seeds the chain with the real
// genesis header, so its body needs these bytes.
let GENESIS_HEADER_HEX = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
let GENESIS_COINBASE = Header.hexToBlob("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000");

// Its `/tx/:txid`, as Blockstream's esplora serves it (fetched 2026-12-07).
let GENESIS_TX_JSON = "{\"txid\":\"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b\",\"version\":1,\"locktime\":0,\"vin\":[{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"vout\":4294967295,\"prevout\":null,\"scriptsig\":\"04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73\",\"scriptsig_asm\":\"OP_PUSHBYTES_4 ffff001d OP_PUSHBYTES_1 04 OP_PUSHBYTES_69 5468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73\",\"is_coinbase\":true,\"sequence\":4294967295}],\"vout\":[{\"scriptpubkey\":\"4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac\",\"scriptpubkey_asm\":\"OP_PUSHBYTES_65 04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f OP_CHECKSIG\",\"scriptpubkey_type\":\"p2pk\",\"value\":5000000000}],\"size\":204,\"weight\":816,\"fee\":0,\"status\":{\"confirmed\":true,\"block_height\":0,\"block_hash\":\"000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f\",\"block_time\":1231006505}}";

// Genesis with its body.
func genesisChain() : (Chain.State, Blob) {
  let c = Chain.emptyForTest();
  let g = c.tipBlock();
  switch (c.pushBody(g.hash, [HeaderValue.merkleOf(g.value)], GENESIS_COINBASE)) {
    case (#ok _) {};
    case (#err e) Runtime.trap("genesis body: " # e);
  };
  (c, g.hash);
};

// --- Independent references ----------------------------------------------

// electrs's create_merkle_branch_and_root (util/electrum_merkle.rs), ported.
func electrumBranch(txids : [Blob], pos : Nat) : [Blob] {
  var hashes = txids;
  var index = pos;
  let merkle = List.empty<Blob>();
  while (hashes.size() > 1) {
    if (hashes.size() % 2 != 0) {
      let h = hashes;
      hashes := Array.tabulate<Blob>(h.size() + 1, func(i) = if (i < h.size()) h[i] else h[h.size() - 1]);
    };
    index := if (index % 2 == 0) index + 1 else index - 1 : Nat;
    merkle.add(hashes[index]);
    index /= 2;
    let h = hashes;
    hashes := Array.tabulate<Blob>(h.size() / 2, func(i) = dSha(cat(h[2 * i], h[2 * i + 1])));
  };
  merkle.toArray();
};

func electrumJson(height : Nat, txids : [Blob], pos : Nat) : Text {
  let parts = electrumBranch(txids, pos).map(func(h) = "\"" # be(h) # "\"");
  "{\"block_height\":" # height.toText() # ",\"merkle\":[" # parts.values().join(",") # "],\"pos\":" # pos.toText() # "}";
};

// --- Real blocks -----------------------------------------------------------

// Mainnet block 100002 as Blockstream's esplora serves it.
let B100002_HASH = "0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af";
let B100002_HEADER = "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf93";
let B100002_COINBASE = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff07044c86041b0146ffffffff0100f2052a01000000434104e18f7afbe4721580e81e8414fc8c24d7cfacf254bb5c7b949450c3e997c2dc1242487a8169507b631eb3771f2b425483fb13102c4eb5d858eef260fe70fbfae0ac00000000";
let B100002_TXIDS_JSON = "[\"ef1d870d24c85b89d92ad50f4631026f585d6a34e972eaf427475e5d60acf3a3\",\"f9fc751cb7dc372406a9f8d738d5e6f8f63bab71986a39cf36ee70ee17036d07\",\"db60fb93d736894ed0b86cb92548920a3fe8310dd19b0da7ad97e48725e1e12e\",\"220ebc64e21abece964927322cba69180ed853bb187fbc6923bac7d010b9d87a\",\"71b3dbaca67e9f9189dad3617138c19725ab541ef0b49c05a94913e9f28e3f4e\",\"fe305e1ed08212d76161d853222048eea1f34af42ea0e197896a269fbf8dc2e0\",\"21d2eb195736af2a40d42107e6abd59c97eb6cffd4a5a7a7709e86590ae61987\",\"dd1fd2a6fc16404faf339881a90adbde7f4f728691ac62e8f168809cdfae1053\",\"74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20\"]";
// /tx/:txid/{status,merkle-proof,merkleblock-proof} for the txid at each position.
let B100002_PROOFS : [(Nat, Text, Text, Text)] = [
  (0, "{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}", "{\"block_height\":100002,\"merkle\":[\"f9fc751cb7dc372406a9f8d738d5e6f8f63bab71986a39cf36ee70ee17036d07\",\"4a081b6fc84b3ff52a42c14b5f06a6b9dde6908984a4439814c186c139b32d52\",\"ca837db5ad733692f334145b3b9fdaca53e557a71da71d5110dc6c31f09f1889\",\"dbcfb7f7721e0110ade91481e63155b9f22d11d4fa550bc36f6d15af382c39ac\"],\"pos\":0}", "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf930900000005a3f3ac605d5e4727f4ea72e9346a5d586f0231460fd52ad9895bc8240d871def076d0317ee70ee36cf396a9871ab3bf6f8e6d538d7f8a9062437dcb71c75fcf9522db339c186c1149843a4848990e6ddb9a6065f4bc1422af53f4bc86f1b084a89189ff0316cdc10511da71da757e553cada9f3b5b1434f3923673adb57d83caac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb021f00"),
  (4, "{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}", "{\"block_height\":100002,\"merkle\":[\"fe305e1ed08212d76161d853222048eea1f34af42ea0e197896a269fbf8dc2e0\",\"90cc82a0c3be470a3f8b67333bf5dce1ba11bb05ced7f0cbbe89cc183cfe0103\",\"aafa5c66ce7ad11e5a376c8644ca1c57fc77c05059791b8c0b1ccdf14c37f25e\",\"dbcfb7f7721e0110ade91481e63155b9f22d11d4fa550bc36f6d15af382c39ac\"],\"pos\":4}", "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf9309000000055ef2374cf1cd1c0b8c1b795950c077fc571cca44866c375a1ed17ace665cfaaa4e3f8ef2e91349a9059cb4f01e54ab2597c1387161d3da89919f7ea6acdbb371e0c28dbf9f266a8997e1a02ef44af3a1ee48202253d86161d71282d01e5e30fe0301fe3c18cc89becbf0d7ce05bb11bae1dcf53b33678b3f0a47bec3a082cc90ac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb023b00"),
  (7, "{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}", "{\"block_height\":100002,\"merkle\":[\"21d2eb195736af2a40d42107e6abd59c97eb6cffd4a5a7a7709e86590ae61987\",\"3355f448dc584f88bfa0428e514557c17acce173456e2ce77d2f1a6b9f4803d4\",\"aafa5c66ce7ad11e5a376c8644ca1c57fc77c05059791b8c0b1ccdf14c37f25e\",\"dbcfb7f7721e0110ade91481e63155b9f22d11d4fa550bc36f6d15af382c39ac\"],\"pos\":7}", "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf9309000000055ef2374cf1cd1c0b8c1b795950c077fc571cca44866c375a1ed17ace665cfaaad403489f6b1a2f7de72c6e4573e1cc7ac15745518e42a0bf884f58dc48f455338719e60a59869e70a7a7a5d4ff6ceb979cd5abe60721d4402aaf365719ebd2215310aedf9c8068f1e862ac9186724f7fdedb0aa9819833af4f4016fca6d21fddac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb02ab00"),
  (8, "{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}", "{\"block_height\":100002,\"merkle\":[\"74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20\",\"bb8db5f1d687839cc15a875e321ffb910d1c62d9280c1e4089122544c3528a13\",\"e7413bdf2c1215c3983536a62b1e210d9006a789cdc1427ccb4bb347745e52fc\",\"660af9921e9e17eba1106409c93aeec1b390bff99b0c25499da1b9c0e9aa56bc\"],\"pos\":8}", "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf930900000002bc56aae9c0b9a19d49250c9bf9bf90b3c1ee3ac9096410a1eb179e1e92f90a66201f4587ec86b58297edc2dd32d6fcd998aa794308aac802a8af3be0e081d674013d"),
];

// Mainnet block 100005 as Blockstream's esplora serves it.
let B100005_HASH = "000000000000dab0130bbcc991d3d7ae6b81aa6f50a798888dfe62337458dc45";
let B100005_HEADER = "0100000079cda856b143d9db2c1caff01d1aecc8630d30625d10e8b4b8b0000000000000b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f196367291b4d4c86041b8fa45d63";
let B100005_COINBASE = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08044c86041b020a02ffffffff0100f2052a01000000434104ecd3229b0571c3be876feaac0442a9f13c5a572742927af1dc623353ecf8c202225f64868137a18cdd85cbbb4c74fbccfd4f49639cf1bdc94a5672bb15ad5d4cac00000000";
let B100005_TXIDS_JSON = "[\"63194f18be0af63f2c6bc9dc0f777cbefed3d9415c4af83f3ee3a3d669c00cb5\"]";
// /tx/:txid/{status,merkle-proof,merkleblock-proof} for the txid at each position.
let B100005_PROOFS : [(Nat, Text, Text, Text)] = [
  (0, "{\"confirmed\":true,\"block_height\":100005,\"block_hash\":\"000000000000dab0130bbcc991d3d7ae6b81aa6f50a798888dfe62337458dc45\",\"block_time\":1293625703}", "{\"block_height\":100005,\"merkle\":[],\"pos\":0}", "0100000079cda856b143d9db2c1caff01d1aecc8630d30625d10e8b4b8b0000000000000b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f196367291b4d4c86041b8fa45d630100000001b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f19630101"),
];

// Segwit-era coinbases of one-transaction blocks, as Blockstream's esplora
// serves them: 500044's has a witness commitment output and so a witness
// (Esplora's hex carries it); 500342's has neither, so its stored bytes are
// Esplora's hex. The stripped form of 500044's coinbase (what the canister
// stores) is Esplora's hex without the segwit marker and flag and without
// the witness (`01 20` and 32 zero bytes).
let B500044_ESPLORA_HEX = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff24034ca107174d696e656420627920416e74506f6f6c6e45205a384b745204000092630200ffffffff02807c814a000000001976a914eb181d60731cc7521db83a8f93beba8da692a22988ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000";
let B500044_STRIPPED_HEX = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff24034ca107174d696e656420627920416e74506f6f6c6e45205a384b745204000092630200ffffffff02807c814a000000001976a914eb181d60731cc7521db83a8f93beba8da692a22988ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf900000000";

// A P2Pool coinbase (block 485,919, txid b8b85490…d997e2), from a Bitcoin
// Core node: its witness reserved value is `[P2Pool]` four times, not zero.
let B485919_FULL_HEX = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff04031f6a07ffffffff110000000000000000266a24aa21a9ed2aa1aad0ff81a016e7c88fd515f5d4a0cf141b7520cb15c0bfa09134a72aa064ec1c0000000000001976a9144637632eed5cbdd578cd6cbb39bfc99fec1cfc4c88acf9c10000000000001976a9140809d9e2b5011d4719efed4be816d072965493de88ac2ed10100000000001976a914b15f310d33466d2e521103bf4573f11791e0ec6388ac15950300000000001976a91447448ddaea00af9d51d0adda729dac576aa3acb488ac162a2100000000001976a914431f2515a38e34b6a32249ae7ff1c332b90dee2988acbdc82300000000001976a914e85bf07f267cabcd61f05083c84dcfbebfa0ee5e88acfe785600000000001976a91486873f2cd76d66417f00ce0fc588df90b041ba2688ac2bac5c00000000001976a9148780ce9b5cd879505fd5d14f55d9af77209f5c8688ac1ac29400000000001976a914994956f39c3356c7146ddc3d12e928b720f631df88ac2b749700000000001976a914fd8ee201d370fe66248b2665828f8edc81ae55b688acf4359601000000001976a91412b813638a37d37e3742995fe87b6efa1c0ca48488acc7649c07000000001976a9141ad7d4a4f278c5ffac4e64c4ad942f512a8c6c5388aca8d92d09000000001976a9143e7b8e9f136c13baf0b261bf67a8c0410a51a2f988ac00320f3e000000001976a914ae6a2f5b8268c54a9d1ac5d8a44551443240f3c388ac0800000000000000434104ffd03de44a6e11b9917f3a29f9443283d9871c9d743ef30d5eddcd37094b64d1b3d8090496b53256786bf5c82932ec23c3b74d9f05a6f95a8b5529352656664bac00000000000000002a6a288751ad3424debdf9c709fcef2941580bf807d414d711722ff204af3efc457073600000006bcd020001205b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d00000000";
let B485919_STRIPPED_HEX = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff04031f6a07ffffffff110000000000000000266a24aa21a9ed2aa1aad0ff81a016e7c88fd515f5d4a0cf141b7520cb15c0bfa09134a72aa064ec1c0000000000001976a9144637632eed5cbdd578cd6cbb39bfc99fec1cfc4c88acf9c10000000000001976a9140809d9e2b5011d4719efed4be816d072965493de88ac2ed10100000000001976a914b15f310d33466d2e521103bf4573f11791e0ec6388ac15950300000000001976a91447448ddaea00af9d51d0adda729dac576aa3acb488ac162a2100000000001976a914431f2515a38e34b6a32249ae7ff1c332b90dee2988acbdc82300000000001976a914e85bf07f267cabcd61f05083c84dcfbebfa0ee5e88acfe785600000000001976a91486873f2cd76d66417f00ce0fc588df90b041ba2688ac2bac5c00000000001976a9148780ce9b5cd879505fd5d14f55d9af77209f5c8688ac1ac29400000000001976a914994956f39c3356c7146ddc3d12e928b720f631df88ac2b749700000000001976a914fd8ee201d370fe66248b2665828f8edc81ae55b688acf4359601000000001976a91412b813638a37d37e3742995fe87b6efa1c0ca48488acc7649c07000000001976a9141ad7d4a4f278c5ffac4e64c4ad942f512a8c6c5388aca8d92d09000000001976a9143e7b8e9f136c13baf0b261bf67a8c0410a51a2f988ac00320f3e000000001976a914ae6a2f5b8268c54a9d1ac5d8a44551443240f3c388ac0800000000000000434104ffd03de44a6e11b9917f3a29f9443283d9871c9d743ef30d5eddcd37094b64d1b3d8090496b53256786bf5c82932ec23c3b74d9f05a6f95a8b5529352656664bac00000000000000002a6a288751ad3424debdf9c709fcef2941580bf807d414d711722ff204af3efc457073600000006bcd020000000000";
let B500342_HASH = "0000000000000000007737d223c2e28b36b1a1d9c8f038453137e8195b0b6e26";
let B500342_HEADER = "00000020fdb6ad2b08e66a2a11e1d6f081ca97c066444205ef221a00000000000000000008058e88c849438a3f9952366740c9698c16ddbbf227ef9745b1fe51b242a65c31243b5a45960018edbd03df";
let B500342_TXIDS_JSON = "[\"5ca642b251feb14597ef27f2bbdd168c69c940673652993f8a4349c8888e0508\"]";
let B500342_ESPLORA_HEX = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5f0376a2071a2f5669614254432f4d696e6564206279206c7a6f7a313233342f2cfabe6d6da6d88f687bb14bcc0ebb42353875893e6e650aadd4f3c06645522a40c278ccb7010000000000000012d329f872eed68c722d5fafa8ed97dc000000ffffffff01807c814a000000001976a914536ffa992491508dca0354e52f32a3a7a679a53a88ac00000000";

// A pre-activation block of one transaction whose coinbase has a witness
// commitment output anyway (one of 13 245 such coinbases between 434 499
// and 481 823). Before activation no witness is allowed, so Esplora's hex
// is the stored bytes, commitment output and all.
let B481562_HASH = "000000000000000000bfe32018f94b3b7ff68049f1108becc55a5bde364bd45c";
let B481562_HEADER = "02000020caa620b30843e77a705928933477d336915b464b2928a8000000000000000000c740052611af4812696e0a6f06e1205b2fac1544c6aabb3eac4e8127cf71e9170d6a9b59e0300118d473081a";
let B481562_TXIDS_JSON = "[\"17e971cf27814eac3ebbaac64415ac2f5b20e1066f0a6e691248af11260540c7\"]";
let B481562_ESPLORA_HEX = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff64031a59070090686a0987d6992f1c2055073b8ee48502e60bce27cecf97d9570a93b58dc8421b2107010100000000000000009220000000800068923bec982f425443432f20537570706f7274202f4e59412f0000000000000000000000000000000000000000000002807c814a000000001976a9142c30a6aaac6d96687291475d7d52f4b469f665a688ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf900000000";

// `/tx/:txid` of these blocks' coinbases, as Blockstream's esplora serves
// them (fetched 2026-12-07).
let B100002_TX_JSON = "{\"txid\":\"ef1d870d24c85b89d92ad50f4631026f585d6a34e972eaf427475e5d60acf3a3\",\"version\":1,\"locktime\":0,\"vin\":[{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"vout\":4294967295,\"prevout\":null,\"scriptsig\":\"044c86041b0146\",\"scriptsig_asm\":\"OP_PUSHBYTES_4 4c86041b OP_PUSHBYTES_1 46\",\"is_coinbase\":true,\"sequence\":4294967295}],\"vout\":[{\"scriptpubkey\":\"4104e18f7afbe4721580e81e8414fc8c24d7cfacf254bb5c7b949450c3e997c2dc1242487a8169507b631eb3771f2b425483fb13102c4eb5d858eef260fe70fbfae0ac\",\"scriptpubkey_asm\":\"OP_PUSHBYTES_65 04e18f7afbe4721580e81e8414fc8c24d7cfacf254bb5c7b949450c3e997c2dc1242487a8169507b631eb3771f2b425483fb13102c4eb5d858eef260fe70fbfae0 OP_CHECKSIG\",\"scriptpubkey_type\":\"p2pk\",\"value\":5000000000}],\"size\":134,\"weight\":536,\"fee\":0,\"status\":{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}}";
let B100005_TX_JSON = "{\"txid\":\"63194f18be0af63f2c6bc9dc0f777cbefed3d9415c4af83f3ee3a3d669c00cb5\",\"version\":1,\"locktime\":0,\"vin\":[{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"vout\":4294967295,\"prevout\":null,\"scriptsig\":\"044c86041b020a02\",\"scriptsig_asm\":\"OP_PUSHBYTES_4 4c86041b OP_PUSHBYTES_2 0a02\",\"is_coinbase\":true,\"sequence\":4294967295}],\"vout\":[{\"scriptpubkey\":\"4104ecd3229b0571c3be876feaac0442a9f13c5a572742927af1dc623353ecf8c202225f64868137a18cdd85cbbb4c74fbccfd4f49639cf1bdc94a5672bb15ad5d4cac\",\"scriptpubkey_asm\":\"OP_PUSHBYTES_65 04ecd3229b0571c3be876feaac0442a9f13c5a572742927af1dc623353ecf8c202225f64868137a18cdd85cbbb4c74fbccfd4f49639cf1bdc94a5672bb15ad5d4c OP_CHECKSIG\",\"scriptpubkey_type\":\"p2pk\",\"value\":5000000000}],\"size\":135,\"weight\":540,\"fee\":0,\"status\":{\"confirmed\":true,\"block_height\":100005,\"block_hash\":\"000000000000dab0130bbcc991d3d7ae6b81aa6f50a798888dfe62337458dc45\",\"block_time\":1293625703}}";
let B500342_TX_JSON = "{\"txid\":\"5ca642b251feb14597ef27f2bbdd168c69c940673652993f8a4349c8888e0508\",\"version\":1,\"locktime\":0,\"vin\":[{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"vout\":4294967295,\"prevout\":null,\"scriptsig\":\"0376a2071a2f5669614254432f4d696e6564206279206c7a6f7a313233342f2cfabe6d6da6d88f687bb14bcc0ebb42353875893e6e650aadd4f3c06645522a40c278ccb7010000000000000012d329f872eed68c722d5fafa8ed97dc000000\",\"scriptsig_asm\":\"OP_PUSHBYTES_3 76a207 OP_PUSHBYTES_26 2f5669614254432f4d696e6564206279206c7a6f7a313233342f OP_PUSHBYTES_44 fabe6d6da6d88f687bb14bcc0ebb42353875893e6e650aadd4f3c06645522a40c278ccb70100000000000000 OP_PUSHBYTES_18 d329f872eed68c722d5fafa8ed97dc000000\",\"is_coinbase\":true,\"sequence\":4294967295}],\"vout\":[{\"scriptpubkey\":\"76a914536ffa992491508dca0354e52f32a3a7a679a53a88ac\",\"scriptpubkey_asm\":\"OP_DUP OP_HASH160 OP_PUSHBYTES_20 536ffa992491508dca0354e52f32a3a7a679a53a OP_EQUALVERIFY OP_CHECKSIG\",\"scriptpubkey_type\":\"p2pkh\",\"scriptpubkey_address\":\"18cBEMRxXHqzWWCxZNtU91F5sbUNKhL5PX\",\"value\":1250000000}],\"size\":180,\"weight\":720,\"fee\":0,\"status\":{\"confirmed\":true,\"block_height\":500342,\"block_hash\":\"0000000000000000007737d223c2e28b36b1a1d9c8f038453137e8195b0b6e26\",\"block_time\":1513825329}}";
let B481562_TX_JSON = "{\"txid\":\"17e971cf27814eac3ebbaac64415ac2f5b20e1066f0a6e691248af11260540c7\",\"version\":1,\"locktime\":0,\"vin\":[{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"vout\":4294967295,\"prevout\":null,\"scriptsig\":\"031a59070090686a0987d6992f1c2055073b8ee48502e60bce27cecf97d9570a93b58dc8421b2107010100000000000000009220000000800068923bec982f425443432f20537570706f7274202f4e59412f000000000000000000000000000000000000\",\"scriptsig_asm\":\"OP_PUSHBYTES_3 1a5907 OP_0 OP_ABS OP_ENDIF OP_RETURN OP_PUSHBYTES_9 87d6992f1c2055073b OP_2DIV OP_RETURN_228 OP_OR OP_PUSHBYTES_2 e60b OP_RETURN_206 OP_PUSHBYTES_39 cecf97d9570a93b58dc8421b2107010100000000000000009220000000800068923bec982f4254 OP_PUSHBYTES_67 <push past end>\",\"is_coinbase\":true,\"sequence\":0}],\"vout\":[{\"scriptpubkey\":\"76a9142c30a6aaac6d96687291475d7d52f4b469f665a688ac\",\"scriptpubkey_asm\":\"OP_DUP OP_HASH160 OP_PUSHBYTES_20 2c30a6aaac6d96687291475d7d52f4b469f665a6 OP_EQUALVERIFY OP_CHECKSIG\",\"scriptpubkey_type\":\"p2pkh\",\"scriptpubkey_address\":\"152f1muMCNa7goXYhYAQC61hxEgGacmncB\",\"value\":1250000000},{\"scriptpubkey\":\"6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9\",\"scriptpubkey_asm\":\"OP_RETURN OP_PUSHBYTES_36 aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9\",\"scriptpubkey_type\":\"op_return\",\"value\":0}],\"size\":232,\"weight\":928,\"fee\":0,\"status\":{\"confirmed\":true,\"block_height\":481562,\"block_hash\":\"000000000000000000bfe32018f94b3b7ff68049f1108becc55a5bde364bd45c\",\"block_time\":1503357453}}";

// A chain rooted at a real block (at height 0) with its body.
func realChain(headerHex : Text, txidsJson : Text, coinbaseHex : Text) : (Chain.State, [Blob]) {
  let c = Chain.fromRootHex(headerHex, Headers.KEY_SIZE);
  let inner = txidsJson.trimStart(#char '[').trimEnd(#char ']');
  let txids = inner.split(#char ',').map(func(t : Text) : Blob = internal(t.trim(#char '\"'))).toArray();
  switch (c.pushBody(hashOf(Header.hexToBlob(headerHex)), txids, Header.hexToBlob(coinbaseHex))) {
    case (#ok _) {};
    case (#err e) Runtime.trap("real body: " # e);
  };
  (c, txids);
};

// Esplora's answer, with the real height replaced by the test chain's 0.
func atHeight0(t : Text, realHeight : Text) : Text = t.replace(#text ("\"block_height\":" # realHeight), "\"block_height\":0");

// Esplora's merkleblock, with the header's prev_hash (hex digits 8..72)
// zeroed: the root of a chain sits at height 0 and reports a zero parent,
// as genesis does (`rawHeaderOf`). The rest is compared byte for byte.
func zeroPrevHash(merkleblockHex : Text) : Text {
  let cs = merkleblockHex.toArray();
  Text.fromIter(Array.tabulate<Char>(cs.size(), func(i) = if (i >= 8 and i < 72) '0' else cs[i]).values());
};

func checkRealBlock(c : Chain.State, txids : [Blob], hashHex : Text, txidsJson : Text, coinbaseHex : Text, proofs : [(Nat, Text, Text, Text)], realHeight : Text) {
  expect(c, "/api/block/" # hashHex # "/txids", 200, txidsJson);
  for (i in txids.keys()) {
    expect(c, "/api/block/" # hashHex # "/txid/" # i.toText(), 200, be(txids[i]));
  };
  expect(c, "/api/block/" # hashHex # "/txid/" # txids.size().toText(), 404, "tx index out of range");
  for ((pos, status, merkleProof, merkleblockProof) in proofs.values()) {
    let t = be(txids[pos]);
    expect(c, "/api/tx/" # t # "/status", 200, atHeight0(status, realHeight));
    expect(c, "/api/tx/" # t # "/merkle-proof", 200, atHeight0(merkleProof, realHeight));
    expect(c, "/api/tx/" # t # "/merkleblock-proof", 200, zeroPrevHash(merkleblockProof));
  };
  // A pre-segwit coinbase: the stored (witness-stripped) bytes are the tx.
  expect(c, "/api/tx/" # be(txids[0]) # "/hex", 200, coinbaseHex);
  let raw = get(c, "/api/tx/" # be(txids[0]) # "/raw");
  assert raw.status_code == 200 and raw.body == Header.hexToBlob(coinbaseHex);
  assert contentType(raw) == "application/octet-stream";
};

suite(
  "Esplora: real blocks match Blockstream's answers",
  func() {
    test(
      "block 100002 (9 txs)",
      func() {
        let (c, txids) = realChain(B100002_HEADER, B100002_TXIDS_JSON, B100002_COINBASE);
        assert txids.size() == 9;
        checkRealBlock(c, txids, B100002_HASH, B100002_TXIDS_JSON, B100002_COINBASE, B100002_PROOFS, "100002");
        // tx_count sits after timestamp, as in electrs's BlockValue.
        let j = ok(c, "/api/block/" # B100002_HASH);
        assert j.contains(#text "\"timestamp\":1293625051,\"tx_count\":9,\"merkle_root\":\"2fda58e5959b0ee53c5253da9b9f3c0c739422ae04946966991cf55895287552\"");
        assert ok(c, "/api/blocks/0").contains(#text "\"tx_count\":9,");
        // Its transactions but the coinbase need the set.
        expect(c, "/api/block/" # B100002_HASH # "/txs", 503, "Unavailable: this canister has no UTXO set");
        // Not a coinbase: no raw bytes.
        expect(c, "/api/tx/" # be(txids[4]) # "/hex", 404, "Raw transaction not stored (the raw buffer keeps the newest 512 MiB of blocks: about 280 at 1.9 MB a block, fewer after a reorg)");
        expect(c, "/api/tx/" # be(txids[4]) # "/raw", 404, "Raw transaction not stored (the raw buffer keeps the newest 512 MiB of blocks: about 280 at 1.9 MB a block, fewer after a reorg)");
      },
    );
    test(
      "block 100005 (1 tx)",
      func() {
        let (c, txids) = realChain(B100005_HEADER, B100005_TXIDS_JSON, B100005_COINBASE);
        assert txids.size() == 1;
        checkRealBlock(c, txids, B100005_HASH, B100005_TXIDS_JSON, B100005_COINBASE, B100005_PROOFS, "100005");
        // Its coinbase alone: no set needed.
        expect(c, "/api/block/" # B100005_HASH # "/txs", 200, "[" # atHeight0(B100005_TX_JSON, "100005") # "]");
      },
    );
    test(
      "coinbases whose stored bytes are the whole transaction are served byte for byte",
      func() {
        // 500342: segwit era, no commitment, so no witness.
        let (c1, t1) = realChain(B500342_HEADER, B500342_TXIDS_JSON, B500342_ESPLORA_HEX);
        let cb1 = be(t1[0]);
        expect(c1, "/api/block/" # B500342_HASH # "/txids", 200, B500342_TXIDS_JSON);
        expect(c1, "/api/tx/" # cb1 # "/hex", 200, B500342_ESPLORA_HEX);
        assert get(c1, "/api/tx/" # cb1 # "/raw").body == Header.hexToBlob(B500342_ESPLORA_HEX);
        // 481562: a commitment output, but before activation, so no witness.
        // (The test chain puts it at height 0, below activation as it really
        // is. Post-activation heights can't be built here; the rule itself
        // is tested on Coinbases.isFullSerialization below.)
        let (c2, t2) = realChain(B481562_HEADER, B481562_TXIDS_JSON, B481562_ESPLORA_HEX);
        let cb2 = be(t2[0]);
        expect(c2, "/api/block/" # B481562_HASH # "/txids", 200, B481562_TXIDS_JSON);
        expect(c2, "/api/tx/" # cb2 # "/hex", 200, B481562_ESPLORA_HEX);
        assert get(c2, "/api/tx/" # cb2 # "/raw").body == Header.hexToBlob(B481562_ESPLORA_HEX);
      },
    );
    test(
      "/tx/:txid: coinbases are Blockstream's JSON; other transactions need the set; unknown txids and bad hex",
      func() {
        for ((header, txidsJson, coinbaseHex, want, height) in [
          (B100002_HEADER, B100002_TXIDS_JSON, B100002_COINBASE, B100002_TX_JSON, "100002"),
          (B100005_HEADER, B100005_TXIDS_JSON, B100005_COINBASE, B100005_TX_JSON, "100005"),
          (B500342_HEADER, B500342_TXIDS_JSON, B500342_ESPLORA_HEX, B500342_TX_JSON, "500342"),
          (B481562_HEADER, B481562_TXIDS_JSON, B481562_ESPLORA_HEX, B481562_TX_JSON, "481562"),
        ].values()) {
          let (c, txids) = realChain(header, txidsJson, coinbaseHex);
          let r = get(c, "/api/tx/" # be(txids[0]));
          assert contentType(r) == "application/json";
          expect(c, "/api/tx/" # be(txids[0]), 200, atHeight0(want, height));
        };
        let (c, txids) = realChain(B100002_HEADER, B100002_TXIDS_JSON, B100002_COINBASE);
        // Other transactions need the outputs they spend, from the set.
        expect(c, "/api/tx/" # be(txids[4]), 503, "Unavailable: this canister has no UTXO set");
        expect(c, "/api/tx/" # be(tx(424242)), 404, "Transaction not found");
        expect(c, "/api/tx/" # be(txids[0]).toUpper(), 200, atHeight0(B100002_TX_JSON, "100002"));
        expect(c, "/api/tx/zz", 400, "Invalid hex string");
      },
    );
    test(
      "Coinbases.isFullSerialization: always below activation, from there on without a commitment",
      func() {
        let s500044 = Header.hexToBlob(B500044_STRIPPED_HEX);
        let s481562 = Header.hexToBlob(B481562_ESPLORA_HEX);
        assert Coinbases.SEGWIT_HEIGHT == 481_824;
        // Committed after activation: the witness isn't stored.
        assert not Coinbases.isFullSerialization(500_044, s500044);
        assert not Coinbases.isFullSerialization(481_824, s500044);
        // The same bytes one block earlier would be whole.
        assert Coinbases.isFullSerialization(481_823, s500044);
        // Committed before activation (real): whole.
        assert Coinbases.isFullSerialization(481_562, s481562);
        // No commitment: whole at any height.
        assert Coinbases.isFullSerialization(500_342, Header.hexToBlob(B500342_ESPLORA_HEX));
        assert Coinbases.isFullSerialization(100_002, Header.hexToBlob(B100002_COINBASE));
        assert Coinbases.isFullSerialization(0, GENESIS_COINBASE);
        // Unparseable after activation: not served.
        assert not Coinbases.isFullSerialization(500_000, "");
      },
    );
    test(
      "Coinbases.witnessCommitted parses the stored coinbase",
      func() {
        assert Coinbases.witnessCommitted(Header.hexToBlob(B500044_STRIPPED_HEX)) == ?true;
        assert Coinbases.witnessCommitted(Header.hexToBlob(B481562_ESPLORA_HEX)) == ?true;
        assert Coinbases.witnessCommitted(Header.hexToBlob(B500342_ESPLORA_HEX)) == ?false;
        assert Coinbases.witnessCommitted(Header.hexToBlob(B100002_COINBASE)) == ?false;
        assert Coinbases.witnessCommitted(GENESIS_COINBASE) == ?false;
        assert Coinbases.witnessCommitted(cbTx(7)) == ?false;
        // Not a whole one-input transaction: null.
        let s = Header.hexToBlob(B500044_STRIPPED_HEX);
        assert Coinbases.witnessCommitted(Array.tabulate<Nat8>(s.size() - 1 : Nat, func(i) = s[i]).toBlob()) == null;
        assert Coinbases.witnessCommitted(Array.tabulate<Nat8>(s.size() + 1, func(i) = if (i < s.size()) s[i] else 0).toBlob()) == null;
        // Esplora's serialization with the witness doesn't parse as stripped.
        assert Coinbases.witnessCommitted(Header.hexToBlob(B500044_ESPLORA_HEX)) == null;
        assert Coinbases.witnessCommitted("") == null;
        assert Coinbases.witnessCommitted(Array.tabulate<Nat8>(65, func(i) = Nat.toNat8((i * 13 + 1) % 256)).toBlob()) == null;
      },
    );
    test(
      "Coinbases.knownReserved: zero, but [P2Pool] x 4 at the 36 P2Pool heights, from activation to the scan's end, while the scanned block is canonical",
      func() {
        let zero = Array.repeat<Nat8>(0, 32).toBlob();
        let p2pool = Coinbases.P2POOL_RESERVED;
        assert p2pool == Header.hexToBlob("5b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d");
        assert Coinbases.P2POOL_HEIGHTS.size() == 36;
        var prev = Coinbases.SEGWIT_HEIGHT;
        for (h in Coinbases.P2POOL_HEIGHTS.values()) {
          assert h > prev and h <= Coinbases.RESERVED_SCANNED_TO;
          prev := h;
        };
        // The scanned block 979,139 (H0), in internal byte order.
        assert Coinbases.RESERVED_SCANNED_TO == 979_139;
        assert Coinbases.RESERVED_SCANNED_HASH == Header.reverse32(Header.hexToBlob("00000000000000000001287d9489d031ab9127b2430a421a98efac37aaf7e620"));
        let scanned = ?Coinbases.RESERVED_SCANNED_HASH;
        assert Coinbases.knownReserved(0, scanned) == null;
        assert Coinbases.knownReserved(481_823, scanned) == null;
        assert Coinbases.knownReserved(481_824, scanned) == ?zero;
        assert Coinbases.knownReserved(483_801, scanned) == ?zero;
        assert Coinbases.knownReserved(483_802, scanned) == ?p2pool;
        assert Coinbases.knownReserved(483_803, scanned) == ?zero;
        assert Coinbases.knownReserved(955_609, scanned) == ?p2pool;
        // The former gap, 979,127 to 979,139: all zero.
        assert Coinbases.knownReserved(979_127, scanned) == ?zero;
        assert Coinbases.knownReserved(979_130, scanned) == ?zero;
        assert Coinbases.knownReserved(Coinbases.RESERVED_SCANNED_TO, scanned) == ?zero;
        assert Coinbases.knownReserved(Coinbases.RESERVED_SCANNED_TO + 1, scanned) == null;
        // Another block at 979,139 (a reorg replaced the scanned one), or none
        // (the chain is shorter): nothing is known, at any height.
        let other = ?Array.repeat<Nat8>(1, 32).toBlob();
        assert Coinbases.knownReserved(483_802, other) == null;
        assert Coinbases.knownReserved(500_044, other) == null;
        assert Coinbases.knownReserved(500_044, null) == null;
        // Esplora's (and Core's) bytes, rebuilt from the stored ones.
        let at = func(h : Nat) : Blob = switch (Coinbases.knownReserved(h, scanned)) {
          case (?r) r;
          case null Runtime.trap("no reserved value at " # h.toText());
        };
        let s485919 = Header.hexToBlob(B485919_STRIPPED_HEX);
        assert Coinbases.witnessCommitted(s485919) == ?true;
        assert RawBlocks.coinbaseWithWitness(s485919, at(485_919)) == Header.hexToBlob(B485919_FULL_HEX);
        assert RawBlocks.coinbaseWithWitness(Header.hexToBlob(B500044_STRIPPED_HEX), at(500_044)) == Header.hexToBlob(B500044_ESPLORA_HEX);
      },
    );
  },
);

// --- Synthetic blocks --------------------------------------------------------

suite(
  "Esplora: proofs for every position of blocks of 1 to 17 txs",
  func() {
    test(
      "merkle-proof is electrs's branch; merkleblock-proof is MerkleBlock's for the block's header and tree",
      func() {
        let (c, g) = genesisChain();
        var parent = g;
        var height = 1;
        while (height <= 17) {
          let b = body(height, height);
          let raw = mkHeader(parent, b.root, height.toNat32());
          pushHeader(c, raw);
          pushBody(c, hashOf(raw), b);
          let levels = Bitcoin.merkleTree(b.txids).levels;
          for (pos in b.txids.keys()) {
            let t = be(b.txids[pos]);
            expect(c, "/api/tx/" # t # "/merkle-proof", 200, electrumJson(height, b.txids, pos));
            assert Bitcoin.verifyBranch(b.txids[pos], pos, electrumBranch(b.txids, pos), b.root);
            expect(c, "/api/tx/" # t # "/merkleblock-proof", 200, Header.bytesToHex(MerkleBlock.encode(raw, levels, pos)));
          };
          parent := hashOf(raw);
          height += 1;
        };
      },
    );
  },
);

suite(
  "Esplora: txids, tx_count and tx status",
  func() {
    test(
      "canonical block: txids in order, tx_count, status of each tx",
      func() {
        let (c, g) = genesisChain();
        let b1 = body(1, 7);
        let h1 = mkHeader(g, b1.root, 1);
        pushHeader(c, h1);
        pushBody(c, hashOf(h1), b1);
        let hash = be(hashOf(h1));
        let quoted = b1.txids.map(func(t) = "\"" # be(t) # "\"");
        expect(c, "/api/block/" # hash # "/txids", 200, "[" # quoted.values().join(",") # "]");
        assert contentType(get(c, "/api/block/" # hash # "/txids")) == "application/json";
        expect(c, "/api/block/" # hash # "/txid/6", 200, be(b1.txids[6]));
        expect(c, "/api/block/" # hash # "/txid/7", 404, "tx index out of range");
        expect(c, "/api/block/" # hash # "/txid/x", 400, "Invalid number");
        assert ok(c, "/api/block/" # hash).contains(#text ",\"tx_count\":7,");
        // /blocks lists both bodies' tx counts, newest first.
        let list = ok(c, "/api/blocks");
        assert list.contains(#text "\"height\":1,\"version\":1,\"timestamp\":1700000001,\"tx_count\":7,");
        assert list.contains(#text "\"height\":0,\"version\":1,\"timestamp\":1231006505,\"tx_count\":1,");
        for (t in b1.txids.values()) {
          expect(c, "/api/tx/" # be(t) # "/status", 200, "{\"confirmed\":true,\"block_height\":1,\"block_hash\":\"" # hash # "\",\"block_time\":1700000001}");
        };
        // Upper-case hex is a txid too.
        expect(c, "/api/tx/" # be(b1.txids[1]).toUpper() # "/status", 200, "{\"confirmed\":true,\"block_height\":1,\"block_hash\":\"" # hash # "\",\"block_time\":1700000001}");
        // The genesis coinbase, stored as the real bytes.
        let genCb = be(dSha(GENESIS_COINBASE));
        expect(c, "/api/tx/" # genCb # "/hex", 200, Header.bytesToHex(GENESIS_COINBASE));
        expect(c, "/api/tx/" # be(b1.txids[0]) # "/hex", 200, Header.bytesToHex(b1.coinbase));
      },
    );

    test(
      "block above the body tip: no tx_count, txids 404",
      func() {
        let (c, g) = genesisChain();
        let b1 = body(1, 3);
        let h1 = mkHeader(g, b1.root, 1);
        pushHeader(c, h1);
        let hash = be(hashOf(h1));
        let j = ok(c, "/api/block/" # hash);
        assert not j.contains(#text "tx_count");
        assert j.contains(#text "\"timestamp\":1700000001,\"merkle_root\":");
        expect(c, "/api/block/" # hash # "/txids", 404, "Block transactions not indexed");
        expect(c, "/api/block/" # hash # "/txid/0", 404, "Block transactions not indexed");
        let t = be(b1.txids[1]);
        expect(c, "/api/tx/" # t # "/status", 200, "{\"confirmed\":false}");
        expect(c, "/api/tx/" # t # "/merkle-proof", 404, "Transaction not found or is unconfirmed");
        expect(c, "/api/tx/" # t # "/merkleblock-proof", 404, "Transaction not found or is unconfirmed");
        expect(c, "/api/tx/" # be(b1.txids[0]) # "/hex", 404, "Transaction not found");
        expect(c, "/api/tx/" # be(b1.txids[0]) # "/raw", 404, "Transaction not found");
      },
    );

    test(
      "chunked upload in progress: its txids are unconfirmed until the last chunk",
      func() {
        let (c, g) = genesisChain();
        let b1 = body(1, 7);
        let h1 = mkHeader(g, b1.root, 1);
        pushHeader(c, h1);
        let tree = Bitcoin.merkleTree(b1.txids);
        func chunk(lo : Nat, hi : Nat) {
          let start : Chain.ChunkStart = if (lo == 0) #coinbase_tx(b1.coinbase) else #offset(lo);
          let part = Array.tabulate<Blob>(hi - lo : Nat, func(i) = b1.txids[lo + i]);
          switch (c.pushBodyChunk(hashOf(h1), start, part, MerkleTree.rightPeaks(tree, hi))) {
            case (#ok _) {};
            case (#err e) Runtime.trap("chunk: " # e);
          };
        };
        chunk(0, 3);
        // The first three txids are in the trie, but the block isn't complete.
        assert c.txLocations(b1.txids[1]).canonical != null;
        let hash = be(hashOf(h1));
        let t = be(b1.txids[1]);
        expect(c, "/api/tx/" # t # "/status", 200, "{\"confirmed\":false}");
        expect(c, "/api/tx/" # t # "/merkle-proof", 404, "Transaction not found or is unconfirmed");
        expect(c, "/api/block/" # hash # "/txids", 404, "Block transactions not indexed");
        assert not ok(c, "/api/block/" # hash).contains(#text "tx_count");
        chunk(3, 7);
        expect(c, "/api/tx/" # t # "/status", 200, "{\"confirmed\":true,\"block_height\":1,\"block_hash\":\"" # hash # "\",\"block_time\":1700000001}");
        expect(c, "/api/tx/" # t # "/merkle-proof", 200, electrumJson(1, b1.txids, 1));
        assert ok(c, "/api/block/" # hash).contains(#text ",\"tx_count\":7,");
      },
    );

    test(
      "fork block: txids and tx_count served; its own txids unconfirmed",
      func() {
        let (c, g) = genesisChain();
        let b1 = body(1, 3);
        let h1 = mkHeader(g, b1.root, 1);
        pushHeader(c, h1);
        pushBody(c, hashOf(h1), b1);
        // A sibling of block 1 with the same work: it stays a fork.
        let f1 = body(2, 4);
        let hf = mkHeader(g, f1.root, 2);
        pushHeader(c, hf);
        pushBody(c, hashOf(hf), f1);
        let fork = be(hashOf(hf));
        // Statuses: a fork block keeps its height (electrs, which keeps no
        // fork blocks, writes null); the tip's next_best is null.
        expect(c, "/api/block/" # fork # "/status", 200, "{\"in_best_chain\":false,\"height\":1,\"next_best\":null}");
        expect(c, "/api/block/" # be(hashOf(h1)) # "/status", 200, "{\"in_best_chain\":true,\"height\":1,\"next_best\":null}");
        expect(c, "/api/block/" # be(g) # "/status", 200, "{\"in_best_chain\":true,\"height\":0,\"next_best\":\"" # be(hashOf(h1)) # "\"}");
        let quoted = f1.txids.map(func(t) = "\"" # be(t) # "\"");
        expect(c, "/api/block/" # fork # "/txids", 200, "[" # quoted.values().join(",") # "]");
        expect(c, "/api/block/" # fork # "/txid/3", 200, be(f1.txids[3]));
        assert ok(c, "/api/block/" # fork).contains(#text ",\"tx_count\":4,");
        // Esplora's tx routes follow the best chain only.
        expect(c, "/api/tx/" # be(f1.txids[2]) # "/status", 200, "{\"confirmed\":false}");
        expect(c, "/api/tx/" # be(f1.txids[2]) # "/merkle-proof", 404, "Transaction not found or is unconfirmed");
      },
    );
  },
);

suite(
  "Esplora: malformed and unknown input",
  func() {
    test(
      "status codes and texts are electrs's",
      func() {
        let (c, g) = genesisChain();
        let gHex = be(g);
        let unknown = "00000000000000000000000000000000000000000000000000000000000000aa";
        let nonHex = "zz00000000000000000000000000000000000000000000000000000000000000";
        // Block hashes: malformed -> 400 (it used to trap on non-hex
        // digits), unknown -> 404.
        for (route in ["", "/header", "/status", "/txids", "/txid/0"].values()) {
          expect(c, "/api/block/zz" # route, 400, "Invalid hex string");
          expect(c, "/api/block/" # nonHex # route, 400, "Invalid hex string");
          expect(c, "/api/block/" # unknown # route, 404, "Block not found");
        };
        expect(c, "/api/block/" # unknown # "/txid/x", 400, "Invalid number");
        // A hash no block can have (its last bytes in internal order aren't
        // zero, as the header trie's 28-byte keys need): 404, where the
        // lookup used to trap. Genesis's coinbase txid, on a chain of
        // production key width.
        let p = Chain.fromRootHex(GENESIS_HEADER_HEX, Headers.KEY_SIZE);
        expect(p, "/api/block/" # be(dSha(GENESIS_COINBASE)), 404, "Block not found");
        expect(p, "/api/block/" # be(dSha(GENESIS_COINBASE)) # "/txs", 404, "Block not found");
        assert p.byHashInternal(dSha(GENESIS_COINBASE)) == null and p.byHashInternal(p.tipBlock().hash) != null;
        expect(c, "/api/block/" # gHex # "/txid/0", 200, be(dSha(GENESIS_COINBASE)));
        expect(c, "/api/block/" # gHex # "/nope", 404, "not found");
        expect(c, "/api/block/" # gHex # "/txid/0/x", 404, "not found");
        // Txids.
        for (route in ["/status", "/merkle-proof", "/merkleblock-proof", "/hex", "/raw"].values()) {
          expect(c, "/api/tx/abc" # route, 400, "Invalid hex string");
          expect(c, "/api/tx/" # nonHex # route, 400, "Invalid hex string");
        };
        expect(c, "/api/tx/" # unknown # "/status", 200, "{\"confirmed\":false}");
        expect(c, "/api/tx/" # unknown # "/merkle-proof", 404, "Transaction not found or is unconfirmed");
        expect(c, "/api/tx/" # unknown # "/merkleblock-proof", 404, "Transaction not found or is unconfirmed");
        expect(c, "/api/tx/" # unknown # "/hex", 404, "Transaction not found");
        expect(c, "/api/tx/" # unknown # "/raw", 404, "Transaction not found");
        expect(c, "/api/tx/abc", 400, "Invalid hex string");
        expect(c, "/api/tx/" # nonHex, 400, "Invalid hex string");
        expect(c, "/api/tx/" # unknown, 404, "Transaction not found");
        // Genesis's coinbase, at its real height 0: Blockstream's JSON verbatim.
        expect(c, "/api/tx/" # be(dSha(GENESIS_COINBASE)), 200, GENESIS_TX_JSON);
        // The set's routes, without a set (see the UTXO set's suites below).
        expect(c, "/api/tx/" # unknown # "/outspends", 503, "Unavailable: this canister has no UTXO set");
      },
    );
  },
);

// --- The UTXO set's routes (step 1f) --------------------------------------

func getSet(c : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, url : Text) : Esplora.Response = Esplora.handle(
  c,
  raw,
  set,
  SHA,
  func() = "",
  { method = "GET"; url; headers = []; body = "" },
);

func expectSet(c : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, url : Text, status : Nat16, body : Text) {
  let r = getSet(c, raw, set, url);
  let t = bodyText(r);
  if (r.status_code != status or t != body) {
    Runtime.trap("GET " # url # "\n  got:      " # r.status_code.toText() # " " # t # "\n  expected: " # status.toText() # " " # body);
  };
};

func okSet(c : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, url : Text) : Text {
  let r = getSet(c, raw, set, url);
  let t = bodyText(r);
  if (r.status_code != 200) Runtime.trap("GET " # url # " -> " # r.status_code.toText() # " " # t);
  t;
};

// The objects of a JSON array of objects, where "},{" only separates
// items (no nested object ends right before another begins).
func items(arrayJson : Text) : [Text] {
  let inner = arrayJson.trimStart(#text "[{").trimEnd(#text "}]");
  inner.split(#text "},{").map(func(t : Text) : Text = "{" # t # "}").toArray();
};

func txidsOf(txidsJson : Text) : [Blob] {
  let inner = txidsJson.trimStart(#char '[').trimEnd(#char ']');
  inner.split(#char ',').map(func(t : Text) : Blob = internal(t.trim(#char '\"'))).toArray();
};

// The scripthash of `script`: its plain SHA-256, as hex.
func shaHex(script : Blob) : Text {
  let d = Sha256.new(#sha256);
  d.writeBlob(script);
  Header.bytesToHex(d.sum());
};

// `/scripthash/:hash` for a script with `count` UTXOs worth `sum`.
func shSummary(sh : Text, count : Nat, sum : Nat) : Text = "{\"chain_stats\":{\"funded_txo_count\":" # count.toText() # ",\"funded_txo_sum\":" # sum.toText() # ",\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":null},\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":0},\"scripthash\":\"" # sh # "\"}";

// Block 100003, the child of 100002 (fetched from Blockstream 2026-12-08).
let B100003_HASH = "000000000002a0a74129007b1481d498d0ff29725e9f403837d517683abac5e1";
let B100003_HEADER = "01000000aff7e0c7dc29d227480c2aa79521419640a161023b51cdb28a3b0100000000003779fc09d638c4c6da0840c41fa625a90b72b125015fd0273f706d61f3be175faa271b4d4c86041b142dca82";
let B100003_TXIDS_JSON = "[\"5baccea82a0c35772f2fe7019627f17fe464fcd3ef0189d70dc15fa7aecf426a\",\"9996f5ad442be27bdc8c05ba32c0837185a36626fd8bc1c9cd0a4a2576277ec2\",\"563ea83f9641d37a36f9294d172fdb4fb86c19b0e9cac45e0b27610331138775\",\"12f1af4a30af57c69d0d4c2db3435dad50f3a3b179d4a70a612c51dab61fac58\",\"b643b753deec27b1d15b674b75bbc9751de96ba5996271d3806f65c38d5bef23\",\"971af80218684017722429be08548d1f30a2f1f220abc064380cbca5cabf7623\",\"fe09b2906ad4c63ee8ea3c126f80260b2a87171d13b40047eeb53883c885ac90\",\"b1ec9c44009147f3cee26caba45abec2610c74df9751fad14074119b5314da21\",\"d9a574cca50973c09fb2df1c798e459711bf263e3d0815f7afc6fb2ea006e727\",\"d523483bcf84974e0c9881907996531cf41b7af520740565f5b193319dc4007b\",\"22e7721cdb38772016ddc246fcb37c88cb07b710823467f7f3705443ccbbc78c\",\"7d8eda75a7c7fa2a4ca550a654d8d25b22a7c3dbc4cd5343e13363394c929dd3\"]";
let B100003_COINBASE = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff07044c86041b0105ffffffff0100f2052a01000000434104354eab02700b9adfae0e1254241a5d50c910c7c43388a91d135049d61608d57b27766ea3e2e00bf33f42e0c866d468d72d70c25a8f458d224a9cfa98f4c61640ac00000000";

// An address whose six UTXOs, all it was ever paid, are in blocks 100002
// and 100003, and Blockstream's answers for it (fetched 2026-12-08).
let ADDR_14XB = "14xb2HATmkBzrHf4CR2hZczEtjYpTh92d2";
let SH_14XB = "989cdbfec177ff64a01148755a8f5fa0c9c21ca23d90dae2f190ff5a79a2be94";
let ADDR_14XB_BS = "{\"address\":\"14xb2HATmkBzrHf4CR2hZczEtjYpTh92d2\",\"chain_stats\":{\"funded_txo_count\":6,\"funded_txo_sum\":30000000,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":6},\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":0}}";
let SH_14XB_BS = "{\"chain_stats\":{\"funded_txo_count\":6,\"funded_txo_sum\":30000000,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":6},\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":0},\"scripthash\":\"989cdbfec177ff64a01148755a8f5fa0c9c21ca23d90dae2f190ff5a79a2be94\"}";
// Electrs's order, which is arbitrary.
let UTXOS_14XB_BS = "[{\"txid\":\"21d2eb195736af2a40d42107e6abd59c97eb6cffd4a5a7a7709e86590ae61987\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051},\"value\":5000000},{\"txid\":\"71b3dbaca67e9f9189dad3617138c19725ab541ef0b49c05a94913e9f28e3f4e\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051},\"value\":5000000},{\"txid\":\"74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20\",\"vout\":1,\"status\":{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051},\"value\":5000000},{\"txid\":\"b1ec9c44009147f3cee26caba45abec2610c74df9751fad14074119b5314da21\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":100003,\"block_hash\":\"000000000002a0a74129007b1481d498d0ff29725e9f403837d517683abac5e1\",\"block_time\":1293625258},\"value\":5000000},{\"txid\":\"971af80218684017722429be08548d1f30a2f1f220abc064380cbca5cabf7623\",\"vout\":1,\"status\":{\"confirmed\":true,\"block_height\":100003,\"block_hash\":\"000000000002a0a74129007b1481d498d0ff29725e9f403837d517683abac5e1\",\"block_time\":1293625258},\"value\":5000000},{\"txid\":\"563ea83f9641d37a36f9294d172fdb4fb86c19b0e9cac45e0b27610331138775\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":100003,\"block_hash\":\"000000000002a0a74129007b1481d498d0ff29725e9f403837d517683abac5e1\",\"block_time\":1293625258},\"value\":5000000}]";
// 71b3's outputs: 0 unspent, 1 spent by 74d6 in block 100002.
let OUTSPENDS_71B3_BS = "[{\"spent\":false},{\"spent\":true,\"txid\":\"74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20\",\"vin\":0,\"status\":{\"confirmed\":true,\"block_height\":100002,\"block_hash\":\"0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af\",\"block_time\":1293625051}}]";

let T_71B3 = "71b3dbaca67e9f9189dad3617138c19725ab541ef0b49c05a94913e9f28e3f4e";
let T_21D2 = "21d2eb195736af2a40d42107e6abd59c97eb6cffd4a5a7a7709e86590ae61987";
let T_74D6 = "74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20";
let T_563E = "563ea83f9641d37a36f9294d172fdb4fb86c19b0e9cac45e0b27610331138775";
let T_971A = "971af80218684017722429be08548d1f30a2f1f220abc064380cbca5cabf7623";
let T_B1EC = "b1ec9c44009147f3cee26caba45abec2610c74df9751fad14074119b5314da21";
let T_EF1D = "ef1d870d24c85b89d92ad50f4631026f585d6a34e972eaf427475e5d60acf3a3"; // 100002's coinbase
let T_5BAC = "5baccea82a0c35772f2fe7019627f17fe464fcd3ef0189d70dc15fa7aecf426a"; // 100003's coinbase
let UNKNOWN_TX = "00000000000000000000000000000000000000000000000000000000000000aa";

// Blockstream's answer at the test chain's heights: 100002 at 0, 100003 at 1.
func atHeights(t : Text) : Text = t.replace(#text "\"block_height\":100002", "\"block_height\":0").replace(#text "\"block_height\":100003", "\"block_height\":1");

// The chain-stats' tx_count: the set keeps no history, so null.
func noTxCount(t : Text) : Text = t.replace(#text "\"spent_txo_sum\":0,\"tx_count\":6}", "\"spent_txo_sum\":0,\"tx_count\":null}");

type RealSet = { c : Chain.State; raw : RawBlocks.State; en : BlockEngine.Engine };

func fOf(c : Chain.State, txHex : Text) : Nat = switch (c.txIndexOf(internal(txHex))) {
  case (?(f, _)) f;
  case null Runtime.trap("no F for " # txHex);
};

// Blocks 100002 and 100003 at heights 0 and 1, and a set at 100003 (S = 1,
// no raw blocks: the raw upload starts above it) of 14xb's six UTXOs,
// added in F order as blocks add them, and of 100003's coinbase output.
func realSet() : RealSet {
  let (c, _) = realChain(B100002_HEADER, B100002_TXIDS_JSON, B100002_COINBASE);
  let h = Header.hexToBlob(B100003_HEADER);
  pushHeader(c, h);
  assert be(hashOf(h)) == B100003_HASH;
  switch (c.pushBody(hashOf(h), txidsOf(B100003_TXIDS_JSON), Header.hexToBlob(B100003_COINBASE))) {
    case (#ok _) {};
    case (#err e) Runtime.trap("100003's body: " # e);
  };
  let state = BlockEngine.new(UtxoSet.testConfig(12), { root = ""; count = 0; height = 1; hash = hashOf(h) });
  let log = UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, 1, hashOf(h));
  let en : BlockEngine.Engine = { state; log; index = DeletionIndex.forLog(log); ratesFrom = 0; onApply = BlockEngine.noApply; ahead = List.empty() };
  let script = switch (Address.toScript(Address.MAINNET, ADDR_14XB)) {
    case (?s) s;
    case null Runtime.trap("14xb's script");
  };
  assert shaHex(script) == SH_14XB;
  for ((t, vout) in [(T_71B3, 0), (T_21D2, 0), (T_74D6, 1), (T_563E, 0), (T_971A, 1), (T_B1EC, 0)].values()) {
    ignore state.set.add(SHA, fOf(c, t), vout, 5_000_000, script);
  };
  let (amount, cbScript) = switch (BlockEngine.parseIO(Header.hexToBlob(B100003_COINBASE))) {
    case (?io) io.outputs[0];
    case null Runtime.trap("100003's coinbase");
  };
  ignore state.set.add(SHA, fOf(c, T_5BAC), 0, amount, cbScript);
  { c; raw = RawBlocks.newState(1); en };
};

suite(
  "Esplora: the UTXO set's routes match Blockstream's answers",
  func() {
    test(
      "address and scripthash summaries, UTXO lists and their pages",
      func() {
        let s = realSet();
        func e(url : Text, status : Nat16, body : Text) = expectSet(s.c, s.raw, ?s.en, url, status, body);
        e("/api/address/" # ADDR_14XB, 200, noTxCount(ADDR_14XB_BS));
        e("/api/scripthash/" # SH_14XB, 200, noTxCount(SH_14XB_BS));
        // Upper-case hex finds the same record, and the key is echoed as
        // given, as by electrs.
        let upper = SH_14XB.toUpper();
        e("/api/scripthash/" # upper, 200, noTxCount(SH_14XB_BS).replace(#text SH_14XB, upper));
        // The lists: Blockstream's objects, newest (largest F) first.
        let bs = items(UTXOS_14XB_BS);
        assert bs.size() == 6;
        func list(idx : [Nat]) : Text = atHeights("[" # idx.map(func(i : Nat) : Text = bs[i]).values().join(",") # "]");
        let all = [3, 4, 5, 2, 0, 1]; // b1ec, 971a, 563e, 74d6, 21d2, 71b3
        for (base in ["/api/address/" # ADDR_14XB, "/api/scripthash/" # SH_14XB, "/api/scripthash/" # upper].values()) {
          let u = base # "/utxo";
          e(u, 200, list(all));
          e(u # "?limit=500", 200, list(all));
          e(u # "?limit=1000000", 200, list(all)); // UTXO_LIMIT at most
          e(u # "?limit=2", 200, list([3, 4]));
          e(u # "?limit=2&after=" # T_971A # ":1", 200, list([5, 2]));
          // Percent-encoded, as URLSearchParams sends the colon.
          e(u # "?limit=2&after=" # T_971A # "%3A1", 200, list([5, 2]));
          e(u # "?limit=2&after=" # T_971A # "%3a1", 200, list([5, 2]));
          e(u # "?%6cimit=%32", 200, list([3, 4]));
          e(u # "?after=" # T_74D6 # ":1&limit=10", 200, list([0, 1]));
          e(u # "?after=" # T_21D2 # ":0", 200, list([1]));
          e(u # "?after=" # T_71B3 # ":0", 200, "[]");
          e(u # "?limit=0", 200, "[]");
          e(u # "?limit=x", 400, "Invalid number");
          e(u # "?limit=-1", 400, "Invalid number");
          for (bad in [T_71B3, T_71B3 # ":", T_71B3 # ":x", "zz:0", T_71B3 # ":0:0", T_71B3 # ":4294967296", T_71B3 # "%3", T_71B3 # "%zz0", T_71B3 # "%FF0"].values()) {
            e(u # "?after=" # bad, 400, "Invalid after: expected <txid>:<vout>, the last UTXO of the page before");
          };
          // Cursors that aren't its UTXOs: spent (71b3:1, by 74d6), another
          // script's (100003's coinbase), past the set's vouts, an unknown
          // txid.
          for (gone in [T_71B3 # ":1", T_5BAC # ":0", T_71B3 # ":4294967295", UNKNOWN_TX # ":0"].values()) {
            e(u # "?after=" # gone, 400, "after=" # gone # " is not an unspent output of this address (spent since the page before?): start over");
          };
        };
        // Page by page, two at a time: each page's last is the next cursor.
        var after = "";
        let got = List.empty<Text>();
        label pages loop {
          let body = okSet(s.c, s.raw, ?s.en, "/api/scripthash/" # SH_14XB # "/utxo?limit=2" # after);
          if (body == "[]") break pages;
          let page = items(body);
          for (u in page.values()) got.add(u);
          // {"txid":"<txid>","vout":<vout>,...: split at the quotes.
          let parts = page[page.size() - 1].split(#char '\"').toArray();
          after := "&after=" # parts[3] # ":" # parts[6].trim(#predicate(func(c) = c == ':' or c == ','));
        };
        assert "[" # got.values().join(",") # "]" == list(all);
        // An address without UTXOs: zeros, an empty list.
        let none = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
        e("/api/address/" # none, 200, "{\"address\":\"" # none # "\",\"chain_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":null},\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,\"spent_txo_sum\":0,\"tx_count\":0}}");
        e("/api/address/" # none # "/utxo", 200, "[]");
        e("/api/address/" # none # "/utxo?after=" # T_71B3 # ":0", 400, "after=" # T_71B3 # ":0 is not an unspent output of this address (spent since the page before?): start over");
        // At or below S, no fee fields.
        assert not okSet(s.c, s.raw, ?s.en, "/api/block/" # B100003_HASH).contains(#text "extras");
      },
    );

    test(
      "outspends: whether spent, not by whom; stored transactions' outputs are known",
      func() {
        let s = realSet();
        func e(url : Text, status : Nat16, body : Text) = expectSet(s.c, s.raw, ?s.en, url, status, body);
        let os = items(OUTSPENDS_71B3_BS);
        e("/api/tx/" # T_71B3 # "/outspend/0", 200, os[0]);
        assert os[1].startsWith(#text "{\"spent\":true,");
        e("/api/tx/" # T_71B3 # "/outspend/1", 200, "{\"spent\":true}");
        // 71b3's bytes aren't stored (block 100002 is below the raw
        // upload): an output not in the set is spent as far as the set
        // knows, whether it exists or not (electrs: unspent), and the
        // outputs aren't counted.
        e("/api/tx/" # T_71B3 # "/outspend/2", 200, "{\"spent\":true}");
        e("/api/tx/" # T_71B3 # "/outspend/4294967295", 200, "{\"spent\":true}");
        e("/api/tx/" # T_71B3 # "/outspends", 404, "Outspends not available: the transaction's bytes aren't stored (the raw buffer keeps the newest 512 MiB of blocks: about 280 at 1.9 MB a block, fewer after a reorg), so its output count isn't known; /tx/:txid/outspend/:vout answers per output");
        // The coinbases are stored: 100003's output unspent, 100002's spent
        // (in block 142,621, Blockstream says; not in this set).
        e("/api/tx/" # T_5BAC # "/outspends", 200, "[{\"spent\":false}]");
        e("/api/tx/" # T_5BAC # "/outspend/0", 200, "{\"spent\":false}");
        e("/api/tx/" # T_5BAC # "/outspend/1", 404, "Transaction output not found");
        e("/api/tx/" # T_EF1D # "/outspends", 200, "[{\"spent\":true}]");
        // An unknown txid: unspent, and no outspends, as electrs.
        e("/api/tx/" # UNKNOWN_TX # "/outspend/0", 200, "{\"spent\":false}");
        e("/api/tx/" # UNKNOWN_TX # "/outspends", 404, "Transaction not found");
      },
    );

    test(
      "malformed input is electrs's 400 with or without a set; without one, 503",
      func() {
        let s = realSet();
        for (set in [?s.en, null].values()) {
          func e(url : Text, status : Nat16, body : Text) = expectSet(s.c, s.raw, set, url, status, body);
          for (route in ["", "/utxo"].values()) {
            for (a in ["14xb2HATmkBzrHf4CR2hZczEtjYpTh92d3", "xyz", "bc1qxyz"].values()) {
              e("/api/address/" # a # route, 400, "base58 error");
            };
            for (a in ["mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"].values()) {
              e("/api/address/" # a # route, 400, "Address on invalid network");
            };
            for (h in [SH_14XB.trimEnd(#char '4'), "zz" # SH_14XB.trimStart(#text "98"), SH_14XB # "00"].values()) {
              e("/api/scripthash/" # h # route, 400, "Invalid scripthash");
            };
          };
          for (route in ["/outspend/x", "/outspend/-1", "/outspend/4294967296"].values()) {
            e("/api/tx/" # T_71B3 # route, 400, "Invalid number");
          };
          e("/api/tx/abc/outspend/0", 400, "Invalid hex string");
          e("/api/tx/abc/outspends", 400, "Invalid hex string");
          e("/api/address/" # ADDR_14XB # "/txs", 404, "Address history is not kept (the explorer keeps the unspent outputs only): /address/:address/txs is not served");
          e("/api/scripthash/" # SH_14XB # "/txs/chain", 404, "Address history is not kept (the explorer keeps the unspent outputs only): /scripthash/:scripthash/txs is not served");
        };
        let none = "Unavailable: this canister has no UTXO set";
        for (url in ["/api/address/" # ADDR_14XB, "/api/address/" # ADDR_14XB # "/utxo", "/api/scripthash/" # SH_14XB, "/api/scripthash/" # SH_14XB # "/utxo", "/api/tx/" # T_71B3 # "/outspend/0", "/api/tx/" # T_5BAC # "/outspends", "/api/tx/" # UNKNOWN_TX # "/outspend/0"].values()) {
          expectSet(s.c, s.raw, null, url, 503, none);
        };
        expectSet(s.c, s.raw, null, "/api/blocks/tip/height", 200, "1");
      },
    );
  },
);

// --- The same routes on synthetic chains (support/World) -------------------

func wexpect(w : W.World, url : Text, status : Nat16, body : Text) = expectSet(w.chain, w.raw, ?w.eng(), url, status, body);

func wok(w : W.World, url : Text) : Text = okSet(w.chain, w.raw, ?w.eng(), url);

// The scripthash summary of `script`: `count` UTXOs worth `sum`.
func balance(w : W.World, script : Blob, count : Nat, sum : Nat) {
  let sh = shaHex(script);
  wexpect(w, "/api/scripthash/" # sh, 200, shSummary(sh, count, sum));
};

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);

func p2wsh(seed : Nat) : Blob = B.join(["\00\20", B.fill(32, seed)]);

suite(
  "Esplora: the UTXO set's routes on synthetic chains",
  func() {
    test(
      "fee fields above the snapshot's height only; a fork block has no record",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let b2 = w.fund(p2wpkh(2));
        let c1 = w.take(0);
        let c2 = w.take(0);
        let t1 = w.pay([c1], [(c1.amount - 1_000 : Nat, p2wpkh(3))], null, 0);
        let t2 = w.pay([c2], [(c2.amount - 5_000 : Nat, p2wpkh(4))], null, 1);
        let b3 = w.blockOf([t1, t2], p2wpkh(5), false);
        ignore w.upload(b3, 10, 1_000);
        w.notHalted();
        w.expectFees(b3, func(i) = if (i == 1) 1_000 else 5_000);
        // mempool.space's fields, from the record: its rates rounded down
        // to whole sat/vB, as Core's (the rates' format is the esplora
        // package's, tested there).
        let r = w.record(3);
        assert r.feeRates.any(func(x : Nat) : Bool = x % 1000 != 0);
        let whole = r.feeRates.map(func(x : Nat) : Text = (x / 1000).toText());
        let extras = ",\"extras\":{\"totalFees\":6000,\"medianFee\":" # whole[3] # ",\"feeRange\":[" # whole.values().join(",") # "]}";
        assert wok(w, "/api/block/" # be(b3.hash)).contains(#text extras);
        assert wok(w, "/api/blocks/3").contains(#text extras);
        assert wok(w, "/api/blocks").contains(#text extras);
        // A block of its coinbase alone: no fees.
        assert wok(w, "/api/block/" # be(b2.hash)).contains(#text ",\"extras\":{\"totalFees\":0,");
        // Below `ratesFrom`, the blocks begun before the rates followed
        // Core's rule: no `extras`, in both routes.
        w.ratesFrom := 4;
        assert not wok(w, "/api/block/" # be(b3.hash)).contains(#text "extras");
        assert not wok(w, "/api/blocks/3").contains(#text "extras");
        w.ratesFrom := 3;
        assert wok(w, "/api/block/" # be(b3.hash)).contains(#text extras);
        w.ratesFrom := 0;
        // A sibling of block 3 with its body: a fork block has no record
        // (the record at 3 is block 3's), so no size, weight or fee fields.
        let f3 = B.mkBlock(SHA, b2.hash, 3, [(1, p2wpkh(77))], [], false);
        B.add(SHA, w.chain, f3);
        let fork = wok(w, "/api/block/" # be(f3.hash));
        assert fork.contains(#text "\"tx_count\":1,");
        assert not fork.contains(#text "\"size\"") and not fork.contains(#text "\"weight\"") and not fork.contains(#text "extras");
        expect(w.chain, "/api/block/" # be(f3.hash) # "/status", 200, "{\"in_best_chain\":false,\"height\":3,\"next_best\":null}");
        assert wok(w, "/api/block/" # be(b3.hash)).contains(#text extras);
        // The same chain with the snapshot at block 3 (S = 3): the records
        // at or below S get no fee fields; size and weight stay.
        w.seat(BlockEngine.new(UtxoSet.testConfig(12), { root = ""; count = 0; height = 3; hash = b3.hash }), 3, b3.hash);
        for (b in [b2, b3].values()) {
          let j = wok(w, "/api/block/" # be(b.hash));
          assert j.contains(#text "\"size\":") and j.contains(#text "\"weight\":") and not j.contains(#text "extras");
        };
      },
    );

    test(
      "outspends of stored transactions: an unspendable output, a spent one, a vout past the last",
      func() {
        let w = W.World(12, 0);
        let b1 = w.fund(p2wpkh(1));
        let c = w.take(0);
        let opReturn : Blob = "\6a\04\de\ad\be\ef";
        let t = w.pay([c], [(1_000_000, p2wpkh(2)), (0, opReturn), (c.amount - 1_010_000 : Nat, p2wpkh(3))], null, 0);
        let b2 = w.blockOf([t], p2wpkh(4), false);
        ignore w.upload(b2, 10, 1_000);
        w.notHalted();
        let tx = "/api/tx/" # be(t.0.txid);
        wexpect(w, tx # "/outspends", 200, "[{\"spent\":false},{\"spent\":false},{\"spent\":false}]");
        wexpect(w, tx # "/outspend/1", 200, "{\"spent\":false}");
        wexpect(w, tx # "/outspend/3", 404, "Transaction output not found");
        wexpect(w, tx # "/outspend/4294967295", 404, "Transaction output not found");
        // Block 1's coinbase, spent by t.
        wexpect(w, "/api/tx/" # be(b1.txs[0].txid) # "/outspends", 200, "[{\"spent\":true}]");
        // Output 0 spent in block 3.
        let spent = w.takeWhere(func(x) = x.txid == t.0.txid and x.vout == 0, 1);
        let t3 = w.pay(spent, [(spent[0].amount - 500 : Nat, p2wpkh(5))], null, 1);
        let b3 = w.blockOf([t3], p2wpkh(4), false);
        ignore w.upload(b3, 10, 1_000);
        w.notHalted();
        wexpect(w, tx # "/outspends", 200, "[{\"spent\":true},{\"spent\":false},{\"spent\":false}]");
        wexpect(w, tx # "/outspend/0", 200, "{\"spent\":true}");
        wexpect(w, "/api/tx/" # be(b2.txs[0].txid) # "/outspends", 200, "[{\"spent\":false}]");
        // Block 2's and block 3's coinbases pay p2wpkh(4): newest first.
        balance(w, p2wpkh(4), 2, BlockEngine.subsidy(2) + 10_000 + BlockEngine.subsidy(3) + 500);
        balance(w, p2wpkh(2), 0, 0);
        let list = wok(w, "/api/scripthash/" # shaHex(p2wpkh(4)) # "/utxo");
        let first = "[{\"txid\":\"" # be(b3.txs[0].txid) # "\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":3,\"block_hash\":\"" # be(b3.hash) # "\"";
        assert list.startsWith(#text first) and list.contains(#text ("},{\"txid\":\"" # be(b2.txs[0].txid) # "\""));
      },
    );

    test(
      "a block above the newest applied one, then in progress: 503 for what the set hasn't applied",
      func() {
        let w = W.World(12, 0);
        for (_ in Nat.range(0, 3)) ignore w.fund(p2wpkh(1));
        let coins = w.takeWhere(func(_) = true, 3);
        let ts = Array.tabulate<W.Paid>(3, func(i) = w.pay([coins[i]], [(coins[i].amount - 1_000 : Nat, p2wpkh(11 + i))], null, i));
        let b4 = w.blockOf(ts, p2wpkh(2), false);
        // Block 4 is in the chain (header and txids), not uploaded.
        let later = "Unavailable: the UTXO set hasn't applied this transaction yet (block 4; the newest applied block is 3)";
        for (t in ts.values()) {
          wexpect(w, "/api/tx/" # be(t.0.txid) # "/outspend/0", 503, later);
          wexpect(w, "/api/tx/" # be(t.0.txid) # "/outspends", 503, later);
        };
        wexpect(w, "/api/tx/" # be(b4.txs[0].txid) # "/outspends", 503, later);
        // What it spends is still unspent; what it pays isn't there yet.
        for (i in Nat.range(0, 3)) {
          wexpect(w, "/api/tx/" # be(coins[i].txid) # "/outspend/0", 200, "{\"spent\":false}");
          balance(w, p2wpkh(11 + i), 0, 0);
        };
        balance(w, p2wpkh(1), 3, 3 * BlockEngine.subsidy(1));
        // Block 4 in progress: its transactions in one chunk, the call
        // paused after the coinbase and ts[0], in ts[1].
        let entries = b4.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        ignore B.get(B.pushStep(SHA, w.raw, w.chain, w.eng(), b4.hash, 0, entries, B.steps(4)));
        switch (BlockEngine.status(w.eng()).in_progress) {
          case (?p) if (p.applied != 2) Runtime.trap("applied " # p.applied.toText() # ", expected 2");
          case null Runtime.trap("nothing in progress");
        };
        // Before the cursor: answered. From it on: 503.
        wexpect(w, "/api/tx/" # be(b4.txs[0].txid) # "/outspends", 200, "[{\"spent\":false}]");
        wexpect(w, "/api/tx/" # be(ts[0].0.txid) # "/outspends", 200, "[{\"spent\":false}]");
        for (i in [1, 2].values()) {
          wexpect(w, "/api/tx/" # be(ts[i].0.txid) # "/outspend/0", 503, later);
          wexpect(w, "/api/tx/" # be(ts[i].0.txid) # "/outspends", 503, later);
        };
        // The scripts see the block's prefix.
        wexpect(w, "/api/tx/" # be(coins[0].txid) # "/outspend/0", 200, "{\"spent\":true}");
        wexpect(w, "/api/tx/" # be(coins[2].txid) # "/outspend/0", 200, "{\"spent\":false}");
        balance(w, p2wpkh(11), 1, coins[0].amount - 1_000);
        balance(w, p2wpkh(13), 0, 0);
        // The rest of the block: all of it answered.
        ignore B.drain(SHA, w.raw, w.chain, w.eng(), 1_000);
        w.notHalted();
        for (i in Nat.range(0, 3)) {
          wexpect(w, "/api/tx/" # be(ts[i].0.txid) # "/outspends", 200, "[{\"spent\":false}]");
          wexpect(w, "/api/tx/" # be(coins[i].txid) # "/outspend/0", 200, "{\"spent\":true}");
          balance(w, p2wpkh(11 + i), 1, coins[i].amount - 1_000);
        };
        balance(w, p2wpkh(1), 0, 0);
      },
    );

    test(
      "the set's states: loading, halted, in transition; the other routes keep working",
      func() {
        let sh = shaHex(p2wpkh(1));
        // Loading the snapshot.
        let l = W.World(12, 3);
        wexpect(l, "/api/scripthash/" # sh, 503, "Unavailable: the UTXO set is loading its snapshot (0 of 3 chunks loaded)");
        wexpect(l, "/api/blocks/tip/height", 200, "0");
        // Halted by the engine (a failed check, a reorg below the window).
        let h = W.World(12, 0);
        let h1 = h.fund(p2wpkh(1));
        h.engine.halt("a test's halt");
        for (url in ["/api/scripthash/" # sh, "/api/scripthash/" # sh # "/utxo", "/api/tx/" # be(h1.txs[0].txid) # "/outspends"].values()) {
          wexpect(h, url, 503, "Unavailable: the UTXO set halted: a test's halt");
        };
        wexpect(h, "/api/blocks/tip/height", 200, "1");
        // Halted by the raw upload (a reorg below its start height).
        let r = W.World(12, 0);
        ignore r.fund(p2wpkh(1));
        r.raw.halted := true;
        wexpect(r, "/api/scripthash/" # sh, 503, "Unavailable: the UTXO set halted: a reorg went below the raw upload's start height");
        // In transition: a longer branch displaces the newest applied block.
        let w = W.World(12, 0);
        let a1 = w.fund(p2wpkh(1));
        let a2 = w.fund(p2wpkh(2));
        balance(w, p2wpkh(2), 1, BlockEngine.subsidy(2));
        var prev = a1.hash;
        for (i in Nat.range(0, 2)) {
          let b = B.mkBlock(SHA, prev, 2 + i, [(1, p2wpkh(900))], [], false);
          B.add(SHA, w.chain, b);
          prev := b.hash;
        };
        let undone = "Unavailable: the UTXO set is in transition after a reorg (block " # be(a2.hash) # " is being undone)";
        for (url in ["/api/scripthash/" # sh, "/api/scripthash/" # shaHex(p2wpkh(2)) # "/utxo", "/api/tx/" # be(a1.txs[0].txid) # "/outspend/0"].values()) {
          wexpect(w, url, 503, undone);
        };
        wexpect(w, "/api/blocks/tip/height", 200, "3");
        // A2 is a fork block now: no record. A1 keeps its own.
        let j2 = wok(w, "/api/block/" # be(a2.hash));
        assert not j2.contains(#text "\"size\"") and not j2.contains(#text "extras");
        assert wok(w, "/api/block/" # be(a1.hash)).contains(#text "\"extras\":");
      },
    );

    test(
      "scripthashes whose keys collide (1-byte keys): each finds its own record, in either map",
      func() {
        let w = W.World(1, 0);
        let scripts = Array.tabulate<Blob>(40, func(i) = if (i % 2 == 0) p2wpkh(100 + i) else p2wsh(100 + i));
        // Collisions in both maps: a key is the scripthash's first byte.
        for (parity in [0, 1].values()) {
          let seen = VarArray.repeat<Bool>(false, 256);
          var collided = false;
          for (i in scripts.keys()) if (i % 2 == parity) {
            let k = Header.hexToBlob(shaHex(scripts[i]))[0].toNat();
            if (seen[k]) collided := true;
            seen[k] := true;
          };
          assert collided;
        };
        let blocks = scripts.map(func(s : Blob) : B.Blk = w.fund(s));
        for (i in scripts.keys()) {
          let (s, b) = (scripts[i], blocks[i]);
          balance(w, s, 1, BlockEngine.subsidy(b.height));
          let list = wok(w, "/api/scripthash/" # shaHex(s) # "/utxo");
          assert list.startsWith(#text ("[{\"txid\":\"" # be(b.txs[0].txid) # "\",\"vout\":0,\"status\":{\"confirmed\":true,\"block_height\":" # b.height.toText() # ",\"block_hash\":\"" # be(b.hash) # "\""));
          assert list.endsWith(#text (",\"value\":" # BlockEngine.subsidy(b.height).toText() # "}]"));
        };
        balance(w, p2wpkh(99), 0, 0);
        balance(w, p2wsh(99), 0, 0);
        w.checkInvariants();
      },
    );
  },
);

// --- Transactions with their spent outputs (step 1g) ----------------------

// Block 759,892 on a chain rooted at block 759,891 (so at height 1), the
// transactions it spends from seeded below the root, a set at the root of
// the outputs it spends, and the block uploaded and applied.
func real759892() : RealSet {
  let c = Chain.emptyForTestAt(Headers.KEY_SIZE);
  let seeded = List.empty<Blob>();
  for ((txid, _, _, _) in F759892.PREVOUTS.values()) {
    let t = internal(txid);
    if (seeded.all(func(x : Blob) : Bool = x != t)) seeded.add(t);
  };
  ignore c.seedTxidsForTest(seeded.toArray().map<Blob, (Blob, Nat)>(func(t) = (t, 0)));
  let root = Header.hexToBlob(F759892.PREV_HEADER);
  c.initRootAtForTest(SHA, root, 0, 0, UPLOADER);
  c.pushRootBodyForTest([B.fill(32, 759_891)]);
  let header = Header.hexToBlob(F759892.HEADER);
  pushHeader(c, header);
  let hash = hashOf(header);
  assert be(hash) == F759892.HASH;
  let txs = F759892.TXS.map<(Text, Text), B.Tx>(
    func((full, stripped)) {
      let f = Header.hexToBlob(full);
      let s = Header.hexToBlob(stripped);
      { full = f; stripped = s; txid = dSha(s); wtxid = dSha(f) };
    }
  );
  let txids = txs.map<B.Tx, Blob>(func(t) = t.txid);
  let wtxids = Array.tabulate<Blob>(txs.size(), func(i) = if (i == 0) B.zero32() else txs[i].wtxid);
  switch (c.pushBody(hash, txids, txs[0].stripped)) {
    case (#ok _) {};
    case (#err e) Runtime.trap("759,892's body: " # e);
  };
  let state = BlockEngine.new(UtxoSet.testConfig(12), { root = ""; count = 0; height = 0; hash = hashOf(root) });
  let log = UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, 0, hashOf(root));
  let en : BlockEngine.Engine = { state; log; index = DeletionIndex.forLog(log); ratesFrom = 0; onApply = BlockEngine.noApply; ahead = List.empty() };
  // The outputs it spends, in (F, vout) order as blocks add them.
  let outs = F759892.PREVOUTS.map<(Text, Nat, Nat, Text), (Nat, Nat, Nat, Blob)>(func((txid, vout, value, script)) = (fOf(c, txid), vout, value, Header.hexToBlob(script)));
  let sorted = outs.sort(func(a, b) = if (a.0 != b.0) Nat.compare(a.0, b.0) else Nat.compare(a.1, b.1));
  for ((f, vout, value, script) in sorted.values()) ignore state.set.add(SHA, f, vout, value, script);
  let raw = RawBlocks.newState(0);
  let blk : B.Blk = {
    header;
    hash;
    height = 1;
    txs;
    txids;
    wtxids;
    w = Bitcoin.merkleRoot(wtxids);
    reserved = Header.hexToBlob(F759892.RESERVED);
    committed = true;
  };
  ignore B.uploadRaw(SHA, raw, c, en, blk, 25, 1_000_000);
  switch (state.halted) { case (?why) Runtime.trap("halted: " # why); case null {} };
  { c; raw; en };
};

func p2pkh(seed : Nat) : Blob = B.join(["\76\a9\14", B.fill(20, seed), "\88\ac"]);

func p2tr(seed : Nat) : Blob = B.join(["\51\20", B.fill(32, seed)]);

// 32 bytes from `seed`: its SHA-256. The scripts of the collision tests
// below come from it, being many and distinct (p2wpkh's seeds repeat).
func seedHash(seed : Nat) : Blob {
  let d = Sha256.new(#sha256);
  d.writeBlob(B.le(seed, 8));
  d.sum();
};

// A P2WPKH script of `seed`.
func hashedP2wpkh(seed : Nat) : Blob = B.join(["\00\14", Array.tabulate<Nat8>(20, func(i) = seedHash(seed)[i]).toBlob()]);

// A script that is none of the templates: a long one, in the allocator.
func longScript(seed : Nat) : Blob = B.join(["\51", seedHash(seed), seedHash(seed + 1_000_000)]);

// The address key of `script` with 1-byte keys: its SHA-256's first byte.
func keyByte(script : Blob) : Nat8 = Header.hexToBlob(shaHex(script))[0];

// The first script `make(s)`, s from `from` on, whose 1-byte key isn't
// `k`.
func keyOff(make : Nat -> Blob, from : Nat, k : Nat8) : Blob {
  var s = from;
  while (keyByte(make(s)) == k) s += 1;
  make(s);
};

// The first script `make(s)` other than `script` with its 1-byte key.
func collider(make : Nat -> Blob, script : Blob) : Blob {
  let k = keyByte(script);
  var s = 0;
  while (make(s) == script or keyByte(make(s)) != k) s += 1;
  make(s);
};

// The script of the record at `script`'s first key (probe 0) in its map.
func scriptAtKeyOf(w : W.World, script : Blob, other : Bool) : ?Blob {
  let key = w.engine.set.addressKey(SHA, Header.hexToBlob(shaHex(script)), 0);
  do ? { w.engine.set.scriptOf(w.engine.set.recordAt(other, key)!) };
};

// The JSON `/tx/:txid` should answer for `t` of block `b`: the outputs it
// spent, `spent`, as the world knows them (amount and script, in input
// order; none for a coinbase), and the fee they leave.
func spentJson(w : W.World, t : B.Tx, spent : [(Nat, Blob)], b : B.Blk) : Text {
  let tx = switch (BitcoinTx.parse(t.full)) {
    case (#ok x) x;
    case (#err e) Runtime.trap(e);
  };
  var inSum = 0;
  for ((a, _) in spent.values()) inSum += a;
  var outSum = 0;
  for (o in tx.outputs.values()) outSum += o.value.toNat();
  let stored = switch (w.chain.byHashInternal(b.hash)) {
    case (?x) x;
    case null Runtime.trap("no block");
  };
  Json.tx(
    Address.MAINNET,
    {
      txid = t.txid;
      tx;
      prevouts = spent.map<(Nat, Blob), ?Types.TxOut>(func((value, script)) = ?{ value; script });
      fee = if (spent.size() == 0) 0 else inSum - outSum : Nat;
      status = #confirmed { blockHeight = b.height; blockHash = b.hash; blockTime = HeaderValue.timeOf(stored.value) };
    },
  );
};

func coinsSpent(coins : [W.Coin]) : [(Nat, Blob)] = coins.map<W.Coin, (Nat, Blob)>(func(c) = (c.amount, c.script));

func page(items : [Text], from : Nat, to : Nat) : Text = "[" # Array.tabulate<Text>(to - from : Nat, func(i) = items[from + i]).values().join(",") # "]";

suite(
  "Esplora: transactions with their spent outputs (step 1g)",
  func() {
    test(
      "pages of 25; every transaction as /tx/:txid; inputs of each script type",
      func() {
        let w = W.World(12, 0);
        func script(i : Nat) : Blob = switch (i % 4) {
          case 0 p2wpkh(i);
          case 1 p2wsh(i);
          case 2 p2pkh(i);
          case _ p2tr(i);
        };
        for (i in Nat.range(0, 31)) ignore w.fund(script(i));
        let coins = w.takeWhere(func(_) = true, 31);
        // Transaction 1 spends two coins, 2 to 30 one each; some with a
        // witness.
        let spent = List.empty<[W.Coin]>();
        let paid = List.empty<W.Paid>();
        spent.add([coins[0], coins[1]]);
        paid.add(w.pay([coins[0], coins[1]], [(coins[0].amount + coins[1].amount - 2_000 : Nat, p2wpkh(500)), (0, "\6a\01\07")], ?3, 0));
        for (i in Nat.range(2, 31)) {
          let c = coins[i];
          spent.add([c]);
          paid.add(w.pay([c], [(c.amount - 1_000 - i : Nat, script(600 + i))], if (i % 3 == 0) ?(i % 5 + 1) else null, i));
        };
        let b = w.blockOf(paid.toArray(), p2wpkh(700), true);
        ignore w.upload(b, 10, 1_000);
        w.notHalted();
        assert b.txs.size() == 31;
        let want = Array.tabulate<Text>(31, func(i) = if (i == 0) spentJson(w, b.txs[0], [], b) else spentJson(w, b.txs[i], coinsSpent(spent.at(i - 1 : Nat)), b));
        assert want[1].contains(#text "\"fee\":2000,");
        let base = "/api/block/" # be(b.hash) # "/txs";
        wexpect(w, base, 200, page(want, 0, 25));
        wexpect(w, base # "/25", 200, page(want, 25, 31));
        wexpect(w, base # "/50", 400, "start index out of range");
        wexpect(w, base # "/26", 400, "start index must be a multiple of 25");
        for (i in want.keys()) wexpect(w, "/api/tx/" # be(b.txs[i].txid), 200, want[i]);
        // A block of its coinbase alone: no prevout.
        let first = switch (w.chain.canonicalAt(1)) { case (?x) x; case null Runtime.trap("no block 1") };
        assert wok(w, "/api/block/" # be(first.hash) # "/txs").contains(#text "\"is_coinbase\":true,");
      },
    );

    test(
      "a deleted address record's script, after its key took another script (1-byte keys), in either map",
      func() {
        let w = W.World(1, 0);
        let a = hashedP2wpkh(1);
        let long = longScript(1);
        let ka = keyByte(a);
        // Every other script of the first map keeps off a's key, so that
        // nothing probes past a's record (a probed record isn't deleted).
        func pay20(seed : Nat) : Blob = keyOff(hashedP2wpkh, seed, ka);
        let aCol = collider(hashedP2wpkh, a);
        let longCol = collider(longScript, long);
        assert aCol != a and longCol != long;
        ignore w.fund(a);
        ignore w.fund(a);
        ignore w.fund(long);
        let xs = w.takeWhere(func(c) = c.script == a, 2);
        let ls = w.takeWhere(func(c) = c.script == long, 1);
        // Block 4: one of a's coins; its record stays.
        let t1 = w.pay([xs[0]], [(xs[0].amount - 1_000 : Nat, pay20(50))], null, 0);
        let b4 = w.blockOf([t1], pay20(60), false);
        ignore w.upload(b4, 10, 1_000);
        // Block 5: a's other coin and the long script's: both records go.
        let t2 = w.pay([xs[1]], [(xs[1].amount - 1_000 : Nat, pay20(51))], null, 1);
        let t3 = w.pay([ls[0]], [(ls[0].amount - 1_000 : Nat, pay20(52))], null, 2);
        let b5 = w.blockOf([t2, t3], pay20(61), false);
        ignore w.upload(b5, 10, 1_000);
        w.notHalted();
        let want1 = spentJson(w, t1.0, coinsSpent([xs[0]]), b4);
        let want2 = spentJson(w, t2.0, coinsSpent([xs[1]]), b5);
        let want3 = spentJson(w, t3.0, coinsSpent(ls), b5);
        func check() {
          wexpect(w, "/api/tx/" # be(t1.0.txid), 200, want1);
          wexpect(w, "/api/tx/" # be(t2.0.txid), 200, want2);
          wexpect(w, "/api/tx/" # be(t3.0.txid), 200, want3);
          wexpect(w, "/api/block/" # be(b5.hash) # "/txs", 200, "[" # spentJson(w, b5.txs[0], [], b5) # "," # want2 # "," # want3 # "]");
        };
        check();
        assert scriptAtKeyOf(w, a, false) == null and scriptAtKeyOf(w, long, true) == null;
        // The colliding scripts take the keys: the live records are theirs.
        ignore w.fund(aCol);
        ignore w.fund(longCol);
        assert scriptAtKeyOf(w, a, false) == ?aCol;
        assert scriptAtKeyOf(w, long, true) == ?longCol;
        check();
        w.checkInvariants();
      },
    );

    test(
      "the block in progress: its deletions are read, before the cursor answered, from it on 503",
      func() {
        let w = W.World(1, 0);
        let a = hashedP2wpkh(1);
        let ka = keyByte(a);
        func pay20(seed : Nat) : Blob = keyOff(hashedP2wpkh, seed, ka);
        let aCol = collider(hashedP2wpkh, a);
        assert aCol != a;
        ignore w.fund(a);
        ignore w.fund(a);
        ignore w.fund(pay20(100));
        let xs = w.takeWhere(func(c) = c.script == a, 2);
        let y = w.takeWhere(func(_) = true, 1)[0];
        // Block 4: t0 and t1 spend a's coins (t1 deletes its record and
        // pays aCol, which takes its key), t2 spends t1's output (deleting
        // aCol's record), t3 another coin.
        let t0 = w.pay([xs[0]], [(xs[0].amount - 1_000 : Nat, pay20(200))], null, 0);
        let t1 = w.pay([xs[1]], [(xs[1].amount - 1_000 : Nat, aCol)], null, 1);
        let c1 : W.Coin = { txid = t1.0.txid; f = w.nextF + 2; vout = 0; amount = xs[1].amount - 1_000 : Nat; script = aCol };
        let t2 = w.pay([c1], [(c1.amount - 1_000 : Nat, pay20(201))], null, 2);
        let t3 = w.pay([y], [(y.amount - 1_000 : Nat, pay20(202))], null, 3);
        let b4 = w.blockOf([t0, t1, t2, t3], pay20(203), false);
        // In one chunk, the call paused in t3: 8 steps are the coinbase's
        // output, t0's to t2's input and output, and t3's input.
        let entries = b4.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        ignore B.get(B.pushStep(SHA, w.raw, w.chain, w.eng(), b4.hash, 0, entries, B.steps(8)));
        switch (BlockEngine.status(w.eng()).in_progress) {
          case (?p) if (p.applied != 4) Runtime.trap("applied " # p.applied.toText() # ", expected 4");
          case null Runtime.trap("nothing in progress");
        };
        // The key holds nothing now: a's script comes from the deletion.
        assert scriptAtKeyOf(w, a, false) == null;
        let want = [
          spentJson(w, b4.txs[0], [], b4),
          spentJson(w, t0.0, coinsSpent([xs[0]]), b4),
          spentJson(w, t1.0, coinsSpent([xs[1]]), b4),
          spentJson(w, t2.0, coinsSpent([c1]), b4),
          spentJson(w, t3.0, coinsSpent([y]), b4),
        ];
        for (i in Nat.range(0, 4)) wexpect(w, "/api/tx/" # be(b4.txs[i].txid), 200, want[i]);
        let later = "Unavailable: the UTXO set hasn't applied this transaction yet (block 4; the newest applied block is 3)";
        wexpect(w, "/api/tx/" # be(t3.0.txid), 503, later);
        wexpect(w, "/api/block/" # be(b4.hash) # "/txs", 503, later);
        ignore B.drain(SHA, w.raw, w.chain, w.eng(), 1_000);
        w.notHalted();
        wexpect(w, "/api/tx/" # be(t3.0.txid), 200, want[4]);
        wexpect(w, "/api/block/" # be(b4.hash) # "/txs", 200, page(want, 0, 5));
      },
    );

    test(
      "across a reorg: 503 while in transition, then the new branch's transactions; the old ones are gone",
      func() {
        let w = W.World(12, 0);
        for (i in Nat.range(0, 3)) ignore w.fund(p2wpkh(1 + i));
        let fork = w.mark();
        let coins = w.takeWhere(func(_) = true, 1);
        let ta = w.pay(coins, [(coins[0].amount - 1_000 : Nat, p2wpkh(10))], null, 0);
        let a4 = w.blockOf([ta], p2wpkh(11), false);
        ignore w.upload(a4, 10, 1_000);
        w.notHalted();
        wexpect(w, "/api/tx/" # be(ta.0.txid), 200, spentJson(w, ta.0, coinsSpent(coins), a4));
        // Branch B from the same coin: another transaction, two blocks.
        w.back(fork);
        let again = w.takeWhere(func(_) = true, 1);
        assert again[0].txid == coins[0].txid;
        let tb = w.pay(again, [(again[0].amount - 3_000 : Nat, p2wpkh(20))], null, 7);
        let b4 = w.blockOf([tb], p2wpkh(21), false);
        let b5 = w.blockOf([], p2wpkh(22), false);
        let undoing = "Unavailable: the UTXO set is in transition after a reorg (block " # be(a4.hash) # " is being undone)";
        wexpect(w, "/api/tx/" # be(tb.0.txid), 503, undoing);
        wexpect(w, "/api/block/" # be(b4.hash) # "/txs", 503, undoing);
        wexpect(w, "/api/tx/" # be(ta.0.txid), 404, "Transaction not found");
        wexpect(w, "/api/block/" # be(a4.hash) # "/txs", 404, "Block transactions are served for the best chain's blocks only");
        // One step of the undo: still in transition.
        assert w.raw.step(w.chain, SHA, w.eng(), B.steps(1)) == null;
        assert w.log.undoing == ?a4.hash;
        wexpect(w, "/api/tx/" # be(tb.0.txid), 503, undoing);
        ignore B.drain(SHA, w.raw, w.chain, w.eng(), 1_000);
        assert w.log.undoing == null;
        wexpect(w, "/api/tx/" # be(tb.0.txid), 503, "Unavailable: the UTXO set hasn't applied this transaction yet (block 4; the newest applied block is 3)");
        ignore w.upload(b4, 10, 1_000);
        ignore w.upload(b5, 10, 1_000);
        w.notHalted();
        let want = spentJson(w, tb.0, coinsSpent(again), b4);
        wexpect(w, "/api/tx/" # be(tb.0.txid), 200, want);
        wexpect(w, "/api/block/" # be(b4.hash) # "/txs", 200, "[" # spentJson(w, b4.txs[0], [], b4) # "," # want # "]");
        wexpect(w, "/api/tx/" # be(ta.0.txid), 404, "Transaction not found");
        assert w.index.coveredFrom(w.log) == ?1;
      },
    );

    test(
      "where the answers stop: a block below the window, a block before the index began; coinbases at any height",
      func() {
        // A window of 3 blocks.
        let w = W.World(12, 0);
        w.window(3, UndoLog.RING_BYTES);
        for (i in Nat.range(0, 2)) ignore w.fund(p2wpkh(1 + i));
        let coins = w.takeWhere(func(_) = true, 1);
        let t = w.pay(coins, [(coins[0].amount - 1_000 : Nat, p2wpkh(10))], null, 0);
        let b3 = w.blockOf([t], p2wpkh(11), false);
        ignore w.upload(b3, 10, 1_000);
        wexpect(w, "/api/tx/" # be(t.0.txid), 200, spentJson(w, t.0, coinsSpent(coins), b3));
        for (i in Nat.range(0, 3)) ignore w.fund(p2wpkh(20 + i));
        assert w.log.floor == 3;
        wexpect(w, "/api/tx/" # be(t.0.txid), 404, "Transaction JSON not available: block 3 is older than the last blocks the UTXO set applied (its undo log's window, blocks 4 and up), whose spent outputs are kept; coinbases are served at any height");
        wexpect(w, "/api/block/" # be(b3.hash) # "/txs", 404, "Block transactions not available: block 3 is older than the last blocks the UTXO set applied (its undo log's window, blocks 4 and up), whose spent outputs are kept; coinbases are served at any height");
        wexpect(w, "/api/tx/" # be(b3.txs[0].txid), 200, spentJson(w, b3.txs[0], [], b3));

        // The index made after block 3 (step 1g's upgrade).
        let u = W.World(12, 0);
        for (i in Nat.range(0, 2)) ignore u.fund(p2wpkh(1 + i));
        let us = u.takeWhere(func(_) = true, 2);
        let t3 = u.pay([us[0]], [(us[0].amount - 1_000 : Nat, p2wpkh(10))], null, 0);
        let u3 = u.blockOf([t3], p2wpkh(11), false);
        ignore u.upload(u3, 10, 1_000);
        u.index := DeletionIndex.forLog(u.log);
        wexpect(u, "/api/tx/" # be(t3.0.txid), 404, "Transaction JSON not available: the deletion index covers no block yet (it began at step 1g's upgrade, with the next block the UTXO set applies)");
        ignore u.fund(p2wpkh(30));
        let older = "not available: block 3 is older than the deletion index, which covers blocks 4 and up (it began at step 1g's upgrade, and covers the whole window 100 blocks later)";
        wexpect(u, "/api/tx/" # be(t3.0.txid), 404, "Transaction JSON " # older);
        wexpect(u, "/api/block/" # be(u3.hash) # "/txs", 404, "Block transactions " # older);
        let t5 = u.pay([us[1]], [(us[1].amount - 1_000 : Nat, p2wpkh(12))], null, 1);
        let u5 = u.blockOf([t5], p2wpkh(13), false);
        ignore u.upload(u5, 10, 1_000);
        u.notHalted();
        wexpect(u, "/api/tx/" # be(t5.0.txid), 200, spentJson(u, t5.0, coinsSpent([us[1]]), u5));
        wexpect(u, "/api/tx/" # be(u3.txs[0].txid), 200, spentJson(u, u3.txs[0], [], u3));
        // A halted set.
        u.engine.halt("a test's halt");
        wexpect(u, "/api/tx/" # be(t5.0.txid), 503, "Unavailable: the UTXO set halted: a test's halt");
        wexpect(u, "/api/block/" # be(u5.hash) # "/txs", 503, "Unavailable: the UTXO set halted: a test's halt");
      },
    );
    test(
      "spent scripts over a reply: refused as they are read, before the JSON is built",
      func() {
        // 160 outputs of 9,990-byte long scripts (two coinbases: a raw
        // chunk holds about 1.4 MB), spent by one transaction: its bound
        // without them is about 38 KB, their hex 3.2 MB.
        let w = W.World(12, 0);
        for (half in Nat.range(0, 2)) {
          let payouts = Array.tabulate<B.Out>(80, func(i) = (1_000_000, B.join(["\51", seedHash(5_000 + 80 * half + i), B.fill(9_957, 80 * half + i)])));
          let first = w.nextF;
          let b = w.block(payouts, [], false);
          w.received(b.txs[0].txid, first, payouts);
          ignore w.upload(b, 10, 10_000_000);
          w.notHalted();
        };
        let coins = w.takeWhere(func(_) = true, 160);
        let t = w.pay(coins, [(160 * 1_000_000 - 10_000 : Nat, p2wpkh(9))], null, 0);
        let b2 = w.blockOf([t], p2wpkh(10), false);
        ignore w.upload(b2, 10, 10_000_000);
        w.notHalted();
        func refused(url : Text, what : Text) {
          let r = getSet(w.chain, w.raw, ?w.eng(), url);
          let body = bodyText(r);
          let prefix = what # " too large to serve: over ";
          if (r.status_code != 404 or not body.startsWith(#text prefix)) Runtime.trap("GET " # url # ": " # r.status_code.toText() # " " # body);
          let n = switch (body.stripStart(#text prefix)) {
            case (?rest) switch (Nat.fromText(Text.fromIter(rest.chars().takeWhile(func(c) = c != ' ')))) { case (?n) n; case null 0 };
            case null 0;
          };
          assert n > Esplora.MAX_BODY and n < Esplora.MAX_BODY + 20_000 + 40_000;
        };
        refused("/api/tx/" # be(t.0.txid), "Transaction JSON");
        refused("/api/block/" # be(b2.hash) # "/txs", "Block transactions JSON");
        // The coinbase, which spends nothing, is still served.
        assert wok(w, "/api/tx/" # be(b2.txs[0].txid)).contains(#text "\"is_coinbase\":true,");
      },
    );

    test(
      "block 759,892: /block/:hash/txs and /tx/:txid are Blockstream's answers, but for the height",
      func() {
        let s = real759892();
        func e(url : Text, status : Nat16, body : Text) = expectSet(s.c, s.raw, ?s.en, url, status, body);
        let want = F759892.TX_JSON.map<Text, Text>(func(t) = t.replace(#text ("\"block_height\":" # F759892.HEIGHT.toText()), "\"block_height\":1"));
        let all = page(want, 0, want.size());
        let base = "/api/block/" # F759892.HASH # "/txs";
        e(base, 200, all);
        for (start in ["/0", "/+0", "/x", "/-25", "/4294967296"].values()) e(base # start, 200, all); // not a u32: 0, as electrs
        e("/api/block/" # F759892.HASH.toUpper() # "/txs", 200, all);
        e(base # "/25", 400, "start index out of range");
        e(base # "/5", 400, "start index must be a multiple of 25");
        e(base # "/0/x", 404, "not found");
        e("/api/block/zz/txs", 400, "Invalid hex string");
        let unknown = "00000000000000000000000000000000000000000000000000000000000000aa";
        e("/api/block/" # unknown # "/txs/5", 404, "Block not found");
        for (i in F759892.TXS.keys()) {
          let txid = be(dSha(Header.hexToBlob(F759892.TXS[i].1)));
          e("/api/tx/" # txid, 200, want[i]);
        };
        assert s.en.index.coveredFrom(s.en.log) == ?1;
        // The fee fields: mempool.space's extras of block 759,892 (fetched
        // 2026-12-08) begin with these three, Core's getblockstats rates.
        // The rule before (by count, fee over vsize) gave a medianFee of
        // 6.347.
        let block = getSet(s.c, s.raw, ?s.en, "/api/block/" # F759892.HASH);
        assert block.status_code == 200;
        switch (block.body.decodeUtf8()) {
          case (?j) assert j.contains(#text ",\"extras\":{\"totalFees\":51025,\"medianFee\":9,\"feeRange\":[1,2,2,9,33,45,100]}");
          case null assert false;
        };
      },
    );

  },
);
