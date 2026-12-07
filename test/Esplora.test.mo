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

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Principal "mo:core/Principal";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";

import Header "mo:bitcoin-primitives/Header";
import MerkleBlock "mo:bitcoin-primitives/MerkleBlock";
import Chain "../src/block_explorer/Chain";
import Coinbases "../src/block_explorer/Coinbases";
import Esplora "../src/block_explorer/Esplora";
import Headers "../src/block_explorer/Headers";
import HeaderValue "../src/block_explorer/HeaderValue";
import RawBlocks "../src/block_explorer/RawBlocks";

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
        // Not a coinbase: no raw bytes.
        expect(c, "/api/tx/" # be(txids[4]) # "/hex", 404, "Raw transaction not stored (the raw buffer holds about the last 100 blocks)");
        expect(c, "/api/tx/" # be(txids[4]) # "/raw", 404, "Raw transaction not stored (the raw buffer holds about the last 100 blocks)");
      },
    );
    test(
      "block 100005 (1 tx)",
      func() {
        let (c, txids) = realChain(B100005_HEADER, B100005_TXIDS_JSON, B100005_COINBASE);
        assert txids.size() == 1;
        checkRealBlock(c, txids, B100005_HASH, B100005_TXIDS_JSON, B100005_COINBASE, B100005_PROOFS, "100005");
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
      "/tx/:txid: coinbases are Blockstream's JSON; other transactions, unknown txids and bad hex are not",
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
        expect(c, "/api/tx/" # be(txids[4]), 404, "Transaction JSON is served for coinbases only (other transactions need the outputs they spend)");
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
        expect(c, "/api/tx/" # unknown # "/outspends", 404, "not found");
      },
    );
  },
);
