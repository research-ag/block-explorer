// @testmode wasi
// Tests for MerkleBlock: blockstream.info's `/tx/:txid/merkleblock-proof`
// for mainnet blocks 100002 (9 txs, so every level of its tree has a node
// that pairs with itself) and 100005 (1 tx), byte for byte; and, for
// blocks of every size from 1 to 17, each position's merkleblock read back
// by a port of bitcoind's CMerkleBlock deserialization and
// PartialMerkleTree::ExtractMatches.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";

import Header "../src/Header";
import MerkleBlock "../src/MerkleBlock";

func dSha(b : Blob) : Blob {
  let d = Sha256.new(#sha256);
  d.writeBlob(b);
  d.sumDouble();
};

func cat(a : Blob, b : Blob) : Blob = Array.tabulate<Nat8>(64, func(i) = if (i < 32) a[i] else b[i - 32]).toBlob();

// Display hex -> internal bytes.
func internal(hex : Text) : Blob = Header.reverse32(Header.hexToBlob(hex));

// Bitcoin's Merkle tree over `txids`: the levels, txids first and the root
// alone last, a node without a partner paired with itself.
func levelsOf(txids : [Blob]) : [[Blob]] {
  let out = List.singleton<[Blob]>(txids);
  var level = txids;
  while (level.size() > 1) {
    let l = level;
    level := Array.tabulate<Blob>((l.size() + 1) / 2, func(i) = dSha(cat(l[2 * i], if (2 * i + 1 < l.size()) l[2 * i + 1] else l[2 * i])));
    out.add(level);
  };
  out.toArray();
};

// bitcoind's CMerkleBlock deserialization and PartialMerkleTree::
// ExtractMatches: the header, the root the partial tree folds to, and the
// matched (position, txid) pairs. Traps on malformed input, including
// unused hashes or flag bytes.
func extract(b : Blob) : { header : Blob; root : Blob; matches : [(Nat, Blob)] } {
  var at = 0;
  func byte() : Nat { let v = b[at].toNat(); at += 1; v };
  func le(k : Nat) : Nat {
    var v = 0;
    var m = 1;
    var i = 0;
    while (i < k) { v += byte() * m; m *= 256; i += 1 };
    v;
  };
  func compactSize() : Nat {
    let p = byte();
    if (p < 0xfd) p else if (p == 0xfd) le(2) else if (p == 0xfe) le(4) else le(8);
  };
  func bytes(k : Nat) : Blob {
    let s = Array.tabulate<Nat8>(k, func(i) = b[at + i]).toBlob();
    at += k;
    s;
  };
  let header = bytes(80);
  let n = le(4);
  let nHashes = compactSize();
  let hashes = List.empty<Blob>();
  var i = 0;
  while (i < nHashes) { hashes.add(bytes(32)); i += 1 };
  let flagBytes = bytes(compactSize());
  if (at != b.size()) Runtime.trap("merkleblock: trailing bytes");

  func width(h : Nat) : Nat = (n + 2 ** h - 1) / (2 ** h);
  var height = 0;
  while (width(height) > 1) height += 1;
  var bitsUsed = 0;
  var hashesUsed = 0;
  let matches = List.empty<(Nat, Blob)>();
  func walk(h : Nat, p : Nat) : Blob {
    let flag = (flagBytes[bitsUsed / 8] >> (bitsUsed % 8).toNat8()) & 1 == 1;
    bitsUsed += 1;
    if (h == 0 or not flag) {
      let hash = hashes.at(hashesUsed);
      hashesUsed += 1;
      if (h == 0 and flag) matches.add((p, hash));
      return hash;
    };
    let left = walk(h - 1 : Nat, 2 * p);
    let right = if (2 * p + 1 < width(h - 1 : Nat)) walk(h - 1 : Nat, 2 * p + 1) else left;
    dSha(cat(left, right));
  };
  let root = walk(height, 0);
  if (hashesUsed != hashes.size()) Runtime.trap("merkleblock: unused hashes");
  if ((bitsUsed + 7) / 8 != flagBytes.size()) Runtime.trap("merkleblock: unused flag bytes");
  { header; root; matches = matches.toArray() };
};

// --- Real blocks -----------------------------------------------------------

let B100002_HEADER = "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf93";
let B100002_TXIDS = [
  "ef1d870d24c85b89d92ad50f4631026f585d6a34e972eaf427475e5d60acf3a3",
  "f9fc751cb7dc372406a9f8d738d5e6f8f63bab71986a39cf36ee70ee17036d07",
  "db60fb93d736894ed0b86cb92548920a3fe8310dd19b0da7ad97e48725e1e12e",
  "220ebc64e21abece964927322cba69180ed853bb187fbc6923bac7d010b9d87a",
  "71b3dbaca67e9f9189dad3617138c19725ab541ef0b49c05a94913e9f28e3f4e",
  "fe305e1ed08212d76161d853222048eea1f34af42ea0e197896a269fbf8dc2e0",
  "21d2eb195736af2a40d42107e6abd59c97eb6cffd4a5a7a7709e86590ae61987",
  "dd1fd2a6fc16404faf339881a90adbde7f4f728691ac62e8f168809cdfae1053",
  "74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20",
];
// blockstream.info's merkleblock-proof for the txid at each position.
let B100002_PROOFS : [(Nat, Text)] = [
  (0, "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf930900000005a3f3ac605d5e4727f4ea72e9346a5d586f0231460fd52ad9895bc8240d871def076d0317ee70ee36cf396a9871ab3bf6f8e6d538d7f8a9062437dcb71c75fcf9522db339c186c1149843a4848990e6ddb9a6065f4bc1422af53f4bc86f1b084a89189ff0316cdc10511da71da757e553cada9f3b5b1434f3923673adb57d83caac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb021f00"),
  (4, "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf9309000000055ef2374cf1cd1c0b8c1b795950c077fc571cca44866c375a1ed17ace665cfaaa4e3f8ef2e91349a9059cb4f01e54ab2597c1387161d3da89919f7ea6acdbb371e0c28dbf9f266a8997e1a02ef44af3a1ee48202253d86161d71282d01e5e30fe0301fe3c18cc89becbf0d7ce05bb11bae1dcf53b33678b3f0a47bec3a082cc90ac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb023b00"),
  (7, "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf9309000000055ef2374cf1cd1c0b8c1b795950c077fc571cca44866c375a1ed17ace665cfaaad403489f6b1a2f7de72c6e4573e1cc7ac15745518e42a0bf884f58dc48f455338719e60a59869e70a7a7a5d4ff6ceb979cd5abe60721d4402aaf365719ebd2215310aedf9c8068f1e862ac9186724f7fdedb0aa9819833af4f4016fca6d21fddac392c38af156d6fc30b55fad4112df2b95531e68114e9ad10011e72f7b7cfdb02ab00"),
  (8, "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf930900000002bc56aae9c0b9a19d49250c9bf9bf90b3c1ee3ac9096410a1eb179e1e92f90a66201f4587ec86b58297edc2dd32d6fcd998aa794308aac802a8af3be0e081d674013d"),
];

let B100005_HEADER = "0100000079cda856b143d9db2c1caff01d1aecc8630d30625d10e8b4b8b0000000000000b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f196367291b4d4c86041b8fa45d63";
let B100005_TXID = "63194f18be0af63f2c6bc9dc0f777cbefed3d9415c4af83f3ee3a3d669c00cb5";
let B100005_PROOF = "0100000079cda856b143d9db2c1caff01d1aecc8630d30625d10e8b4b8b0000000000000b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f196367291b4d4c86041b8fa45d630100000001b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f19630101";

suite(
  "MerkleBlock.encode",
  func() {
    test(
      "blocks 100002 and 100005: blockstream.info's bytes",
      func() {
        let header = Header.hexToBlob(B100002_HEADER);
        let levels = levelsOf(B100002_TXIDS.map(internal));
        // The tree's root is the header's.
        assert levels[levels.size() - 1 : Nat][0] == Array.tabulate<Nat8>(32, func(i) = header[36 + i]).toBlob();
        for ((pos, want) in B100002_PROOFS.values()) {
          let got = Header.bytesToHex(MerkleBlock.encode(header, levels, pos));
          if (got != want) Runtime.trap("100002 at " # pos.toText() # "\n  got:      " # got # "\n  expected: " # want);
        };
        assert Header.bytesToHex(MerkleBlock.encode(Header.hexToBlob(B100005_HEADER), levelsOf([internal(B100005_TXID)]), 0)) == B100005_PROOF;
      },
    );

    test(
      "1 to 17 txs: every position extracts to the root and the one txid",
      func() {
        let header = Array.tabulate<Nat8>(80, func(i) = i.toNat8()).toBlob();
        for (n in Nat.range(1, 18)) {
          let txids = Array.tabulate<Blob>(n, func(i) = dSha([n.toNat8(), i.toNat8()].toBlob()));
          let levels = levelsOf(txids);
          let root = levels[levels.size() - 1 : Nat][0];
          for (pos in txids.keys()) {
            let m = extract(MerkleBlock.encode(header, levels, pos));
            assert m.header == header;
            assert m.root == root;
            assert m.matches.size() == 1 and m.matches[0].0 == pos and m.matches[0].1 == txids[pos];
          };
        };
      },
    );
  },
);
