// The UTXO snapshot that step 1d's upgrade pins (docs/utxo-set-spec.md,
// "Initial fill" and "Implementation stages", 1d): the RFC 6962 root over
// its chunks, the chunk count, and its height S and block hash (internal
// order). Made from our node's dumptxoutset at S by
// `scripts/utxo-snapshot.py records` and `cut`; anyone with a node can
// make it again and compare the root.
//
// null would mean no snapshot and no UTXO set (the canister as in step
// 1b). main.mo creates the set when this is set and the header chain has
// reached S (see there).

import Snapshot "Snapshot";

module {

  // dumptxoutset at 979,170 on 2026-12-07 (Bitcoin Core 26.2): 161,598,138
  // coins of 111,297,063 transactions, cut by Snapshot.mo's formula
  // (LOAD_LIMIT and MAX_CHUNK_BYTES for a load over several rounds) into
  // 5,687 chunks of 11,010,779,210 bytes.
  public let PIN : ?Snapshot.Pin = ?{
    // 24c0de82a11622506cbf2d878fae7f823c8f53a1b8276dc39067fc6ac9cf2656
    root = "\24\c0\de\82\a1\16\22\50\6c\bf\2d\87\8f\ae\7f\82\3c\8f\53\a1\b8\27\6d\c3\90\67\fc\6a\c9\cf\26\56";
    count = 5_687;
    height = 979_170;
    // Block 00000000000000000000c531daf8225a7daf13e1f78eb02c643a0c44eec89d43
    hash = "\43\9d\c8\ee\44\0c\3a\64\2c\b0\8e\f7\e1\13\af\7d\5a\22\f8\da\31\c5\00\00\00\00\00\00\00\00\00\00";
  };

};
