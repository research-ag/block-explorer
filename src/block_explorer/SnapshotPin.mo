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
  // coins of 111,297,063 transactions, cut by Snapshot.mo's formula into
  // 70,837 chunks of 11,011,578,047 bytes.
  public let PIN : ?Snapshot.Pin = ?{
    // f5135d88fee29eef31f34d89514aa60d034997707258237eaa6a1c39959d97d2
    root = "\f5\13\5d\88\fe\e2\9e\ef\31\f3\4d\89\51\4a\a6\0d\03\49\97\70\72\58\23\7e\aa\6a\1c\39\95\9d\97\d2";
    count = 70_837;
    height = 979_170;
    // Block 00000000000000000000c531daf8225a7daf13e1f78eb02c643a0c44eec89d43
    hash = "\43\9d\c8\ee\44\0c\3a\64\2c\b0\8e\f7\e1\13\af\7d\5a\22\f8\da\31\c5\00\00\00\00\00\00\00\00\00\00";
  };

};
