// @testmode wasi
// A full chain built again twice: its first transaction keeps 100
// descendants at most, the versions that lose (Mempool.mo: `surplusOf`).
// A file of its own for the memory it takes (support/MempoolHarness).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Mempool "../src/block_explorer/Mempool";
import C "support/Clusters";
import H "support/MempoolHarness";

let { AMOUNT; setup; inOf; pay; out0; upload; expectOutcomes; inspect; has } = H.Harness();
let { chainFrom; raws; admitAll; counted } = C.Clusters();

suite(
  "a chain built again",
  func() {
    test(
      "a full chain built again twice from its second: the first has 100 descendants at most, the old ones go",
      func() {
        for (batch in [true, false].values()) {
          let s = setup(1);
          let (chain, _) = chainFrom(inOf(s.coins[0]), 64, 200);
          admitAll(s, chain);
          let from = out0(chain[0], AMOUNT - 200);
          var fee = 50_000;
          for (_ in Nat.range(0, 2)) {
            let first = pay([from], fee);
            let (rest, end) = chainFrom(out0(first, from.2 - fee), 62, 200);
            let again = [first].concat(rest);
            if (batch) {
              assert inspect(s, raws(again));
              admitAll(s, again);
            } else for (t in again.values()) admitAll(s, [t]);
            for (t in again.values()) assert counted(s, t);
            expectOutcomes(upload(s, [pay([end], 1_000).full]), [Mempool.CLUSTER_COUNT]);
            fee += 100_000;
          };
          assert s.pool.status().count <= 101 and s.pool.status().evicted > 0;
        };
      },
    );
  },
);
