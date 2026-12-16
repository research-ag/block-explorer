// @testmode wasi
// Core's cluster limits on random transactions, the first ten seeds:
// support/ClusterRandom.

import { test; suite } "mo:test";
import Runtime "mo:core/Runtime";
import Random "support/ClusterRandom";

suite(
  "the cluster limits on random transactions, seeds 1 to 10",
  func() {
    test(
      "alone, in a batch, and by the definition: the same",
      func() {
        let t = Random.run(1, 11);
        // Enough of each: admitted, over the cluster limit, a family full,
        // and evicted for being over it.
        if (t[0] < 1_500 or t[1] < 60 or t[2] < 15 or t[5] < 400) Runtime.trap(debug_show t);
      },
    );
  },
);
