// The UTXO snapshot that step 1d's upgrade pins (docs/utxo-set-spec.md,
// "Initial fill" and "Implementation stages", 1d): the RFC 6962 root over
// its chunks, the chunk count, and its height S and block hash (internal
// order). Made from our node's dumptxoutset at S by
// `scripts/utxo-snapshot.py records` and `cut`; anyone with a node can
// make it again and compare the root.
//
// null: no snapshot, no UTXO set; the canister behaves as in step 1b.
// main.mo creates the set when this is set and the header chain has
// reached S (see there).

import Snapshot "Snapshot";

module {

  public let PIN : ?Snapshot.Pin = null;

};
