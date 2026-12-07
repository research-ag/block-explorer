# esplora

Esplora's HTTP API formats for Motoko: what its routes answer, byte for
byte, with no opinion about where the data comes from. All modules are
pure: no state.

The reference is electrs ([Blockstream/electrs](https://github.com/Blockstream/electrs),
branch `new-index`, `src/rest.rs`) as blockstream.info serves it. The tests
compare with blockstream.info's answers for real blocks and transactions.

Plain Bitcoin codecs (headers, transactions, scripts, addresses, the
merkleblock) are in the `bitcoin-primitives` package
([research-ag/bitcoin-primitives](https://github.com/research-ag/bitcoin-primitives));
this one holds only what is Esplora's.

## Modules

### `Types`

Plain records for what Esplora returns: `Block` (`/block/:hash`,
`/blocks`), `BlockStatus`, `Tx` (`/tx/:txid`: a transaction as
bitcoin-primitives' `Tx.parse` gives it, with its txid, fee and status;
for a coinbase only, for now), `TxStatus`, `MerkleProof`. Fields are named
after Esplora's, in lowerCamelCase. Hashes are 32 bytes in internal byte
order.

### `Json`

The writers, in electrs's field order and number formats: `block`,
`blocks`, `blockStatus`, `tx`, `txStatus`, `merkleProof`, and
`difficulty` (from the compact target, 8 decimals). `tx` derives
each script's disassembly (bitcoin-primitives' `Script.asm`), each
output's `scriptpubkey_type` (`ScriptType.of`) and address (on the
network given), and each input's `is_coinbase`; its tests are 20
coinbases chosen to cover every output type and disassembly case a
coinbase has had. `txids` writes `["<txid>",...]` straight
into one byte buffer of its exact size, as a block can have over 10,000.

### `Parse`, `Errors`

- `Parse.hash`: a 64-digit display hex hash (either case) to internal
  bytes; `Parse.nat`: decimal digits. Null on anything else, never a trap.
- `Errors.Error`: electrs's answers to a malformed parameter ("Invalid hex
  string", "Invalid number", 400) and to a lookup that finds nothing
  ("Block not found", "Transaction not found", ..., 404), with `status`
  and `text`.

### `ScriptType`

- `of(script)`: Esplora's `scriptpubkey_type` ("empty", "op_return",
  "p2pk", "p2pkh", "p2sh", "v0_p2wpkh", "v0_p2wsh", "v1_p2tr", "unknown").

## Where this differs from blockstream.info

On purpose, for a server that doesn't have every block's data:

- A `Block` field that is null is left out: `tx_count`, `size` and
  `weight` before the server knows them, and `previousblockhash` for
  genesis (electrs writes `null`).
- `difficulty` has exactly 8 decimals, rounded down (`14484.16236122`
  where electrs writes the f64 `14484.162361225399`).

```motoko
import Errors "mo:esplora/Errors";
import Json "mo:esplora/Json";
import Parse "mo:esplora/Parse";

// GET /tx/:txid/status, with `statusOf : Blob -> Types.TxStatus` your own.
let (status, body) : (Nat16, Text) = switch (Parse.hash(segment)) {
  case (?txid) (200, Json.txStatus(statusOf(txid)));
  case null (Errors.status(#invalidHex), Errors.text(#invalidHex));
};
```
