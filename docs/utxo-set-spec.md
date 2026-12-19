# UTXO set: specification

The block explorer's chain state beyond headers and txids: the live
Bitcoin UTXO set with address queries, its undo log, the block uploads
that feed it, the per-block and per-transaction records, the initial fill,
and the mempool that comes after. Long scripts are stored with the buddy
allocator, which [buddy-alloc-spec.md](buddy-alloc-spec.md) specifies.

Status: design decided 2026-12-05. Stage 1 was reviewed twice, on
2026-12-05 and 2026-12-06, and both reviews are folded in. It is built
in seven steps, 1a to 1g (see "Stage 1 in steps"). Step 1a was done on
2026-12-06; its packages stay on their branches. Stage 2, the mempool,
is split into seven steps, 2a to 2g (see "Stage 2 in steps"). Step 2a
was done on 2026-12-09; its package stays on its branch. Measurements
are in Appendix A, and the model of access paths and page counts in
Appendix B.

## Overview

The block explorer will keep the live Bitcoin UTXO set (unspent outputs only,
no spend graph) and serve address queries from it.

**Design (decided 2026-12-05): the address-linked UTXO set.** Each UTXO entry
points to an address record that holds the script once. Each address's UTXOs
form a doubly linked list through their entries. Appendix B compares this
with the alternatives and gives the page counts of every access path.

Everything is in stable-trie 0.2.0 `Map`s, with the additions below, plus
the buddy allocator for long scripts:

| Map | Key | Value | Root | Entries at 978,844 |
|---|---|---|---|---|
| UTXOs | 6 B | 18 B | 4^14 | 161,967,486 |
| UTXOs with vout ≥ 65,536 | 7 B | 18 B | 4 | 0 |
| Large amounts | 7 B | 8 B | 4 | 0 |
| Addresses with 20-byte payloads | 12 B | 37 B | 4^14 | 50,774,291 |
| Other addresses | 12 B | 49 B | 4^13 | 9,036,767 |

- **Arity 4 and 4-byte pointers** in every map. A map then holds at most
  2^31 leaves, so a leaf index fits in 31 bits.
- **Roots (decided 2026-12-05;** the model is in Appendix B, "Root
  sizes"):
  - **UTXOs, 4^14** (1 GiB, like the txid trie's): about one page fewer
    per lookup than 4^13, for 0.06 GB more. The larger root replaces most
    internal nodes.
  - **Addresses with 20-byte payloads, 4^14:** about half a page fewer per
    lookup than 4^13, for 0.62 GB more, with room to grow.
  - **Other addresses, 4^13:** about 0.4 page fewer per lookup than 4^12,
    for 0.17 GB more. 4^14 would buy only another 0.1 page, for 0.8 GB.

## UTXO entry

| Part | Size | Notes |
|---|---|---|
| Key | 6 B | The creating transaction's index F in the txid trie (4 B) + vout (2 B), scrambled with a reversible mix so keys spread like random ones (see "The key mix" below) |
| Amount | 6 B | The amount in the low 47 bits, the large-amount flag in bit 47 |
| Address | 4 B | Link to the address record |
| Previous and next | 4 + 4 B | Links to the neighbors in the address's list |

- **The key mix (settled in step 1a):** x = F + vout × 2^32, multiplied
  by an odd constant M mod 2^48, and stored big-endian.
  - **M** is 2^64 / φ cut to the key's width and made odd:
    `0x9e3779b97f4b` for the 6-byte key, and `0x9e3779b97f4a7d`, mod 2^56,
    for the 7-byte one. The inverse multiplies by M⁻¹.
  - **Why big-endian:** stable-trie indexes from a key's first bytes, and
    only a product's high bits depend on all of x.
- **Amount:** 47 bits, up to 2^47 − 1 satoshis (about 1,407,374 BTC). No
  output on the main chain has ever held more than 1M BTC. (The 2010
  value-overflow block, with two outputs of 92 billion BTC each, was
  orphaned.)
- **Large amounts:** consensus allows outputs up to 21M BTC, so larger
  amounts must still work.
  - **Such an output** sets the flag, and its full 8-byte amount goes into
    the large-amount map.
  - **Key:** the outpoint's 7-byte form (F + 3-byte vout, mixed mod 2^56),
    whichever UTXO map holds the entry.
  - **Why a flag:** unlike the vout, the amount isn't known before the
    lookup.
  - The map stays empty in practice.
- **Outputs with vout ≥ 65,536** go into the second UTXO map, with the 7-byte
  key and the same 18-byte value.
  - **No flag needed:** a lookup knows its vout, so it picks the map from
    the vout itself.
  - The map stays empty in practice: the largest vout in the set is 13,106.
  - **3 bytes always suffice:** a transaction can't reach 2^17 outputs. Its
    non-witness part is at most 1,000,000 bytes, and an output takes at
    least 9.
- **Links** are 4-byte stable-trie leaf indexes (see "stable-trie
  additions"). Bits 0–30 hold the leaf index and bit 31 the map:
  - **in the previous, next and oldest links:** set for the vout ≥ 65,536
    map;
  - **in the address link:** set for the map of other addresses.
- **Height and coinbase flag come from F, not stored:** validation needs
  the creating block's height (coinbase maturity, BIP68 relative
  locktimes) and whether the output is from a coinbase.
  - The txid trie keeps each txid's block height as its 3-byte value, and
    its entries are in index order. So `txTrie.get(F)` returns the txid
    and the height in one O(1) read.
  - `Chain.txidAtIndex` will change to return `(txid, height)`; today it
    drops the height. Its callers are the `txid_at_index` query in
    main.mo, which can keep its public type, and test/Chain.test.mo.
  - The output is from a coinbase exactly when F equals its block's first
    index, read from the header trie at that height
    (`HeaderValue.firstTxIndexOf`). That is one more O(1) read.

## Address record

**Key:** the first 12 bytes of the script's SHA-256, that is, of the
scripthash Esplora uses. Collisions are handled by probing (below).

**Value:**

| Field | Bytes |
|---|---|
| Type; bit 7 is the probed flag | 1 |
| Payload | 20 in the first address map, 32 in the other |
| Oldest UTXO (link); its "previous" link is the newest | 4 |
| Balance in satoshis | 8 |
| UTXO count | 4 |

**Types.** The type and the payload give the script back byte for byte:

| Type | Script | Payload |
|---|---|---|
| 0 | P2PKH: `76 a9 14 <20> 88 ac` | the 20-byte hash |
| 1 | P2SH: `a9 14 <20> 87` | the 20-byte hash |
| 2 | P2WPKH: `00 14 <20>` | the 20-byte hash |
| 3 | P2WSH: `00 20 <32>` | the 32-byte hash |
| 4 | P2TR: `51 20 <32>` | the 32-byte key |
| 5, 6 | P2PK, compressed key: `21 02 <32> ac` and `21 03 <32> ac` | the x-coordinate |
| 7–39 | any other script of 0–32 bytes (almost all `OP_12` witness programs today, see Appendix A); its length is the type − 7 | the script, zero-padded |
| 40 | any other script of 33–10,000 bytes: bare multisig, uncompressed P2PK, non-standard | allocator pointer (4) and length (2), both little-endian, then 26 zero bytes |

- **Types 0–2** go in the first address map, all others in the second. 41
  of the 128 values are used.
- **Templates are byte patterns,** not key checks. A P2PK whose key isn't
  on the curve is still type 5 or 6, and a script that matches a template
  never takes a length type. A 33-byte push that starts with anything but
  `02` or `03` matches no template, so that script is long (type 40).
- **Not stored at all:** OP_RETURN outputs, and scripts over 10,000 bytes
  (they can never be spent). Bitcoin Core leaves both out of its UTXO set
  too.
- **Long scripts** (type 40) go whole into the allocator, once per address.
  They're allocated when the record is created and freed when it's deleted,
  late (see the undo log).
  - **At 978,844:** 2,572,352 distinct long scripts, 267 MB of script in
    337 MB of blocks.
  - **The largest allocation** is 10,000 bytes, class 10 (16 KiB). It never
    makes runs.
  - **The allocator holds nothing else.** In the earlier layout of the
    allocator's simulations ([buddy-alloc-spec.md](buddy-alloc-spec.md),
    Appendix A), it also held 16-byte tails of P2TR and P2WSH
    scripts. These now fit in the record.

**Lists.** Each address's UTXOs form a circular doubly linked list, sorted
by outpoint (F, then vout), which is creation order.
- **Both ends are one read away:** `oldest` points to the smallest, and
  its previous link is the newest.
- **Why lists stay sorted:**
  - New outputs get the largest F, so they go at the newest end.
  - Undo re-inserts in place.
  - The snapshot is loaded in txno order.
  - The raw upload applies no block of a new branch until every displaced
    block is undone (see "Reorgs" under the undo log). The txid trie
    reuses the displaced blocks' F values earlier, in the header push, but
    no new entry is keyed by them before the undo is done.
- **Empty records:** a record can have count 0: a probed record, or one
  that undo re-created and hasn't refilled yet. Its `oldest` link is then
  undefined, may point at a freed and reused leaf, and is never followed.
- **Spending a UTXO:**
  - Remove the entry, and link its neighbors to each other.
  - Move `oldest` on if it was the oldest.
  - Subtract from the balance and the count.
  - Delete the record when its count reaches 0, unless it's probed.
- **Creating a UTXO:**
  - Hash the script, and find or insert the record.
  - Insert the entry. At count 0 it links to itself and becomes `oldest`;
    otherwise it goes between the newest and the oldest.
  - Add to the balance and the count.

**Collisions.** Accidental collisions in 12 bytes are negligible: about
10^-14 at 60M addresses. But anyone can find two scripts with the same key
in about 2^48 hashes, hours on a GPU, and pay to both. So:
- **Every find compares the script:** the type and the payload, and for
  long scripts the bytes in the allocator.
- **On a mismatch it probes:** key i is the first 12 bytes of
  SHA-256(scripthash ‖ i), with i one byte, for i = 1, 2, … It stops at a
  match or an absent key. Past i = 255 it traps; that can't be reached,
  since a chain of two collisions already costs far more than 2^48.
- **An insert sets the probed flag** on every record it passes. A probed
  record is never deleted: at count 0 it stays, empty. So no probe sequence
  ever has a gap.
- **Each flag set is logged** (a Probed record, see the undo log), and
  undo clears it. Otherwise undo could find a key occupied that the log
  says is free.
- **Without an attack this costs nothing,** and each collision costs its
  maker about 2^48 hashes and two outputs.

**Lookups:**
- **By address:** the address gives the script, and with it the map.
- **By scripthash:** every probe key derives from the scripthash, so the
  lookup follows the same sequence. It searches both maps, and checks that
  a record's script hashes to the full 32 bytes.

**What it serves:**
- **`/address/:address` and `/scripthash/:hash`:** the balance and the
  UTXO count. Esplora's `chain_stats` (funded and spent counts and sums,
  `tx_count`) and the `/txs` routes need the address history, which the
  explorer doesn't keep.
  - **Mapping:** `funded_txo_count` = the UTXO count, `funded_txo_sum` =
    the balance, `spent_txo_count` = `spent_txo_sum` = 0, and `tx_count`
    is null. Clients compute the balance as funded − spent, so it comes
    out right. The route's documentation says so.
  - **An address with no UTXOs** answers zeros, as Esplora does for an
    unknown one.
  - **`mempool_stats`:** the mempool's transactions that pay the script
    or spend from it (step 2e: those the ranking counts, and not one a
    block whose txids are complete holds), as electrs counts them; their
    `/txs/mempool` lists the newest 50.
- **The scripthash is plain SHA-256 hex,** not reversed as in Electrum.
  Checked on blockstream.info on 2026-12-05: the genesis address's script
  answers only in plain order.
- **`/address/:address/utxo` and `/scripthash/:hash/utxo`:** a walk of the
  list, newest first, in pages. Esplora has no paging (electrs caps the
  list, at 500 by default, and errors beyond it), so these are our own
  parameters:
  - **Parameters:** `limit` (at most a few hundred, bounded by the query's
    instruction budget) and `after`, a cursor `txid:vout` from the last
    item of the previous page.
    As built (1f): `limit` defaults to 500 and is cut to 500, electrs's
    cap, so an address with up to 500 UTXOs gets them all in one answer,
    as from electrs.
  - **Resuming:** one lookup in the UTXO map finds the cursor's entry. Its
    address link must point to the record being listed, or the cursor is
    rejected; that catches a cursor from another address. Then the walk
    continues.
  - **If that outpoint was spent** in the meantime, the client starts over.
  - **With the mempool** (2026-12-17): the outputs it spends are left
    out and those it funds listed, ahead of the set's (step 2e, "UTXO
    lists"). There a cursor spent only in the mempool still works.
  - **The largest address** holds 1,533,184 UTXOs, so its full listing
    takes many pages.
- **While the set is in transition** after a reorg, or halted, these
  routes answer "unavailable" (see "Reorgs" under the undo log).
  As built (1f): a 503 whose text says why, also while the snapshot
  loads.
- **They lag the header tip** by the raw upload's cursor, thousands of
  blocks during the catch-up. A status route reports the newest applied
  block, and the block in progress with its cursor.
- **Between the calls of one block** (about 10), they see the newest
  applied block plus a prefix of the next. The routes' documentation says
  so.

## stable-trie additions

The links need `Map` to expose leaf indexes, as `Enumeration` already
does. `Map.get` already takes a key and `Map.insert` returns a `Bool`, so
the additions have new names and nothing breaks. They are written
(step 1a) as stable-trie 0.2.1, in
[research-ag/stable-trie#32](https://github.com/research-ag/stable-trie/pull/32),
which was open and unpublished on 2026-12-06:

```motoko
public func insertLeaf(self : Map, key : Blob, value : Blob) : (Bool, Nat);
public func insertLeafChecked(self : Map, key : Blob, value : Blob)
  : Result.Result<(Bool, Nat), { #LimitExceeded }>;
public let lookupLeaf : (self : Map, key : Blob) -> ?(Blob, Nat);
public func keyAt(self : Map, index : Nat) : Blob;
public func valueAt(self : Map, index : Nat) : Blob;
public func setValueAt(self : Map, index : Nat, value : Blob);
```

- **`insertLeaf`** inserts or overwrites like `insert`, and returns
  whether the key was new, with the leaf index. An overwritten entry
  keeps its index.
- **`lookupLeaf`** returns the value with the leaf index.
- **`keyAt`** is needed because undo logs the keys of an entry's
  neighbors and address, and a listing returns each entry's outpoint.
- **An index out of range traps.** An index whose leaf was removed is
  not detected: `keyAt` and `valueAt` return a free or reused leaf's
  bytes, and `setValueAt` would overwrite the entry that reuses the
  leaf. So the set never keeps a link to a removed entry, and debug
  builds assert that a followed link's key decodes as expected.
- **The stored state's type is unchanged:** a persistent actor holding a
  `Map` gives the same `.most` with 0.2.0 and 0.2.1, and
  `moc --stable-compatible` passes both ways.

A leaf index stays valid while its entry lives. Step 1a verified this in
`internal/trie.mo` and pinned it with tests:
- leaves never move;
- a removal zeroes the leaf and puts it on a last-in, first-out free list;
- the pointer-size resize leaves the leaves region untouched and keeps the
  numeric value of every pointer.

Two more points:
- **A link is 4 bytes.** With 4-byte pointers a leaf index is below 2^31.
  Only a map resized to 5-byte pointers could pass that, once it holds
  more than 2^31 leaves.
- **A shrink bug, found on the way:** a pointer-size shrink left old
  bytes at the end of the nodes region, where later nodes are placed.
  [research-ag/stable-trie#33](https://github.com/research-ag/stable-trie/pull/33)
  fixes it, and #32 sits on it. The explorer never shrinks, so its
  deployed state isn't affected.

## Sizes at height 978,844

| Part | Size |
|---|---|
| UTXO map: 24-byte leaves 3.89, root and nodes 1.84 | 5.7 GB |
| Addresses with 20-byte payloads: 49-byte leaves 2.49, root and nodes 1.17 | 3.7 GB |
| Other addresses: 61-byte leaves 0.55, root and nodes 0.28 | 0.8 GB |
| Allocator: long scripts | 0.34 GB |
| **Total** | **about 10.6 GB** |

The earlier layout, without address queries ("Inline" in Appendix B), came
to 8.3 GB.

## Undo log (decided)

A reorg must put spent outputs back into the set. But an input names only
the outpoint it spends. Once the entry is removed, its value, its place in
its address's list and maybe its address record exist nowhere else. The
canister therefore keeps a log of the changes each of the last 100
canonical blocks made:

| Record | Size | Content |
|---|---|---|
| Added | 1 + 6 B | Flags; the key of an output the block added |
| Removed | 1 + 36 B | Flags; the entry's key (6) and amount (6), its address's key (12), and the keys of its previous and next UTXO (6 + 6) |
| Address deleted | 1 + 33 or 1 + 45 B | Flags; the record's key (12), type (1) and payload (20 in the first address map, 32 in the other) |
| Probed | 1 + 12 B | Flags; the key of a record whose probed flag an insert set |

- **Flags:**
  - the record's kind;
  - which address map;
  - which keys are 7-byte keys of the vout ≥ 65,536 map (each adds a
    byte);
  - a large amount (the amount is then 8 bytes);
  - whether the entry was its address's oldest.

  As built (1e): the kind is bits 0–1; then the address map (bit 2), a
  7-byte key for the entry and for each neighbor (bits 3–5), the 8-byte
  amount (bit 6, for 2^47 or more) and `oldest` (bit 7).

  An address's only UTXO has itself as both neighbors.
- **Keys, not leaf indexes:** a re-inserted entry or a re-created record
  takes the leaf on top of the free list. That is its old leaf only if
  it was the last one removed, so leaf indexes saved in the log could go
  stale. Undo finds neighbors and addresses by key (Appendix B, path 4).
- **Order:** records are appended in the order the changes are made, and
  undo replays a block's log in reverse. So whenever a record is undone, the
  set is exactly as it was right after that change:
  - **Added:** the entry is its address's newest. Undo removes it, unlinks
    it and subtracts it. It deletes the record if the count reaches 0 and
    the record isn't probed, and then frees the record's long script at
    once.
  - **Removed:** the neighbors in the log are live and adjacent. Undo
    re-inserts the entry, links it between them, restores `oldest` if it
    was the oldest, and adds it back.
  - **Address deleted:** its key is free. A record inserted there later
    was removed by undoing its Added records, and a probed flag set on it
    later was cleared by its Probed record. Undo re-creates the record
    with count 0. The Removed records logged before it, which undo
    replays next, refill it.
  - **Probed:** undo clears the record's probed flag. An insert logs it
    before the Added record of its entry, so the entry is gone by then.
  - **An output created and spent in the same block** appears as Added
    followed by Removed, and the reverse replay handles it without a
    special case.
  - **Exactness:** apply then undo gives back the same set: every key,
    amount, address record and flag, and every list in the same order.
    Leaf indexes and the allocator's layout can differ, so tests compare
    full dumps with links resolved to keys.

  The case Probed records fix needs one colliding pair A, B with key K0,
  possibly across three blocks: A's last UTXO is spent and A deleted; an
  output pays B, which lands at K0; an output pays A again, passes B
  (setting its flag) and lands at K1. Without the log, undoing B leaves it
  at K0, probed and empty, and re-creating A finds K0 occupied.
- **Long scripts are freed late:**
  - **While the block is in the window,** the long script of an address it
    deleted stays allocated.
  - **Undo** re-creates the record with the same pointer, so the log
    holds no script bytes.
  - **Undoing a block** drops its pending frees, because the records it
    re-creates use those scripts again.
- **Size:**
  - **Per block:** about 7,500 Added, 8,000 Removed and 3,700
    Address-deleted records (measured, Appendix A), about 0.52 MB.
    Step 1e's run measured 0.49 MB a block on six mainnet blocks.
    Probed records need a deliberate collision and don't count.
  - **For 100 blocks:** about 52 MB.
  - **Worst case:** a block's non-witness part is at most 1 MB, so it has
    at most about 24,400 inputs. If each empties its address, that's
    Removed plus Address deleted, about 83 B per input: about 2 MB per
    block, and 200 MB if every block in the window were like it.
- **Storage:** on the heap, but as a few large objects per block, not one
  per record: each block's log is a list of fixed-size byte chunks (say
  64 KiB `[var Nat8]`), or all logs share a Region used as a ring. About
  19K records per block, 1.9M for the window, would otherwise make the
  incremental GC's work grow with the window.
  - **Built (1e): the ring.** All logs share one Region of 256 MiB
    (`UndoLog.RING_BYTES`), above 101 worst-case logs of about 2.1 MB.
    Positions are absolute (bytes written since the ring was made); a
    position's offset is the position mod the ring's size. Each block's
    log header is one heap object.
  - **If the ring would overwrite the oldest log,** that log leaves the
    window early, as a drop (below). With 256 MiB it takes more than 100
    blocks near the worst case in a row.
- **Per-block header of a log:**
  - the block's hash (see "Reorgs" below);
  - each transaction's start offset in the log, so the Removed record of
    any input is found without a scan (see "Spent outputs of recent
    transactions" below);
  - the block's pending long-script frees.
- **Window:** the logs of the last blocks the raw upload applied, at most
  100: heights `floor` + 1 to c, where c is the newest applied block. It's
  measured from the raw upload's cursor, not the header tip, so during the
  catch-up it lies far below the tip.
  - **Each applied block adds a log.** The oldest leaves the window once
    the block is more than 100 deep: its pending long scripts are freed,
    then the log is discarded.
  - **`floor`** is the height of the last block that left the window. At
    first it is the newest applied block at the upgrade that switches the
    log on (step 1e). It's set before that block's first
    free: a block counts as gone from the moment its drop starts. The set
    can undo down to `floor` and no further. After an undo c is lower but
    `floor` isn't, so the window is then shorter than 100.
  - **Drops are budgeted:** a free is one page write, about 160K
    instructions. A block that empties many bare-multisig addresses
    (Stamps and Counterparty use them heavily) can leave up to about 24K
    frees, about 3.8B. So frees run from a cursor, in the steps of the
    chain that applies (see "Storing apart from applying" under "Block
    uploads"): after the undo steps, before applying, as many as fit the
    step's 1.8B, by the instruction counter, not by an estimate. The
    uploads don't wait for them. Normally there are few frees.

    Header pushes never drop logs.
  - **As built (1e):** the log keeps `floor` and its block's hash
    (`floorHash`), the logs at `floor` + 1 to `floor` + `count` by height,
    and a queue of the frees of dropped logs with a cursor into it. The
    block in progress has a log too, the newest. When a block completes,
    the logs beyond 100 are dropped, so with a block in progress there
    are 101. The step that completes a block does frees after it.
- **Per-block counters** (fees, sizes) are stored per block and are simply
  dropped on undo.
- **Spent outputs of recent transactions.** `/tx/:txid` and
  `/block/:hash/txs` show each input's spent output (amount, script,
  address) for the blocks in the window. The Removed record holds the
  amount, but it names the address only by its 12-byte key, and by the
  time of the query that record may be deleted, or its key may hold
  another, colliding script.
  - **The rule:** the script for key K at log position t is the payload
    of the first "Address deleted K" after t within the window, or else
    the live record at K. A key can't change owner without a logged
    deletion, and probed records are never deleted.
  - **An index of in-window deletions,** key → log positions: about 370K
    entries (3,700 per block), at most 24K for one block. It's kept flat,
    like the log, not as a map of small objects:
    - **per block,** one byte buffer of (key, log offset) pairs, 16 B
      each, sorted by key when the block completes;
    - **the block in progress** keeps one sorted run per call, and they
      are merged at its end;
    - **a lookup** binary-searches the block of t, then each later block
      in order, and takes the first hit;
    - **sorting and merging** count in the call's cost (under 50M for 24K
      entries). Undoing or dropping a block discards its buffer.
    - **As built (1g):** the block in progress keeps its entries in an
      ordered map, not in runs: an insert is about 16K instructions, and
      the block's end walks the map once into the sorted buffer, with no
      sort or merge: 20M at 3,700 entries, 122M at 24,000 (measured, more
      than the 50M modeled). Beside each buffer, a Bloom filter of the
      block's keys, 2^18 bits (32 KiB), two bits a key, set as entries are
      added: a lookup skips the blocks whose filter rules the key out, so
      a key that no block of a full window deleted costs 39K, not the 846K
      of 100 binary searches. The index is a stable variable of its own,
      `spentIndex`, beside the log (`UndoLog.State` can't gain a field
      without a migration).
  - **Finding an input's record:** the transaction's start offset in its
    block's log, then its inputs' Removed records in input order. Every
    input logs exactly one Removed record; Address deleted records follow
    their Removed record.
    As built (1g): when the record right after an input's Removed record
    is the Address deleted record of its key (the input emptied its
    address, as most do), that is the first deletion after it, and no
    lookup is made.
  - **Long scripts** are still allocated: a deletion's frees wait until
    its block leaves the window, which is after any earlier block has
    left it.
  - **Without the index and the offsets,** a 1,000-input transaction
    would scan about 370K records per input, far past a query's budget.
- **Reorgs (decided 2026-12-05, revised after review):**
  - **The header push switches the chain at once.** `Chain.maybeReorg`
    truncates the txid trie in `beforeRollback` and re-indexes the new
    branch's known bodies in `append`, all inside the push. So the
    displaced blocks' F values are reused at once, while the set still
    holds the old branch's (F, vout) keys until the undo is done. Undo
    itself works by key and never reads the txid trie.
  - **The rule:** the raw upload compares the newest applied block's hash,
    kept in its log, with the canonical hash at that height. While they
    differ, or the chain no longer reaches that height, it undoes that
    block, newest first. It applies a block only when they match. The
    newest applied block can be one that is only partly applied.
  - **A block is undone whole.** The rule is evaluated only between
    blocks, never inside one:
    - **The mark:** a persistent `undoing` field holds the hash of the
      block being undone. A call of the wtxid or the raw upload sets it
      when it first finds the newest applied block not canonical, before
      it changes anything else. That includes dropping a partly applied
      block's wtxids or cursor.
      As built (1e), every update that syncs the set sets it, the header
      pushes included (they sync since 1d, see "Reorgs deeper than the
      window"), so the mark is stored by the push that makes the reorg;
      a query computes it on its own copy. The newest log is the newest
      applied block or the block in progress, whichever is higher.
    - **A marked block is undone to its start,** whatever the chain does
      meanwhile. Then the mark is cleared and the rule is evaluated
      again.
    - **Why:** a block can't be finished from the middle of its undo. Its
      accumulators and wtxids are gone, and an undo step can stop where
      the forward path never does. Without the mark, a switch back
      (A → B → A) after one undo step would make the half-undone block
      look canonical again, and the raw upload would build on it.
  - **What the rule then covers:**
    - **another reorg during the undo:** the marked block is finished
      first, then the rule decides again;
    - **a reorg back (A → B → A):** the undo stops at the first block
      boundary where the newest applied block is canonical again, and the
      undone blocks are applied again;
    - **a partly applied block or transaction:** undone from its partial
      log in the same way.
  - **No log left:** if the newest applied block isn't canonical and its
    log is gone (c is at `floor`), the call sets `halted` (see below).
  - **Undo runs in steps:** undoing a block touches about 150K pages
    (Appendix B), several messages' worth. It runs from a cursor inside
    the log, in the steps of the chain that applies (see "Storing apart
    from applying" under "Block uploads"), started by the header push
    that sets the mark. A step ends only between two inputs or outputs,
    never between an Address deleted record and its Removed record.
  - **In transition** means: the mark is set, or the newest applied
    block's hash isn't canonical. Then every route that reads the UTXO
    set, the address maps, the per-block records or the undo log answers
    "unavailable": addresses, scripthashes, UTXO lists, outspends, the
    spent outputs in `/tx`, and block size, weight and fees. The check is
    the mark plus one log hash against one header. Header, txid and
    status routes keep working.
  - **The state of the wtxid and raw uploads is keyed by block hash,** not
    height: the wtxids, W and the reserved value, the in-progress cursor
    and midstate, and the raw-buffer entries. A reorg then can't check one
    block's bytes against another block's hashes.
- **Reorgs deeper than the window (decided 2026-12-05): halt.** The header
  chain's rules handle reorgs of any depth, but the set can undo only the
  blocks in its window.
  - **When:** after `storeAndMaybeReorg` returns, the push compares the
    new `ReorgEvent`'s `common_height` with `floor` (see "Window"). A
    fork point below `floor` halts. Not c − 100: after an undo the window
    is shorter, and a second reorg could otherwise pass the check and run
    out of logs.
    - **As built (1e): by the floor's hash.** Every call that syncs the
      set (each header push, and every upload call) checks that the
      canonical block at `floor` is still `floorHash`; if it isn't, or the
      chain no longer reaches `floor`, the fork point is below `floor`, and
      the set halts. Same rule, without a `ReorgEvent`, at the cost of
      one header lookup. `push_headers` syncs after each header that
      reorgs (since 1d), so a batch that switches A → B → A halts at B
      when B's fork point is below `floor`.
  - **A reorg too deep for one push** never gets here. The push truncates
    and re-indexes every displaced block in one message, about 1.8B
    instructions each (measured in step 1a). Past about 15–21 full blocks
    it traps: the 40B cap and the 2 GiB limit on stable memory accessed
    in one message bind at about the same point. It's rolled back and
    refused every time: the explorer stays on the losing branch, keeps
    answering, and `halted` is never set. This is today's code (`beforeRollback`, one
    `Enumeration.removeLast` per txid). An incremental rollback would fix
    it and remove the DTS exception; that's a separate decision (open).
  - **What happens:** the push completes, with the headers stored and the
    chain switched, and sets a persistent `halted` flag. No trap is
    needed, because the check runs after the switch.
  - **Scope (narrowed after review):** `inspect` rejects wtxid and raw
    uploads, and every route that reads the set, the undo log or the
    per-block records answers "halted". Header pushes, the txid upload and
    the header and txid routes keep running: they stay correct
    after any reorg, and a recovery needs the header chain and the txid
    trie current. (First decided: every update and every query traps.)
  - **Status:** a `status` query that never traps reports `halted`,
    whether the set is in transition, the newest applied block, the block
    in progress and the raw upload's cursor.
  - **Recovery** is manual: an upgrade that rebuilds the set from a new
    snapshot. Regions can't be freed, and neither stable-trie's `Map` nor
    buddy-alloc can be cleared. Open:
    - allocate new Regions, leaving about 10.6 GB unused, about $55 a
      year; or
    - add incremental clear APIs to both. Zeroing a 4^14 root alone is
      about 262K page writes, a few dozen calls.
  - **Not counted:** a reorg above the last applied block, for example
    during the catch-up, doesn't touch the set.

## Block uploads and the mempool (decided)

**The chain path takes nothing on the mempool's word.** Every
transaction of every block above the start height (see "Stage 1 in
steps" under "Implementation stages") is uploaded by a dedicated body
uploader, in full with its witness, or as a placeholder for one the
canister's mempool holds (since 2026-12-14: see "Transactions from the
mempool" below). Either way its bytes hash to the block's wtxid at its
position, which the header commits to. The UTXO set, the block
statistics and the raw-transaction buffer of the last 100 blocks are
built only from these bytes. The mempool is a separate, optional view: it
can be dropped, rebuilt or never built without affecting chain state (a
placeholder for a transaction it doesn't hold is refused, and the
uploader sends the transaction whole), and the uploader stays stateless.

**Every update repeats the checks of its `inspect`.** `inspect_message`
runs only for ingress messages, on one replica. A call from another
canister never passes through it. So `inspect` only saves cycles, by
rejecting bad uploads before the canister pays for them. Wherever this
document says "`inspect` rejects", the update rejects the same message
too: a wrong or unexpected piece, a chunk over the limit, an upload while
halted or while `continue` work is pending, a wtxid chunk too far
ahead, a snapshot chunk with a bad proof. The existing code already works
this way (main.mo, `Chain.validate*`).

**Three uploads per block.** Merkle proofs cover only hash arrays; raw
transactions are checked by equality against hashes already stored for
their position. (They are the txid, the wtxid and the raw upload. "Stage"
in this document always means an implementation stage.)

1. **Txids** (the existing chunked body upload, unchanged): verified
   against the header's merkle root and added to the txid trie. The
   coinbase is stored witness-stripped, as today.
2. **Wtxids:** the same chunked upload as the txids, with the witness
   root W as the root.
   - **Its own verifier:** Chain's state has one `chunkVerifier`, for the
     one txid upload in progress. The txid upload runs at the tip while
     the wtxid upload runs behind it, so the wtxid upload gets a second
     instance, and its upload in progress is keyed by block hash.
   - **The first chunk carries W and the coinbase's witness reserved
     value.** The canister checks SHA256d(W ‖ reserved value) against the
     commitment in the stored coinbase, and the two values go into the
     per-block record (see "Per-block record" below).
   - **The commitment** is the 32 bytes after `6a24aa21a9ed` in the
     coinbase's last output that matches it (BIP141: the highest index
     wins). `Coinbases.witnessCommitted` only answers yes or no, so it
     gets a sibling that returns the bytes.
   - **Precondition:** the block's coinbase is stored, that is,
     `coinbaseBackfillCursor` is above the block's height.
   - **The tree** has the same shape as the txid tree. Its leaf count is
     the block's transaction count from the txid upload, and the
     coinbase's wtxid is zero. Both are checked, because a merkle root
     alone doesn't prove that the leaves are leaves:
     - **First chunk:** `wtxids[0]` must be 32 zero bytes. An inner node
       is never zero, so this fixes the tree's depth. (The txid path does
       the same with the coinbase.)
     - **Last chunk:** the count must equal the block's transaction
       count. Otherwise the upload is dropped and restarts at 0.
   - **Blocks without a witness commitment skip this upload.** They may
     contain no witnesses, so every wtxid equals its txid.
   - **Storage:** the wtxids, 32 B per transaction, are kept on the heap,
     keyed by block hash, only until the raw upload has checked the block.
     The wtxid upload runs at most 6 blocks ahead of the raw upload,
     about 0.8 MB at 4,050 transactions a block, and `inspect` rejects a
     wtxid chunk beyond that. Entries whose block is no longer canonical
     are dropped by the next call of either upload. A chunk holds up to
     about 10,000 wtxids, like a txid chunk.
3. **Raw transactions, with witnesses, in block order:**
   - **Each transaction is checked by hashing.** Its serialization without
     witness must hash to the txid at its index F in the trie, and its full
     serialization to the wtxid stored by the wtxid upload. No proofs.
   - **The coinbase is the exception:** its wtxid is defined as zero, so its
     witness isn't covered by the wtxid tree. It must consist of exactly
     one 32-byte item equal to the reserved value from the wtxid upload.
     - **Byte for byte:** outside its stripped form, the coinbase's bytes
       must be exactly the marker and flag `00 01` and the witness
       `01 20 ‖ reserved value`. No hash covers them, and the stored
       bytes and the block's exact size depend on them.
     - **The parser rejects non-minimal CompactSize** everywhere. For
       other transactions the hashes already force the encoding.
   - **In a block without a commitment,** a transaction with a witness is
     rejected.

**Why W and the reserved value are both kept** in the per-block record:
- **What they enable:** Esplora's `/tx/:txid/hex` and `/raw` for the
  coinbase, byte for byte. A client can check both values against the
  stored coinbase: SHA256d(W ‖ reserved value) must equal the commitment.
- **Why both, not just W:** from W alone the reserved value can be
  recovered only when it is zero. So far all but 36 coinbases have zero
  there, but BIP141 reserves the value for future commitments. If a soft
  fork ever starts using it, every new coinbase would be non-zero.

**Strict block order.** The raw upload applies transactions with one
cursor over the block's positions. The block is complete when the cursor
reaches the end, and every state mid-block is a real prefix of the block.
The alternative, applying the transactions we already have in the mempool
first, no longer applies.

**Exact sizes.** For every block above the start height: total size,
size without witnesses and weight, kept in the per-block record. So
Esplora's block `size` and `weight` are exact. Each transaction's vsize is computed
while it's applied and goes into the block's fee-rate statistics; it isn't
kept, except implicitly in the raw buffer for 100 blocks.

**Cost:**
- **Upload volume:** every transaction is uploaded twice if the mempool
  view runs, once into the mempool and once with its block. A full-weight
  block of 1.6 MB has about 0.8 MB without witnesses and 0.8 MB of
  witness; 144 blocks a day is roughly 250–300 MB/day. The wtxids add
  32 B per transaction.
- **Calls:** the wtxid upload adds as many calls per segwit block as the
  txids take. The merkle work it does (about 16.6K instructions per wtxid)
  would otherwise sit in the raw chunks, so the total work is the same.
- **Hashing (measured in step 1a, sha2 0.4.0):**
  - **The streaming `Digest`,** which raw transactions use: 131
    instructions per byte, plus about 11K per digest and 5.6K more for a
    double hash.
  - **The fixed-length `Hasher`,** which the merkle work uses: 11.2K per
    64-byte message. That's 87.5 per byte compressed, because a 64-byte
    message takes two blocks. The earlier "88 per byte" was this figure.

**Raw-transaction chunks (decided):**
- **Encoding:** a list of entries, one blob per transaction. A
  transaction too big for one message is split (see "Big transactions"
  below). No proofs.
- **Verification in `inspect`,** so bad uploads are rejected before the
  canister pays for them. `inspect` has a hard limit of 200M instructions
  and no DTS: a message over it is rejected every time, and an uploader
  whose expected piece is over it is stuck for good. So:
  - **`inspect` hashes each byte once.** In a block with a witness
    commitment it checks only the wtxid. The wtxid chain (wtxid, W, the
    commitment in the coinbase, the txid merkle root) already
    authenticates every byte, so the txid check can't fail for a valid
    block there. The coinbase, and blocks without a commitment, are
    checked against the txid, which is then the only hash.
  - **The update hashes both,** as a second check. Dropping the txid hash
    from the update too would save about a third of its hashing (open).
    If the txid hash fails where the wtxid check passed, the block is
    invalid: the update flags it (`#invalidBlock`, handled as in "Checks
    that come free" under Stage 1) and doesn't trap. A trap would roll
    back, and the uploader would send the chunk forever.
  - **`inspect`'s own limit is an estimated cost,** at most about 190M
    (measured in step 1a, see "Calibration" in Appendix A):
    - 0.42M per message;
    - 133.5 per byte, for hashing and decoding;
    - 21K per whole transaction or head, mostly its digest;
    - about 0.7K per input and per output counted.

    The uploader sizes messages with the same formula. A cap on bytes
    alone doesn't work, because the per-entry cost makes small
    transactions dearer: what fits is about 1.03 MB of 521-byte
    transactions, 0.80 MB of 223-byte ones or 0.47 MB of 82-byte ones.
    (First assumed: 1.4 MB of hashed bytes.)
  - **Counting stops early (decided 2026-12-06; gone since "Storing
    apart from applying", which counts nothing).** `inspect` counted
    inputs and outputs only up to the end of the outputs
    (`Tx.scanHead`). It stops counting a transaction once that
    transaction's own estimate is over the chunk limit, since such a
    transaction counts by its bytes only (see "A transaction over the
    limit" below). Without this, a 1 MiB head with more than about
    90,000 outputs would go over 200M, and consensus allows about
    111,000.
  - **The pieces of a big transaction** are 1 MiB each (see "Big
    transactions" below). A middle piece or a tail costs 142.5M.
  - **Ordinary chunks** stayed far below the limit while applying
    limited them to about 180 KB (see "One round per call" below). Since
    "Storing apart from applying" they fill it: about 0.84 MB at the
    uploader's 150M.
  - **Open:** reusing one `Digest` for all entries would cut the
    per-entry cost and let more small transactions fit.
- **The uploads stay separate, and the txid upload may run ahead.**
  - **Why separate:** txids alone often fill a call's budget, and knowing
    a block's txids early confirms its mempool transactions sooner.
    Uploading only raw transactions would make every block's txids known
    later.
  - **Why ahead:** during the catch-up from the snapshot, the txid upload
    is already at the tip, thousands of blocks ahead. A block's wtxid
    and raw uploads only need its txid upload to be complete.
  - **What the lag costs:** blocks whose txids are known but whose raw
    transactions aren't applied yet leave the UTXO set behind. Outputs
    those blocks create, from transactions we never had, are unknown to
    mempool admission. Outpoints they spend still look unspent. So during
    the lag the mempool can reject a valid transaction, or admit one
    that's already double-spent and gets evicted as a conflict once
    the raw upload catches up.

**One round per call (decided).** No call in normal operation relies on
deterministic time slicing (DTS). A round gives a canister about 2B
instructions, and chunks are sized for 1.8B, leaving 10% headroom.
- **First exception, already in the code:** a header push that reorgs
  truncates the txid trie and re-indexes the new branch's known bodies,
  about 1.8B instructions per displaced block (measured, see
  "Calibration" in Appendix A). It runs
  inside the push and relies on DTS, under the 40B update cap that
  main.mo's comments track. Reorgs are rare, and the push is the header
  fetcher's, not an upload.
- **Second exception, the snapshot load (decided in step 1d):** the load
  is one-time, not normal operation, so it is cut for throughput, not for
  one round. A chunk takes up to 24B by the cut's formula, over several
  rounds, under the 40B cap (see "Chunks" under "Initial fill"). The work
  and the cycles are the same however the coins are cut; what the larger
  chunks save is the wait for each answer, which bound the load at one
  round a call (see "Throughput" below).
- **What applying costs (modeled):** 80K instructions per page read and
  160K per page written, each page counted once per message, with the page
  counts of Appendix B. Step 1a confirmed the rates and the UTXO map's
  page counts (see "The page model" in Appendix B).

  | | Instructions |
  |---|---|
  | Per input (about 11 pages) | 1.32M |
  | Per output (about 6–7 pages) | 0.73M |
  | Per average transaction (2.2 inputs, 2.2 outputs, about 0.3M for everything else) | 4.8M |

  2.2 and 2.2 are conservative: Appendix A's 4,032 blocks average 1.97
  inputs and 1.86 stored outputs per transaction.

- **Pages are about 94% of it.** The rest is estimated:
  - **Hashing** is the largest part. sha2 0.4.0 costs 131 instructions
    per byte and about 16.5K per double-hashed digest (measured). The
    txid and the wtxid of an average transaction (about 510 bytes, about
    300 without the witness) cost about 145K. Its outputs' script hashes
    cost about 35K.
  - **Parsing, trie code and bookkeeping** make up the rest. The UTXO
    map's own work is 1.2–6.8K per operation.
  - **What is still modeled:** the address maps, the links and the
    allocator were modeled until step 1c, which measured everything
    together on its end-to-end run: about 220K per input and 86K per
    output, a sixth to a ninth of the terms below (Appendix A,
    "Calibration, step 1c"). That set was sparse, so nearly every page it
    touched was new; a full set's are not. The terms stay as they are
    until step 1d measures a full set.
- **So instructions limit a chunk, not bytes:** about 360 average
  transactions per call (about 180 KB). A recent block, with about 8,000
  inputs and 7,500 outputs (Appendix A, "Address churn"), takes about 10
  calls, so about 1,400 calls a day. Step 1c's replay took 12.7 calls a
  block, for blocks of about 8,400 inputs and 10,900 outputs.
- **History since "Storing apart from applying" (2026-12-10):** this
  item and the next three. `push_raw` applies nothing, so a chunk is
  limited by `inspect`'s hashing alone, and the chain's steps apply by
  the instruction counter: a transaction over 1.8B from a cursor inside
  it, across steps.
- **The chunk limit is an estimated cost:** at most 1.8B, at
  - 1.42M per input;
  - 0.8M per output;
  - about 220 per byte: SHA-256 over the full and the stripped form,
    decoding, and the raw buffer;
  - about 35K per transaction: its two digests, decoding and parsing.

  The uploader sizes chunks with the same formula, and `inspect` rejects
  a chunk over it.
  - **What step 1a settled:** the per-byte and per-transaction terms
    (first assumed: 250 per byte and nothing per transaction), and the
    UTXO map's share of the other two. Step 1c measured the rest on a
    sparse set (see "What is still modeled" above).
  - **Sized as if every read were charged.** Today a first read of an
    untouched page is free, which roughly halves an input's real cost.
    The limit doesn't count on that, since a replica upgrade could end
    it.
  - **Every entry counts,** with its inputs, outputs and bytes: whole
    transactions, and a head, whose transaction is applied in that call.
    A tail or a middle piece counts its bytes only.
  - **`inspect` gets the counts by parsing** each entry, which is part of
    its 200M.
- **Per call:** up to about 1,270 inputs or 2,250 outputs.
- **The largest standard transactions don't fit.** At 100 kvB, about 1,700
  P2TR inputs cost about 2.5B, and about 3,200 P2WPKH outputs about 2.6B.
- **A transaction over the limit** is applied from a cursor inside it,
  across several calls.
  - **Which:** these large standard ones, and the non-standard ones
    consensus allows, up to about 24K inputs (about 34B) or 111K outputs.
  - **It ends its chunk:** a transaction whose own estimate is over the
    limit, whole or as a head, must be the chunk's last entry. It then
    counts its bytes only, and the entries before it must fit the limit
    with those bytes. This is the one exception to the limit.
  - **The call applies what fits,** by the instruction counter, and stops
    inside the transaction.
  - **The later calls bring no bytes:** they are `continue` calls (see
    "Calls that bring no bytes" below). The transaction's bytes are
    already in the raw buffer, and the call reads them from there.
  - **A partly applied transaction** is a real prefix, like a partly
    applied block, and undo treats it the same way.
- **Throughput:** one call at a time, about 1.7 s each. A call must be
  executed before the next one passes `inspect`, so a single uploader
  sends in sequence and waits for each answer.
  - **Measured in step 1a:** a median of 1.68 s from submission to
    acceptance, over 2,737 calls of today's chunk uploader (5th to 95th
    percentile: 1.23 to 2.61 s).
  - **The catch-up** of 13,800 blocks, about 138,000 calls, takes about
    64 hours.
  - **Loading the snapshot** in chunks of one round, about 72,000 calls,
    would take about 34 hours. (First assumed: one call per round, about
    a second, so 38 and 20 hours.)
  - **The load over several rounds a chunk (step 1d),** 5,687 calls, is
    bound by rounds, not by the wait for each answer. A chunk takes:
    - **its execution:** about 11B instructions on mainnet at the
      estimated 0.38M a coin (Appendix A, "Calibration, step 1d"), so
      about 6 rounds; 12 at the formula's all-charged 0.78M. Measured on
      mainnet: 7.8B on average, about 267K a coin (Appendix A,
      "Calibration, after step 1g");
    - **then a wait of 4–5 rounds** before the canister may run the next
      message, measured on PocketIC: the replica's heap-delta rate limit,
      which lets a canister dirty only so much memory a round. A chunk of
      26,000 coins writes enough for 4 rounds, about 15 KB a coin if the
      limit is 75 MiB a round. The wait is the same however the coins are
      cut: chunks of one round would each stay under the limit, but then
      the 1.7 s per call binds instead.

    The answer's round trip, about a second, falls within that wait. So
    about 10–11 rounds a chunk, 5,687 chunks: about 16 hours at a
    second a round, or about 26 hours at the formula's price. Longer if
    other canisters on the subnet run long messages too: a subnet runs
    only a few of them at a time.
  - **Other calls wait too:** while a chunk runs, and during the wait
    after it, the canister runs no other update. Header pushes and body
    uploads wait up to about 15 seconds; queries are served as usual.
- **Cycles for Stage 1,** at 2 cycles per instruction and 2,000 per
  ingress byte (13-node subnet):
  - **Why 2:** the canister is Wasm64, as every moc 2.x canister is, and
    step 1a measured 2.0 cycles per instruction on PocketIC. The first
    estimate assumed 1. The live canister's burn during the load gives
    about 2.2 at most (Appendix A, "Calibration, after step 1g").
  - **The load:** about 125T at the estimated 0.38M a coin, at most
    about 255T at the formula (5,687 chunks of 22.4B on average), plus
    about 22T for 11 GB of ingress. The cut doesn't change it: 72,000
    chunks of one round came to about 260T.
  - **The catch-up:** about 490T, plus about 45T of ingress.
  - **Together:** about 820T, about $1,100, once.
  - **After that:** about 5.6T a day, about $8.

**Storing apart from applying (decided 2026-12-10, built in #76).**
Before it, `push_raw` stored a chunk and applied it in the same call, so
the estimate of applying limited a chunk to about 300 transactions, and
a block took about 13 calls in sequence. Now `push_raw` only stores, and
the canister applies what's stored by itself, in a chain of short
self-calls. What it rests on was measured on PocketIC on 2026-12-09
(see "Measured" below, and Appendix A, "Calibration, storing apart from
applying"). How it was built is under "As built" at the end of this
part; where a passage below says "today", it means before it.
- **`push_raw` only stores.**
  - **The checks stay:** each transaction is checked against its stored
    wtxid (or txid) and written to the raw buffer, and the update makes
    the second checks (the txid, the parse) as now. Nothing is applied in
    the call.
  - **A chunk is limited by `inspect`'s hashing alone:**
    `RawBlocks.INSPECT_LIMIT`, 190M by `chunkCost` (0.42M a message,
    134 a byte, 21K an entry). That's about 1.06 MB, about 2,240 average
    transactions of 475 bytes. The uploader's own bound is 150M
    (`CHUNK_COST_TARGET`, after `inspect` overran its estimate on
    2026-12-07), about 0.84 MB and 1,770 transactions, so 2 to 3 calls a
    block. The update's own checks (the parse, the txid, the ring's
    writes) took about 600 instructions a byte when measured, about 0.5B
    for such a chunk: one round.
  - **The estimate of applying goes:** `BlockEngine.APPLY_LIMIT` and the
    `COST_PER_*` terms leave `push_raw`'s checks, and with them
    `inspect`'s counting of inputs and outputs (`setCosts`, `countIO`)
    and the rule that a transaction over the limit ends its chunk. A
    transaction over 1 MiB still comes in pieces: that limit is the
    message's, not applying's.
  - **Bytes may run a block or two ahead of the applying,** bounded so
    the ring can't fill with bytes not yet applied: the raw upload takes
    block h only while h ≤ c + `RAW_AHEAD`, 2, where c is the newest
    applied block. So at most the block being applied and the next one
    wait in the ring, at most about 8 MB, inside its 137 MB of slack (see
    "The raw-transaction buffer"). Past that, "expected next" says
    `#waiting #applying`.
  - **The parity rule holds:** `inspect` still rejects any bad chunk for
    free (a wrong block or position, a chunk over the limit, a failed
    hash, a block beyond `RAW_AHEAD`), and the update rejects the same
    chunks.
  - **What's kept per block:** the records are still written when a block
    is applied, with its fee fields, so `newest` stays the newest applied
    block. The raw upload keeps the blocks stored above it in order, with
    their buffer entries, and the one being stored. The wtxids stay until
    a block is applied, as now (step 2c's `wtxidAt` reads them).
- **Applying by one chain of self-calls,** not by the uploader.
  - **The chain** is one private async function, a loop:

    ```motoko
    try {
      while (workPending()) { await async { step() } };
    } catch e { lastError := ?(Error.message e, Time.now()) }
    finally { chain := null };
    ```

    - **Each step is a self-call** that the loop awaits, so it runs in a
      message of its own, with its own instruction counter. The loop's
      own messages only check for work and send the next step.
    - **The `try` wraps the whole loop.** A step that traps comes back
      rejected, with the trap's message, and its changes rolled back; the
      `catch` keeps the message, and the chain ends. Caught in each pass
      instead, the loop would send the same step again at once, and trap
      again, for good.
  - **A step** does the first of these that applies, in the order
    `continue_raw()` uses today: undo steps of a marked block, pending
    frees, then the stored transactions not yet applied, in block order.
    It stops at a budget by the instruction counter (`budget()`,
    `APPLY_LIMIT`: 1.8B, then 20B since 2026-12-14; see "Measured" and
    "The step's budget, 20B"), or when that work is done.
  - **Work is pending** while any of these is left:
    - a block to undo: the newest applied block, or the block being
      applied, is no longer canonical, or failed a check (the mark);
    - frees queued by logs that left the window;
    - stored transactions not yet applied.

    None is left while the set loads the snapshot, or once it is halted
    (a reorg displaced the snapshot's block or went below the window):
    then nothing can be applied or undone.
  - **Why a loop:** every call gets a response, and a call context stays
    open until its calls have answered. A step that awaited the next one
    would answer only after it, so the contexts would stay open until the
    chain ends, each holding a reserved slot in a queue of about 500. A
    step that didn't await would answer at once, but then nothing would
    run when a self-call fails. The loop has both: the chain's context
    and one step are open at a time, and its `catch` and `finally` run
    whatever ends it.
  - **About 2B of steps a round.** The scheduler starts a canister's
    messages only while it has used less than about 2B in the round
    (`MAX_INSTRUCTIONS_PER_ROUND` 4B less the 2B slice), and a self-call
    and its response are inducted between the round's inner iterations.
    Measured: four 0.5B steps a round, two 1B steps, one 1.8B step (two
    in a chain's first round). Outside calls (header pushes, `push_raw`,
    the txid and wtxid uploads) take their turn in between: an update
    sent while the chain ran was answered in the round that inducted it,
    at every step size.
  - **Applying starts with a block's first chunk.** It doesn't wait for
    the whole block. Block-level work stays at the block's end: the
    coinbase check (`finishBlock`), `seal` of the deletion index, the
    log's trim and its frees, the record.
  - **One chain does all of it,** whatever the work. A reorg's undo and
    the log's frees run in the same chain as applying: a running chain's
    next step finds the mark and undoes first. Uploads are no longer
    rejected while frees are pending; only an undo holds the raw upload
    (`#undo`), since the new branch's blocks build on the fork point.
  - **`continue_raw` goes.** The uploader no longer calls it, and
    `expected_next` no longer says `#continue` (`#continue_` in Motoko).
    `#undo { hash }` stays, meaning "wait".
  - **No step relies on DTS:** a step of at most 1.8B ends within one
    slice (measured: every step ended within 1M of its budget), so "One
    round per call" holds, and a checkpoint aborts nothing.
  - **Failures:** the chain answers no one. A failed check flags the
    block and sets the mark (see Stage 1's "Checks that come free"), as
    today; blocks stored above it are dropped with it, as they build on
    it. A second check that fails in `push_raw` flags its block there,
    and applying goes on below it. The mempool's sync (step 2c, the
    engine's `onApply`) runs inside applying, so it moves into the steps
    unchanged.
- **Starting the chain.**
  - **One flag, `chain`:** transient, null or the time the running chain
    started. It is set by whoever starts the chain and cleared only by
    the chain's `finally`, and it is null after an upgrade. So at most
    one chain runs.
  - **What starts it,** each only when the flag is null and work is
    pending:
    - `push_raw`, at its end;
    - a header push (`push_header`, `push_header_hex`, `push_headers`)
      that displaces the newest applied block or the block being
      applied;
    - the 0-second timer that the actor's body sets at every start,
      since the start itself can't make calls;
    - `resume()`, public, since nothing is admin-gated in this project.
      `inspect` accepts it only when it would start a chain.

    The starter sets the flag and sends the chain without awaiting it.
    If the send fails, it clears the flag again.
  - **These are the calls that make work:** new bytes, a reorg, an
    upgrade with work left. All other work (a block's frees, the undo of
    a block that failed a check) arises inside a running chain.
  - **No fallbacks:** self-calls are taken as reliable. Each either runs
    or comes back rejected, and then the chain's `catch` and `finally`
    run. If a chain stops anyway, `status` shows it (the flag, the time
    of the last step, the last error), and we call `resume()`, or
    upgrade for a flag a bug left set. Work-arounds wait until such a
    problem has been seen.
  - **Stopping ends the chain:** a stopping canister rejects the
    self-call, the chain's `catch` and `finally` run, its context and its
    starter's close, and the canister stops. Measured: stopped in 3
    rounds, and the timer started the chain again after the upgrade.
- **Racing uploaders:** a duplicate byte chunk fails the update's
  position check before any hashing, and costs only its ingress, about
  2B cycles for 1 MB, and its decoding. Applying no longer races at all.
- **Throughput:**
  - **Today:** about 13 one-round calls a block at about 1.7 s each,
    about 22 s a block. The estimate is about 2.5 times the real work:
    mainnet's `push_raw_insns` showed 733M on average and 1.13B at most
    over 1,305 calls, against the 1.8B limit. (The 71 calls since the
    deploy of 2026-12-09 14:01 UTC, blocks 979,436 to 979,441: 1.04B on
    average, at most 1.11B.)
  - **Proposed:** 2 to 3 byte calls a block, and about 9.4B of applying
    a block in 1.8B steps, about 1.75B a round: about 5 to 6 rounds,
    overlapping the byte calls. Scaled from the harness by mainnet's
    instructions a block (about 1.7 times the harness's; see "Measured").
    The heap-delta rate limit doesn't bind at one step a round, and
    costs a round after a round of two.
  - **What it's for:** catching up after downtime. A day's 144 blocks
    take about 53 minutes today, and about 860 rounds then, about 15
    minutes at a round a second.
  - **Cycles:** a little less. On the harness, storing and then applying
    in 1.8B steps took 9% fewer instructions than today's calls, since
    each message pays again for the pages its operations share. About
    0.3T a day at mainnet's 12.3B a block (the 71 calls above). Each
    step's two messages, the self-call and its response, cost about 10M
    cycles in fees, about 6 a block: about 0.01T a day, which the 9
    ingress calls a block it saves pay for.
- **The frontend:** the per-block strip in `frontend/app.js` (`stripRow`,
  `stagesOf`, `stageLine`) and `frontend/stages.js` (`blockStages`) shows
  three segments today: txids, wtxids, raw. Raw splits into two, so four
  segments of a quarter each:
  - **raw stored:** `status.in_progress`'s `pos` of `tx_count`, and full
    for every block up to the newest stored one;
  - **raw applied:** `status.set.in_progress`'s `applied` of `tx_count`,
    and full up to `newest`.

  `get`'s `sync` already holds both blocks in progress (`status.in_progress`
  and `status.set.in_progress`) and the newest applied block
  (`status.newest`), but not the newest fully stored one, which can now
  be above it. `status` gains `stored : ?{ hash; height }` for it,
  and `set` gains the chain's flag, the time of its last step and its
  last error, so that a stopped chain shows. These are new record
  fields: older clients decode the
  reply as before. `#waiting #applying` is a new variant case, so the
  uploader and the frontend's `expected_next` types must learn it first.
- **What changed elsewhere:** "Verification in `inspect`" (ordinary
  chunks no longer stay far below its limit), "The chunk limit is an
  estimated cost", "A transaction over the limit", "Per call" (all three
  now history: the chain's steps apply), "Calls that bring no bytes"
  (there are none), "What's expected next", the undo log's "Drops are
  budgeted" and "Undo runs in steps", and the raw uploader of steps 1d
  and 1e.
- **Measured** (2026-12-09, PocketIC on Linux, so with mainnet's 4 KiB
  pages; Appendix A, "Calibration, storing apart from applying"):
  1. **An upgrade while the chain runs:** `stop_canister` ended the chain
     in 3 rounds: the step was rejected ("is stopping"), the `catch` kept
     that message and the `finally` cleared the flag. After the upgrade
     the timer started the chain, and it went on from where it stopped.
     A step that traps comes back rejected with the trap's message, its
     changes rolled back, and the chain ends with the flag cleared.
     3,001 steps in one chain ran without error. The design stands.
  2. **The heap-delta rate limit,** 75 MiB a canister and round: a
     written page counts 4 KiB toward it, though its instructions are
     charged by the 64 KiB Wasm page, and a canister runs messages in a
     round while its debit is under the limit. Each message counts the
     pages it wrote, even if an earlier message of the round wrote them,
     so a larger step writes less in all. Applying dirtied about
     40 MiB per 1B on the harness, about 230 MiB a block. On mainnet the
     same pages are written over about 1.7 times the instructions, about
     25 MiB per 1B. So a round of one 1.8B step stays under the limit,
     and a round of two costs the next round.
  3. **Instructions at 0.5B, 1B and 1.8B steps:** ten mainnet blocks,
     979,449 to 979,458, on a snapshot of 389,055 coins:

     | | Today's calls | 0.5B steps | 1B | 1.8B |
     |---|---|---|---|---|
     | Rounds of applying | one a call, 98 | 33 | 31 | 28 |
     | Storing and applying | 64.2B | 67.3B | 62.2B | 58.4B |

     A step's first operations take about 1M each and its 1,000th about
     350K: each message pays again for the pages its operations share,
     about 60M to 80M. So larger steps cost less and take fewer rounds,
     and the step's budget is 1.8B, not 0.5B to 1B.

- **As built (2026-12-10, #76):**
  - **`RawBlocks`:** `pushRawSet` stores and checks, with no budget;
    `step` does a step (undo, frees, applying, block after block, while
    `budget()` allows) and returns the reason of a check that failed in
    it; `workPending` says whether one is due. `RAW_AHEAD` is 2.
    `RawOk.complete` now means "stored whole".
  - **What's stored where:** `progress` stays c + 1, the block being
    applied, which may still be being stored. The blocks stored above it
    are the engine's `ahead`, a new top-level stable value (`rawAhead` in
    `main.mo`, a list of `RawProgress.Progress`) that `live()` pairs into
    `BlockEngine.Engine` with the other three. A field of
    `RawBlocks.State` would have needed a migration; this needs none, so
    the upgrade starts with `ahead` empty and `progress` as it was. When
    `progress` completes, the lowest block of `ahead` takes its place.
    The types moved to `RawProgress.mo`, unchanged.
  - **Dropping:** a sync keeps the part of `ahead` that chains above
    `progress` and is canonical. A reorg that displaces `progress`, or a
    check that fails while applying, drops all of `ahead` with it. A
    second check that fails in `push_raw` for a block stored ahead drops
    that block and those above it and flags it; applying goes on below.
  - **`main.mo`:** the flag is `chainStarted`; `resume()` is new and
    `continue_raw()` is gone; `status` gains `stored` (the newest block
    stored whole; `in_progress` is the block being stored) and
    `set.applying` (`running_since`, `work_pending`, `steps`,
    `last_step`, `last_error`, `last_failed_check`). The metrics `set_apply_chain_running` and
    `set_apply_steps` are new; the gauge `apply_step_insns` replaces
    `continue_raw_insns`.
  - **The uploader** never calls the canister for applying: on `#undo`
    and `#waiting #applying` it asks again every 2 s while the chain
    runs. A chain that doesn't run while `work_pending` says work is left
    is an error in its log, whatever `expected_next` waits for, with the
    chain's last error, until someone calls `resume()`; `--until-idle`
    then exits 1.
  - **The frontend** shows four segments, the applied one only with the
    set, and the chain in the Canister page's set table.
  - **The e2e harness** (`test/e2e/SetHarness.mo`) runs the same chain,
    with a `hold` switch so that set-e2e's reorg run can see the mark
    before the undo.

**Big transactions, uploaded back to front.** Consensus allows a single
transaction of nearly 4 MB, and one has been mined: the "Taproot Wizards"
inscription at height 774,628 is 3,938,383 bytes, of which 94 are not
witness. That's more than one message. Uploading it front to back would
let a wrong piece go unnoticed until the end. So it goes back to front,
and each piece is checked on arrival.

**The cuts are fixed by the length alone.** The piece size P is 1 MiB
(1,048,576 bytes, a multiple of 64).
- **A transaction of at most P bytes comes whole,** always. The coinbase
  is always whole: its wtxid is zero, so a tail couldn't be checked, and
  it's under 1 MB anyway.
- **A longer one, of L bytes, comes in n = ⌈L / P⌉ pieces,** 2 to 4.
  Piece k is bytes kP to min((k + 1)P, L). Piece 0 is the head, piece
  n − 1 the tail, and the others are middle pieces.
- **Why fixed:** if the uploader chose the cuts, one anonymous call could
  stop the raw upload for good. A "tail" for an ordinary transaction, cut
  before the end of its outputs, verifies against the wtxid. But then no
  valid head exists, because the head must hold every input and output,
  and the cursor never moves again. Free cuts would also allow useless
  work, such as 64-byte pieces.

**The pieces:**
- **The tail:** the bytes from (n − 1)P to the end, the SHA-256 midstate
  before it (32 bytes), and the total length L (needed for SHA-256's
  padding, and for n). The canister finishes the hash from the midstate,
  hashes the result once more for the wtxid, and compares it with the
  stored wtxid at the transaction's position. That authenticates the
  midstate.
- **Each middle piece,** k = n − 2 down to 1: the midstate before it and
  its P bytes. The canister hashes the bytes from that midstate and checks
  that it arrives at the trusted midstate after the piece. That
  authenticates the earlier one.
- **The head:** hashed from SHA-256's standard initial value. Once it
  arrives at the last trusted midstate, every byte is authenticated.
  - **The head holds the whole non-witness part before the witnesses**
    (version, marker, flag, inputs, outputs). That part is under
    1,000,000 bytes, because weight counts it four times, so it's always
    inside the first P bytes.
  - **The head call does the rest:** it hashes version, inputs, outputs and
    the locktime (the tail's last 4 bytes) and compares the result with the
    txid at F, parses the inputs and outputs, and applies the transaction.
    `inspect` hashes only the head's bytes, about 137M; the txid hash, up
    to about 130M more, runs only in the update. Applying continues from
    a cursor if it exceeds the chunk limit (see "One round per call").
  - **So verification keeps only** the trusted midstate, L and the
    locktime between calls, not the bytes.
- **The bytes are still kept,** written straight into the raw-transaction
  buffer as they arrive, because the buffer serves `/hex`, `/raw` and
  `/block/:hash/raw` for recent blocks and feeds displaced transactions
  back into the mempool after a reorg. A 4 MB transaction is about two
  average blocks' worth in a buffer of 100 blocks.
- **A transaction without a witness** is at most 1 MB and is never split.
- **Why this is safe:** a forged pair of midstate and bytes that lands on
  an authenticated midstate would be a second preimage for SHA-256's
  compression function with a chosen starting value. No attack on full
  SHA-256 is known that comes anywhere near that.

**Interleaving with the block's other transactions,** for a big
transaction at position j:
1. **A raw chunk** carries transactions i … j−1 whole, with j's tail as
   its last entry. Transactions i … j−1 are applied at once, and the
   cursor stops at j.
2. **Middle pieces,** back to front, one per call. Nothing after j can
   come before j's head.
3. **A raw chunk starting with j's head,** which completes and applies j,
   followed by whole transactions j + 1, … if there is room. It can end
   with the next big transaction's tail.

An entry is a variant with five forms:

| Form | Allowed where |
|---|---|
| Whole transaction | anywhere |
| Tail, with its midstate and the total length | only as a chunk's last entry |
| Middle piece, with its midstate | alone in its call |
| Head | only as a chunk's first entry |
| Placeholder (`#mempool`), no bytes | anywhere a whole transaction is, but the coinbase (see below) |

So a chunk can be [head of j, whole j + 1 … k − 1, tail of k]. A
transaction of up to 2 MiB needs only a tail and a head, and takes no
call of its own.
- **The chunk limit** counts a head like a whole transaction, with its
  inputs, outputs and bytes, and a tail or middle piece by its bytes
  (see "One round per call").
- **`inspect`'s limit** of about 190M (see "Verification in `inspect`")
  leaves about 0.2 MB for the other entries next to a head or a tail of
  1 MiB.

**Transactions from the mempool** (decided 2026-12-14). A block's
transaction that the mempool holds was uploaded once already, by the
mempool uploader. Ingress costs 2,000 cycles a byte, most of the raw
upload's cost of about 1.2M cycles a transaction (Appendix A,
"Calibration, transactions from the mempool"), so such a transaction
comes as a placeholder, `#mempool`, and the canister takes the mempool's
bytes.
- **The check:** the mempool holds the position's txid (from the txid
  upload), and its wtxid for it is the block's: the position's wtxid from
  the wtxid upload, or, in a block without a witness commitment, the txid
  itself (a transaction without a witness). The mempool computed that
  wtxid from those bytes when it admitted them, so they are the block's
  bytes, as surely as a whole transaction checked against the same
  wtxid. Anything else is refused, in `inspect` and in the update: a
  placeholder for a transaction the mempool lacks, or holds with another
  witness (a malleated version, the same txid).
- **Never the coinbase,** which the mempool never holds, and never a
  transaction over P bytes, which comes in pieces as before: its tail
  is checked against the wtxid, not against the mempool.
- **No parse:** a placeholder's totals for the per-block record come from
  the mempool's entry: its size, its stripped size as (weight − size) / 3
  and its counts of inputs and outputs. The bytes are copied into the raw
  buffer as a whole transaction's are; applying reads them from there.
- **In the chunk limit,** a placeholder counts `COST_PER_HELD`, 120K,
  instead of its bytes and `COST_PER_ENTRY`: the mempool's lookup, 34–39K
  where its entries lie close together, and one 64 KiB page charge more
  for mainnet's sparser heap (Appendix A, "Calibration, transactions from
  the mempool"). A whole transaction under about 740 bytes is estimated
  lower; the chunks hold fewer transactions, which costs a few messages a
  block against about 1.2M cycles saved a placeholder.
- **At most 1,000 placeholders a chunk** (`MAX_HELD`, the uploader's,
  since 2026-12-15): Motoko's Candid decoder traps ("IDL error: exceeded
  value limit") on an argument of more values than its bytes plus 1,024,
  and a placeholder is two values in one byte. A chunk of nothing else
  decodes with 1,136 of them, where the cost alone allows 1,246 (Appendix
  A, "Calibration, transactions from the mempool").
- **Which ones:** the free query `raw_held(hash)` returns a bitmap, bit i
  (byte i / 8, from the low bit) for position i, set where the mempool
  holds the transaction with the block's wtxid and it is at most P bytes,
  and the instructions the query took, page charges included: a lookup a
  position, so mainnet's real cost of a placeholder can be read for free.
  Null unless the raw upload expects the block, as `push_raw` checks it
  (never a fork's, never one stored whole, applied or not), and until its
  txids, coinbase and wtxids are in.
- **The uploader asks before each chunk.** The mempool can drop a
  transaction between the query and the call (eviction, expiry, a
  replacement, a query on a replica that lags). The chunk is then
  refused, in `inspect` or by the update, and goes again after a fresh
  query, as a retry, not an error; after two refused chunks
  with placeholders in one block, the rest of the block goes whole. A
  canister without the query gets whole chunks.
- **What a block's own transactions can't lose:** the mempool keeps a
  block's transactions until the block is applied, and storing runs ahead
  of applying. A transaction of block N + 1 can't conflict with one of
  block N, so applying N drops none of them.
- **Candid:** `Entry` gains the case `mempool`, which older uploaders never
  send (an input variant's new case is backward compatible), and the
  query `raw_held`. Entries aren't stored, so the stable types don't
  change.

- **The uploader stays stateless:** a query returns what's expected next
  (see "What's expected next" below), so a restarted uploader picks up
  there.
- **Anyone can call:** a tail is checked against the stored wtxid, each
  piece against the stored midstate, and a piece that isn't the expected
  one is rejected, in `inspect` and in the update.
- **Replays:** with no caller gating, a valid expected chunk can be sent
  many times. Each copy passes `inspect` on a replica that hasn't executed
  the first one yet, and costs ingress fees (about 2B cycles for
  1 MB) before the update rejects it. The txid upload has this today.
- **A reorg that displaces the block:** its in-progress state (cursor,
  midstate, L) is keyed by its hash and no longer matches. What it
  applied is undone from its partial log (see "Reorgs" under the undo
  log).

**Calls that bring no bytes** (history: gone since "Storing apart from
applying", whose chain of self-calls does this work). Some of the raw
upload's work needs no bytes:
- undo steps after a reorg, or of a block that failed a check;
- pending long-script frees of logs leaving the window;
- the rest of a transaction over the apply limit, whose bytes are
  already in the raw buffer.

A `continue_raw()` update did them, in that order, up to 1.8B by the
instruction counter. It was accepted only when such work was pending.
While any was pending, raw chunks were rejected, and "expected next"
said `#undo` or `#continue`.

**What's expected next.** A query answers with a record of two fields,
because the wtxid upload may run up to 6 blocks ahead of the raw upload
and both can have work at once:

| `wtxids` | Meaning |
|---|---|
| `#wtxids { hash; offset }` | block `hash`, from wtxid `offset` |
| `#waiting { reason }` | `#txids`: the next block's txids aren't complete; `#coinbase`: its coinbase isn't stored yet; `#ahead`: 6 blocks ahead of the newest applied block, or the set is undoing a block (1e: the newest applied block moves down to the fork point, and the uploads above it wait) |
| `#loading`, `#halted` | as for `raw` |

| `raw` | Meaning |
|---|---|
| `#raw { hash; pos; piece : ?Nat }` | block `hash`: transaction `pos`, whole, or piece number `piece` of it |
| `#undo { hash }` | wait: the chain that applies undoes block `hash` |
| `#waiting { reason }` | `#txids` or `#wtxids`: the next block's txids or wtxids aren't complete; `#applying`: `RAW_AHEAD` blocks are stored above the newest applied one |

Until "Storing apart from applying", `#continue` (`#continue_` in
Motoko) asked for a `continue_raw()` call, and so did `#undo`.
| `#invalidBlock { hash }` | the raw upload stands before block `hash`, which failed a check (see Stage 1's "Checks that come free") |
| `#loading { chunk; count }` | the snapshot load expects chunk number `chunk` of `count` |
| `#halted` | a reorg went below the window (see the undo log) |

**The raw-transaction buffer.** It serves `/tx/:txid/hex`, `/raw` and
`/block/:hash/raw` for the last 100 blocks, and gives displaced
transactions back to the mempool after a reorg.
- **Storage:** a Region used as a ring of bytes, about 512 MiB, holding
  each transaction's full serialization with its witness as uploaded,
  the coinbase included. Average blocks take about 1.6 MB, and 100
  maximum-size blocks 400 MB. So the ring holds at least the last 100
  blocks, and as many more as fit: about 280 at December 2026's
  1.9 MB a block, and, until it first wraps, every block from H₀+1 on
  (158 at 979,297). Blocks a reorg displaced keep their bytes until the
  ring wraps over them, so they take room from the canonical ones: the
  floor of 100 holds while they total under 137 MB (512 MiB less
  400 MB). The routes' texts therefore name no floor.
- **Per-block entries,** on the heap and keyed by block hash: the height,
  the start offset in the ring, the transaction count, each
  transaction's offset (4 B each, about 16 KB a block), and how many of
  its transactions are complete.
- **Only complete transactions are read,** by the routes and later by the
  mempool's re-entry. A big transaction's slot holds old ring bytes at
  its front until its head arrives.
- **Bodies over a reply go out in pieces (2026-12-08).** A canister's
  reply is at most 3 MiB (`Esplora.MAX_BODY`, 3,144,704 bytes). 11 of
  the 1,000 blocks 978,262 to 979,261 are larger (the largest 3,714,867
  bytes), and so are a few transactions (block 774,628's, 3.9 MB). The
  three byte routes stream them, as the IC's HTTP gateway does: the reply
  carries the first `MAX_BODY` bytes (`MAX_BODY / 2` bytes, as hex, for
  `/hex`) and a token, and the query `http_request_streaming_callback`
  answers each next piece from the ring, with the next token. Each piece
  is a query of its own, so the body's size doesn't bound one round.
  - **The token** names the route, the block, the transaction's
    position, the size and the offset. The callback checks that the
    bytes are still in the ring with that size: a block evicted or
    replaced since the first piece makes it trap, and the gateway ends
    the body short. Anyone may call it.
  - **Not streamed:** the JSON routes, and a coinbase rebuilt outside
    the ring (at most a few hundred bytes). A JSON over a reply is still
    a 404 that says so.
  - **Checked end to end** through a local HTTP gateway's raw domain:
    block 774,628's `/raw` in 2 pieces, its big transaction's `/raw` in
    2 and `/hex` in 3, byte for byte against blockstream.info. The
    certified domain answers 503, as for every route: the responses are
    not certified.
- **A lookup by txid:** the txid trie gives F and the height, the header
  chain the canonical hash at that height, the entry the offset of
  transaction F − F₀, where F₀ is the block's first index.
- **Positioned writes:** a big transaction's slot is reserved from its
  length L when its tail arrives, and the pieces are written at their
  offsets as they come, back to front.
- **Eviction** follows the ring: writing over a block's bytes drops its
  entry. Routes check that the entry is still there.
- **Not truncated on a reorg:** a displaced block's entry stays until the
  ring reaches it, so its transactions can re-enter the mempool
  (Stage 2).
- **A block applied twice** (A → B → A, after its undo) is written again,
  and its entry then points at the new copy.

**What the mempool is for.** It is not a relay. It shows as much as it
can capture about pending transactions:
- when each was first seen, and how long it has been pending;
- whether and how often it was replaced by fee;
- whether a double-spend is pending, meaning a conflicting transaction
  that pays different outputs, not just a fee increase.

So, unlike Bitcoin Core's, it keeps conflicting transactions side by side.

**Admission.** Anyone can upload, and there are no trusted relays. So
admission checks scripts and signatures. That is also what makes the
conflict information genuine: only the holder of the keys can create a
conflicting spend.

**Signature checks (decided 2026-12-05): `inspect` filters, a Rust
verifier decides.**

**Uploads come in batches:** about 300 transactions per call from the
mempool sync, or a single one through `POST /api/tx`.
- **Size limit:** like a chain chunk, a batch has an estimated cost of at
  most 1.8B instructions, and `inspect` rejects a batch over it.
  - **A transaction over it alone (decided 2026-12-09):** such as a large
    legacy one, whose signature hashes take up to 4.75B (see "Cost"). It
    comes as a single upload, and its update runs over several rounds
    with deterministic time slicing.
- **Order:** a child comes after its parent.
- **No sample in `inspect` (decided 2026-12-10).** Until then `inspect`
  verified a sample of 3 signatures, each budgeted at 55M, which left its
  filter about 25M of its 190M.
  - **On mainnet that held 2 to 4 transactions** (measured 2026-12-09,
    one pushed batch each): 4 of one input passed; 5 of one input, 3
    with 7 inputs and 20 with 21 were refused. The uploader's batches of
    20 were refused and halved down to pairs and singles: about one
    transaction a second, against Bitcoin's 3.5 to 6.
  - **Now the filter has all of `inspect`'s instructions,** the IC's
    200M (no stop at 190M since 2026-12-10: past 200M the message
    traps, a refusal at no cost just like a `false`, so the stop only
    took 10M from it). On 2c's bench it
    takes about 0.5M a transaction, for two or three P2WPKH inputs, so a
    batch of 300 fits (Appendix A, "Calibration, step 2c"). On mainnet
    each input's lookup also reads stable pages. The uploader sends
    batches of 100 (BATCH_SIZE) and halves one that `inspect` refuses,
    which costs nothing.
  - **Measured on mainnet after the upgrade** (2026-12-10, one pushed
    batch each, transactions without mempool parents): batches of 39 to
    186 transactions with 72 to 421 inputs passed; 132 with 576 inputs
    were refused. So about 450 to 550 inputs fit, about 0.4M an input,
    and 100 transactions of mainnet's usual 2 to 3 inputs pass. A single
    transaction of 400 inputs passed (its estimate 3.4B, so it went
    alone); one of 683 didn't.
  - **The per-call fees** (about 16.5M cycles: ingress, the update's
    base fee, the verifier's two message executions, the call fee) are
    shared by the batch: under 0.2M cycles a transaction at 100.
  - **As built,** `inspect`'s filter runs to the IC's 200M, and a batch
    past it traps. Keeping batches to what fits is the uploader's job:
    it halves a refused one. `inspect` leaves the header reads (a
    coinbase's maturity, BIP68's time locks) to the update. The update
    and the precheck query take up to 1,000 transactions and 1.8B.

**`inspect` (Motoko) is the spam filter.**
- **What it checks:**
  - it parses every transaction;
  - it checks that every input exists, in the UTXO set, the mempool or
    earlier in the batch (for a transaction of more than 100 inputs that
    comes alone, its first 100: "Large transactions, sampled" below);
  - it applies the fee rules and the rest of Core's policy.

  It verifies no signature (decided 2026-12-10, see "No sample in
  `inspect`" above). A rejected message costs nothing.
- **What that leaves open:** anyone can cite other people's outputs with
  made-up signatures. Each such message costs us an update and a
  verifier call, about 25M cycles for a single transaction.
- **Why the sample was dropped:** it didn't close that, and it cost the
  throughput above.
  - **A single transaction** passed with its first 3 signatures valid,
    on 3 outputs of the sender's own, and the rest made up. Nothing
    remembers a failed transaction, so it can be sent again and again.
  - **A batch** with a share f of bad signatures passed with a chance of
    about (1 − f)³, so a few bad transactions among good ones usually
    passed.
- **Large transactions, sampled (decided 2026-12-11).** A transaction
  of more than `INSPECT_INPUTS` (100) inputs that comes alone, a batch
  of one, has only its first 100 inputs' coins looked up
  (`Mempool.sampled`). `inspect` passes it on those, and on the checks
  that read no coin (`checkFront`: not known, CheckTransaction with its
  duplicate inputs, IsStandardTx, final). The other inputs' coins, and
  the checks that need every coin (the fee, the inputs' standardness and
  sigops, conflicts, the family, the cap), are left to the update.
  - **Why:** a lookup costs about 0.27M on mainnet, so a transaction of
    more than about 550 inputs couldn't pass the 200M. `inspect`
    verifies no signature, so its spam filter isn't tight anyway; a real
    solution is for later.
  - **What it opens:** what was open already, for larger transactions:
    one of up to the standard weight, with made-up signatures, or with
    made-up coins after its first 100. One with made-up coins is
    rejected in the update's filter at the first, before the verifier
    call.
  - **In a batch** every coin is looked up: the uploader halves a batch
    that `inspect` refuses down to single transactions, and it prechecks
    every transaction in full (`mempool_precheck`) first, so it needs no
    change.
  - **The first 100, not a random sample:** the same cost, and
    deterministic, so the tests and `mempool_inspect` give `inspect`'s
    verdict exactly. A random sample (seeded by the time: `inspect` runs
    on one node) would catch made-up coins after the first 100 more
    often.
- **Worst-case checks per input** (Check.cost, by which the verifier's
  calls are cut):
  - 1 for a single signature, or a taproot key path;
  - n for legacy m-of-n `CHECKMULTISIG`, since it may try every key;
  - the number of non-empty signatures for tapscript's `CHECKSIGADD`.
- **It runs on one node, outside consensus.** Since the update verifies
  every signature, that matters only for spam: a node of the subnet
  could skip the filter and make us pay for the update and the verifier.
  What the mempool holds is decided in replicated execution.
- **Stale state:** the node may be slightly behind, so a transaction whose
  parent was admitted a moment ago can be rejected. The uploader retries.

**The update verifies every signature, in a Rust canister.**
- **Collecting the checks:** the Motoko interpreter runs the scripts
  without waiting for results.
  - **The rule it relies on:** in a standard transaction, any non-empty
    signature that fails makes it invalid (NULLFAIL; for tapscript,
    consensus).
  - **So:** the interpreter takes an empty signature as a failed check,
    as Bitcoin Core does. It assumes every other check passes and records
    it: public key, signature hash, signature.
- **Multisig goes as one unit:** legacy `CHECKMULTISIG` matches signatures
  to keys in order, so which key a signature belongs to depends on
  earlier results. The verifier gets the keys, the signatures and each
  signature's hash, and does the matching itself.
- **The taproot commitment too (added in step 2a):** a script-path
  spend's commitment, Q = P + t·G, takes a point multiplication like a
  signature, so it is a check of its own: the internal key, the tweak,
  the output key and its parity.
- **The verifier gets only the checks:** no transactions, no prevouts. The
  explorer computes every signature hash itself, from the transaction and
  the spent outputs in its own UTXO set or mempool.
- **The verifier** is a Rust canister on the explorer's subnet. Its only
  state is the counters of `verify_paid` (since 2026-12-11).
  - **Speed:** C libsecp256k1 takes about 1.55M instructions per
    check, ECDSA or Schnorr, in a full call (measured in step 2a), about
    34 times less than our Motoko code (about 52M).
  - **One call** holds up to 2,500 verifications (3.9B instructions,
    measured), a batch's worth or one large transaction's, so both
    sides stay within one round.
  - **Paid calls (decided 2026-12-11):** the explorer calls
    `verify_paid`, an update that takes cycles, with a deposit of 5B a
    call (`VERIFIER_DEPOSIT`). Until then the verifier paid for each of
    the explorer's calls of `verify` itself, about 2.1 to 2.5T cycles a
    day; it ran out at 00:15 UTC that day, and until a top-up at 08:09
    the mempool admitted nothing.
    - **The order:** the verifier offered `verify_paid` first (deployed
      at 09:56 UTC that day); the explorer moved to it in a deploy of
      its own.
    - **The price:** what the call cost the verifier, 5M for the message
      and 1 cycle per instruction it counted (decoding the argument
      included), plus 5%. The 5% pays for its idle burn (about 9B a
      day) and leaves room for a small rise in the IC's fees.
    - **The deposit:** a call must carry 5B, more than any call within
      2,500 verifications costs (about 4.6B at most). The verifier keeps
      the price and the IC refunds the rest. With less, the verifier
      rejects the call before decoding the argument, which costs it
      5.15M (the 5M and the guard's instructions); a trap (over 2,500
      verifications) also refunds everything.
    - **Calls without cycles cost their caller more** (measured on a
      local replica, 2026-12-11): 5.35M a call for the caller, against
      the verifier's 5.15M, with the 6-byte empty argument and ic-cdk's
      one-way call, the cheapest. A call that awaits its answer costs
      5.47M. The IC has no one-way call: the caller prepays its
      response's execution with the call and is charged the 5M even
      when its callback isn't executed (`early_finish`, in the
      replica's `response.rs`). A best-effort call with a timeout of 1
      or 0 seconds costs the same: the verifier, on the same subnet,
      runs it in time. Only a caller on a subnet with the free cost
      schedule, a rented application subnet or a cloud engine, pays
      nothing.
    - **Ingress** carries no cycles, so the verifier's `inspect_message`
      refuses ingress to `verify_paid`, at no cost.
    - **`verify` stays free,** a query for scripts such as step 2b's
      check. Called as an update, by ingress or from a canister, it runs
      replicated and the verifier pays, as before: up to about 3.9B a
      call. So anyone can still drain the verifier that way; kept open
      by decision.
    - **Measured on a local replica:** 1 ECDSA check is charged 7.5M,
      100 checks 167M, 2,500 checks 4.04B, and the verifier's balance
      rises by about 5% of each charge, so the replica charges 5M and 1
      cycle per instruction, as the price assumes. A call that is
      refused or traps gets its deposit back.
    - **Counters (2026-12-11):** the query `stats` returns, for
      `verify_paid`, the calls answered and refused, the answered calls'
      checks and verifications, and the cycles kept, since `since`.
      They live in stable memory, and an upgrade keeps them if it comes
      straight from a version that counts (the canister version
      `pre_upgrade` saved, plus one). After a rollback, the upgrade back
      starts them again, so `since` begins a stretch with no call
      uncounted. Calls of `verify` can't be counted: a query's memory
      writes are discarded even when it runs replicated. Nor can a call
      that traps.
- **Admission happens in the callback:**
  - **Inputs re-checked:** other messages can run during the call, so the
    callback first re-checks that each transaction's inputs still exist,
    in the UTXO set or the mempool.
  - **Per transaction:** it admits each valid transaction in batch order
    and rejects the rest, including any child of a rejected parent. The
    reply lists the result for each.
- **Single uploads can share a call:** the update can queue their checks
  and send one call per round for all of them, which shares the extra
  message fees.
- **Trust:** the explorer accepts verdicts only as replies to its own
  calls.

**Cost (redone in step 2a).** Figures for a 13-node subnet, where the
IC's cost table charges 1 cycle per instruction for a Wasm32 canister
and 2 for a Wasm64 one. The explorer is Wasm64 (2, as step 1a
measured); the verifier is Wasm32 (1). 1T cycles = 1 XDR ≈ $1.37; a
34-node subnet costs 2.6 times as much. The instruction counts are step
2a's (Appendix A, "Calibration, step 2a").
- **Per transaction in a batch of about 300: about 8M cycles,** for an
  average transaction of 600 bytes and 2.2 inputs of one signature each:
  - 2,000 per byte, about 1.2M;
  - about 2.2M for the interpreter and the signature hashes: 1.1M
    instructions for 2.2 P2WPKH inputs (0.58M for the first, which
    computes the transaction's shared hashes, and 0.44M for each next
    one; 0.1M to 1.2M by input type);
  - about 1M for the rest of the update's own work: parsing, the
    prevouts' lookups with their page charges, the store (modeled from
    Stage 1's figures; 2c measures it). Before 2a, the update's own work
    was estimated at 10M, interpreter included;
  - about 3.4M in the verifier, at 1.55M instructions per check;
  - about 0.4M for the verifier call: 1,000 per byte of its checks,
    about 150 bytes each, and under 0.1M as its share of the per-call
    fees (ingress 1.2M, the update's base fee 5M, two message executions
    for the verifier and the callback at 5M each, and the call fee of
    260K).
- **Each further input adds about 3M,** half of it in the verifier. The staged mainnet blocks of step 2a average 2.4 to 5.0
  inputs a transaction.
- **A single upload: about 25M,** since it pays the per-call fees alone,
  or about 14M when the update shares the verifier call.
- **Per day, at 500k transactions,** mostly in batches: about 4T cycles,
  $6.
- **Who pays (since the explorer calls `verify_paid`, 2026-12-11):** the
  explorer, all of it. It pays the verifier's share through
  `verify_paid`, plus 5% (see "Paid calls" above): about 2.2 to 2.6T
  cycles a day at the mempool's rate of 2026-12-11, besides its own.
  With the signature checks switched off (`set_signature_checks`, see
  2c's "The signature checks' switch"), no one: no call is made.
- **Comparison:** verifying the same signatures in Motoko in the update
  (Wasm64, 2 cycles per instruction) would add about 115T cycles ($155)
  a day.
- **Measured on mainnet in step 2b,** over 381,486 transactions of 100
  blocks:
  - the interpreter takes 1.22M instructions a transaction on average;
  - the checks need 2.02 verifications;
  - so 2.44M + 3.13M cycles, the same 5.6M as the 2.2M + 3.4M above;
  - the verifier pays 1 cycle per instruction, as modeled.

  The figures here stand. A transaction's median is 0.78M instructions
  all told, and its 99th percentile 16M ("Calibration, step 2b").
- **The legacy signature hash** grows with the square of the
  transaction's size. A transaction of P2PKH inputs takes 1.27B
  instructions in the interpreter at 50 kB and 4.75B at 100 kB, the
  standard limit. From about 60 kB, it is over a batch's 1.8B on its own
  and takes several rounds (see "Size limit" and "Calibration, step
  2a"). Such transactions are mined: step 2b's 100 blocks held four of
  60 to 104 kB, at 1.9B to 3.87B.
- **Latency:** the uploader's call returns 1–2 rounds later.
- **Hex bodies:** through `POST /api/tx` the body is hex, which doubles
  the byte fee.
- **Measured by source (added 2026-12-11):** `/metrics` counts the
  update messages' cost by source of work (`Cost.mo`, label `source`:
  `header`, `txids`, `coinbase`, `wtxids`, `raw`, `apply`, `chain`,
  `reentry`, `reentry_callback`, `mempool`, `mempool_callback`, `load`,
  `other`). Per source:
  - `cost_messages_total`: the message parts, a method's message and
    each message after an `await`;
  - `cost_instructions_total`: their instructions, the argument's
    decoding included, the reply's encoding not;
  - `cost_allocation_bytes_total`: the heap they allocated;
  - `cost_gc_instructions_total`: the garbage collection at the end of
    their messages, read at the start of the next part measured;
  - `cost_argument_bytes_total`: their arguments' bytes.

  For the verifier: `verifier_calls_total`, `verifier_checks_total`, and
  `verifier_cycles_paid_total`, what `verify_paid` kept.
  - **A source's cycles,** on a 13-node subnet:
    - 5M a message part;
    - 2 an instruction, the collection's included;
    - for an ingress call, 1.2M plus 2,000 an argument byte;
    - a step of the chain, a self-call, 260K more;
    - the mempool's and the re-entry's: what the verifier kept, and
      260K a verifier call plus 1,000 a byte of its checks (about 150
      bytes each).
  - **Storage apart:** from the memory size (the status's "idle cycles
    burned per day").
  - **What's left:** the balance (`cycles_balance`) loses more than the
    sum by what isn't measured: the reply's encoding, a collection after
    a message not measured, and fees left out above.
  - **Counters are transient,** so read over a period without an
    upgrade.

**Rejected alternatives (2026-12-05):**
- **Everything in Rust:**
  - **The gain:** `inspect` could verify about 120 signatures.
  - **Against it:** the chain path would barely gain, since pages are
    about 94% of its cost. And it means a rewrite, plus moving or
    re-uploading the mainnet state.
- **A Rust canister in front:**
  - **What it would need:** the transactions and every spent output's
    amount and script, to compute the signature hashes itself. A check
    alone ties a signature to nothing.
  - **Claimed prevouts:** its `inspect` can check signatures only against
    prevouts the uploader claims.
  - **The hole:** made-up prevouts pass, and each costs a Rust update
    plus a call to the explorer.
  - **What closing it takes:** a second UTXO set and the mempool's
    outputs in Rust, fed every block and every admission.
- **The verifier serving `inspect`:** the IC allows no inter-canister calls
  in `inspect_message`.

**Valid spam (decided 2026-12-10: admitted and labeled).** Anyone can
sign any number of conflicting versions of their own spend. Each version
that passes `inspect` costs about 15M cycles in a batch. The per-group
cap bounds storage, not this cost. Bitcoin Core's fee rule (below) is
not applied, in `inspect` or in admission: a version that passes
everything else and ranks within its group's cap is admitted, and
whether Core would have refused it is kept as a label. Applying the rule
would make each new version raise the fee; checking it walks each
displaced version's descendants (up to 25 each), about 0.1M to 0.3M
instructions a conflict against the filter's 0.5M a transaction, so
`inspect` could have afforded it.

**Conflicts are kept:**
- **Spent-by map:** outpoint → set of spending transactions, usually
  one. Transactions linked by shared outpoints form a conflict group.
- **Each entry holds** its first-seen time, links to the transactions it
  conflicts with, and a status: pending, replaced, double-spent, or
  confirmed.
- **Fee bump or double-spend.** The protocol doesn't distinguish them;
  any conflicting transaction is a replacement. The outputs tell them
  apart (a heuristic; batched payments can blur it):
  - **Fee bump:** every script the earlier transaction paid is still paid
    at least as much, except one output that shrank (the change).
  - **Double-spend:** a payee was dropped or is paid less.
- **Cap per conflict group:** keep the transaction with the highest fee
  rate plus up to N more with the next-highest. A new conflicting
  transaction that would rank below all of them in a full group is
  rejected. N is 24 (decided 2026-12-10): a group keeps 25 versions, as
  many as Core's ancestor and descendant limits counted until v31.0
  ("Chains of unconfirmed transactions", step 2d). mempool.space's
  25 latest replacement trees were 2 to 4 versions deep (2026-12-10).
- **What counts in the ranking:** only what a miner could take. Within a
  group, take the transaction with the highest package fee rate, drop
  everything that conflicts with it, and repeat. In a chain of conflicts
  (A conflicts with B, B with C, but A not with C), that can count more
  than one. Transactions not counted, and their descendants, are shown
  but don't count toward "how many are in front" or the fee advice.
- **Bitcoin Core's fee rule, for comparison:** Core accepts a replacement
  only if it pays more in total than everything it evicts (the
  transactions it conflicts with and their descendants), by at least an
  increment proportional to its own size. Since every transaction is
  replaceable (full RBF), that applies to all. It makes each replacement
  raise what the sender pays if anything is mined, which bounds how much
  relay traffic a sender gets per satoshi. We don't need it to bound
  storage, because we keep conflicts anyway and the cap bounds that. It
  may still be needed against admission cost (see "Valid spam" above).
  It labels a conflicting transaction that Core nodes would have refused
  (decided 2026-12-10, with "Valid spam").
- **A global cap:** a total mempool size, with the lowest package fee
  rates evicted first. Its value is open.

**Mempool sync, one way (chain → mempool):**
- **When a block's txids are complete** (the txid upload): mark its
  transactions that are in the mempool as confirmed. They leave the
  ranking and the fee view at once, but stay stored, with their outputs
  still available to their children, until the raw upload applies them.
- **When a block's wtxids are complete** (the wtxid upload): a confirmed
  mempool transaction whose wtxid differs from the block's can be shown as
  mined with a different witness.
- **When a raw transaction is applied** (the raw upload):
  - Remove it from the mempool for good, since its outputs now live in
    the UTXO set. Its first-seen time and history go into the
    per-transaction record (see "Per-transaction record" below).
  - Every other transaction that spends one of the same outpoints, ours
    or not, is marked as lost (replaced or double-spent), with its
    descendants. Lost transactions stay visible for 24 hours (decided
    2026-12-10, as long as mempool.space keeps its replacement trees),
    then are dropped.
  - Since the mempool keeps conflicts, this can hit transactions we had
    as well as ones we never had. Inputs of block transactions we never
    had are known only from the raw transaction, so this happens in
    the raw upload, not earlier.
- **After a reorg:** undo the confirmed marks of the displaced blocks.
  Their transactions are in the raw-transaction buffer, with witnesses, and
  can re-enter the mempool through the normal admission checks, with their
  first-seen times restored from the per-transaction record. The mempool's
  children of one that doesn't come back are evicted (see 2f, "The
  children of one that doesn't come back").
- **The mempool's own rules** (no orphan pool; every transaction's inputs
  are in the UTXO set or in the mempool; eviction takes the descendants
  along) only affect the mempool view, not chain state.

**The mempool view:**
- **Ranking:** by package fee rate (the transaction together with its
  unconfirmed ancestors) per vbyte, because miners take a low-fee parent
  together with its high-fee child (CPFP). Only counted transactions take
  part (see "Conflicts are kept" above).
  - "How many are in front of a transaction" is the vsize of everything
    counted with a higher package fee rate.
  - Fee advice is the fee rate at the boundary of the first 1M vbytes
    (one block), like mempool.space's projected blocks.
  - **Projected blocks** are filled to what a miner's template takes:
    - **The limit:** a block's weight is at most 4,000,000 WU (BIP141),
      which is 1,000,000 vB. Since segwit there is no separate byte
      limit; the old 1 MB lives on only as the non-witness part, which
      counts four times.
    - **The template:** Bitcoin Core's stops at 3,996,000 WU
      (`-blockmaxweight`), keeping 4,000 for the coinbase.
    - **The fill:** each block takes packages in ranking order, by weight.
      A package that doesn't fit is skipped, and smaller ones after it can
      still fill the gap, as in Core's template.
- **Witness size:** with script checks, a third party can hardly change a
  transaction's witness size. The taproot annex is covered by the
  signature, segwit v0 witnesses must leave exactly one stack item, and
  ECDSA signature tweaks keep the size. If the transaction confirms with a
  different witness anyway, the block's own upload has the right one; the
  mempool copy only affected the view.

## Per-block record (decided)

The header trie's 80-byte value has no room left: it is the raw header,
with the 32-byte prev_hash window reused for F, height, cumulative work,
first-seen time and the coinbase's end offset. So every block above the
start height H₀, where step 1b begins (see "Stage 1 in steps"), gets a
fixed-size record in its own Region:

| Field | Bytes |
|---|---|
| Total size | 4 |
| Size without witnesses | 4 |
| Weight | 4 |
| Total fees (satoshis) | 8 |
| Fee-rate statistics, in milli-sat/vB, coinbase excluded: min, 10th, 25th, 50th, 75th and 90th percentile, max | 7 × 4 = 28 |
| Witness root W | 32 |
| Witness reserved value | 32 |
| Outputs created, cumulative | 5 |
| Inputs spent, cumulative | 5 |
| **Total** | **122** |

- **Addressing:** record i belongs to height H₀ + 1 + i. About
  6.4 MB a year.
- **The fee fields need the set:** total fees and the fee-rate
  statistics come from the inputs' amounts. They are zero, and not
  served, for blocks at or below the snapshot height S, and for every
  block until step 1d. The other fields need only the block itself.
- **Cumulative counts (decided):** the outputs and inputs of every block
  from H₀ + 1 up to the end of this one, like `coinbaseEnd` in the
  header value.
  - **A block's own counts** are the difference to the previous record (0
    before the first).
  - **What's counted:** all outputs, including unspendable ones, and every
    input except the coinbase's, which spends nothing.
  - **Absolute output and input numbers:** the counts give each block's
    range, so a later Region indexed by output or input number can be
    addressed from here. Per-transaction offsets would come with such a
    Region, not before.
  - **5 bytes each:** 4 bytes would run out in about 9 years, at roughly
    450M outputs a year.
  - **Why now:** they can't be added later without uploading the old
    blocks again, since the raw transactions are kept for only 100
    blocks.
- **Fees** sum every output, including the OP_RETURN outputs and the
  scripts over 10,000 bytes that the set doesn't store. So do the
  coinbase check and the cumulative output count.
- **Fee rates** are 4-byte milli-sat/vB, which overflows above about
  4.29M sat/vB. Transactions in the past have paid more, so the value
  saturates at 2^32 − 1.
- **Percentiles (decided 2026-12-08): Core's `getblockstats`,** which
  is what mempool.space's `/api/v1/block/:hash` serves as `feeRange` and
  `medianFee`. Per transaction, coinbase excluded, Core's rate is
  ⌊fee × 4 / weight⌋, in whole sat/vB. The record's is
  ⌊fee × 4,000 / weight⌋, in milli-sat/vB, saturating as above
  (`BlockEngine.feeRate`; since 2026-12-15, see below); only the HTTP
  routes round it down to whole sat/vB. The 10th, 25th, 50th, 75th and 90th
  percentiles are weighted by weight (Core's
  `CalculatePercentilesByWeight`): with the transactions sorted by rate,
  each is the rate of the first whose cumulative weight reaches q % of
  the block's. Min and max are the lowest and the highest rate. A block
  of its coinbase alone has seven zeros. (`BlockEngine.percentiles`.)
  - **Checked:** mempool.space's `feeRange` and `medianFee` equal the
    rule, from each transaction's fee and weight, on blocks 759,892,
    978,500, 978,900, 979,150, 979,200 and 979,201. Its list route
    `/api/v1/blocks` shows another variant for some blocks (decimals, a
    CPFP-adjusted rate by count), even for 979,200; the block route is
    the one matched. Step 1c's end-to-end test takes the seven values from
    the node's `getblockstats` and checks them against the rule on each
    transaction's fee and weight (`utxo-snapshot.py e2e-prepare`), and
    the fees against `totalfee`.
  - **Decimals in the record since 2026-12-15:** it held the whole sat/vB
    times 1,000, which gave 7 of the 10 blocks up to 980,256 a median of
    0 or 1. Rounded down
    to whole sat/vB, each of the seven exact rates is Core's: rounding
    down keeps the order by rate, so the cumulative weight reaches a
    share at the same whole rate. So the HTTP routes round down and
    answer as before, and the typed query (`get`'s `blocks` and `block`)
    has the exact rates, which the frontend shows to 0.1 sat/vB. Records
    written before keep whole rates (the fees of their transactions
    aren't stored), and so does the part already applied of the block in
    progress at the upgrade. No field says so: the frontend shows any
    whole rate without a decimal.
  - **Until 2026-12-08** the record held the plain rate over the vsize,
    in milli-sat, by nearest rank by count (decided in step 1c). For
    759,892 that gave `[1.014, 2.006, 2.31, 6.347, 10.741, 45.522,
    100.52]` against mempool.space's `[1, 2, 2, 9, 33, 45, 100]`.
  - **The weights:** the block in progress keeps a rate and a weight per
    transaction in its list of rates, so its stable type doesn't change.
    A block begun before the upgrade holds rates only, and its record
    gets seven zeros.
  - **Served from `ratesFrom`** (a stable variable of `main.mo`, set at
    the upgrade to the first block whose rates follow the rule): the
    records below it, written by the old rule, answer without `extras`.
  - **A rollback** of this upgrade restores the canister snapshot taken
    before it, state and code together (with the headers pushed after
    it if it's 1,000 blocks or more behind the tip: see "Before each
    step's upgrade" under Stage 1). The old code alone on the new state would serve the
    new records' rates as its own, and read the block in progress's
    pairs as rates.
- **Weight is kept (decided 2026-12-08):** BIP141 makes a block's weight
  3 × size without witnesses + total size, so the 4-byte field is
  redundant. Dropping it would change the size of the records already
  written on mainnet since step 1b, for 4 bytes a block.
- **Written** when the raw upload completes the block, so H₀ plus the
  number of records is the newest applied block. W and the reserved value
  come from the wtxid upload and wait in the block's in-progress state
  until then.
- **Blocks without a witness commitment** get zero in both witness
  fields. Zero can't mean "absent", because the reserved value is
  normally zero. The stored coinbase says whether the block has a
  commitment (`Coinbases.witnessCommitted`).
- **Reorgs:** a record is dropped when its block is undone, and
  rewritten when the new branch's block completes. The record holds no
  hash, so while the set is in transition its routes answer
  "unavailable" (see "Reorgs" under the undo log).
- **Fork blocks:** `/block/:hash` for a block off the canonical chain
  doesn't read the record at its height, which belongs to another block.
  Its `size`, `weight` and fee fields are left out.
- **What it serves:**
  - Esplora's block `size` and `weight`.
  - mempool.space-style fee fields (`totalFees`, `medianFee`,
    `feeRange`).
  - The coinbase's `/hex` and `/raw`.

**Coinbases at or below the start height** get no record and no
backfill. Their
`/hex` and `/raw` are rebuilt from fixed knowledge:
- **No witness:** pre-activation blocks (below 481,824) and the
  post-activation blocks without a commitment. Their stored bytes are
  the whole transaction.
- **Reserved value zero:** every committed coinbase, except 36 whose
  value is `[P2Pool]` four times in ASCII (`5b5032506f6f6c5d` × 4).
- **Where that comes from:** scans of a Bitcoin Core node, up to height
  977,357 on 2026-11-24, then up to 979,126 on 2026-12-07 (tip 979,132),
  and up to H₀ = 979,139 the same day (tip 979,150).
  The 36 heights, 483,802 to 955,609, are a constant in the code:
  `Coinbases.P2POOL_HEIGHTS`, with `RESERVED_SCANNED_TO` = 979,139 and
  `RESERVED_SCANNED_HASH`, the hash of the scanned block at that height.
  `scripts/scan-reserved.py` repeats the scan, to check the list or to
  extend it.
- **Only for the scanned chain:** the values are served only while the
  scanned block at `RESERVED_SCANNED_TO` is canonical. Then every
  canonical block below it is the scanned one. A reorg that replaces it
  makes them unknown, and committed coinbases without a record answer
  404, as they do above `RESERVED_SCANNED_TO`.
- **Trust:** without W the canister can't check these values itself.
  Anyone with a node can.
- **Superseded:** this replaces the separate Region and the
  `push_coinbase_witnesses` backfill endpoint of the coinbase-witness
  design (`docs/coinbase-witness.md` on the branch of
  [research-ag/block-explorer#17](https://github.com/research-ag/block-explorer/pull/17)).

## Per-transaction record (decided)

Each transaction applied by the raw upload gets a 4-byte record in its own
Region, kept forever:

| Bytes | Content |
|---|---|
| 0–2 | Seconds pending: our first-seen time of the block minus the transaction's first-seen time |
| 3 | History flags |

- **Addressing:** record i belongs to txno F₀ + i, where F₀ is the F of
  the first block the Region covers. O(1), dense, and truncated on a
  reorg together with the txid trie.
- **Mempool stage only (decided):** the chain stage doesn't write it (see
  "Implementation stages" below). The Region starts with the mempool, and
  F₀ is the F of the first block applied after the mempool runs.
- **The encoding (decided at 2f):** a little-endian Nat32, bytes 0–2 its
  bits 0–23, byte 3 its bits 24–31 (`TxRecords.encode`).
- **Seconds pending:** 3 bytes cover 194 days. The block's first-seen time
  is already in its header record, so the absolute time is that minus
  this value.
  - **Reserved values (decided at 2f):** 0xFFFFFF for "not seen before
    the block" (the coinbase, and transactions we never had), 0xFFFFFE
    for "pending longer than that" (over 0xFFFFFD seconds). Up to
    0xFFFFFD, the seconds.
  - **Seen only after the block's header arrived:** stored as 0.
    So is one seen less than a second before it (decided at 2f): the
    header's first-seen time is in whole seconds, the count rounds down.
    0 reads "within a second of the header, or after it".
  - **The transaction's first-seen time:** its mempool entry's (`time`,
    the first admission's; a version that came again keeps it). One an
    undo brought back takes its record's (see "On a reorg" below).
- **History flags (decided at 2f):**
  - **bits 0–3:** how many earlier versions this transaction replaced,
    capped at 15. The versions the mempool knows: what its entry replaced
    (`replaces`), what those replaced in turn, as far as the store, the
    journal and the kept versions hold them (64 at most), and what it
    beat in its block (the mempool's spenders of its outpoints that lost
    to it, not their descendants; a spender of one of its outpoints that
    an earlier input of it took out, as another's descendant, counts
    too). Each counted once;
  - **bit 4:** it replaced or beat a double-spend (different outputs),
    not just a fee bump: one of those versions pays other scripts or
    amounts than a fee bump does (`relation`, as 2d's conflicts tell
    it), or is one it beat whose relation couldn't be read (as 2d.1's
    log takes it);
  - **bit 5:** it was mined with a different witness than we first saw:
    the block's wtxid at its position (while the wtxid upload holds the
    block's) differs from its entry's, or else its bytes in the raw
    buffer differ. One an undo displaced that a block of the new branch
    mines before it comes back into the mempool: by the same test
    against the block it was displaced from;
  - **bit 6:** it signaled replaceability (BIP125): an input's sequence
    below 0xfffffffe, read from the block's bytes as the raw upload
    applies it, so for every transaction, seen or not (the raw
    transaction is kept only for 100 blocks). 0 for a coinbase;
  - **bit 7:** reserved, 0; reads ignore it.
- **A transaction we never had:** not seen; its flags say what it beat
  and its replaceability. **A coinbase:** not seen, no flags.
- **Size:** recent blocks average about 4,050 transactions (Appendix A,
  "Address churn": 16,330,316 in 4,032 blocks), so about 213M a year and
  about 850 MB a year.
- **On a reorg:** the displaced transactions' records are copied back into
  their mempool entries before the Region is truncated.
  - **Where they wait (decided at 2f):** the mempool's `returning`
    queue (`Mempool.Returning`), by txid: each displaced transaction but
    the coinbase, with its block (whose bytes the raw buffer keeps), its
    position and height, its first-seen time and its history (bits
    0–5). A record "not seen" gives its block's first-seen time: we
    first saw it in that block. Transient, as the mempool.
  - **Copied into the entry** when it is admitted again (the re-entry or
    an upload, whichever first: `Entry.carried`, merged into its next
    record: the larger count, either's flags), or straight into its next
    record when a block of the new branch applies it first. It waits
    until then, or for LOST_KEPT (24 hours) from the undo: past that it
    gives nothing, whether or not a block has swept it out yet.
  - **A block in progress that took one** (its record written from
    it): if that block is undone, the entry returns to the queue as it
    was (its time, its LOST_KEPT, whether the re-entry tried it).

## Initial fill (decided)

Load a UTXO snapshot of our own making, then replay every later block in
full. Fee statistics exist only for the replayed blocks. Block sizes and
the cumulative counts exist from the start height H₀ on, which is at or
below the snapshot height (see "Stage 1 in steps").
- **Our own snapshot, not Core's assumeutxo:**
  - **Any height:** not tied to Core's assumeutxo heights.
  - **A format made for loading:** full scripts, without Core's
    compression, which for an uncompressed P2PK key needs a modular
    square root to undo.
  - **No Core hash:** the canister doesn't recompute Core's
    `hash_serialized`.
- **Made by our own node:** `dumptxoutset` rolled back to the chosen
  height, then converted by our script. The rollback option needs Core 28
  or later; on our 26.2 node it's `invalidateblock` on the block above,
  the dump, then `reconsiderblock`.
  - **Or at the tip, with no rollback (step 1c):** S is then the tip at
    the time of the dump, and the snapshot is published only once S is
    deep. The live node is never rolled back. Step 1c's dump at 979,153
    took 2 minutes on 26.2 (161.6M coins, 11.2 GB).
  - **The converter's cost** (step 1c, on the DAppNode): one pass over
    the dump, about 110 s; the headers' `nTx`, about 20 s; positions
    from `getblock`, 7,247 blocks in 15 s with 8 threads.
  - **A full snapshot** (step 1d, `records` and `cut`): 34 minutes for
    161.6M coins, the dump included. The coins go to files of 1,000
    heights (258 s), 6 processes sort them with a `getblock` per height
    (1,381 s), and the cut takes 213 s. Memory stays bounded; the disk
    holds the dump (11.2 GB), the records (13.3 GB) and the chunks
    (11.0 GB).
- **Records,** in (F, vout) order, which the sorted lists need:
  - **Per transaction:** F (4 B), the txid (32 B), the number of coins;
  - **per coin:** vout (3 B), amount (8 B), script length (2 B), the
    script, uncompressed.

  The txid costs about 3.6 GB of upload for 112M transactions, about
  $10 once, and lets the canister check every F.
- **The converter's join:** Core's dump is in txid order and gives each
  coin's height. Sort the coins by height, then walk the blocks: F is the
  block's first index plus the transaction's position in it (the node's
  `getblock` with verbosity 1).
  - **First indexes come from the node (decided in step 1c):** the
    cumulative `nTx` of its headers, less blocks 91,722 and 91,842, which
    repeat an older coinbase txid (BIP30) and occupy no index
    (`Chain.isCompressedBodyHeight`). So anyone with a node can recompute
    the snapshot without the canister.
  - **Checked against the canister:** `scripts/body-uploader`'s
    `snapshot-check` compares a sample with the live canister:
    `txid_at_index(F)` for about 200 transactions, `get_body(h)`'s
    `first_tx_index` for about 200 heights, and BIP30's coin. Step 1c's
    run (the dump at 979,153) found no difference.
- **BIP30's one live coin:** Core holds `d5d27987…88599:0` at height
  91,842, but the txid trie maps that txid to 91,812's coinbase. The
  converter keys it by that F, which is also how an input spending it
  would resolve, and the loader accepts the derived height 91,812, which
  matches Chain's Esplora attribution. (`e3bf…:0` is held at 91,880, the
  block that's indexed. The genesis coinbase isn't in Core's set.)
- **Chunks:** the converter cuts the records into chunks by a cost
  formula: coins × 0.78M + bytes × 130 ≤ 24B instructions
  (`LOAD_LIMIT`), and at most 2,000,000 bytes (`MAX_CHUNK_BYTES`). A
  chunk loads over several rounds (DTS): the load is the second
  exception to "One round per call" (decided in step 1d, see there).
  - **What the terms cover:** the per-coin term is the page touches of
    one insert plus the script's hash; the per-byte term is the update's
    SHA-256 over the chunk for the merkle proof.
  - **2,000,000 bytes:** the ingress limit is 2 MiB (2,097,152 bytes) for
    the whole request: the chunk, its proof (13 hashes), the index and
    the envelope. That leaves 97 KB for all but the chunk.
  - **24B:** well under the 40B a call may take, since a chunk past that
    would trap every time. At the formula's all-charged price a chunk
    takes at most 24B, so the real cost could run two thirds over the
    formula before a chunk reached the cap. It binds before the bytes
    for chunks of shorter coins.
  - **The 2 GiB limits** (Appendix B): the largest chunk, 30,574 coins,
    writes about 0.46 GB at about 15 KB a coin (inferred from the
    heap-delta wait, see "Throughput" under "One round per call"), under
    a quarter of the limit, and reads about as many pages. The sample's
    chunks of up to 28,503 coins ran on PocketIC.
  - **Result:** step 1d's snapshot at 979,170: 5,687 chunks, 28,415
    coins and 1.94 MB a chunk on average (median 28,966 and 2.0 MB). The
    bytes bind in 3,788 chunks, `LOAD_LIMIT` in 1,922. (The first cut,
    for one round a chunk, at 1.8B and 1 MB: 2,281 coins a chunk, 70,837
    chunks.)
  - **Fixed before the first snapshot is published,** not earlier: the
    chunking is part of the published format and pinned with the root,
    so the constants can't change afterwards. Step 1a confirmed the
    per-byte term (131 measured) and the UTXO map's share of the
    per-coin term. Step 1c measured the per-coin term with the address
    maps' share: 153K and 132 per byte, on a sparse set where nearly
    every page is new (Appendix A, "Calibration, step 1c"). That is a
    fifth of the formula, so a chunk of it took 204–390M.
  - **Kept at 780K (decided in step 1d):** the term is not lowered.
    - **It is the all-charged price of a load's insert:** about 6–7
      random 64 KiB pages a coin (Appendix B, "Per output", linked),
      half of them written, at 80K and 160K. Step 1a's advice stands:
      size for every access charged, since today's free first reads
      could end with any replica upgrade, and a chunk sized for them
      could then run past the 40B cap.
    - **A full set can't be measured off the chain:** it doesn't fit a
      16 GB machine, and PocketIC on the Mac charges a quarter of
      mainnet's page price. Step 1d measured address-sampled subsets of
      the real set at the mainnet roots instead (Appendix A,
      "Calibration, step 1d"); they bound the work per coin, not the
      page charges of a full set.
    - **The cycles don't depend on the cut:** they are the work and the
      bytes, the same however the coins are cut. What the cut changes is
      the time (see "Throughput"). The load's gauges
      (`load_chunk_insns`, `load_chunk_coins`) measure the real term on
      mainnet as it goes, for the next snapshot.
  - A transaction's coins may span chunks; a chunk repeats the header of
    the transaction it starts in.
- **Trust:** there is no independent value to check the snapshot against,
  so the canister trusts the node that made it. It still checks:
  - **Each transaction's txid** equals `txTrie.get(F)`, and its height
    is at most the snapshot height. Since the records are in F order, the
    reads are sequential, nearly free.
  - **Order:** (F, vout) strictly increasing across the whole load.
- **The published hash and who may load:**
  - **The tree** is RFC 6962's merkle tree over the chunks, 5,687
    leaves in step 1d's snapshot:
    - a leaf is SHA-256(0x00 ‖ chunk), a node SHA-256(0x01 ‖ left ‖
      right);
    - an odd node is carried up, not duplicated;
    - a proof's length follows from the index and the count, 13 hashes
      or fewer for 5,687 leaves, and no other length is accepted.

    The prefixes and the fixed length are needed: without them, a 64-byte
    "chunk" made of two node hashes would verify with a shorter proof.
  - **The upgrade pins** the root, the chunk count, and the snapshot's
    height and block hash. Loading starts only when the header chain has
    that hash at that height and the txid upload has reached it.
  - **Chunks are accepted in index order only:** the next one, which
    "expected next" reports as `#loading { chunk; count }`. The order
    check on (F, vout) then holds across chunks. A chunk at another index
    is refused before anything is hashed.
  - **The load ends** when the last chunk (count − 1) is accepted. From
    then on the raw upload may start, at the snapshot height + 1.
  - **Anyone can upload chunks,** like the other uploads. Each carries
    its index and its merkle proof. No access control is needed: the
    trust is in the pinned root, which anyone with a node can recompute
    with our converter.
  - **The update makes every check:**
    - **before it hashes anything,** it refuses a chunk while no load
      runs, at another index, of the wrong size, or with a proof of the
      wrong length (`BlockEngine.precheckChunk`);
    - **then the proof,** before it decodes the chunk or inserts a coin;
    - **then each txid and the order.**

    A call from another canister never passes `inspect`, so a loader that
    checked only there would let anyone with a canister load made-up coins
    into a set that is never checked again.
  - **`inspect` makes no check of `load_chunk` (decided in step 1d):**
    the update's checks are what count. The byte cap is then the ingress
    limit, 2 MiB a request with the proof and the envelope.
    - **So a junk call is paid for by the canister:** at most one hash of
      the chunk, about 260M instructions for a 2 MB one (about 0.5B
      cycles), and its ingress, about 4B cycles for 2 MB. A call at another
      index, of the wrong size or with a proof of the wrong length stops
      before the hash; its checks take about 5M, mostly decoding the
      request. After the load, every call stops at the first check.
  - **Not Core's MuHash:** `gettxoutsetinfo muhash` would let anyone check
    without our converter, but the canister would have to compute it,
    with ChaCha20 and a 3072-bit modular multiplication per coin. That's
    unmeasured in Motoko and may be large next to the 0.78M per coin the
    load costs. The converter can still compare its input with Core's
    MuHash, off the chain.
- **During the load,** about 16 hours (see "Throughput" under
  "One round per call"), the UTXO and address routes answer "loading",
  and the raw upload waits.
- **A deeply buried height:** the set can't undo the snapshot block or any
  below it, so the height should be well over 100 blocks below the tip
  when loading.
- **Catch-up:** a recent height keeps the replay short. From 965,000 to
  the tip on 2026-12-04 (978,780), it would be about 13,800 blocks,
  roughly 20–25 GB of full blocks.
- **Old coinbases:** the scan behind the 36 P2Pool heights reaches the
  deployed canister's H₀ = 979,139 (2026-12-07; step 1b's gap, now
  closed). `RESERVED_SCANNED_TO` must stay at least H₀. `/hex` and `/raw`
  serve a coinbase from the raw buffer while it holds the transaction.
  Otherwise a committed coinbase, once its stripped bytes are stored, has
  its reserved value from the per-block record (above H₀, once the raw
  upload has stored the block), or else from the scan (up to
  `RESERVED_SCANNED_TO`, while the scanned block there is canonical).
  Without either it answers 404.

## Implementation stages (decided)

The chain path takes nothing from the mempool, so it comes first, on its
own.

**Stage 1: the chain path.** It builds the UTXO set and the block
statistics from blocks alone.
- **Trust:**
  - **Proof of work** vouches for every consensus rule, as for an SPV
    client: scripts, signatures, amounts, locktimes, weight.
  - **The data is checked fully:** txids against the merkle root, wtxids
    against the witness commitment, each raw transaction against both.
  - **The snapshot** is trusted as above.
- **No script interpreter and no signature checks.** What it needs
  instead:
  - a transaction parser;
  - a script classifier that matches templates for the type byte;
  - Core's rule for outputs that never enter the set: a script that
    starts with `OP_RETURN` or is longer than 10,000 bytes. It must match
    exactly, or the set drifts from what a full node holds.
- **Checks that come free:** every spent outpoint is in the set, and a
  coinbase pays at most subsidy plus fees. Before an output enters the
  set, its transaction's outputs so far pay at most 21M BTC (Core's
  `MAX_MONEY`, 1e): this bounds every balance far below its 8 bytes,
  even within a block that fails later, so the undo can subtract what
  was added. If one fails, the block is
  invalid or the set is wrong. The raw upload doesn't skip the block:
  - **It undoes what it applied of the block,** through the `undoing`
    mark and the block's log, like a reorg's undo. The update doesn't
    trap: a trap would roll the flag back too.
  - **It then stands before the block,** with a persistent flag holding
    the block's hash, and accepts no upload for it. "Expected next" says
    `#invalidBlock { hash }`, and `status` reports it.
  - **No route is gated for it:** once the undo is done, the set is the
    complete set of the block below. During the undo the set is in
    transition, as in a reorg.
  - **A reorg that replaces the block** clears the flag and lets the raw
    upload continue.
  - **The coinbase check runs at the block's end,** once every fee is
    known. A failure there undoes the whole block, from its complete
    log.
  - **A txid hash that fails in the update** is the third such check
    (see "Verification in `inspect`"), handled the same way.
  - **Both sums count every output,** stored or not (see "Per-block
    record").
- **Parts:**
  - **Uploads:**
    - The wtxid and raw uploads as above: the four entry forms, and big
      transactions back to front, which needs SHA-256 resumable from a
      midstate. sha2 0.4's `Digest` is a plain record: the canister
      sets its `state` words and the buffer's block counter itself, and
      reads `state` at a block boundary. No change to sha2 is needed
      (decided 2026-12-06).
    - The commitment extractor next to `Coinbases.witnessCommitted`.
    - `continue_raw()` and the "what's expected next" query.
    - Every check of an `inspect` repeated in its update.
    - Uploaders on the DAppNode for the wtxid and raw uploads and for
      the snapshot.
  - **Applying a block:**
    - **For each input:**
      - map the previous txid to its txno through the trie;
      - remove the entry, unlink it, and update its address, deleting
        the record at count 0;
      - log Removed, and Address deleted if the record went.
    - **For each spendable output:**
      - classify it, hash its script, and find or insert its address;
      - log Probed for every flag the insert set;
      - insert the entry and link it at the newest end;
      - log Added.
    - Add up the sizes, the counts, and each transaction's fee and vsize.
    - Write the per-block record at the block's end.
    - Drop logs leaving the window, budgeted.
  - **Reorgs:** the undo log, the `undoing` mark, the transition rule
    and the halt check against `floor`, with the route gating and a
    `status` query.
  - **Recent spent outputs:** the in-window deletion index and the
    per-transaction log offsets.
  - **Storage:**
    - the UTXO and address maps, with the stable-trie additions;
    - the buddy-alloc package for long scripts: branch
      `initial-package-16` (0.1.0, a fixed 16-byte unit, no merging).
      Reviewed and pushed on 2026-12-06 as research-ag/buddy-alloc#1,
      and imported by URL from that branch; merged and released on mops
      as 0.0.1 on 2026-12-10, and imported from there since (its
      allocator is that branch's code, but for a doc comment);
    - the raw-transaction buffer of the last 100 blocks;
    - the per-block record.
  - **`Chain.txidAtIndex`** returns (txid, height).
  - **The initial fill:** the converter, the loader and the pinned root.
  - **Before each step's upgrade:** an IC canister snapshot, so a
    failed upgrade can be rolled back.
    - **Headers after a restore:** the header fetcher finds the common
      ancestor at depths 0 to 999 only (100 batches of 10 a tick). A
      rollback is meant for soon after its upgrade, well inside that.
      A snapshot 1,000 blocks or more behind the tip leaves the fetcher
      bailing on every tick: push the gap first with
      `scripts/push-headers.py` and a `blockchain_headers` file that
      covers it. The uploads then catch up from the restored state on
      their own, the raw uploader restarted without the `STOP_AT` the
      upgrade set (step 1e's rule), or it holds at that height.
    - **Not covered (open):** such an old snapshot whose tip a reorg has
      replaced since. The push would have to start at the fork point,
      below the restored tip, and `push-headers.py` starts above it.
- **Routes it unlocks:**
  - In `/block/:hash`: `size` and `weight` for blocks above the start
    height, and mempool.space-style fee fields for blocks above the
    snapshot height.
  - Coinbase `/hex` and `/raw` for every block.
  - For the last 100 blocks:
    - `/tx/:txid/hex` and `/raw`;
    - `/block/:hash/raw`;
    - `/tx/:txid` and `/block/:hash/txs`, which also need script
      disassembly and address encoding. The spent outputs they show come
      from the undo log by the rule in "Spent outputs of recent
      transactions". A coinbase spends nothing: its `/tx/:txid` is
      served already, at every height where `/hex` is (2026-12-07).
  - `/tx/:txid/outspend(s)`, only partly: whether an output is unspent,
    not who spent it.
    - **Within the window,** the raw transaction gives the output count
      and which outputs are unspendable. Unspendable ones answer
      `spent: false`, as Esplora does; a missing vout is not found.
    - **Older transactions:** an output in the set answers
      `spent: false`. An absent one answers `spent: true` without `txid`,
      `vin` or `status`, documented as "not in the UTXO set": spent,
      unspendable, or no such output. `/outspends` answers
      "unavailable", because the output count isn't known.
      As built (1f): a 404 that says so, not a 503: waiting doesn't help.
    - **Not applied yet:** the txid trie gives the transaction's height.
      A transaction above the newest applied block is neither of the
      two: its outputs aren't in the set yet. It answers "not applied
      yet", except for the transactions of the block in progress that
      lie before the cursor. That covers every block of the catch-up
      while it runs, and afterwards the newest block until the raw upload
      has applied it.
  - A `status` route: the newest applied block, the block in progress and
    its cursor, and whether the set is loading, in transition, halted or
    standing before an invalid block.
  - The address and scripthash routes of "Address record": balance, UTXO
    count and UTXO lists, no history.
- **Open in this stage:**
  - recovery after a halt: new Regions or clear APIs;
  - an incremental rollback in the header push, for reorgs too deep for
    one message (see "A reorg too deep for one push");
  - dropping the txid hash from the update for segwit transactions.

**Stage 1 in steps (decided 2026-12-06).** Stage 1 is built and deployed
in seven steps. Five of them end in a mainnet deployment that can be
checked on its own. The tests listed with each step come from the
reviews of 2026-12-05 and 2026-12-06.

| Step | What's built | What it delivers |
|---|---|---|
| 1a Groundwork | Calibration, the stable-trie leaf-index API, buddy-alloc's release, the pure codecs | Nothing deployed |
| 1b Raw blocks | The wtxid and raw-transaction uploads, checked and stored but applied to nothing | Hex and raw routes for the last 100 blocks, coinbase hex for every block, exact block size and weight |
| 1c The set, offline | The set's core, applying a block, the converter and the loader | Nothing deployed; the end-to-end comparison passes |
| 1d The set on mainnet, unused | The load and the catch-up, without an undo log | Only `status`; the set is compared with a node's |
| 1e The undo log | The log and the reorg rules | The set follows the tip through reorgs |
| 1f Routes | Address queries, outspends, block fee fields | The routes that read the set |
| 1g Recent spent outputs | The deletion index, script disassembly | `/tx/:txid` and `/block/:hash/txs` for the last 100 blocks |

**Why this order:**
- **The upload path runs on mainnet first** (1b), before anything depends
  on it: `inspect`'s limits, the pieces of big transactions, the real
  upload rate. It holds no state that can go wrong for good.
- **The undo log comes after the first load** (1d). It's the most
  intricate part, and by then the load has confirmed the cost model and
  the set's correctness. Adding it needs no reload, because the maps'
  formats don't depend on it.
- **Routes read the set last,** once it has been compared with a node's
  set and follows the tip.

**1a. Groundwork.** No canister change. Done on 2026-12-06.
- **The packages stay on their branches (decided 2026-12-06).** Nothing
  has to be merged or published first: the explorer imports each one in
  `mops.toml` by its GitHub URL with the branch, pinned to a commit, as
  it already does for `merkle`.

1. **Calibration.** Measured on PocketIC and from the chunk uploader's
   log. The results are in "Calibration" in Appendix A and folded into
   the sections they concern. The bench (`bench/calibration/`) and the
   full findings (`docs/stage1-calibration.md`) are on branch
   `claude/stage1a-calibration-bcdb2a`.
   - **Still modeled:** the address maps, the links and the allocator,
     which don't exist yet and are measured in step 1c; and tries at
     mainnet size, which don't fit a 16 GB machine.
   - **To confirm on mainnet:** the 2 cycles per instruction, and that a
     first read of untouched pages is free. The load's burn gives about
     2.2 at most (Appendix A, "Calibration, after step 1g").
2. **The stable-trie leaf-index API.** Written as stable-trie 0.2.1,
   with the shrink fix under it (see "stable-trie additions"). Imported
   by its branch in `mops.toml` in step 1c, and `--stable-compatible`
   against the deployed `.most` passes.
3. **buddy-alloc.** Branch `initial-package-16` (0.1.0, a fixed 16-byte
   unit) was reviewed against `docs/buddy-alloc-impl-spec.md` and
   passed. It is now
   [research-ag/buddy-alloc#1](https://github.com/research-ag/buddy-alloc/pull/1).
   - **Confirmed from the code:** a `free` of 64 KiB or less is exactly
     one 4-byte store, as the cost model assumes. An `alloc` reads the
     Region at most once and writes nothing when a block of its class is
     free.
   - **Imported** by its branch in `mops.toml` in step 1c; from mops
     as 0.0.1 since 2026-12-10 (the same allocator code).
4. **Pure codecs.** Written and tested on branch
   `claude/stage1a-codecs-d92511`, and not wired into the canister:
   - **In `packages/btc`** (now the `bitcoin-primitives` package,
     research-ag/bitcoin-primitives): `Tx` (the parser), `Script` (templates,
     `isUnspendable`, disassembly), `Base58`, `Bech32` and `Address`.
     Esplora's type names, first in `Script`, are now `ScriptType` in
     the `esplora` package (research-ag/esplora), with the rest of
     Esplora's formatting.
   - **In `src/block_explorer`:** `UtxoKey` (the key mix) and
     `AddressType` (the type byte).

   Choices made while building them:
   - **The parser** rejects non-minimal CompactSize, truncated input,
     trailing bytes, a flag other than `01`, and a witness serialization
     whose witnesses are all empty. `Tx.scanHead` counts inputs and
     outputs without allocating, works on a prefix, and stops at the end
     of the outputs.
   - **Addresses and disassembly follow rust-bitcoin 0.32.8,** which
     Esplora's server uses: P2A has an address, a v0 program of any
     size but 20 or 32 bytes has none, and base58 decoding skips no
     whitespace.
   - **Esplora's `scriptpubkey_type` and the type byte disagree on
     P2PK,** on purpose. Esplora calls any 33- or 65-byte push followed
     by `OP_CHECKSIG` `p2pk`, without looking at the key. The type byte
     takes only 33-byte keys that start with `02` or `03`. Bare multisig
     is `unknown` to Esplora.
   - **The network is a parameter** of the address codec: mainnet,
     testnet and regtest prefixes.
   - **Not done:** the test on a sample of distinct scripts from a dump.
     The fixtures are Core's vectors and 23 mainnet outputs.

**1b. Raw blocks.** The wtxid upload and the raw upload of "Block
uploads", complete except that the raw upload applies nothing: no set
exists yet.
- **The start height H₀** is pinned by this step's upgrade, at a block
  whose txids and coinbase are stored, and never below segwit activation
  (481,824). Raw uploads and per-block records begin at H₀ + 1.
- **What the raw upload does with a transaction:** it checks it against its
  hashes, parses it for sizes and counts, and writes it to the raw
  buffer. At the block's end it writes the per-block record, without the
  fee fields (see "Per-block record").
- **The chunk limit** has no per-input or per-output term yet, so
  `inspect`'s limit of about 190M is what bounds a chunk: 0.5 to 1 MB of
  ordinary transactions. A block takes 2 to 4 calls.
- **Nothing is ever pending:** there is no `continue_raw()` yet.
  "Expected next" answers `#wtxids`, `#raw` and `#waiting`, and two states
  that stop an upload: `#invalidBlock`, when the raw upload stands before
  a block that failed a second check, until a reorg replaces it; and
  `#halted`, for both uploads, after a reorg below H₀.
- **Reorgs:** there is nothing to undo. When the newest stored block is
  no longer canonical, the next call of either upload drops the records
  down to the fork point. The state of both uploads is keyed by block
  hash from the start.
- **Built in three increments:** the wtxid upload, whole transactions,
  then the pieces for transactions over 1 MiB. It can be deployed after
  the second. Until the third is deployed, a block with a transaction
  over 1 MiB stops the raw upload, which is harmless while nothing is
  applied.
- **The uploaders** on the DAppNode for both uploads.
- **Tests:**
  - **Fixtures:** block 774,628, a block without a commitment, a block
    with a P2Pool reserved value.
  - **Hostile cases:**
    - a tail for a transaction of at most P bytes, a piece that isn't
      the fixed cut, 64-byte pieces;
    - level-1 merkle nodes sent as wtxids, a first wtxid that isn't
      zero;
    - a coinbase witness in a non-minimal encoding;
    - two uploaders racing on every form.
  - **Parity:** every case `inspect` rejects, the update rejects too
    when called directly.
  - **Reorgs:** A → B and A → B → A, with a block partly uploaded.
- **Routes:** `/tx/:txid/hex` and `/raw`, and `/block/:hash/raw`, for the
  last 100 blocks; coinbase `/hex` and `/raw` for every block whose
  coinbase is stored (with a witness commitment: by the rule in "Old
  coinbases" under "Initial fill"); `size` and `weight`
  in `/block/:hash` for blocks above H₀; a first `status`, with the newest
  stored block, the block in progress and its cursor.
- **Committed coinbases at or below H₀** have no per-block record. They
  get the reserved values of "Coinbases at or below the start height"
  (`Coinbases.knownReserved`): zero, or `[P2Pool]` × 4 at the 36 P2Pool
  heights, while the scanned block 979,139 is canonical.
- **The gap (decided and closed 2026-12-07):** the 1b deploy pinned
  H₀ = 979,139, above 979,126, where the scan ended then, and went out
  with that gap: committed coinbases from 979,127 to 979,139 answered 404.
  Once H₀ was 6 blocks deep, the scan was extended up to H₀ (all 13
  values zero), and the next upgrade raised `RESERVED_SCANNED_TO` to
  979,139 and `RESERVED_SCANNED_HASH` to its block, closing the gap.

**1c. The set, offline.** Nothing is deployed. Everything is built and
tested with `mops test` and on PocketIC. Done on 2026-12-07 (see "Done"
at the end of this step):
1. **The converter,** early because it's an offline tool. Its join of
   112M txids, and the BIP30 coin, can be tested against the live
   canister's txids long before the loader exists. Its chunk formula is
   fixed only after 1a's calibration.
2. **The UTXO-set core,** in this order: the UTXO maps and the
   large-amount map, the address maps and the lists, probing, then long
   scripts in buddy-alloc.
   - **Against a reference model:** a plain map of outpoint → (amount,
     script).
   - **Forced collisions:** the address-key function is injectable, for
     example 1 byte.
   - **An invariant checker:** lists sorted and symmetric, counts and
     balances right, no probe gaps.
3. **The block engine,** without the undo log: the cursor,
   `continue_raw()` for transactions over the limit, the per-block
   accumulators and the record's fee fields, the three checks, one cost
   estimator shared by `inspect` and the update. Until 1e a failed check
   halts the set (see 1d).
   - **Blocks:** mainnet blocks and synthetic worst cases: 24K inputs,
     111K outputs, 100 scripts of 10 KB, a block emptying 24K multisig
     addresses.
   - **Parity,** as in 1b, for the new rejections.
4. **The loader:** the pinned root and count, chunks in index order,
   proofs checked in the update.
5. **End to end:** a snapshot at h, replay to h + k, then compare the
   canister's set with `dumptxoutset` at h + k, by outpoint, amount and
   script. This is the decisive test.
   - **The network: staged mainnet data (decided 2026-12-07).** The test
     runs on a local replica or PocketIC with mainnet blocks staged from
     our node, and its chain is rooted at the real height. No regtest, and
     no network parameters in Chain.mo. `Chain.fromRootHex` roots the
     header trie at index 0, and index equals height everywhere, so the
     test build fills the heights below the root with placeholders and
     seeds the txids the replayed blocks spend, at their real F
     (test-only functions in Chain.mo). The snapshot may be a subset of
     the set: the replayed blocks' prevouts and a sample. Step 1d compares
     the full set.

**Done (2026-12-07).** Nothing is deployed: main.mo passes no engine, so
the canister behaves as in 1b.
- **The code:**
  - `UtxoSet.mo`: the core, with a paged dump and a paged invariant
    checker;
  - `BlockEngine.mo`: the cursor, the checks, the fee fields and one
    cost estimator;
  - `Snapshot.mo`: the chunk format, the tree and proofs;
  - RawBlocks' entry points with an engine (`pushRawSet`,
    `continueRaw`, `expectedSet`).
- **Tests** (`mops test`):
  - `UtxoSet`: against a model, with 1-byte keys for collisions;
  - `BlockEngine`: random spend graphs, the three checks, reorgs, the
    loader's rejections and parity;
  - `BlockEngineWorst`: the four worst cases, each applied in chunks
    the estimate sizes;
  - `Snapshot`: the format, the tree and proofs, the loader's checks,
    and the converter's fixed root.
- **The converter** (`scripts/utxo-snapshot.py`): run on the DAppNode on
  a dump at 979,153. Its join matched the live canister in all 405 of
  `snapshot-check`'s checks.
- **End to end** (`test/e2e/SetHarness.mo`, driven by `set-e2e`):
  - **The snapshot:** at h = 979,147, 354,846 coins in 156 chunks.
    These are the coins at 2,027 sampled heights and the 28,226 that
    blocks 979,148 to 979,153 spend. Loading took about 2 minutes.
  - **The replay:** the six blocks in 76 calls.
  - **The fee fields:** equal the node's.
  - **The set at 979,153:** equals the dump's 353,744 coins, by
    outpoint, amount and script. None is missing, differs or is extra,
    and the invariants hold.
  - **Rejected, as they should be:** a chunk out of order, a tampered
    chunk, a raw chunk while loading, a tampered raw chunk, and
    `continue_raw` with nothing pending.
- **Costs:** Appendix A, "Calibration, step 1c".

**1d. The set on mainnet, unused.** The snapshot load and the catch-up,
with the raw upload applying blocks, but no undo log and no route that
reads the set.
- **The upgrade** pins the root, the chunk count, and the snapshot's
  height S and block hash. S is at or above H₀, so every replayed block
  has a record slot. An IC canister snapshot is taken first.
- **The raw upload starts again at S.** The records above S are dropped,
  and the catch-up writes them again, now with fee fields. So the blocks
  from S + 1 up are uploaded a second time.
- **1b's routes fall behind** for about a day or more, during the load
  (about 16 hours) and the catch-up: the raw upload waits while the set
  loads, and then replays from S.
- **Without a log,** four interim rules hold until 1e (1e's upgrade lifts
  all four; see "Built" under 1e):
  - **The raw upload stays 6 blocks behind the tip.** It accepts a block
    only when 6 headers are above it; until then "expected next" says
    `#waiting` with the reason `#depth`. The raw buffer follows the raw
    upload, so 1b's routes lag by the same 6 blocks.
  - **A reorg that displaces an applied block, or the block in progress,
    halts the set.** With the lag, that takes a reorg of 6 blocks or
    more. The header push that makes the reorg stores the halt, so it
    holds even if the chain switches back. A halt means a reload: about
    150–280T cycles (about $200–380) and a day or more, once the code for
    it exists.
    `main.mo` creates the engine only while there is none, so an
    ordinary upgrade can't replace a halted one. Recovery after a halt is
    still open (new Regions or clear APIs, see "Open in this stage").
  - **A failed check halts too,** since the block can't be undone.
  - **Long scripts are freed at once,** because there is no window.
- **Routes:** only `status`.
- **The comparison:** at a height h above S, the canister's set is
  compared with our node's `dumptxoutset` at h, by outpoint, amount and
  script.
  - **Read out as a paged dump (decided in step 1c):** a query takes
    leaves [from, from + n) of each UTXO map and returns the live ones
    (a lookup of the leaf's key finds it at its own index), with each
    F's txid from the txid trie. No iteration state, so pages can be
    read in any order (`UtxoSet.dumpPage`; the 1c harness's
    `dump_page`).
  - **Compared by digests (decided in step 1d):** neither side can hold
    161M coins in memory to compare them one by one. Each side hashes
    every coin (txid, vout, amount, script) and sums the hashes per
    bucket of the hash's first 2 bytes, mod 2^256, with a count:
    `utxo-snapshot.py digest` from the node's dump, `set-compare` from
    `dump_page`. Equal digests mean equal sets, but for a collision. A
    bucket that differs is listed coin by coin (`digest --list`).
  - **Nothing may advance the set during the read:** the comparison needs
    the set at h from start to end. The canister doesn't enforce a hold
    (`push_raw` and `continue_raw` take anyone's calls), so this is an
    operator rule: our raw uploader, the only one, runs with `STOP_AT` = h
    and stops there, and no other raw upload runs while `set-compare`
    does. `set-compare` checks that the raw upload's newest block is the
    dump's, with no block in progress, before and after the read. A set
    that moved fails the comparison, which is then repeated at a new h;
    it can't pass at a height other than the dump's. Since 1e, `STOP_AT`
    doesn't hold a reorg's undo (the raw uploader drives it at
    `STOP_AT`, as anyone may): `set-compare` also refuses a set whose
    mark is set (`status.set.log.undoing`), before and after, and fails
    if `blocks_applied` or `log.blocks_undone` changed during the read
    (the dump's block undone and applied again).

**Built (2026-12-07).** Deployed 2026-12-07, 20:50 UTC (main `c3a9230`;
`deployed/MANIFEST.md` of #45).
- **The code:**
  - `main.mo`: the engine behind `SnapshotPin.PIN` (the snapshot below).
    The statement after the stable `engine` var creates it on the first
    start with the pin set and the header chain at or above S, and
    restarts the raw upload at S (`RawBlocks.restartAt`). If the restart
    can't be made (the raw upload below S, another block at S, a halted
    upload), the upgrade traps and the IC rolls it back. New methods:
    `load_chunk`, `continue_raw`, the set in `status`, and the paged
    `dump_page` (bounded by a leaf range, so readers can split the
    leaves, and by 16,384 leaves a call, live or not), `check_page` (at
    most 40,000 units of work a page, a leaf or a coin of a list, so a
    script with millions of coins takes several pages) and
    `check_totals`. Gauges for the
    instructions of `load_chunk` (with its coins and bytes), `push_raw`
    and `continue_raw`, so the load measures the per-coin term on the
    full set as it goes.
  - `RawBlocks.mo`: `restartAt`, and `#waiting #depth` while fewer than
    the engine's `lag` headers are above the next block.
  - `BlockEngine.mo`: `lag` (6 in main.mo, set on every start, so 1e's
    upgrade can end it in code), and the pin and lag in its status.
    `precheckChunk`, what `load_chunk` checks before it hashes anything;
    `inspect` makes no check of `load_chunk`.
  - `Snapshot.mo`: the cut's constants, `LOAD_LIMIT` 24B and
    `MAX_CHUNK_BYTES` 2,000,000, for several rounds a chunk;
    `proofLength`, so a proof of the wrong length fails before any hash.
- **The upgrade check:** `moc --stable-compatible` against
  `deployed/block_explorer.most` passes. The new signature only adds the
  `engine` var and its types.
- **Tests** (`mops test`): `Snapshot`'s step 1d test stores blocks as
  1b does, restarts at S (rejecting a height below H₀, another hash, and
  a height above the newest block, with nothing changed), loads, then
  catches up with a lag of 4: `#depth` until enough headers are above
  the next block, and every record above S rewritten with its fees.
  Every load call also asks `precheckChunk`, the checks before any
  hash: where it refuses, the update refuses with the same message. A
  tampered chunk passes it and fails the proof; a proof of the wrong
  length, or with a hash of the wrong size, is refused before any hash.
  `proofLength` equals the audit path's length for every leaf of trees of
  1 to 20 leaves and at sampled leaves of 5,687 (13 at most).
- **The tools:**
  - `utxo-snapshot.py`: `records` and `cut` for the full set, `sample`
    for smaller sets at the same roots, `digest` for the comparison.
  - `body-uploader`: `snapshot-loader` checks the chunks' root against
    the canister's pin and sends each chunk with its proof (stateless,
    from `expected_next`), polling every half second for the answer to a
    call of several rounds, for up to 10 minutes; the raw uploader calls
    `continue_raw`, cuts chunks by the cost of applying when the canister
    has the set, and holds at `STOP_AT`; `set-compare` reads the set and compares the
    digests; `pocketic-rounds` counts the rounds a call takes on
    PocketIC, for `set-e2e`.
  - **The set-aware raw uploader is a prerequisite:** 1b's doesn't know
    `#loading` and never calls `continue_raw`, so against the upgraded
    canister it would stall at the first block that needs a
    continuation. It is stopped before the upgrade and replaced before
    the raw upload starts again.
- **The snapshot** (`SnapshotPin.PIN`): our node's `dumptxoutset` at
  S = 979,170 (`00000000000000000000c531…ec89d43`), 2026-12-07 16:09
  UTC, 161,598,138 coins of 111,297,063 transactions.
  - **Cut** into 5,687 chunks of 11,010,779,210 bytes, root
    `24c0de82a11622506cbf2d878fae7f823c8f53a1b8276dc39067fc6ac9cf2656`.
    28,415 coins and 1.94 MB a chunk on average; the largest has
    2,000,000 bytes, the most coins 30,574. By the formula a chunk takes
    22.4B on average, 24.0B at most.
  - **Checked twice:** `snapshot-tree.ts` gives the same root over
    `chunks.bin`, and `snapshot-check`'s 404 checks of the join against
    the live canister pass. The join is in the records, which the cut
    for several rounds reused.
  - **Made on the DAppNode** in 34 minutes: the dump 131 s, the files
    by height 258 s, sorting them with 6 processes and a `getblock` per
    height 1,381 s, the cut 213 s. The cut for several rounds took 221 s
    from the same records.
  - **The first cut,** for one round a chunk (70,837 chunks, root
    `f5135d88…97d2`), was never deployed.
- **End to end, load only** (`set-e2e` on PocketIC): a sample of the
  snapshot, every coin of 1 in 256 scripts (593,930 coins in 23
  chunks), loaded at the mainnet roots on a chain rooted at 979,170,
  each call counted in rounds. The set equals the sample, the invariants
  hold, and the probes are refused: a raw chunk while loading in
  `inspect`; a chunk out of order and a proof of the wrong length by the
  update before any hash; a tampered chunk by the proof.
- **Costs:** Appendix A, "Calibration, step 1d".

**1e. The undo log.** Everything under "Undo log" except the deletion
index: the records, the per-block log header, the window and `floor`,
late frees, the `undoing` mark, the transition rule, the halt check
against `floor`, and `continue_raw()` for undo steps and frees. A
failed check now undoes its block and flags it (`#invalidBlock`).
- **The log header has each transaction's start offset from the
  beginning,** so 1g needs no new log format.
- **At the upgrade** the window is empty and `floor` is the newest
  applied block. The 6-block lag ends there: the blocks the raw upload
  then applies up to the tip are all logged, so a reorg among them can be
  undone.
- **Tests of the log.** Property tests:
  - apply then undo gives an identical full dump, with links resolved
    to keys;
  - undo, then apply the same block again, gives the same dump as
    applying it once;
  - undo steps stop only between inputs and outputs.

  Cover create and spend in one block, delete and re-create, pending
  frees, partly applied blocks and transactions, and the collision case
  under "Undo log".
- **Tests of reorgs in Chain.mo.** Synthetic sequences:
  - A → B;
  - A → B → A, with the switch back in the middle of a block's undo;
  - a reorg during a partly applied transaction;
  - a reorg below the window, and a second reorg below a window that
    an undo has shortened;
  - a deep reorg with full-size blocks, to find where the push traps.

**Built (2026-12-07).** Deployed 2026-12-08, 12:52 UTC (main `e66dd27`;
`deployed/MANIFEST.md` of #53).
- **The code:**
  - `UndoLog.mo` (new): the records and their flags, the ring, the window
    with `floor` and its hash, the queue of late frees, the mark, and the
    log's status.
  - `BlockEngine.mo`: `Engine` pairs the engine's state with its log, for
    every call that applies or undoes. A block opens a log
    (`beginBlock`); each transaction records where its records start, and
    `applyTx` logs each change as it makes it; a completed block may drop
    the oldest log (`finishBlock`). `undoStep` undoes the marked block from
    its log's end, a group at a time (an input's Removed record with its
    Address deleted record; an output's Probed records with its Added
    record), and pops the log once it's empty. `freeStep` works off the
    queue of frees. The lag is 0.
  - `UtxoSet.mo`: the four inverse operations (`unadd`, `unspend`,
    `recreate`, `unprobe`), a spend that leaves a deleted record's long
    script allocated (`spendLate`), `free`, and lookups by key.
  - `RawBlocks.mo`: `syncSet` with the log (the halt by the floor's hash,
    and the mark); `#undo` in "expected next"; `continueRaw` undoes, then
    frees, then applies. An undone block's record is dropped, and the
    newest stored block becomes the one below it, whose hash the log
    knows. A failed check sets the mark and the flag: `continue_raw`
    calls undo the block, and the raw upload then stands before it
    (`#invalidBlock`) until a reorg replaces it. While the mark is set,
    the wtxid upload waits (`#waiting #ahead`).
  - `main.mo`: the stable `undoLog`, `live()` (the engine with its log),
    `RAW_LAG` = 0, the log in `status`, `inspect` accepting
    `continue_raw` on `#undo` as on `#continue`, and metrics for the log
    (`set_log_floor`, `set_log_blocks`, `set_log_bytes`, `set_undoing`,
    `set_pending_frees`, `set_blocks_undone`, `set_blocks_dropped`).
    The queries that read the per-block records (`http_request`,
    `get_view`, `get_by_hash`, `blocks_by_uploader`) leave the marked
    block's record out (`syncForRecords`, `RawBlocks.hideMarked`), also
    after a switch back to its branch before its undo is done: its size,
    weight and fee fields are left out, as for a block whose record is
    gone.
- **The upgrade (decided in 1e): a new stable var, no migration.**
  `BlockEngine.State` can't gain a field without a migration, and a
  migration must not rewrite or walk the set (about 161.6M coins and
  10.6 GB by then). So the log is a stable var of its own, created by the
  statement after it on the first start that has an engine and no log:
  an empty window whose `floor` is the newest applied block, a new
  Region, an array of 102 slots. The upgrade reads nothing of the set.
  - **A block applied in part has no log,** so the upgrade traps then,
    and the IC rolls it back. Before the upgrade the raw uploader stops
    at a block boundary (`STOP_AT`). A block in progress that has changed
    nothing is dropped, and begins again with its log.
  - **The lag ends in code:** `RAW_LAG` = 0, set on every start.
  - **`moc --stable-compatible`** passes against the deployed `.most`
    (`c3a9230`, step 1d) and against `deployed/`. The signature only adds
    `undoLog` and its types.
- **Candid:** `expected_next`'s `raw` gains `#undo { hash }`, and the
  set's status gains `log` (`floor`, `window`, `window_bytes`, `undoing`,
  `pending_frees`, `blocks_undone`, `blocks_dropped`). A reply whose
  variant carries a tag the decoder doesn't know fails to decode, so 1d's
  raw uploader would fail on `expected_next` once it says `#undo`; it is
  replaced before the upgrade. `status`'s new field breaks nothing.
- **Tests** (`mops test`):
  - `UndoLog`: records round-trip with every flag; the ring wraps; the
    floor moves up and a dropped log's frees are queued; a full ring
    drops the oldest logs early; random runs of the set's changes,
    logged and undone in reverse, give the set back (1-byte keys, so
    probing and Probed records occur); a probe sequence that comes round
    to a key again passes its record once (one Probed record).
  - `Reorg`: apply then undo gives the same full dump, and applying again
    the same dump as applying once, each pause between two groups (keys
    of 12, 2 and 1 bytes), every undo call making progress; A → B; the
    wtxid upload waiting while a block is undone; one input per undo
    step (two adjacent Removed records take two); A → B → A, switching
    back in the middle of a block's undo; a reorg during a partly
    applied transaction; a
    reorg below the window halts, one at the floor doesn't, also after an
    undo shortened the window; a block that fails a check is undone, and
    a reorg that replaces it lets the raw upload go on; late frees,
    queued, done by the completing call and by `continue_raw`, dropped by
    an undo; the collision case, across three blocks.
  - `BlockEngineWorst`: the 100 scripts of 10 KB stay allocated while
    their block is in the window; the block emptying 24K multisig
    addresses is undone in 6 calls.
  - `BlockEngine` and `Snapshot` run through the engine with its log;
    outputs over 21M BTC are flagged before the set adds them, and the
    block undone (two of 2^63 to one script would wrap its balance).
- **End to end** (`set-e2e` with `REORG=d`, on a local replica, with
  step 1c's staged data: the snapshot at 979,147, blocks 979,148 to
  979,153). The run applies 979,148, dumps the set, applies the d blocks
  above it, then pushes a branch of d + 1 headers on 979,148 (the real
  headers with their nonces changed, no bodies; the harness keys headers
  by the full hash, so they need no work). `REORG=3` and `REORG=2` pass,
  35 checks each; the figures are `REORG=3`'s.
  - **The mark:** the header push that switches the chain sets it:
    "expected next" says `#undo` of the newest applied block, and a raw
    chunk is rejected in `inspect`.
  - **The undo:** 3 `continue_raw` calls undo 979,151 to 979,149 (two
    stopped by the 1.8B budget), about 1.6B a block. Then the raw upload
    waits for the competing branch's bodies, the set equals its dump at
    979,148 coin for coin, the maps' sizes are those at 979,148, and the
    invariants hold.
  - **Back:** the real headers up to 979,153 win back, and the replay
    applies 979,149 to 979,153, three of them a second time. The run then
    ends as without a reorg: the fee fields equal the node's, and the set
    at 979,153 equals the dump's 353,744 coins, with the invariants
    holding.
  - **Without a reorg** (no `REORG`, the production header keys): 24
    checks pass, as in 1c, with every block logged; the six logs hold
    2,944,546 bytes.
  - **Costs:** Appendix A, "Calibration, step 1e".
- **The deep reorg** (`reorg-depth`): N synthetic blocks of 4,000
  random txids, then N + 1 headers on their parent: the push that
  displaces them took 0.11B for 2 blocks, 0.32B for 6 and 1.10B for 20,
  53–55M a block (13–14K a txid), linear in N. That is the trie's own
  work on the harness's small trie, with no page charges to speak of. On
  mainnet the page charges dominate: step 1a priced a block at 1.8B on a
  density-matched trie. A trie of mainnet size doesn't fit a local
  replica, so where the push traps on mainnet stays step 1a's estimate,
  about 21 blocks (about 15 with every read charged). Not tested: the trap
  itself.
- **The tools:** the raw uploader calls `continue_raw` on `#undo` too, and
  `STOP_AT` doesn't hold it (it only keeps new blocks out). The bindings
  and `dist/` are regenerated.

**1f. Routes.** The routes that read the set, with their gating
(loading, in transition, halted):
- the address and scripthash routes: balance, UTXO count, UTXO lists;
- `/tx/:txid/outspend(s)`, as far as Stage 1 goes;
- the fee fields of `/block/:hash`, for blocks above S.
- **Formatting** (the records and JSON writers for address stats, UTXO
  lists and outspends) goes in the `esplora` package
  (research-ag/esplora); the routes stay in
  `src/block_explorer/Esplora.mo`.
- **Tests:** Esplora conformance against blockstream.info samples, as in
  test/Esplora.test.mo (routes) and the esplora package's tests (formats).
  Also outspends and address answers for transactions above the newest
  applied block and during a block, and `/block/:hash` for a fork block.

**Built (2026-12-08).** Deployed 2026-12-08, 12:52 UTC, with step 1e (main
`e66dd27`; `deployed/MANIFEST.md` of #53).
- **The code:**
  - The `esplora` package, research-ag/esplora#4 (merged; `mops.toml`
    pins its main by URL, `d1d6b5c` since step 1g): `ScriptStats`, `ScriptSummary`,
    `Utxo`, `Outspend` and `BlockFees` with their writers (`scriptSummary`,
    `utxos`, `outspend(s)`, `extras` in `block`), the parsers `vout`,
    `scripthash` and `address`, and electrs's three new error answers.
    A null `tx_count` is written `null` and a spender that isn't known
    `{"spent":true}`.
  - `UtxoSet.mo`: `has` (outspends), `recordOfScripthash` (both maps,
    addr20 first, each probe sequence to its first absent key, the full
    32 bytes checked) and `listNewest` (newest first along `prev`; a
    cursor must be one of the record's UTXOs, by its address link).
  - `Esplora.mo`: the routes, below. `handle` takes the set with its log
    and a digest, and makes the three syncs `syncForRecords` made in
    `http_request` itself (the set-aware sync, `hideMarked`, `sync`), so
    every test of a route runs them too.
  - `main.mo`: `http_request` passes `live()` and the digest.
- **Gating.** The routes that read the set check, in this order, after
  electrs's checks of the path (a malformed address, scripthash, txid or
  vout is electrs's 400 in every state): no set, the engine halted, the
  raw upload halted, loading, in transition (the mark set, or the newest
  log not canonical). Each answers 503 `Unavailable: …` with the reason,
  e.g. `the UTXO set is loading its snapshot (812 of 5687 chunks loaded)`.
  The header, txid and status routes answer as before.
- **The fee fields aren't gated:** each block's come from its record,
  and only an applied block above S has one with fees: the restart at S
  drops the records above it, a halted or loading set stores none, and
  1e's rules drop or hide the record of a block being undone. A fork
  block has no record. `extras` follows electrs's fields in
  `/block/:hash` and in `/blocks`: `totalFees`, `medianFee` (the 50th
  percentile) and the seven `feeRange` rates in sat/vB, written exactly
  with up to three decimals where mempool.space writes a JavaScript
  number (`1.062124248496994`).
- **Addresses and scripthashes** as under "Address record", the key
  echoed as given (an upper-case scripthash too, as electrs). The UTXO
  list's items carry their transaction's status: the txid trie gives
  txid and height, the canonical block at that height its hash and time
  (cached for the next item, often of the same block).
  - **The query string** is percent-decoded, name and value, so a
    cursor whose colon comes as `%3A` (as URLSearchParams sends it)
    works.
  - **Paging errors:** a malformed `limit` is 400 `Invalid number`; a
    malformed `after` 400 `Invalid after: expected <txid>:<vout>, …`; a
    cursor that isn't one of the record's UTXOs (spent since, another
    address's, an unknown txid) 400 `after=<txid>:<vout> is not an
    unspent output of this address (spent since the page before?): start
    over`.
  - **`/txs` and below** answer 404 `Address history is not kept …`.
- **Outspends:**
  - **An unknown txid** (not in the txid trie, or above the body tip):
    `/outspend/:vout` is `{"spent":false}` and `/outspends` 404
    `Transaction not found`, as electrs.
  - **Not applied yet** (above the newest applied block, or in the block
    in progress at or after the cursor's transaction): 503 `Unavailable:
    the UTXO set hasn't applied this transaction yet (block h; the newest
    applied block is c)`.
  - **Bytes stored** (the raw buffer's blocks, and every canonical
    coinbase): the outputs are known. An unspendable one
    (`AddressType.classify`) is unspent; a vout past the last is 404
    `Transaction output not found` (electrs: `{"spent":false}`).
    `/outspends` lists every output, up to `MAX_OUTSPENDS` = 10,000
    (above, a 404 that points to `/outspend/:vout`; the largest vout in
    the set at 978,844 was 13,106).
  - **Bytes not stored:** the set alone. An output not in it is
    `{"spent":true}`, also a vout past the last (electrs:
    `{"spent":false}`); `/outspends` is 404 `Outspends not available: …`.
- **Within one round, as queries.** A UTXO page reads at most 500 UTXOs,
  each an entry, a txid-trie leaf and now and then a block: a few page
  reads each, so under 0.5B at 80K a page read (Appendix A, "Calibration,
  step 1d"). An `/outspends` answer makes at most 10,000 lookups in the
  UTXO map of about 2.5 page reads each (Appendix B), under 3B, and
  parses one stored transaction.
  - **The work, measured** with `mops bench` after step 1g (Appendix A,
    "Calibration, after step 1g"): a page of 500 UTXOs 48M, whether of
    one transaction or of 500 in 100 blocks; `/outspends` of 10,000
    outputs 207M, of which parsing the transaction 84M. With the page
    reads above, about 0.17B and 2.2B on mainnet: the page reads still
    dominate, and stay modeled.
  - **One `/outspend/:vout` parses every output** of a stored
    transaction too: 84M at 10,000 outputs, so under 1B at the most a
    block can hold (about 111K). Parsing only up to the vout would make
    it small; not needed for the limits.
- **Where the answers differ from blockstream.info:** `tx_count` null and
  nothing spent in `chain_stats`; no spender in a spent outspend; the
  missing-vout and not-stored cases above; the UTXO lists newest first,
  in pages (electrs: in no order, refused over 500), and without the
  mempool until 2026-12-17 (step 2e, "UTXO lists"); the 503s;
  and `extras`, which is mempool.space's.
- **The upgrade:** no stable variable changes; `moc --stable-compatible`
  passes against `deployed/`. The Candid interface is unchanged.
- **Tests** (`mops test`):
  - `Esplora`, against Blockstream's answers (fetched 2026-12-08):
    blocks 100002 and 100003 at heights 0 and 1, a set at 100003 holding
    the six UTXOs of 14xb2HATmkBzrHf4CR2hZczEtjYpTh92d2 and 100003's
    coinbase output. `/address`, `/scripthash` (also upper case) and their
    `/utxo` are Blockstream's answers but for `tx_count` and the order;
    the pages with `limit` and `after`, a walk two at a time, and every
    paging error; an address without UTXOs; the outspends of 71b3…3f4e
    (output 0 unspent, 1 spent: `{"spent":true}`), of both coinbases and
    of an unknown txid; electrs's 400s for malformed addresses (a bad
    checksum, Bech32, testnet), scripthashes, txids and vouts, with a set
    and without; 503 without a set.
  - `Esplora`, on synthetic chains (`support/World`): the fee fields equal
    the record's above S and are left out at or below it (the snapshot
    moved to the block); a fork block without size, weight or fees;
    outspends of a stored transaction with an `OP_RETURN` output, before
    and after an output is spent, and a vout past the last; a block whose
    txids are indexed but not uploaded (503 for its transactions, the
    coins it spends still unspent, its scripts empty), then in progress
    with the cursor in its third transaction (the coinbase and the first
    answered, the rest 503, the scripts showing the prefix), then
    complete; the set loading, halted by the engine and by the raw
    upload, and in transition after a longer branch (503, while the
    header routes answer and the displaced block shows no record); 40
    scripts with 1-byte keys, colliding in both maps, each found by its
    scripthash with its own UTXO.
  - The package's tests: the formats against Blockstream's and
    mempool.space's answers, the parsers and the errors (32 tests).

**1g. Recent spent outputs.** The deletion index, and with it `/tx/:txid`
and `/block/:hash/txs` for the last 100 blocks, with their spent outputs,
script disassembly and address encoding. The index covers the blocks
applied after this step's upgrade, so it is complete 100 blocks later.
- **As built (1g): the index** (`DeletionIndex.mo`; see "Spent outputs of
  recent transactions" for its form) has a slot per log slot, by height.
  A block is indexed if its log opened after the index was made: at the
  upgrade, `spentIndex` is made for the log, and the blocks then in the
  window and a block in progress have no entries. `coveredFrom` is the
  lowest height from which every log up to the newest is indexed; the
  routes serve the transactions of those blocks only. An undone block's
  entries go with its log; a block's entries are sealed in
  `finishBlock`, before the window's oldest log leaves. Metrics:
  `spent_index_blocks`, `spent_index_entries`, `spent_index_from`.
- **The routes** (`Esplora.mo`, "Transactions"; the spent outputs read by
  `SpentOutputs.mo`):
  - `/tx/:txid`: Esplora's JSON with each input's `prevout` and the fee
    (inputs minus outputs), for the window's transactions the index
    covers; a coinbase at any height, as before.
  - `/block/:hash/txs[/:start_index]`: electrs's pages of 25, its checks
    in its order (400 `start index must be a multiple of 25`, then 400
    `start index out of range`; a start that isn't a u32 is 0, as Rust
    parses it); then a block whose txids aren't indexed, or a fork block,
    is a 404. A page reads spent outputs unless it holds only the
    coinbase.
  - **Refused:** a block below the window: 404 `… not available: block h
    is older than the last blocks the UTXO set applied (its undo log's
    window, blocks f+1 and up) …`; a block before the index's coverage:
    404 `… older than the deletion index, which covers blocks x and up
    …`, or `… the deletion index covers no block yet …`; the set not
    readable or the transaction not applied: 503, as for 1f's routes.
  - **A mismatch is a 500** (`Internal error: …`): an input's outpoint
    against its Removed record, a negative fee, the index pointing at a
    record that isn't a deletion. Never seen; it would be a bug.
  - **A JSON over a reply** is refused before the spent outputs are read
    (a 404 that says so; only the byte routes stream, see "The
    raw-transaction buffer"): a lower bound on its length from the
    parsed transaction (`leastJson`: per input 160 bytes, its scriptSig's
    hex and the prevout's fixed text; per witness item its hex; per
    output its script's hex and 77) bounds the work by the inputs a reply
    holds, about 13,000. Checked on 251 transactions of blockstream.info:
    the JSON is at least 1.43 times the bound. The spent scripts' hex
    counts too, as `SpentOutputs` reads them (a budget, the reply less the
    bound): long scripts of up to 10,000 bytes could otherwise take a JSON
    of a few thousand inputs to hundreds of MB before the final check.
- **Within one round, as queries** (measured with `mops bench`, not on a
  replica: Appendix A, "Calibration, step 1g"): `/tx/:txid` with 1,000
  inputs 310M (P2WPKH, with their witnesses) to 377M (P2PKH, with their
  scriptSigs); without witnesses or scriptSigs 232M to 259M, and a page
  of 25 transactions of 40 such inputs 252M. An input costs about 230K to
  310K before its own bytes (a P2PKH or P2TR prevout's address and
  script, and a 100-block lookup); its witness adds about 500
  instructions a byte, its scriptSig about 1,100. A reply-sized answer
  stays under 3.5B: the dearest per byte of the reply are about 13,000
  of the smallest inputs, 3.3B (the calibration's last note). A standard
  transaction (400K weight, at most about 2,400 inputs) stays under 0.8B.
  Most of it is the JSON: script disassembly, hex and addresses (an
  address 44K to 63K, P2WPKH's the cheapest and P2TR's the dearest).
- **Applying:** an entry is about 16K instructions, inside an input's
  1.42M estimate. `seal` runs in `finishBlock`, in the ~200M the 1.8B
  apply budget leaves under the round's 2B, with the fee percentiles'
  sort: a block's weight bounds its inputs and transactions together,
  to about 125M for both. With the percentiles by weight (2026-12-08:
  81M at 24,000 transactions, against 54M before), about 140M: a block
  of about 16,700 transactions of one input each, 85M to seal and 56M
  for the percentiles.
- **Where the answers differ from blockstream.info:** transactions below
  the window or before the index's coverage (but coinbases), and fork
  blocks' pages: 404; the 503s and the 500. Otherwise the same bytes:
  block 759,892's page and each of its 14 transactions (17 inputs) are
  Blockstream's answers but for the height of the test's chain.
- **The upgrade:** one new stable variable, `spentIndex`, null in the
  deployed canister and made for the log at the upgrade; `moc
  --stable-compatible` passes against `deployed/`. The Candid interface
  is unchanged.
- **Packages** (merged, pinned to their mains' commits): research-ag/esplora#5,
  `Json.tx` with each input's prevout and inner scripts (electrs's
  `get_innerscripts`), and `Json.txs`; research-ag/bitcoin-primitives#4,
  `Script.lastPush` (a P2SH spend's redeem script) and Base58 on limbs
  (`encode` 23K instructions for an address's 25 bytes, `decode` 25K,
  both from 146K).
- **Tests** (`mops test`):
  - `Esplora`, block 759,892 (fetched from blockstream.info 2026-12-08)
    on a chain rooted at 759,891, applied over a set of the outputs it
    spends: `/block/:hash/txs` and every `/tx/:txid` byte for byte but
    the height; electrs's start-index answers.
  - `Esplora`, on synthetic worlds, against what the world knows each
    input spent: pages of 25 over a block of 31 transactions, spending
    P2WPKH, P2WSH, P2PKH and P2TR outputs, some with witnesses; the
    script of a deleted address record whose 1-byte key another script
    (a template's or a long one) took since, in later blocks, in either
    map; the block in progress
    (its deletions read from the map; before the cursor answered, from
    it 503); a reorg (503 in transition, then the new branch, the old
    transactions 404); where the answers stop (a window of 3, an index
    made after block 3, a halted set).
  - `Esplora`: a transaction spending 160 outputs of 9,990-byte scripts
    (about 38 KB by the bound, 3.2 MB of script hex) is refused, as
    `/tx/:txid` and in its page, as the scripts are read.
  - `DeletionIndex`: the entry's form; the first deletion after a
    position, in its block, in later ones, per map, in the block in
    progress; coverage through undo and the window's move; against a
    model with random keys, both maps and repeated keys, its answers from
    sealed blocks and the block in progress, the query's own block, both
    maps and offsets past 2^16.
  - The packages' tests: esplora's 9 transactions from blockstream.info,
    one per kind of output spent (p2pk, p2pkh, P2SH multisig,
    P2SH-P2WPKH, P2SH-P2WSH, v0_p2wpkh, v0_p2wsh, v1_p2tr by key and by
    script path), byte for byte; `InnerScripts` case by case;
    bitcoin-primitives' `Base58.encode` against Core's byte-at-a-time
    algorithm at every length to 64, and `decode` against Core's
    digit-at-a-time one at every length to 90.
  - **The codec on a sample** (2026-12-08, `scripts/codec-sample/run.sh`,
    not in CI: it fetches from blockstream.info, and the data stays
    outside the repository). Each transaction parsed (`Tx.parse`) and
    written as `/tx/:txid` (`Json.tx`, with Blockstream's prevouts and
    status) against Blockstream's JSON: 1,604 transactions of 26 blocks
    from 100,000 to 978,403, per block its first page, one from the
    middle and the pages with unusual scripts (bare multisig, 33-byte
    P2PK, anchors). Every output type electrs names, 348 P2SH and 220
    witness-script inner scripts, 26 coinbases, JSON up to 785 KB: all
    equal, byte for byte. A planted one-byte change is caught. Malformed
    scripts (a push past the end) appear in none of these blocks; they
    are rust-bitcoin's own asm test cases in bitcoin-primitives.
  - A test hook, `Chain.pushRootBodyForTest`, gives the test chain's root
    a body (its txids), so a real block can be applied on it.

**After Stage 1: the typed query (2026-12-08).** One Candid query
method, `get`, gives the frontend Stage 1's data without the JSON. Its
argument is a record of optional fields, one per part, and the reply
holds the parts asked for, the others null. So a view is one call: one
round trip, and its parts come from one state, where separate queries
can be answered by replicas at different heights. The Esplora routes
stay the public API; `get_view` and the other queries stay as they are.
- **The parts** (`main.mo`'s `QueryRequest` and `QueryResponse`, read by
  `Query.mo`):

  | Field | Asks for | Answers |
  |---|---|---|
  | `chain : ?()` | the header chain | the tip's `BlockInfo`, the block count, the forks, `txid_status`, `txid_tip` |
  | `sync : ?()` | the uploads and the set | `status`, what the uploads wait for (`expected_next`'s answer), the cycle balance, `spent_index_from` (the deletion index's coverage: the lowest height whose transactions have prevouts), `rates_from` (the lowest whose fee fields are served) |
  | `uploaders : ?Nat` | the top uploaders | `uploader_leaderboard(top)` |
  | `blocks : ?{ from; count }` | canonical blocks from a height (null: the tip) down | each one's height, hash, time, tx count, size, weight and fees (the total and Core's seven rates, in milli-sat/vB); at most 100 |
  | `block : ?{ id; txs }` | one block: `#tip`, `#height` or `#hash` | its `BlockInfo`, its siblings, its summary and median time; with `txs`, a page of its transactions from `start`, `max` of them (1 to 1,000; 0 is `#invalid`) |
  | `txs : ?[Blob]` | transactions by txid | each with where it is and what can be read of it, a mempool transaction too (step 2c); at most 100 txids, each of 32 bytes (else the part is `#invalid`) |
  | `script : ?{ script; after; max }` | a script's UTXOs | its unspent count and balance, and a page of its UTXOs newest first (at most 1,000), with the cursor for the next |
  | `mempool : ?()` | the mempool (step 2c) | its transaction count, and the last 10 it admitted that no block whose txids are complete holds, as `/mempool/recent`, with when each was first seen |
  | `mempool_summary : ?()` | the mempool as a whole (step 2c) | its transaction count, raw bytes, vsize and fees, the oldest's first-seen time, each fee-rate band's count and vsize, and what it admitted per minute over the last 30 |
  | `mempool_page : ?{ sort; descending; offset; limit }` | a page of the mempool's transactions (step 2c) | sorted by first seen, fee rate or vsize, either way, from `offset`, `limit` of them (at most 100): each one's txid, first-seen time, fee, vsize and value, and the block holding it once one whose txids are complete does; and the mempool's size |

  The reply always holds the tip's height, hash and time, and
  `state_time`: the time of the state it was read from (inside a query
  `Time.now()` is the replica's block time, in ns). The boundary node
  sends each query to any replica of the subnet, and one a round or
  more behind has older state, where an upload's position goes back.
  Replicas at one state agree on its time and it grows with every
  round, so the frontend asks again when a reply's state is older than
  the newest it has seen (up to 3 times), and renders the parts views
  share from the newest reply only (2026-12-09).
- **Raw data:** scripts, amounts, scriptSigs and witnesses as bytes,
  hashes in internal byte order. No hex, addresses, script names or
  disassembly: the browser derives them.
- **A transaction** (`Query.Tx`): its canonical block and position, its
  serial number (F), the fork blocks whose bodies hold it; its body
  (version, locktime, size, weight, inputs, outputs); each input's
  prevout and the fee; each output's spent flag. A piece that can't be
  read says why:
  - **The body** while the raw buffer holds the block (at least the last
    100 blocks, about 280 at today's sizes), and every canonical
    coinbase; else `body` is the error.
  - **The prevouts and the fee** as `/tx/:txid`: the window's
    transactions that the deletion index covers; else `prevouts_missing`.
    A coinbase has neither.
  - **The spent flags** as `/tx/:txid/outspends`, while the set can be
    read and has applied the block; else `spent_missing`. Not the
    spending transaction: the set doesn't keep it. But where the set has
    an output unspent and the mempool spends it, `spender` names the
    mempool transaction and its input (step 2c).
  - **A mempool transaction** (step 2c) that no block whose txids are
    complete holds: no block, `mempool` set (see 2c's note).
- **A script's UTXOs** as `/scripthash/:hash/utxo` pages them: the set's
  unspent outputs; no history, no mempool (the mempool since step 2e: a
  script's `mempool` part, and since 2026-12-18 each UTXO's spender there
  and the mempool's own outputs: see 2e's UTXO lists). `height` is the newest block
  the set applied, `in_progress` the block it is applying. The cursor is
  the last UTXO of the page before; if it was spent since, the answer is
  `#invalid` (start over).
- **Errors** (`Query.Error`): `#not_found`; `#unavailable` (the set is
  loading, halted or in transition, or hasn't applied the block: ask
  again); `#too_large` (over what the query had left; the text says
  whether a query of its own would do); `#invalid` (a malformed
  argument); `#internal` (what the canister holds contradicts itself, a
  bug). The texts are the routes'.
- **The budget.** A query may reply 3 MiB and take 5B instructions; past
  either it traps, and the caller gets nothing. The transactions and the
  UTXOs take from one budget: 2.5 MiB of reply (upper bounds on their
  Candid bytes) and 4B instructions by the call's performance counter.
  The rest is for the fixed parts and the reply's encoding. A read
  starts only if its estimate fits what is left: per transaction 0.5M,
  per byte 400, per input's prevout 400K, per output's spent flag 50K
  (the bench's numbers, with room for the mainnet set's page reads:
  Appendix A, "Calibration, the typed query"). A transaction's prevouts
  take 16 bytes each and their scripts, counted as they are read. The counter is real, so
  the estimates' errors don't add up: a read traps the query only if it
  takes about 1B more than its estimate. The parts are read in this
  order: the fixed ones, the script's UTXOs, the transactions, and the
  block's page last.
  - **A page** holds at least its first transaction, with what fits of it
    (its prevouts or spent flags otherwise left out with `#too_large`).
    A later transaction comes whole, or the page ends before it, with
    `next` there: also where its estimate fit (its prevout scripts
    counted as P2TR's) and the reads didn't.
  - **A transaction asked for by txid** always comes, with what fits.
  - **What no query holds:** a body over the reply's 2.5 MiB (a
    transaction of about 2 MB); prevouts for more than about 9,500
    inputs; prevout scripts over the reply's bytes. Each is `#too_large`
    with "over what one query can take".
- **Costs** (`mops bench`, the work only; Appendix A, "Calibration, the
  typed query"): a transaction of 1,000 inputs 104M, against 347M for
  its `/tx/:txid`; a page of 25 transactions of 40 inputs 85M, against
  275M for `/block/:hash/txs`; a page of 1,000 small transactions 166M;
  14,000 outputs' spent flags 262M; a script's page of 1,000 UTXOs 11M;
  100 blocks 10M.
- **The upgrade:** no stable variable added or changed; `moc
  --stable-compatible` passes against `deployed/`. The Candid interface
  gains `get`.
- **Why not `query`:** it's a Motoko keyword, and moc 2.2.5 exports a
  method `query_` under that name while the Candid it writes says
  `query`, so a client following the `.did` finds no such method.
- **Tests** (`test/Query.test.mo`, 11):
  - every transaction of a block of 31, spending P2WPKH, P2WSH, P2PKH and
    P2TR outputs, against the world's coins and the set (fields,
    prevouts, fee, spent flags), and through `Json.tx` against
    `/tx/:txid`'s body;
  - pages of 7 with `next`; a coinbase, an unknown and a malformed txid;
    the list's limit and a malformed txid in it;
  - where prevouts stop (a window of 3, an index made after block 3, a
    halted set); the block in progress, a later transaction of it asked
    for first; the raw buffer evicted;
  - the budget: reply bytes, instructions, spent scripts over the bytes
    (to the byte), and a page's later transaction whose scripts don't
    fit;
  - a script's UTXOs in pages, against the route; a spent cursor; a
    halted set; the block list and its fees.

**Stage 2: the mempool.** Everything that needs a script interpreter:
- the upload endpoint, batches of about 300 transactions per call or a
  single one, with the spam filter in `inspect`;
- the script interpreter, the three signature-hash algorithms, and ECDSA
  and Schnorr verification in Motoko, for `inspect`;
- the Rust verifier canister, and admission in the callback of the call
  to it;
- conflict groups, ranking, fee advice and the mempool sync;
- the per-transaction record;
- `POST /api/tx` through the HTTP upgrade (open);
- first-seen times kept across upgrades (optional, 2h).

**Stage 2 in steps (2026-12-08).** Like Stage 1, Stage 2 is built and
deployed in seven steps; 2d.1, 2d.2 and the optional 2h came later. Each step
either deploys nothing or ends in something that can be checked on
mainnet on its own. The typed query and the frontend follow each step.

| Step | What's built | What it delivers |
|---|---|---|
| 2a Groundwork | The script interpreter that collects signature checks, the three signature-hash algorithms, ECDSA and Schnorr in Motoko, the Rust verifier, calibration | Nothing deployed; Bitcoin Core's test vectors and every input of staged mainnet blocks pass |
| 2b Script checks, stateless | The verifier deployed; a query that returns a recent transaction's checks | Every input of the last 100 blocks verified on mainnet through queries |
| 2c The mempool, first-seen | The upload, `inspect`'s filter, admission in the verifier's callback, a store that rejects conflicts, the sync, the mempool uploader | Unconfirmed transactions in `/tx/:txid`, the mempool's txid lists, outspends that name a mempool spender |
| 2d Conflicts kept | Spent-by sets, conflict groups and their statuses, fee bump or double-spend, the per-group cap | Replacement history and pending double-spends |
| 2d.1 Double-spends kept | A log on the heap, not transient, of the versions a block double-spent | Those double-spends past 24 hours and across upgrades, `/api/mempool/double-spends`, and (after 2e) the Double-spends page |
| 2d.2 Double-spends of confirmed transactions (after 2f) | Notes of what an undone block's transactions spent, matched against the new branch's spends | Every double-spend of a transaction a reorg unconfirmed, in 2d.1's log with the confirmations it had |
| 2e The mempool view | Package fee rates, the counting rule, eviction under the global cap, the mempool's address index | Fee advice, "how many are in front", `/mempool`, `/fee-estimates`, address `mempool_stats` |
| 2f The per-transaction record | The Region, written by the raw upload; re-entry after a reorg from the raw buffer | Time pending and history for confirmed transactions |
| 2g `POST /api/tx` | The HTTP upgrade; single uploads sharing a verifier call | Submitting a transaction over HTTP, into the explorer's mempool only |
| 2h First-seen kept (optional) | A stable map of the mempool's first-seen times, read at admission and by the raw upload | Times pending that an upgrade doesn't shorten |

**Why this order:**
- **The interpreter meets real transactions before anything depends on
  it** (2b), as the upload path did in 1b. Every mined transaction has
  to pass, the queries cost nothing, and nothing is stored that can go
  wrong for good. The per-input cost, still an estimate under "Cost", is
  measured there.
- **The mempool's state can be thrown away until 2f.** An upgrade can
  drop it. The uploader, restarted after the upgrade, sends the node's
  whole mempool again (see 2c). What's lost:
  - first-seen times;
  - from 2d on, the replaced versions of each conflict, which the node
    doesn't keep.

  Before 2f none of that goes into a permanent record, so 2c to 2e accept
  the loss at their upgrades. Each of them can change the store's format
  without a migration, unlike the set's. The exception is 2d.1's log of
  double-spends (with 2d.2's confirmations beside it): an upgrade keeps
  it, and it has a format of its own.
- **The one permanent piece comes late** (2f). The per-transaction
  record is kept forever, so it waits until 2d has settled the history it
  holds. From 2f on, a dropped mempool loses first-seen times that would
  have gone into it. That loss was accepted when the steps were planned;
  2h, optional and added 2026-12-11, keeps the times.
- **Each open question sits in one step:** the per-group cap N and
  valid spam in 2d, the global cap's value in 2e, `POST /api/tx` in 2g.
- **2g needs only 2c,** so it can move earlier.

**2a. Groundwork.** No canister change. Done on 2026-12-09.
- **The check format first:** a single check is a public key, a
  signature hash and a signature. Legacy `CHECKMULTISIG` goes as one
  unit: the keys, the signatures and each signature's hash (see "The
  update verifies every signature"). The two parts below share only this
  format, so they can be built in parallel.
- **The interpreter and the signature hashes,** in a package, as Stage
  1's codecs are:
  - the legacy, segwit v0 (BIP143) and taproot (BIP341, with BIP342 for
    tapscript) signature hashes, each transaction's shared hashes
    computed once;
  - the interpreter runs every input's scripts and records each check
    instead of verifying it, taking an empty signature as a failed check
    (see "Collecting the checks");
  - ECDSA and Schnorr verification in Motoko, for `inspect`'s sample
    (dropped on 2026-12-10; the tests still use it as the verifier);
  - **which of Core's standardness rules it applies** beyond NULLFAIL:
    decided on 2026-12-09, after 2a, and not built yet (see "Done"
    below).
- **The Rust verifier:** C libsecp256k1 as measured in
  `experiments/ecdsa-rust`, with BIP340 Schnorr added; up to 2,500
  verifications a call (1,000 at first); multisig matched in order.
- **Tests:**
  - Bitcoin Core's `script_tests.json`, `tx_valid.json`,
    `tx_invalid.json` and `sighash.json`, and the BIP340 and BIP341 test
    vectors. A vector that is valid only because a non-empty signature
    fails doesn't fit the collecting rule: such vectors are listed, not
    skipped silently.
  - Staged mainnet blocks with their prevouts (`getblock` at verbosity
    3): every input's checks pass.
  - The Motoko and the Rust verification agree on every check, failing
    ones included.
- **Calibration:**
  - the interpreter and the signature hashes per input type;
  - the legacy hash's worst case, which grows with the square of the
    transaction's size;
  - a Motoko and a Rust check of each kind (the experiment measured only
    ECDSA in Rust).

  The figures under "Cost" are then redone at 2 cycles per instruction.

**Done (2026-12-09).** Nothing is deployed.
- **The package:** bitcoin-primitives' branch `script-interpreter`
  (research-ag/bitcoin-primitives#8), not merged:
  - `Sighash.mo`: the legacy, BIP143 and BIP341/342 hashes, each
    transaction's shared hashes computed once;
  - `Interpreter.mo`: Bitcoin Core v31.3's interpreter with all its
    script flags, collecting the checks (`verifyTx`, `verifyInput`);
  - `Check.mo`: the check format and the Motoko verifier;
  - `Secp256k1.mo`: ECDSA as Core's `CPubKey::Verify` (lax DER, S
    normalized) and BIP340, on motoko-bitcoin's field arithmetic.
  - It now depends on `bitcoin` 0.3.1 (motoko-bitcoin) and on sha2
    0.4.0, the explorer's. 2b adds `bitcoin` to the explorer's
    `mops.toml`, since mops doesn't install a GitHub dependency's own
    dependencies.
- **A fourth kind of check, the taproot commitment** (see "The update
  verifies every signature").
- **Empty signatures in a multisig unit:** an empty signature matches no
  key, so a unit with one fails. The interpreter collects such a unit
  only without NULLFAIL. If signature 0 is empty, it collects nothing
  and follows Core's loop to its result, false. A unit's keys stop
  before the first key with a bad encoding, since Core errors on
  reaching it.
- **The verifier:** [verifier/](../verifier/README.md) in this
  repository. The `secp256k1` crate's C libsecp256k1, built with 32-bit
  limbs; one query, `verify : (vec Check) -> (vec bool)`, which traps
  above 2,500 verifications (1,000 in 2a, raised on 2026-12-09).
- **Tests:**
  - Bitcoin Core v31.3's `script_tests.json` (1,222 tests, 13,847 runs
    with Core's flag variations), `tx_valid.json` (2,662 runs),
    `tx_invalid.json` (1,848) and `sighash.json` (500), and the BIP340
    (19) and BIP341 vectors all pass, with Core's error name wherever
    the script itself fails.
  - **Listed, valid only because a non-empty signature fails:**
    `script_tests.json` 591–593, 595–602, 1,049, 1,061, 1,066, 1,074,
    1,090, 1,097, 1,101 and 1,268, and `tx_valid.json` 67 and 73. Each
    is a CHECKSIG or CHECKMULTISIG on a failing signature, then NOT,
    without NULLFAIL. None is in `tx_invalid.json`.
  - **Staged mainnet blocks** 450,000, 700,000, 900,000 and 979,340,
    with their prevouts (`getblock` at verbosity 3 from the DAppNode's
    node): 20,206 inputs (legacy, P2SH, nested and native segwit,
    taproot key and script paths), 20,382 distinct checks, all passing. None of the inputs fails under Core's standard flags.
  - **Motoko and Rust agree** on every check: the 225 from the vectors
    (68 of them failing) and all of the staged blocks', in the native
    build and in the Wasm on a local replica.
- **Calibration:** in Appendix A, "Calibration, step 2a", and folded
  into "Cost".
- **For 2b and 2c:**
  - a 100 kB transaction of legacy inputs takes 4.75B instructions, near
    a query's 5B. 2b's query of a transaction's checks may have to
    answer such a transaction in parts. 2c's batch limit of 1.8B doesn't
    fit it, so it comes alone and its update takes several rounds
    (decided 2026-12-09, see "Size limit");
  - a standard transaction can need more than 2a's 1,000 verifications
    a call: about 1,700 P2TR key-path inputs fit in 100,000 vbytes, and
    such transactions are mined every day. The cap is now 2,500 (below).
- **Core's standardness rules beyond NULLFAIL (decided 2026-12-09).**
  The interpreter takes Core's script flags as a parameter, and nothing
  else of Core's policy is built in yet. The mempool applies:
  - **Core's standard flags,** all of them. NULLFAIL is needed anyway.
    The DISCOURAGE flags keep out what a future soft fork may give a
    meaning (OP_SUCCESS, unknown witness or leaf versions, unknown
    tapscript key types): such scripts have no checks to collect, so
    they would pass whatever their signatures. The uploader's
    transactions come from Core's mempool and pass them.
  - **Core's rules on inputs,** from `IsStandardTx`,
    `AreInputsStandard`, `IsWitnessStandard` and the mempool's sigop
    limit, which bound the work and match what Core relays: a weight of
    at most 400,000 and a sigop cost of at most 16,000; spent outputs of
    a standard type; at most 15 sigops in a P2SH redeem script; a P2WSH
    witness of at most 100 items of 80 bytes and a script of 3,600;
    tapscript items of 80 bytes; no annex; scriptSigs push-only and at
    most 1,650 bytes; versions 1 to 3.
  - **At most 2,500 verifications a transaction,** counted as the
    verifier counts them (a CHECKMULTISIG unit counts all its keys), so
    that a transaction's checks fit one verifier call; the verifier's
    cap is 2,500 too. Stricter than Core, which has no such limit. Caps
    of 1,000, then 2,000, were chosen first, the same day:
    - **The last week:** of the 1,008 mainnet blocks to 979,405 (3.54M
      transactions), 182 needed more than 1,000, about 26 a day and
      1.45% of the block weight, and none more than 2,000. All were
      consolidations: 51 of P2TR key-path inputs (1,029 to 1,736
      verifications), 64 of P2WPKH inputs (1,002 to 1,469) and 67 of
      P2WSH multisig inputs (61 of them 500 inputs of 3 keys, 1,500).
      Their interpreter work is small: 0.17B for 1,736 P2TR key-path
      inputs, 0.64B for 1,469 P2WPKH ones.
    - **Since 2016:** of every 100th block from 400,000 to 978,300
      (13.8M transactions), 588 needed more than 1,000, 2 more than
      2,000 and none more than 2,500. The 2 were P2WSH multisig
      consolidations: 558 inputs of 2-of-4 (2,232) and 1,039 of 2-of-2
      (2,078). The 2,000 cap would have refused about 200 transactions
      since 2016.
  - **Not here:** the rules on outputs and fees (dust, OP_RETURN size,
    bare multisig, the minimum fee rate) go with the fee rules in 2c and
    2d.
  - **Why it may be strict:** a transaction the mempool refuses still
    enters the explorer when it is mined, through the block path, which
    doesn't run scripts. It is only missing from the mempool, with its
    unconfirmed children.

**2b. Script checks, stateless.** No new stable state.
- **The verifier** is deployed on the explorer's subnet, where 2c calls
  it. Its method is a query: anyone can call it for free, and the
  explorer's inter-canister call runs it replicated. Since 2026-12-11
  the explorer calls the paid update `verify_paid` instead (see "Paid
  calls").
- **The explorer gains a query** that returns a transaction's checks and
  its instruction count, for a transaction whose prevouts it serves (the
  rule in "Spent outputs of recent transactions"). It stays after 2b
  (decided 2026-12-09), not as a test aid only:
  - it is the free mainnet regression check for any later change to
    the interpreter, such as the standardness flags or a future soft
    fork;
  - from 2c on, it shows which checks a rejected upload produced;
  - it reuses the interpreter 2c needs and changes no state.
  The verifier's query serves 2c's mempool either way.
- **The check:** a script runs every transaction whose prevouts the
  explorer serves through both queries, and every check must pass. That
  is the last 100 applied blocks once the deletion index covers them,
  which it does from 100 blocks after the 1g upgrade (979,375). A failure is a
  bug, or a transaction that is valid only because a non-empty signature
  fails. Outside tapscript that's allowed by consensus but not
  standard, so the mempool can reject it; 2b counts such transactions.
- **Measured on mainnet:** the instructions per input, for "Cost".

**Done (2026-12-09).** Deployed, and the mainnet check passed: every
check of the last 100 blocks passes, no transaction depends on a failing
non-empty signature, and one mined input is not standard.
- **Deployed** with `mrr` (2026-12-09), at #69's head `a6492b5` (main at
  `7d0e026`, #70, plus 2b):
  - **The verifier:** `74vyd-jyaaa-aaaag-azlmq-cai`, created on the
    explorer's subnet (`lspz2`), controllers `mrr` and `me`.
  - **block_explorer** upgraded at 14:01 UTC, stopped for 7 seconds. Its
    state is kept: `status` was the same before and after, and so were
    all 158 Esplora answers of the deploy check, byte for byte.
- **The mainnet check** (14:02–14:06 UTC, 194 seconds): blocks 979,336
  to 979,435, the whole window. 381,486 transactions with 696,935
  inputs, each run under Core's standard flags and under the mandatory
  ones.
  - **728,906 checks** came out of the standard run: 623,372 ECDSA,
    78,139 Schnorr, 22,111 multisig units and 5,284 taproot commitments.
    That is 769,490 verifications in 358 verifier calls, from 879
    answers of the explorer.
  - **Every check passes, and no input fails under the mandatory
    flags.** So no bug showed, and no transaction is valid only because
    a non-empty signature fails (NULLFAIL): 0.
  - **One input is not standard:** input 0 of `f2ef7fd6…4a6ede` (block
    979,433), which spends a bare script with `OP_CODESEPARATOR`. Under
    the standard flags it fails with `OP_CODESEPARATOR`. Of the standard
    flags, added one at a time to the mandatory ones, two fail it:
    CONST_SCRIPTCODE and CLEANSTACK. Its checks pass. So in this window
    the standard flags would have kept one mined transaction out of the
    mempool, through those two flags. Which flags 2c applies is still
    open.
  - **31,730 inputs spend a witness program Core doesn't define** (the
    kind `witness-unknown`; a sample is a pay-to-anchor, `OP_1 4e73`).
    They have no checks, at 18K instructions each.
  - **Instructions:** per input type in Appendix A, "Calibration, step 2b".
    A transaction's average agrees with "Cost". Its largest are legacy:
    four transactions of 60 to 104 kB took 1.9B to 3.87B each, over 2c's
    batch of 1.8B.
- **The query:** `script_checks` ([Checks.mo](../src/block_explorer/Checks.mo)),
  a query anyone can call, by the typed query's conventions (txids in
  internal byte order, `Query.Error`, its budget):
  - **What it takes:** `#txid`, one transaction from input `input`; or
    `#block`, a page of a canonical block's transactions from `position`,
    up to `max` (at most 1,000), the coinbase skipped. And Core's script
    flags, null for the standard ones.
  - **What it answers:** per transaction, its inputs from `start`, each
    with its kind (what it spends, and for P2SH and P2TR how), its checks
    or the script error that fails it whatever its signatures (Core's
    name), and the interpreter's instructions on it. Per transaction
    `read` (its bytes, its parsing and its prevouts) and `context` (its
    shared signature-hash data). And `next`, a transaction and an input,
    where the budget ended the answer.
  - **The budget:** the typed query's, 4B instructions and 2.5 MiB of
    reply. An input starts only when its estimate fits: 2M, plus a
    legacy signature hash of the whole transaction for each sigop of its
    legacy scripts (Core's accurate count, over its scriptSig, the spent
    script and a P2SH redeem script) at 100 instructions a byte, plus
    1,000 a byte of its scriptSig and witness. A taproot input also
    carries the hashing of all the spent scripts into BIP341's
    sha_scriptpubkeys (200 a byte, to read and hash them) until the
    interpreter's cache holds it: the hash is lazy, and a signature hash
    with ANYONECANPAY doesn't compute it. A transaction's spent scripts are read only as far as the
    instructions left can hash them, or a fresh query's for the first
    transaction (#too_large past that). The first input of an answer
    always runs, unless even a fresh query couldn't take its estimate
    (#too_large). A transaction answered in parts reads its prevouts
    and computes its shared data in each.
- **The interpreter:** bitcoin-primitives' main at b254c25, the squash of
  #8 (deployed from #8's 7cecd27, the same library), with motoko-bitcoin's
  main at 43430a4, which it depends on.
- **Bench** (`bench/checks.bench.mo`, a synthetic world, the work only):
  - the 100 kB transaction of 679 P2PKH inputs answers in two parts,
    3.99B and 0.88B;
  - 1,700 P2TR key-path inputs (97,750 vB) in one answer, 0.39B;
  - a page of 1,000 transactions of one P2WPKH input, 0.70B.
- **The verifier** is in `icp.yaml` as a path-based canister
  ([verifier/canister.yaml](../verifier/canister.yaml)), so that its build
  runs in `verifier/` and reads its `.cargo/config.toml`. Its Wasm is
  1.85 MB.
- **The check:** [scripts/script-check](../scripts/script-check/README.md).
  It runs each block under Core's standard flags and under the mandatory
  ones. An input that fails only under the standard flags is valid and
  not standard: each standard flag is then added alone to the mandatory
  ones, to see which fail it.

**2c. The mempool, first-seen.** "Block uploads and the mempool" from the
upload to admission, with a simpler store.
- **The upload:** batches of about 300 transactions, parents first, or a
  single one, with `inspect`'s filter as specified: parsing, every input
  present, the fee rules, the 1.8B limit. (The sampled signatures were
  dropped on 2026-12-10, see "No sample in `inspect`".)
- **Admission** in the verifier's callback: inputs re-checked,
  transactions admitted in batch order.
- **The store:** each transaction with its outputs, available to its
  children, and a spent-by map with one spender per outpoint. An upload
  that conflicts with a stored transaction is rejected: the first seen
  wins. 2d replaces this.
- **A global size cap:** when the mempool is full, an upload is
  rejected. 2e replaces this with eviction.
- **The sync,** as in "Mempool sync":
  - when a block's txids are complete, its mempool transactions are
    marked confirmed;
  - when its wtxids are complete, a different witness is noted;
  - when a raw transaction is applied, its mempool copy is removed, and a
    mempool transaction that spends one of its outpoints is dropped with
    its descendants;
  - after a reorg, the confirmed marks of the displaced blocks are
    undone. Their transactions come back through the uploader, since the
    node takes them back into its own mempool. Re-entry from the raw
    buffer waits for 2f (built there).
- **The mempool uploader** on the DAppNode reads the node's mempool,
  sends new transactions in batches, parents first, and retries what
  stale state rejected. At its start it sends the whole mempool, so it
  is restarted after every upgrade that drops the mempool.
- **Routes:**
  - `/tx/:txid`, `/tx/:txid/status`, `/hex` and `/raw` for mempool
    transactions;
  - `/mempool/txids` and `/mempool/recent`;
  - in outspends, an output spent in the mempool answers with the
    spender's `txid` and `vin`, unconfirmed;
  - `status` gains the mempool's counts.
- **The check:**
  - our txids against the node's `getrawmempool`. The node replaces by
    fee and we don't yet, so replacements are the expected difference;
  - the cost per transaction, measured against "Cost".

**Done (2026-12-09).** Deployed 2026-12-09, 18:32 UTC (main `19897c0`;
`deployed/MANIFEST.md` of #77).
- **The methods** (main.mo), open to anyone:
  - `push_mempool : (vec blob) -> (Result<vec Verdict, text>)`, a batch
    of raw transactions, parents first. Each gets `#admitted`, `#known`
    (in the mempool already) or `#rejected` with Core's reason. `#err`
    for the whole batch: over 1,000 transactions or 1.9 MB (checked
    first, for a canister's call, which has no `inspect`), no set to
    read, over 1.8B, or a verifier call that failed (nothing admitted).
  - `mempool_precheck`, a query: the update's filter without the
    scripts, each transaction's outcome, `#ok` with its cost estimate.
    The uploader sends only what passes it.
  - `mempool_inspect`, a query (2026-12-11): what `inspect` makes of a
    batch (`passes`) and the instructions it takes, counted to its end
    (a query has 5B) where `inspect` stops at the IC's 200M.
  - `mempool_txids(start, max)`, a query: the store's txids in pages of
    up to 10,000 (with those confirmed and not yet applied). In txid
    order at first; in first-seen order since the store became a hash
    index (2026-12-13), with `next` an opaque cursor (the next one's
    first-seen time and number).
  - `mempool_entry(txid)`, a query: when it was first seen, its fee and
    sizes, its parents and children, and whether a block whose txids are
    complete holds it, with the same witness or another.
  - `status` gains `mempool` (optional, so that new clients decode an
    older canister's status): count, bytes, vsize, fees, the cap, and
    what was admitted, rejected, removed, dropped, and the verifier calls
    in flight. The metrics gain `mempool_txs`, `mempool_bytes`,
    `mempool_admitted`, `_rejected`, `_removed` and `_dropped`.
- **The filter** ([Mempool.mo](../src/block_explorer/Mempool.mo),
  [Policy.mo](../src/block_explorer/Policy.mo)), per transaction, with
  Core's reasons: it parses; isn't in the mempool or a block already;
  CheckTransaction; IsStandardTx (version, weight, scriptSig size and
  push-only, output types, bare multisig up to 3 keys, OP_RETURN data,
  dust at 3,000 sat/kvB, where one dust output passes if the
  transaction pays no fee; Core's multisig template, with up to 20 keys
  for a spent output); IsFinalTx; every input in the UTXO set (not an
  output of the block the raw upload has in progress, which an undo
  could take away), the mempool or earlier in the batch, and not spent
  in either (first seen);
  a coinbase's maturity; inputs at least the outputs; AreInputsStandard
  (with BIP54's 2,500 legacy sigops) and IsWitnessStandard; the sigop
  limit; the fee over the min relay fee
  (100 sat/kvB, v31.3's default of 0.1 sat/vB, on the sigop-adjusted
  vsize; the DAppNode's Core 26.2 relays from 1 sat/vB), its own or
  together with the child right after it ("A parent its child pays for"
  in step 2d, since 2026-12-17); a version 3
  (TRUC) transaction's 10,000 vB; BIP68; Core's cluster limits (64
  transactions and 101,000 vB since 2026-12-16, "Chains of unconfirmed
  transactions" in step 2d; its ancestor and descendant limits of 25
  before), a returning parent's descendants in the mempool included; the
  global cap. Core v31.3's policy, but for packages of more than one
  parent and its child, and TRUC's topology (one unconfirmed parent and
  child, a child of 1,000 vB).
- **The filter's work** is bounded per batch: the mempool's ancestors
  are looked up once per transaction they're asked for, and a cluster is
  walked once, for all in the batch that join it (many children of one
  transaction, or a chain's links, don't each walk the family). A
  transaction's children are read from the spent-by map's range for its
  txid, not by its outputs, and the walk stops past the limit. Walked
  again: the cluster of one that replaces another, of a parent back
  after an undo, and of a descendant of a version that loses.
- **The stops are checkpoints, not caps.** The update's filter checks
  its 900M before each transaction and each input. Past it, the rest
  are rejected ("send a smaller batch"), and its instructions count in
  the batch's 1.8B. The callback checks its 1.8B before each
  transaction. Either way, the transaction in progress (its policy and
  limits checks, or in the callback its checks again) finishes past
  the stop.
- **`inspect`:** the argument up to 1.9 MB; the filter as above, without
  the header reads, up to the IC's 200M (past it a trap, a refusal
  too); every transaction
  passing, at least one new, the batch within 1,000 and 1.8B. No
  signature is verified (2026-12-10; until then a sample of 3 checks,
  see "No sample in `inspect`").
- **Admission:** the checks go to the verifier in groups of up to 2,500
  verifications (Check.cost), the calls all sent before the first
  await. In the callback, while the set has applied and undone nothing
  since the filter (its counts of inputs and outputs applied, and the
  undo log's), only what the mempool decides is checked again: known,
  in a block the txid upload indexed meanwhile, first seen, the parents
  still there, the cap, the cluster limits.
  Otherwise each transaction gets the whole filter again. One the
  filter found in the mempool and a block mined or dropped since is
  rejected (`txn-already-known: in a block`, or
  `bad-txns-inputs-missingorspent`). Then, in batch
  order, a transaction with a failed check is rejected
  (`mandatory-script-verify-flag-failed (a signature check failed)`),
  and so is a child of a rejected parent.
- **The signature checks' switch:** the controllers can switch the
  verifier calls off (`set_signature_checks`, on until it's set, kept
  across upgrades; `status`'s `mempool.signature_checks` and `/metrics`'
  `mempool_signature_checks` read it). Off, for a trusted uploader,
  `push_mempool` and the re-entry (2f) make no verifier call and take
  every check to pass (`Mempool.verification`), so admission runs in the
  upload's own message, its 1.8B stop (`Mempool.ADMIT_LIMIT`) counted
  from where it starts, as in a callback; `mempool.checks_trusted` and
  `mempool_checks_trusted` count those checks since the last upgrade. A
  batch takes the switch as it begins. The scripts still run (one that
  fails is rejected), and so does the filter. Uploads are open, so while
  it's off anyone's transaction with a bad signature is admitted as a
  good one would be, a spend of another's coin included: off is for
  measurements, or while only trusted uploaders push.
- **The script flags:** Core's standard flags (`Mempool.FLAGS`, one
  line). Which ones admission applies is open: 2b's window had one mined
  input that only CONST_SCRIPTCODE and CLEANSTACK reject.
- **The store:** on the heap, `transient`, so an upgrade drops it. Per
  transaction: its raw bytes, outputs, outpoints, fee, weight and vsize,
  and first-seen time. A spent-by map, outpoint → (txid, vin), and the
  10 newest for `/mempool/recent`. The links aren't stored: a
  transaction's parents are its inputs' txids in the mempool, its
  children the spenders of its outputs in the spent-by map, so they hold
  in whatever order transactions come and go.
- **What the Mempool page reads,** kept where a transaction enters the
  store and where it leaves (`add`, `removeAll`):
  - **Three ordered maps** to its txid, by admission (first seen), by
    its own fee rate (sat/kvB) and by vsize, ties in admission order.
    An entry keeps its admission's number, so one an undo puts back is
    in its place again. 2e can re-key the fee-rate map by package rate.
  - **The fee-rate bands** (`Mempool.BANDS`): each one's count and
    vsize. The bands are mempool.space's, 1 to 2,000 sat/vB; below
    1 sat/vB, the same steps a tenth as large, down to the min relay
    fee. A transaction is in its own fee rate's band.
  - **The admissions per minute,** a ring of 30 minute slots
    (`INCOMING_MINUTES`). An undo's restore isn't an admission.
- **The global cap:** 100 MB of raw transactions (`Mempool.CAP_BYTES`),
  open. Full, its heap (a few times the raw bytes) costs under 0.01T
  cycles a day in storage, at 318K cycles a GiB a second. The
  controllers can set any other (`set_mempool_cap`, kept across
  upgrades, without bounds: they are trusted with it; past about 150 MB
  the canister's `wasm_memory_limit`, 3 GiB, has to be raised first);
  lowered under what the mempool holds, it evicts nothing at once:
  uploads need room as when it's full, and blocks take it down. At 0
  nothing comes in.
- **The sync:**
  - **Confirmed** isn't a stored mark: a mempool transaction whose txid
    the chain's txid index has is confirmed, and the routes answer it
    from the chain. A reorg that displaces its block undoes that by
    itself. It stays in the store, its outputs available to its
    children, until the raw upload applies it.
  - **The witness** is compared on demand (`witnessOf`), once the
    block's wtxids are complete (`RawBlocks.wtxidAt`).
  - **Applied:** the block engine reports every outpoint a raw
    transaction spends (`BlockEngine.Engine.onApply`). When the
    mempool's spender of it is that transaction, it is removed;
    otherwise the spender is dropped with its descendants. At once, so
    no upload takes the outpoint while the block is in progress.
  - **The block in progress undone** (a reorg, or a failed check): what
    its spends removed and dropped is kept in a journal until the block
    is applied whole, and put back when an undo begins. Until then the
    outpoints they spend stay reserved for them, so an upload can't take
    one meanwhile (it is a conflict), and their bytes count against
    the cap; applied whole, the block releases them.
  - **The limits during a block in progress** count what its spends
    removed and dropped as still in the mempool, since an undo puts them
    back: a family can't outgrow the limits meanwhile. Applied whole,
    the block releases them.
  - **After an undo of a whole block,** a transaction it applied comes
    back only through the uploader, once the node takes it back. A
    mempool child of it waits for it, its input in neither the set nor
    the mempool until then, and is its child again when it comes, if
    the family that makes stays within the cluster limits (otherwise
    it's rejected). The limits count its descendants in the mempool and
    in the batch, each once.
  - **Until 2f, such a child can wait for good:** if the new branch
    spends its parent's input otherwise, the parent can't come back,
    and the child stays pending, its outputs available to uploads. The
    uploader sends only what the node has, and the node dropped it, so
    only a direct upload can extend it. 2f's re-entry from the raw
    buffer brings the parent back, and the new branch's spend then drops
    it with its descendants (built at 2f), when the re-entry admits the
    parent. The children of one it doesn't admit are evicted: see 2f's
    "The children of one that doesn't come back".
- **The routes** (Esplora's `handleWith`, with the mempool as a `Pool`):
  `/tx/:txid`, `/status`, `/hex`, `/raw` for mempool transactions,
  unconfirmed; the outspends of a mempool transaction's outputs, and a
  confirmed output's mempool spender, `{spent:true, txid, vin, status}`,
  confirmed once a block whose txids are complete holds it;
  `/mempool/txids` (up to 10,000 in the store, each checked against the
  txid index) and `/mempool/recent` (each once), without the confirmed
  ones.
- **The typed query `get`** (Query.mo, through the same `Pool`):
  - **`txs`** answers a mempool transaction that no block whose txids
    are complete holds: no block, and `mempool` set (when it was first
    seen, and its vsize as the policy counts it). Its body, each input's
    prevout (in the mempool or the set) and its fee are as `/tx/:txid`'s.
  - **Each output's `spender`,** where the set has it unspent: the
    mempool transaction spending it and its input. Its `height` is the
    block holding it once a block whose txids are complete does, as the
    outspend's status. A spender found costs a lookup in the txid index
    and its bytes, which the budget counts (COST_SPENDER 300K,
    SPENDER_BYTES 64). Where they run out a page ends, and a transaction
    asked for by txid has its spent flags left out (`spent_missing`).
  - **The `mempool` part:** the transaction count, and the last 10
    admitted, as `/mempool/recent`, with when each was first seen.
  - **`mempool_summary`:** the mempool as a whole, from what admission
    and removal keep: the count, raw bytes, vsize and fees, the oldest's
    first-seen time, each band's count and vsize, and the minutes of
    the last 30 that admitted any (the current one, partial, last). Like
    `count`, it's the store's: a block whose txids are complete may hold
    some until it's applied.
  - **`mempool_page`:** the store's transactions by first seen, fee rate
    or vsize, either way, from `offset`, at most 100 (`PAGE_LIMIT`).
    Each row has the txid, when it was first seen, the fee, the vsize,
    what the outputs pay, and the block holding it once a block whose
    txids are complete does. Such a transaction stays until that block
    is applied, so a page doesn't change with the txid index. A page
    costs the rows it skips and a lookup in the txid index per row. Like
    the other fixed parts, the budget doesn't count it.
  - **Not here:** package fee rates, fee advice, the Esplora `/mempool`
    route and the address's `mempool_stats`. Those are 2e's.
- **The frontend:**
  - **A transaction page** shows a mempool transaction as unconfirmed,
    with when it was first seen.
  - **An output spent in the mempool** names its spender, unconfirmed or
    in a block not applied yet.
  - **Home** lists the last 10 in the mempool, with the count, and links
    to the Mempool page.
  - **The Mempool page** (`#mempool`, in the nav), after mempool.space
    and blockstream.info. Each fee rate is the transaction's own.
    - **Tiles:** the count, the vsize (and how many blocks of 1 MvB it
      fills), the fees and their average rate, the oldest, and the
      incoming (vB/s and transactions a minute over the last 5 minutes,
      and a bar per minute for 30). Incoming is what the canister
      admitted, so after an upgrade the whole mempool arrives at once.
    - **A histogram** of the vsize per fee-rate band, from the lowest
      band that holds a transaction to the highest. Both charts have
      their values as a table under them, collapsed.
    - **A live list of the whole mempool,** 50 rows a page, newest first
      or by fee rate or vsize, either way. On the first page of the
      newest, new rows slide in at the top. A pause holds the list still
      while the rest goes on. A row a block holds names it.
    - **Polled every second** while it's shown (elsewhere every 2 s
      between blocks): a query, so it costs no cycles.
- **The uploader:**
  [mempool-uploader.ts](../scripts/body-uploader/src/mempool-uploader.ts).
  A stream for speed and a pass for completeness.
  - **The stream**
    ([mempool-stream.ts](../scripts/body-uploader/src/mempool-stream.ts))
    sends each transaction the node accepts, with up to MAX_IN_FLIGHT
    calls out at once (default 2) and a send every SEND_INTERVAL_MS
    (default 3 s, since 2026-12-11): what arrives in between, or while
    all calls are out, goes together in the next. A full batch
    (BATCH_SIZE transactions or 1.8 MB queued, whichever comes first)
    doesn't wait for the interval.
    - **Why the interval:** each call pays fees per message, about 17M
      cycles with the verifier's, whatever it carries. Sending as soon
      as a call could go, the stream carried about 4 transactions a call
      on 2026-12-11 (723 calls for 3,045 transactions, 10:57–11:14 UTC),
      against the 300 "Cost" assumes. Every 3 s it carries about 9 at
      mainnet's 3 a second. The price: a transaction is admitted, and so
      first seen, up to 3 s later. 0 restores sending at once. Mainnet's
      uploader has sent every 10 s, one call at a time, since
      2026-12-13.
    - **Why a full batch doesn't wait:** every 10 s at most 100 went,
      600 a minute. In a surge of rune mints in the night to 2026-12-15,
      up to 2,900 arrived in a minute, up to 7,313 were queued, and a
      transaction waited up to 7.6 minutes (the worst minute's median).
      Blocks 980,184 to 980,236 had 95,058 transactions the canister's
      mempool didn't hold: about 30,000 were still queued, 39,479 paid
      less than the node's 0.1 sat/vB or spent one that did, and the
      rest never reached the node. Waiting doesn't make a full batch
      fuller, so now one goes as the last call comes back, or as it
      fills with no call out. At the about 1,450 a minute the pass sent
      one call at a time after the upgrade of 2026-12-14, a simulation
      of that night leaves about a third as many late. Only with no call
      out: beside one, what waits for a parent in it would make the
      batch a small one. A batch can still come out small when much of
      the queue waits for parents the pass is sending (the refill after
      an upgrade).
    - **Arrivals:** Core's ZMQ `rawtx`, through a ZMTP 3.0 subscriber
      of our own ([zmq-sub.ts](../scripts/body-uploader/src/zmq-sub.ts);
      libzmq isn't on the uploader's machine). `rawtx` also announces a
      connected block's transactions, so each new txid is asked about
      with `getmempoolentry` (10 s at most, then the pass has them).
      One the mempool doesn't hold is skipped, and so is one whose
      bytes aren't the node's (its `wtxid` differs; the pass sends the
      node's). One it holds comes with its parents there (`depends`).
      What's arrived and not yet sent is bounded (10,000 transactions,
      64 MiB); over that, the pass has it. While ZMQ is down or unset,
      `getrawmempool` every second takes its place, fetching no more
      new transactions than the stream has room for.
    - **A parent its child pays for** (step 2d) goes with that child
      right after it, in one call
      ([mempool-pairs.ts](../scripts/body-uploader/src/mempool-pairs.ts)).
      The node takes the two together, so they arrive together; if the
      child isn't queued yet, or waits for another parent, the pass has
      both, and holds the parent back as long as the child can't go. The
      pass orders the node's mempool so that each such parent
      is followed by the child that pays for it, the one at the highest
      fee rate, and no batch is cut between the two.
    - **Parents first:** a child goes in its parent's call, after it,
      or once the parent's call came back with it in. A rejected parent
      leaves its children to the pass, also when a call is split in
      halves (the second half's children of what the first didn't get
      in aren't sent).
    - **No precheck:** it would cost a round trip, and fresh
      transactions pass it.
    - **What left the node's mempool doesn't go:** at each pass's read,
      a queued transaction that came before the read and that the node
      no longer holds (a block confirmed it, or it was replaced or
      evicted) is dropped, and its children are the pass's. Sent, it
      would make `inspect` refuse its whole call. On 2026-12-10, after
      blocks 979,537 and 979,538, such transactions stalled the stream
      for 15 minutes until a restart.
  - **The pass,** every minute (every 10 s without the stream), reads
    the node's `getrawmempool` and the canister's `mempool_txids`, and
    sends what only the node has, parents first. It leaves what the
    stream has checked as the node's (queued or out) and those
    transactions' descendants, which go with or after them. One the
    stream is still asking about is the pass's to take, and the stream
    drops it at the answer. The stream's children of the pass's
    transactions wait for them. So it sends the whole mempool at its
    start and after an upgrade that dropped it, without a restart, and
    what the stream missed (a ZMQ gap, a failed call). The stream starts
    after the first pass's reads.
  - **Batches** of 100 (BATCH_SIZE), prechecked in the pass. A batch
    `inspect` refuses goes again once. Refused again, the precheck says
    which of its transactions fail: those wait as rejections, and the
    rest go in one call, whose refusal leaves them to the pass. Halves
    took about four calls a transaction: 375 calls for a batch of 100,
    minutes with one call out. A batch on which `inspect` traps, over
    its 200M, goes in halves. So does a batch the update finds over
    1.8B, its estimate plus its filter's instructions (which `inspect`
    doesn't count), at once.
  - **Rejections:** one for a failing script is final. Any other is
    asked about again once the canister has applied another block, or
    after 10 minutes. Between passes the uploader reads `status` every 5
    s for the newest applied block, and a new one starts the next pass at
    once. A rejection holds only while the block that was the newest when
    its call went out still is.
    - **Why at a block:** while a block is applied, its outputs can't be
      spent (`coinOf`), and the transactions applied so far have left the
      mempool. So what spends them is rejected for missing inputs, and
      its descendants with it. Blocks 980,369 and 980,370 (2026-12-16)
      were applied by 04:54:31 UTC. The passes at 04:54:04, 04:55:09 and
      04:56:14 rejected 2,908 transactions for missing inputs, and each
      waited its own 10 minutes.
  - **Checks:** `--compare` is the check against `getrawmempool`.
    `--delay` times a transaction from the node's ZMQ to the canister's
    first seen and to a query's answer.
  - **The RPC password** goes in clear text, so a host other than a
    loopback address needs BTC_RPC_REMOTE=1.
- **Tests:** test/Policy.test.mo (Core's rules and reasons),
  test/Mempool.test.mo and test/MempoolSync.test.mo, on worlds whose
  coins are spent by transactions signed for real (test/support/Sign.mo,
  test/support/MempoolHarness.mo): admission, first seen, a bad
  signature and its child, the fee and policy reasons, the cap, the
  cluster limits, `inspect`, the sync, the routes, and the Mempool
  page's summary and pages, as admission, an applied block and an undo
  leave them. test/MempoolPairs.test.mo: the parent its child pays for;
  test/MempoolPairsEvict.test.mo: what the two take the place of, that
  a refused pair leaves the mempool as it was, and what goes for a
  parent back after an undo.
  The uploader's stream: `mempool-stream.selftest.ts`,
  offline (the parser, ZMTP against a publisher in the process, the
  stream's rules against a fake node and canister).
- **Bench** (`bench/mempool.bench.mo`): Appendix A, "Calibration, step
  2c". Without the sample, `inspect` takes a batch of 300 on the bench
  at 157M. A single transaction of hundreds of inputs
  (`bench/mempool-large.bench.mo`): Appendix A, "Calibration, a large
  transaction".
- **Limits:**
  - **A large single transaction** couldn't pass `inspect` once its
    checks took more than the IC's 200M: some hundreds of inputs on
    mainnet (one of 400 passed, one of 683 didn't; two of 1,197 and
    1,203 Taproot inputs were refused on 2026-12-11, about 480M each by
    Appendix A, "Calibration, a large transaction"). Since 2026-12-11
    one of more than 100 inputs that comes alone is sampled ("Large
    transactions, sampled"), so every standard transaction fits: the
    largest, about 1,740 Taproot inputs, takes about 110M.
    `mempool_inspect` says what a batch takes.
  - **A call from another canister** skips `inspect`.
    The update checks the count and bytes first. After that, its work
    is bounded by the batch's 1.8B and the verifier's 2,500 checks a
    call, but nothing limits the work across callers. Sampling in the
    update would cost more than the verifier call it spares.

**2d. Conflicts kept.** "Conflicts are kept" in full.
- **Spent-by sets and conflict groups:**
  - each entry has its first-seen time, its links and a status (pending,
    replaced, double-spent, confirmed);
  - fee bump or double-spend, told apart by the outputs.
- **The per-group cap:** N = 24, a group of 25 (decided 2026-12-10).
- **Lost transactions** stay visible for 24 hours, then are dropped
  (decided 2026-12-10).
- **Valid spam:** `inspect` doesn't apply Core's fee rule; a replacement
  Core would have refused is admitted and labeled (decided 2026-12-10).
- **What the uploader can give:** the node keeps only the winner of each
  conflict, and relays only replacements it accepts. So the versions we
  see are the ones it took, in turn. Other versions reach us only through
  direct uploads.
- **Routes:** a transaction's replacements and conflicts, and its status.
  Esplora has no such route. Both kinds are served (decided 2026-12-10):
  mempool.space's `/api/v1/tx/:txid/rbf` and `/api/v1/replacements`, in
  their shape, and `/api/tx/:txid/conflicts` and
  `/api/mempool/replacements` in Esplora's style.

**Done (2026-12-10).** Deployed 2026-12-10, 13:43 UTC (main `1141299`; the
frontend synced 13:45; `deployed/MANIFEST.md` of #97).
- **The decisions** (the user, 2026-12-10):
  - **N = 24:** a group keeps 25 versions (`Mempool.CONFLICT_N`,
    `GROUP_LIMIT`). The recommendation was 10.
  - **24 hours** for lost versions (`LOST_KEPT`), as mempool.space's
    replacement cache keeps a tree 24 hours after it is mined or
    dropped.
  - **Valid spam: admitted and labeled.** No fee rule in `inspect` or
    in admission; Core's verdict is the label `core_would_refuse`. The
    recommendation was Core's rule in `inspect`.
  - **Routes: both,** mempool.space's and Esplora-style ones (below).
- **The spent-by map** keeps each outpoint's spenders, (txid, vin), the
  store's and the journal's. A conflict group is the store's
  transactions linked by shared outpoints, directly or through each
  other, found by a walk over the map (`groupOf`) that stops past 100
  (`GROUP_WALK`, Core's rule 5: at most 100 clusters a replacement
  evicts). An entry gains its prevouts (the outputs it spends, as
  admitted), whether it signals BIP125, what it replaced, and the label.
- **The ranking** (`rankOrder`, `counted`), within a group: a version a
  block whose txids are complete holds first, then the higher own fee
  rate (2e: the package's), then the first admitted. The counted
  versions are taken greedily, as "What counts in the ranking".
- **A transaction's status:**
  - **pending:** counted, or in no group;
  - **replaced** or **double-spent:** not counted, by the first counted
    version that shares an outpoint with it, told apart by its outputs
    against that one's; or counted itself, with an ancestor that isn't
    (`via` names the ancestor);
  - **confirmed:** a block whose txids are complete holds it (a version
    kept with the versions it beat too, while its block stays in the
    chain; after an undo of that block it is pending again);
  - a lost version is replaced or double-spent by the applied one, at
    its height.
- **Fee bump or double-spend** (`Mempool.relation`): what each script is
  paid, summed over the outputs. Every script the losing version paid
  is paid at least as much by the other, except at most one that is
  paid less but still paid (the change): a fee bump. Otherwise a
  double-spend. Where the applied version's bytes left the raw buffer,
  a lost version counts as double-spent.
- **Admission with conflicts.** Still refused:
  - **two versions in one batch** (`txn-mempool-conflict: it conflicts
    with an earlier transaction of the batch`): their group would be the
    batch's and the store's at once. The uploader sends it after the
    rest, with what in the batch spends it, in a call of its own, once
    each of the rest has an answer; else it's left unsent with them, to
    the pass (`mempool-push.ts`, since 2026-12-11; it was held as
    rejected before);
  - **a conflict with a transaction a block holds** whose txids are
    complete (`bad-txns-inputs-missingorspent`, as Core: the input is
    spent);
  - **a group over 100** (`too many potential replacements`, Core's);
  - **a 26th version ranking below all 25** (`txn-mempool-conflict: its
    conflict group keeps 25 versions, all at a higher fee rate`);
  - **a transaction two of whose family spend one outpoint**
    (`bad-txns-spends-conflicting-tx`, Core's): it and its ancestors,
    the journal's included (an undo puts them back). So a version
    spending an output of one it conflicts with, and a child of two
    versions of one transaction, can't come in; a child of compatible
    parents can;
  - **a version whose admission would evict one of its ancestors**
    (`txn-mempool-conflict: its conflict group's cap would evict one of
    its ancestors`): its group can reach, through another version, a
    parent of its own ranked past 25.

  Otherwise it is admitted, and the callback checks the same again.
  - **It replaces** the counted versions it conflicts with, if the
    ranking counts it in their place: `replaces`, and each of them is
    `replaced_by` it. The 25 latest replacements are listed.
  - **Its group keeps the 25 that rank first.** The rest are evicted
    with their descendants (`evicted` in `status`), their outpoints
    released: those in the store, and those in the journal of a block
    in progress, which an undo would otherwise put back without their
    parent. One of the batch that a later one of it evicted isn't
    admitted (`txn-mempool-conflict: the cap of its conflict group or of
    its family evicted it for a later transaction of the batch`).
  - **The cluster limits** count only what Core's mempool would hold
    ("Chains of unconfirmed transactions", below). Until 2026-12-16 the
    ancestor and descendant limits counted every stored version, so a
    fee bump of the last of a full chain was refused.
  - **Chains of unconfirmed transactions** (2026-12-16). Core v31.0
    replaced its limits of 25 ancestors and 25 descendants with cluster
    limits: the transactions linked to one another, directly or through
    others, are at most 64 and at most 101,000 vB together (checked as
    weight, with the sigops). Ours are the same (`CLUSTER_LIMIT`,
    `CLUSTER_WEIGHT`; `too-large-cluster`). With 25, a node on Core 32.1
    held chains of up to 64 that we refused from the 26th on: about 2,500
    of its 56,000 transactions on 2026-12-16, nearly all of them.
    - **What counts** is Core's mempool with the newcomer in: its
      ancestors, and of the transactions linked to them, those the
      ranking counts, without what the newcomer replaces and what
      descends from that. So a fee bump takes the place of the version
      it replaces, and the 64th of a chain can be bumped again and
      again. An ancestor that doesn't count itself is taken as if it had
      won, in place of what it conflicts with.
    - **A version that loses** stays stored and shown, but uses none of
      the 64. If it wins later (the one above it dropped out), its
      cluster can pass 64 by what joined meanwhile; nothing more joins
      it then.
    - **The versions that lose are bounded** by the family: at most 100
      descendants of one transaction in the store, every version counted
      (`FAMILY_LIMIT`, as far as a walk goes, so that an eviction takes
      them all). Over it, the versions that lose go, the lowest package
      rates first, each with its descendants. A newcomer that loses
      itself pushes out only what ranks below it, else it is refused
      (`txn-mempool-conflict: an ancestor has 100 descendants, with the
      versions that lose`).
    - **During a block in progress** what it applied still counts among
      the ancestors and for the family's 100, since an undo puts it
      back, but doesn't link clusters. So an undo, too, can leave a
      cluster over 64.
  - **A parent its child pays for** (2026-12-17). Core takes a parent
    below the min relay fee if it comes with a child and the two
    together pay that fee. Lightning's version 3 commitments are such:
    no fee of their own. Until then each transaction here stood alone.
    From 2026-12-16 11:35 to 2026-12-17 05:15 UTC we refused 26 such
    parents, and their children for the missing input. All 26 were
    version 3 and paid nothing, two of them with an output of 1 sat;
    all were mined, each with its child right after it, and all 26 meet
    the rule below.
    - **The rule:** such a parent passes only if the very next
      transaction of the same batch spends it and the two together pay
      100 sat/kvB on their two vsizes. `push_mempool` is unchanged, and
      nothing is remembered from one call to the next. As in Core 32.1,
      the version doesn't matter.
    - **Both or neither:** if the child fails a check, in the filter or
      in the callback (a signature, or what changed in the mempool
      meanwhile), the parent isn't admitted either.
      `min relay fee not met: the child that pays for it must come right
      after it`, or `…, right after it, didn't come in`. The stops and
      the re-entry's prefix don't come between the two.
    - **A refused pair leaves the mempool as it was.** The callback looks
      at the child before it stores the parent. What the parent takes the
      place of, in its conflict group, its family or among the kept
      versions, goes only once the child is in too. (In the first build,
      of 2026-12-17, it went with the parent, and a child refused after
      that, for a place in the same group, left it evicted.)
      One thing goes before the child is in: a waiting descendant that
      can never be mined with a parent back after an undo ("The sync",
      below). While it's there the parent may not count, nor the child
      then. So the look at the child takes it for gone: it counts in no
      conflict group, family or package, and its bytes are free.
    - **Later,** in the same call or another, the child can go without its
      parent, as any transaction can: when a full conflict group evicts
      it, say. The parent then stays, as Core's does when its child is
      replaced, until another child pays for it or the cap evicts it.
    - **The global cap** asks once for both, by the rank of the two
      together.
    - **Dust:** a transaction may have one dust output if it pays no fee
      (`dust` otherwise), and whatever spends that transaction while
      it's unconfirmed must spend the dust output too
      (`missing-ephemeral-spends`). Core's ephemeral dust. As in Core,
      that's checked when a transaction comes in, not later: a parent
      whose child a block invalidates stays, at no fee the last to be
      mined, until another child spends it or the cap evicts it; and
      after an undo, what already spends a returning parent isn't
      checked again.
    - **Cost:** about 2,000 instructions more per transaction. On the
      bench the filter of 100 takes 37.91M instead of 37.71M, their
      admission 193.33M instead of 193.06M. Admitting such a pair takes
      0.75M (bench/mempool-pairs.bench.mo), as the child is checked
      twice, 400 of them in a batch as 100; two transactions that each
      pay for themselves, 0.58M.
    - **Still not Core's:** one child paying for several such parents
      (Core takes them by `submitpackage`; from its peers only one
      parent with one child, as here); two versions of such a parent,
      which Core compares with their children (its package RBF) and we
      by their own rates, so that the first seen stays counted; and
      TRUC's topology. If a batch of the re-entry after an undo ends
      between the two, both are refused, and the uploader sends them
      again.
  - **The label** (`Mempool.coreRefuses`): Core v31.3 would refuse it
    if it paid less than the counted versions it displaces and their
    descendants (rule 3), or not more by 100 sat/kvB on its own vsize
    (rule 4, `INCREMENTAL_FEE`). Rule 6, that the mempool's feerate
    diagram improves, is taken as a fee rate at least each displaced
    one's.
- **The sync:**
  - **Applied:** of an outpoint's spenders, the applied transaction is
    removed and each other is lost, with its descendants. Its relation
    to the applied one is read from that one's outputs: in the mempool,
    the journal, or the raw buffer.
  - **Kept:** when the block is applied whole, the lost versions are kept
    (`gone`), and so is the applied one if it replaced or beat any, for
    their history: 24 hours from the block, and only in what the global
    cap leaves (the oldest go first when it's needed). Their bytes don't
    count against admission. They're dropped at the next admission or
    block, and the reads don't see them past 24 hours meanwhile. `status`
    gains `gone`, `gone_bytes` and `expired`.
  - **A kept version that comes again** (after an undo that freed its
    inputs) is admitted with its first-seen time and its admission's
    number, so it keeps its place in the first-seen order, and with its
    history: what it replaced and what replaced it. What it replaces
    then, it replaces when it came (the tree's `interval`). A mined
    version that comes again after its block's undo is listed in its
    lost versions' groups, pending.
  - **A parent back after an undo** evicts a waiting descendant whose
    own ancestry (it and its other ancestors) spends an outpoint the
    parent or an ancestor spends: the two can never be mined together,
    and the network's mempool has the parent. They go first, so the
    parent's own check is without them: its conflict group, its
    ancestors' families, who counts, and the room under the global cap.
    Only its own 100 descendants still include them.
  - **A block in progress undone** puts back what its spends took. An
    upload that spends a journaled version's outpoint meanwhile is
    admitted (2c rejected it), and the undo puts the journaled version
    back beside it, in one group, which keeps the 25 that rank first.
- **The routes** (Esplora.mo), for a txid in the mempool, kept, or in a
  block:
  - `/api/tx/:txid/conflicts`: `{txid, status, by, block_height, via,
    core_would_refuse, replaces, replaced_by, versions}`, the status one
    of `pending`, `replaced`, `double-spent`, `confirmed`; each version
    of its group `{txid, relation, status, block_height, first_seen,
    fee, vsize, value}`, its relation `fee-bump` or `double-spend` as
    the transaction asked about would see it, its status `pending`,
    `outranked`, `confirmed` or `lost`. A transaction of the mempool or
    a block with nothing to tell answers `pending` or `confirmed`, with
    no versions; an unknown one 404s.
  - `/api/mempool/replacements`: the 25 latest replacements, newest
    first, `{txid, replaces, double_spend, core_would_refuse,
    first_seen, fee, vsize}`.
  - `/api/v1/tx/:txid/rbf`: mempool.space's `{replacements, replaces}`,
    the tree from the latest version that replaced it, each node
    `{tx: {txid, fee, vsize, value, rate, time, rbf, fullRbf?, mined?},
    time, interval?, fullRbf, mined?, replaces}` (`interval`, from a
    version's first-seen time to when the one that replaced it came),
    plus `doubleSpend`
    and `coreWouldRefuse`. `/api/v1/replacements`: those trees for the
    latest replacements, each once.
  - `/api/tx/:txid` 404s for a lost version: it was never mined, and
    isn't in the mempool. `/api/mempool/txids` and `mempool_txids` list
    the outranked versions too.
  - **An output's mempool spender** (outspends, the typed query's
    spenders) is the version ranked first: one a block holds, then the
    highest fee rate, then the first seen.
- **The typed query** (`get`): a transaction asked for by txid gains
  `conflicts`, as the route's, where its budget fits (5M instructions,
  200 bytes and 100 a version). A lost version is answered from the
  kept copy: its body, prevouts and fee, `mempool` set, and
  `spent_missing` saying its outputs were never created. A mempool
  transaction's prevouts are those it was admitted with, so a child
  waiting for its parent after an undo has them (2c's `#unavailable` no
  longer happens).
- **The metrics** gain `mempool_evicted`, `mempool_gone` and
  `mempool_expired`.
- **The frontend's transaction page** (`renderConflicts`) reads
  `conflicts` from the typed query: a lost version's status (replaced
  or double-spent, never mined, the block that beat it), an outranked
  one's, what it replaced and what replaced it, Core's label, the
  pending double-spends of it, and a table of its group's other
  versions, each a fee bump or a double-spend of it, with its status,
  first seen, fee and fee rate. Without `conflicts` (an older
  canister), the section stays hidden.
- **Tests** (test/MempoolConflicts.test.mo, "conflicts kept"): a fee bump and a
  double-spend, each version's status and the group's ranking, the
  label, the cap of 25 and its eviction, the conflicts still refused,
  versions lost to a mined one and kept 24 hours or the cap's slack, a
  lost version that comes again, a version beside a journaled conflict
  (applied whole and undone), the cases CodeRabbit's reviews of #96
  found (an eviction of the version admitted, of a batch's earlier one,
  of journaled descendants; a conflict with a journaled ancestor; an
  undo past 25 versions; an undone winner and its history; reads past
  24 hours; a child of two versions; a returning parent's conflicting
  descendants, directly or through another ancestor), the
  four routes and the typed query, and `relation` and `coreRefuses` on
  their own.
- **Tests of the cluster limits** (test/MempoolCluster.test.mo, and Bumps,
  Batch, Family and Rebuilt after it, apart for their memory): the
  64th and the 65th; a fee bump of a full chain's last and of one further
  up; what loses, and what builds on it; clusters joined, one at a time
  and in a batch; the size; an ancestor with 100 descendants, also one
  that a block in progress applied; a parent back after an undo; many
  families at once (test/MempoolClusterWide.test.mo). And
  test/MempoolClusterRandom.test.mo and Random2: random trees, joins and
  replacements, alone and in batches, against the limits and the
  packages worked out from their definitions.
- **Bench** (`bench/mempool.bench.mo`): Appendix A, "Calibration, step
  2d"; of the chains (`bench/mempool-chains.bench.mo`): "Calibration,
  chains at the cluster limit".
- **Limits:**
  - **The heuristic:** a batched payment that pays one payee less
    passes for a fee bump, and a fee bump that adds a payee for a
    double-spend only if it pays another one less.
  - **Lost stays lost** after an undo of the block that mined its
    conflict, until it comes again. 2f's re-entry brings back what the
    block held, not a version it beat: that one comes again only through
    an upload.
  - **Transient:** an upgrade drops the conflicts, the kept versions and
    the replacement history, as 2c's store (but 2d.1 keeps the versions
    a block double-spent).
  - **Valid spam** is bounded per group, not per sender: each version
    costs about 15M cycles in a batch.

**2d.1. Double-spends kept.** Decided 2026-12-10: a version a block
double-spent is kept past 2d's 24 hours, on the heap, where a later
upgrade can discard it.
- **What's kept:** a lost version whose winner, the block's transaction
  that spent its outpoint, is a double-spend of it by 2d's heuristic
  (`relation`: it drops a payee, or pays more than one of them less).
  One whose winner's outputs couldn't be read counts as double-spent,
  as its status does. Not kept: a version a fee bump beat, and the
  descendants of a double-spent one (they lost through it; they aren't
  double-spends themselves).
- **The log** (`Mempool.Log`, main.mo's `doubleSpends`): a field of the
  persistent actor that isn't `transient`, so an upgrade keeps it, while
  the mempool around it starts empty. The mempool holds it
  (`Mempool.keeping`). Each record (`Mempool.DoubleSpent`) has a shape
  of its own, not the store's `Entry`, so that the store's format can
  still change without a migration:
  - the transaction's bytes, the outputs its inputs spent, its fee,
    vsize, output total, first-seen time, Core's label, what it
    replaced and what replaced it;
  - the winner's txid and block height, and when the block was applied
    whole;
  - the winner's first-seen time, fee, vsize and output total, where the
    mempool had it (journaled, removed by the same block).

  A record is written at `#finish`, beside 2d's kept copy. One that comes
  again and loses again is written again, keeping its place in the list.
- **The ceiling** (`LOG_CAP_BYTES`, decided 2026-12-10): 100 MB of the
  records' heap, as `recordBytes` estimates it (the bytes, the prevouts'
  scripts, the txids, 300 bytes for the fields and the maps). Past it,
  the oldest records go, never the one just kept, and
  `double_spends_dropped` counts them. The ceiling is in the mempool's
  state, not the log's, so a new value applies at the next upgrade.
- **Adversarial growth:** each record costs whoever makes it the fee of
  a mined transaction that double-spends one the explorer admitted. At
  1 sat/vB and under 1 KB a record, filling the ceiling costs some 0.15
  BTC, and then only replaces the oldest records. The heap holds the
  ceiling with room: 430 MB live at 2d.1's writing, uploads stopping at
  main.mo's HEAP_LIMIT of 1 GiB.
- **Discarding it:** no method does (every method is open to anyone). An
  upgrade that drops the field, with a migration that takes it, discards
  the lot.
- **The reads:** 2d's kept copy answers first, for 24 hours; then the
  log's record:
  - `/api/tx/:txid/conflicts` and the typed query's `conflicts`: status
    double-spent, the winner, the height of the block that holds it now,
    and the winner's version where the mempool had it;
  - the typed query's body, prevouts and fee, `mempool` set, as for a
    kept version (`Pool.gone`).

  These answer only while a block whose txids are complete holds the
  winner. Its block undone, the record isn't shown until a block holds
  the winner again, at that block's height. While one does, the
  transaction can't be in the mempool or in a block: it spends what the
  winner spends. The record stays either way.
- **The list:** `/api/mempool/double-spends`, 25 a page, newest first;
  `/api/mempool/double-spends/:last_seen_txid` for the next page (400 if
  the log doesn't hold that txid). Every record, each with its status
  now: double-spent (`block_height`, the block holding the winner),
  confirmed (a block holds the transaction itself), or pending (no block
  holds the winner; `block_height` null). So a page reads 25 records at
  most, and the cursor never skips any. A record written again keeps its
  place, so a cursor stays where it was (CodeRabbit's second review).
- **The frontend's transaction page** says a double-spent version is
  "kept as a double-spend", not "kept 24 hours", and links to the list.
- **The typed query** (after 2e): `get`'s `double_spends = ?{after}`
  answers a page of the list as the route does (Query.doubleSpends:
  `after` a txid of it, internal byte order; #not_found for one the log
  doesn't keep), so the frontend reads it in its one call.
- **The frontend's Double-spends page** (`#double-spends`, under the
  Mempool tab, linked from the Mempool page, the Canister page's
  coverage and a transaction's note): the log's count, size of the 100
  MB and dropped, from the status; a page of 25, newest first, each
  with its block, txid, status, winner, first seen, value, fee and fee
  rate; newest, newer and older, by the last txid of the page before,
  as the address page's.
- **The metrics:** `mempool_double_spends`,
  `mempool_double_spends_bytes` (the estimate) and
  `mempool_double_spends_dropped`; the status gains `double_spends`,
  `double_spends_bytes` and `double_spends_dropped`.
- **Size:** under 1 KB a record for a typical transaction. In the two
  hours after 2d's deploy, blocks double-spent 5 versions in the
  mempool, about 60 a day: some 20 MB a year, five years to the
  ceiling. Measured after 2d.1's deploy (2026-12-11), more: 576 records
  in 21 blocks (979,603 to 979,623), 333 KB, about 580 bytes each. 522
  came in the first two blocks: sweeps raced to new addresses (one
  output each, the winner paying another script; 55 and 85 winners, up
  to 16 versions each, up to 100 sat/vB). The other 19 blocks double-spent
  54, about 2.8 a block, 400 a day: some 85 MB a year at that rate,
  before such bursts. A sample of 16, the rule computed again from both
  transactions' outputs, were all double-spends (a payee left out or
  paid to another script), none a fee bump.
- **Tests** (test/MempoolConflicts.test.mo, "conflicts kept"): a block whose
  transactions beat a fee bump, a double-spend and its child, and a
  version a block's transaction never in the mempool double-spends.
  Only the two double-spends are kept, and they're read past 24 hours
  (status, versions, the route, the typed query, the list and its
  pages through `Query.doubleSpends`, which `get`'s `double_spends`
  part returns; the test doesn't go through `get` in main.mo) and by a
  new mempool over the same log. A kept double-spend
  isn't shown while it's in the mempool again, nor once a block mines
  it; the list says pending, then confirmed. One whose winner's block is
  undone isn't shown until the winner is mined again, at its new height.
  One written again keeps its place in the list. The ceiling drops the
  oldest, never the record just kept. CodeRabbit's
  review of #98 asked for the ceiling, the winner's current block and
  the list's bound.
- **Bench:** Appendix A, "Calibration, step 2d.1".
- **Deployed:** the log with `50b6662` (2026-12-10, 21:08 UTC); `get`'s
  part and the Double-spends page with `c3314b0` (2026-12-11, 08:48 UTC,
  the log's 597 records kept through it; `deployed/MANIFEST.md`).

**2d.2. Double-spends of confirmed transactions.** Decided 2026-12-15: a
double-spend of a transaction that a block had confirmed, till a reorg
undid that block, matters more than one that happens in the mempool only
(1 confirmation against 0), so each is logged, with the confirmations the
transaction had.
- **What was missing:** 2d.1 logs what a block takes out of the mempool.
  A transaction of an undone block is there only if the re-entry (2f)
  admitted it before the new branch was applied. One it rejected (over 24
  children, a full mempool, a policy) or came to too late (the re-entry
  held by a verifier failure) was double-spent without a trace; and none
  in the log said that it had been confirmed.
- **The notes** (`Mempool.Undone`): while an undo takes back a block
  applied whole, the engine reports each output it puts back
  (`BlockEngine.Apply`'s `#unspend`: the block, the spending
  transaction's position, the amount, the script). Once a transaction's
  are all back, it's noted: its bytes (from the raw buffer, which may drop
  them before the note goes), its inputs' outpoints and the outputs they
  spent, by txid and by outpoint. That is within the
  undo's own steps and their budget, and needs no admission, no verifier
  and no read of the set later, so nothing holds or skips it. The undo's
  end adds the first-seen time of its 2f record, and its confirmations:
  the undone blocks from its own to the highest one undone since a block
  was last applied. That highest one is stable (`Reorged.top`), so an
  upgrade between two blocks' undos doesn't lower the count.
- **The match** (`strike`): each outpoint a block of the new branch
  spends is looked up in the notes, while there are any.
  - The transaction that had spent it is in that block itself: no
    double-spend. Its note goes at the block's end.
  - Another spends it: the noted transaction is lost to it, and logged at
    the block's end (`keepUndone`) unless the other is a fee bump of it
    (2d's `relation`, 2d.1's rule). One the re-entry did bring back goes
    the old way, through the journal, with the same record. The winner's
    own 2f record counts it as beaten, and as a double-spend (bit 4).
    Where 2d still keeps a version of it (mined, or lost to another, before
    the reorg), that one now says what it lost to last, a fee bump too.
  - The block in progress undone: nothing stands, nothing is logged.
- **The notes end** when a block applied whole holds the transaction
  again, or at the first block's end past LOST_KEPT (24 hours) after the
  undo, one undone block's at each. That bounds the heap, not what counts
  as a double-spend: if the new branch takes over a day to come, its first
  block is still matched against them. They are transient: an upgrade
  between an undo and the new branch's blocks loses them. An estimated
  4 MB for a block of 4,000 transactions and 7,000 inputs, close to half
  of it their bytes.
- **The log's side** (`Mempool.Reorged`, main.mo's `reorgedSpends`): the
  confirmed ones' block (hash, height) and confirmations, by txid, and
  their order in the log. A stable field of its own beside 2d.1's log,
  which keeps its format: a field in its records would need a migration.
  The two are written and dropped together (`enlog`, `unlog`), and each
  entry counts 200 bytes (`REORGED_BYTES`) against the log's ceiling. One
  that is lost again later keeps what it had. A module from before this
  step doesn't have the field, and the upgrade to one is refused
  (M0169), not done with the confirmations dropped: backing out takes a
  snapshot, or a migration function that drops it.
- **Not covered:**
  - a block whose bytes left the raw buffer before its undo (accepted
    2026-12-15): without them there is nothing to log. One reorg can't get
    there: the buffer (512 MiB) holds the last 134 blocks even at 4 MB
    each, some 300 as they are, and an undo reaches 100 back. It takes a
    reorg of dozens of blocks, with the new branch's bytes on top of the
    old one's, and then a second one that goes below the first. Keeping
    the bytes of every block that can be undone elsewhere would cost up to
    400 MB, for that case alone;
  - a block that never was on the explorer's best chain, or left it
    before it was applied whole: its transactions' bytes aren't there, or
    weren't all applied;
  - a descendant of a double-spent transaction, as in 2d.1: it lost
    through its ancestor. One that another transaction double-spends
    directly is logged;
  - double-spends before this step: 2d.1's records of them, if any, don't
    say that they had been confirmed. So a null means that none are
    recorded, and the page shows "—" for it, not 0.
- **The reads:** `was_confirmed`, `{block_hash, block_height,
  confirmations}` or null, in `/api/mempool/double-spends` and
  `/api/tx/:txid/conflicts`, and as an optional record in the typed
  query's `double_spends` and `conflicts`. A list of them alone:
  `/api/mempool/double-spends/reorged[/:last_seen_txid]`, and
  `double_spends = ?{after; reorged = ?true}`. A transaction that 2d
  still keeps as mined (it had replaced another) is answered from the log
  once it's double-spent.
- **The frontend:** the Double-spends page has a column with each one's
  confirmations, a count, and a link to those with any
  (`#double-spends=reorged`); a transaction's page says "double-spent
  after 1 confirmation", not "never mined", and names the block.
- **The metric and the status:** `mempool_double_spends_reorged` and
  `double_spends_reorged`.
- **Tests** (test/ReorgedSpends.test.mo): one re-entered, one rejected
  for its 25 children, one whose re-entry was held: the same record each
  time, the reads at once and past 24 hours; a reorg of three blocks, with
  3 and 2 confirmations, the prevouts in input order; one mined again, one
  fee-bumped, and the notes' end; a new branch over a day later, the raw
  buffer without the bytes; an upgrade between two undos; one that had lost
  before; a second reorg back; a block in progress undone; the list of them
  alone; the ceiling and an upgrade.
- **Bench:** Appendix A, "Calibration, step 2d.2".

**2e. The mempool view.** "The mempool view" and the global cap.
- **Package fee rates,** with each transaction's unconfirmed ancestors.
  Only counted transactions take part (the rule under "Conflicts are
  kept").
- **"How many are in front"** and the fee advice at the first 1M vbytes.
- **The global cap** evicts the lowest package fee rates first. Its value
  is decided here.
- **An address index of the mempool:** the transactions that pay an
  address or spend its coins.
- **Routes:**
  - `/mempool` with its fee histogram;
  - `/fee-estimates`. Only the next block's rate is computed; what the
    other targets answer is open;
  - `mempool_stats` in the address and scripthash routes, zeros until
    now (see "Address record"), and their `/txs/mempool`.
- **The check:** the fee advice against mempool.space's first projected
  block.
- **The frontend: a "Next block" panel on the Mempool page** (decided
  2026-12-10). It waits for this step, not 2c, so that it ranks by
  package fee rates:
  - the lowest fee rate that still gets into the next projected block,
    and the highest that drops out of it ("pay more than this to get
    in");
  - the block's vsize, transaction count and total fees;
  - the same for projected blocks 2 and 3, each with its fee range;
  - lines on the fee-rate histogram where one, two and three blocks'
    worth end;
  - on an unconfirmed transaction's page, its projected block: 1, 2, 3
    or later.

**Done (2026-12-10).** Deployed 2026-12-11 (main `131dd8b`, block_explorer
upgraded 08:07 UTC, the frontend synced 08:09; `deployed/MANIFEST.md`), and
the mainnet check ran:
- **The fee advice against mempool.space's first projected block**
  (08:18:45 UTC, both at tip 979,659): ours was full, 998,953 vB, 2,122
  transactions, package rates 1.000 to 141.618 sat/vB, 2,129,190 sat in
  fees; mempool.space's 997,950 vB, 2,518 transactions, 1.005 to 141.618,
  2,174,275 sat. Target 1 answered 1 sat/vB. The 0.005 between the floors
  is what our node doesn't relay: of mempool.space's first block, 107
  transactions (6.6% by vsize) weren't ours, and 105 of them weren't in
  the node's mempool either. Core 26.2 refuses them (of those sampled: a
  version 3, a non-standard output, two whose parent it doesn't hold), so
  ours reaches down to 1.000 to fill.
- **Targets 2 and up answered 0.1:** our second block wasn't full
  (394,409 vB), as the node relays from 1 sat/vB, while mempool.space's
  second block reached down to 0.228. So below the first block the
  advice is the min relay fee wherever the network's mempool holds
  transactions under 1 sat/vB, as "Left as they were" says of the first.
- **The decisions** (the user, 2026-12-10):
  - **The global cap: 100 MB** of raw transactions
    (`Mempool.CAP_BYTES`, as 2c had it).
  - **`/fee-estimates`: every Esplora target, from depth:** electrs's
    keys, 1 to 25, 144, 504 and 1008. 1 to 3 from the projected blocks:
    a full block's lowest package rate, or the min relay fee (0.1
    sat/vB) when the block takes everything. 4 and up: the package rate
    where that many blocks of 1,000,000 vB end in the ranking; past the
    mempool's depth, the min relay fee. No target answers more than a
    nearer one. A snapshot of the mempool, not a forecast: what arrives
    meanwhile isn't foreseen.
- **Packages** (`Mempool.View`): a transaction's package is itself with
  its ancestors in the store, not the journal's (what the block in
  progress applied is confirmed). Kept as the store changes: a
  transaction in or out marks its descendants' packages and its
  outpoints' conflict groups, and `settle` brings them up to date after
  each admission and an undo. A block's spends only take transactions
  out, and nothing reads the views between them, so `settle` runs once a
  block (`#finish`) and once a step of the chain that applies (`#rest`,
  where its message ends): the reads between two steps of a block see the
  views of what is left, and a chain the block confirms link by link is
  ranked again once, not once a link. A package doesn't depend on any
  group's ranking, so one pass does.
- **The counting rule, by package:** a conflict group ranks its versions
  by package fee rate (2d: by their own). A version is `own` if its
  group's ranking counts it, `counted` if it and each of its ancestors
  is. A child of a low-fee parent can so lose to a version its own rate
  beats, and win once a block takes the parent.
- **The ranking** (`ranking`): the store's transactions by counted, then
  package rate (to six places of sat/vB), then the first seen, each
  with its vsize and fee (a walk of the ranking reads no entry), with
  the counted ones' totals and their vsize per band (`BANDS`) of package
  rate.
- **What a block holds is left out when read** (`heldOf`): the
  transactions of the blocks between the newest applied and the txid
  upload's tip, read from their txids while there are at most two, and
  the versions that conflict with them, with their descendants. Only
  txids are read, not inputs: a version that conflicts with a
  transaction of those blocks that the mempool never had stays until
  the raw upload applies the block. Further behind (the catch-up, a
  reorg), each transaction is looked up in the txid index; its
  conflicts stay, and its children keep their stored rate, so they may
  be projected later than they'll be mined (as the estimates there
  don't take off what the blocks hold). A child of a held transaction that
  its conflict group didn't count stays out until the block is applied
  (the stored ranking doesn't know what a block holds); one it counted
  starts the projection at the rate of what's left (`kids`, read with
  what a block holds).
- **Projected blocks** (`project`), three, computed when read, as Core's
  BlockAssembler fills one: packages in ranking order, a package being a
  transaction with its ancestors that no block took yet, by weight (4
  times the vsize) up to 3,996,000 WU. A package that doesn't fit waits
  for the next block, and smaller ones after it fill the gap. Once a
  block takes part of a transaction's ancestors, the transaction moves
  to the rate of what's left (Core's `mapModifiedTx`), one that waits
  for the next block too:
  - **at once where that rate may have risen:** below a package's
    members other than the transaction it was picked for, walked down
    from them (100 for each, `GROUP_WALK`);
  - **else when it's next:** below the transaction picked, a package
    loses all of that one's, whose rate was the highest, so its rate can
    only fall; its key stays, and is put right when it's popped (a long
    chain's links were keyed again, each with its ancestors walked, at
    each take above them: cubic in the chain's length). Up to the
    rounding: a key is the rate to six places, rounded down, and of two
    keyed alike the one admitted first goes first. So a descendant keyed
    at the picked one's rate may have had a higher rate than its
    package, and its rate may rise past that key once the package is
    taken. It then goes after others keyed alike that it would have
    gone before (2e's projection keyed it again at once), which can
    move it to the next block: the rates differ in the sixth place,
    within the key's rounding. Kept so (decided 2026-12-14, found by
    CodeRabbit on #127): keying again what ties the picked one's rate
    costs a walk of its descendants at each take, quadratic again on
    chains whose links pay alike;
  - **parked:** a transaction popped while its one parent not taken
    keys at least its own rate (the parent's own rate, where that one is
    parked too) can't be next before that parent: it waits below it, and
    comes back, at its rate now, once that parent is taken, waits, or
    keys lower. A chain whose links pay less and less costs each link a
    park, not its walk to what's taken again at each take of one above.
  A package is kept for each transaction it's computed for, while none
  of its members is taken (one with one parent not taken is that
  parent's with it). In lookup mode (more than two blocks behind), a
  descendant of a held transaction keeps its stored rate until popped,
  where one below a package the projection took was keyed again before:
  the blocks there may differ a little from 2e's, as they may where
  rates tie in their rounding (above). A block closes after 1,000 misses in a row
  within 4,000 WU of full (Core's rule), after 2,000 misses in all
  however full (`MAX_MISSES`, ours, so that a read is bounded: a
  package misses only where it's larger than the room left; admission
  limits a package to 64 transactions and 101,000 vB, so such a block
  can close less full than Core's would), or once nothing is left to try. The sigop limit isn't applied. Each block has its vsize, count,
  fees, lowest and highest package rate, and the highest rate it left
  out.
- **The estimates** (`estimatesOf`), for 4 and up: the depth is read
  from the bands' sums, less what a block holds, and a band is walked
  only where a target ends in it, 10,000 entries in all
  (`ESTIMATE_WALK`; past them, a target gets its band's lowest rate).
  While more than two blocks wait to be applied, what they hold isn't
  taken off.
- **"How many are in front":** the vsize counted at a higher package rate
  (the bands above its own, and a walk within it), less what a block
  holds; not answered while more than two blocks wait to be applied,
  nor past a walk of 20,000 in its own band.
- **The global cap evicts** (`roomFor`): for a newcomer that doesn't fit,
  the lowest ranked go, uncounted versions first, each with its
  descendants, if all of them rank below the newcomer and none is its
  ancestor. A parent whose child pays for it (CPFP) so goes only as low
  as the child ranks. The newcomer counts as its conflict group, with
  it, would count it.
  With a parent back after an undo in the batch, what goes has to rank
  below the newcomer both in the store as it is and once the batch is in:
  a version may count then, when the one it loses to can't be mined with
  that parent. So a child that finds room in the look at it has it once
  its parent is in.
  - **Kept:** what a block holds (its inputs stay taken until the block
    is applied), and one with a descendant in the journal (an undo puts
    it back) or in the batch (not ranked yet).
  - **Not enough** among the 200 lowest (`ROOM_WALK`; in admission,
    the batch's transactions admitted so far, which the filter didn't
    see, not counted): "mempool full".
    For the child of a parent just admitted, the look at it found the
    room among those 200. The parent may have moved others below that, so
    admission goes on until it gets there.
  - **The filter plans the room,** so `inspect` answers as admission
    will, and refuses a later transaction of the batch whose ancestor
    the plan evicts; admission evicts. The plan evicts only the
    store's: a transaction of the batch that a later one outranks
    stays, and the later one may be refused where, sent apart, it would
    evict it. Admission keeps to that: what it admitted of the batch
    isn't evicted for a later one of it (a later upload may evict it).
    A newcomer's ancestors, the store's and the batch's, rank as
    `settle` will rank them once the batch so far is in: each in its
    conflict group with the batch's transactions before the one checked
    (a stored version can link them, even one after the parent), by its
    package with the ancestors a parent back after an undo gave it. So
    a newcomer plans room as counted only where it will be.
  - `trimmed` counts them (metric `mempool_trimmed`); one the batch
    sent that the store had, evicted for a later one of it, says so. An undo's return over
    the cap is trimmed the same way.
- **The address index** (`byScript`): each scripthash's transactions, by
  admission; an entry keeps what it does to each script it pays or
  spends from (no OP_RETURN, nor a script over 10,000 bytes, as the
  set).
- **Routes,** over the counted transactions that no block holds:
  - `/api/mempool`, electrs's: count, vsize, `total_fee`, and
    `fee_histogram` by package rate, highest first, bins of at least
    50,000 vB (electrs's `VSIZE_BIN_WIDTH`), each named by its lowest
    rate;
  - `/api/fee-estimates`, as decided;
  - `mempool_stats` in `/address/:address` and `/scripthash/:hash`
    (what electrs counts: outputs paid, outputs spent, their sums, the
    transactions), and their `/txs/mempool`, the newest 50 as
    `/tx/:txid` has them. `/txs` and `/txs/chain` stay 404.
  Their reads of the view stop at the typed query's budget (4B,
  `http_request`'s `stop`; since 2026-12-14, never before), and a route
  whose read stopped answers a 503 ("the mempool view took more
  instructions than a query may here"), not what the read had so far,
  rather than trap at a query's limit: on 2026-12-14, a mempool of
  15,000 mostly in chains of 6 to 25 took `/api/fee-estimates` past 5B.
- **UTXO lists** (`/address/:address/utxo` and `/scripthash/:hash/utxo`,
  2026-12-17, deployed that day, 11:11 UTC, main `d27f798`,
  `deployed/MANIFEST.md` of #147; `Mempool.outputsIn`, `Esplora.utxoPage`).
  Until then they listed the set alone, where electrs applies its
  mempool: on 2026-12-17 we still listed outputs that a mempool
  transaction spent, and missed those one funded.
  - **What electrs does** (Blockstream/electrs `5b6a9ca`,
    `src/new_index/query.rs` and `mempool.rs`, `utxo`): the confirmed
    UTXOs, less those any mempool transaction spends, then the outputs
    mempool transactions pay the script, less those another one spends,
    `{"confirmed":false}`. Over 500 (`--utxos-limit`), counted before and
    after, it refuses. The confirmed ones come from a hash map, in no
    order.
  - **Ours is the same list,** by the transactions the ranking counts:
    electrs's node keeps one version of a conflict. An output that only an
    outranked version spends stays listed (its `/outspend` names that
    version), and what such a version pays isn't.
  - **A block the set hasn't applied** (its txids are complete, the raw
    upload isn't there yet): its transactions that the mempool has count
    too, whatever the ranking says, and the versions that conflict with
    them don't. The set still has what they spend and not yet what they
    pay; that is listed with the block's status. Without this, each block
    would bring the outputs it spent back into the list until its apply.
    The list is the same before and after the apply, but for
    transactions the mempool never had (only the blocks' txids are read).
    While more than two blocks wait, the versions that conflict with
    theirs stay, as in the view.
  - **An apply that pauses inside a transaction:** queries are answered
    between its steps. The mempool's copy left the store at its first
    input, so until it's applied whole the list takes it from the
    journal (`Mempool.partialOf`): the inputs still to come count as
    spent, and the outputs the set doesn't have yet are listed, by the
    engine's cursor. The versions it beats only by a later input are
    still in the store; `heldOf` leaves them out, for the whole view. So
    the list is the same at every pause too.
  - **The order,** newest first: the unconfirmed, by admission, the last
    first; then such a block's, then the set's, the last in the chain
    first; a transaction's highest vout first. Unconfirmed first, unlike
    electrs: an output mined between two pages then stays ahead of a
    cursor in the set, neither repeated nor missed. Last, it would move
    from behind the cursor to the front, and be missed.
  - **The cursor** is a place in that order, not an output of the list. A
    cursor in the set goes on there, also when the mempool has spent it.
    Else it's looked up in the mempool's store, by its transaction's
    admission number or, in a block, its F, and goes on from there, also
    when it has been spent in the mempool or outranked. Else (a block
    spent it, its transaction was evicted or lost, another script's) the
    400 as before.
  - **Not covered: a block between two pages, the first of which ended in
    an unconfirmed output.** What was mined goes from its place among the
    unconfirmed to the confirmed: an output already listed may repeat,
    and if the cursor itself was mined, the unconfirmed ones after it are
    missed. `<txid>:<vout>` doesn't say whether the client saw it
    unconfirmed, so the route can't refuse it. The client starts over if
    the tip has moved. With the default limit that takes an address with
    500 unconfirmed outputs or more.
  - **No mempool,** or none of its transactions touching the script: the
    set's list as before, one lookup more.
  - **Cost.** The script's mempool transactions are read until the page is
    full, and again for what a block holds while one waits to be applied.
    Each UTXO of the set is a lookup in the mempool's spends. On
    the view's bench, a script with 300 unconfirmed outputs and 660 UTXOs,
    all spent by those 300 transactions: 197M for the page, which lists
    the 300 and walks past the 660; 1.6M with `limit=1`. That is 0.2M an
    output. With mainnet's page reads (about ten at 80K each, modeled),
    up to 1M.
  - **The stop:** asked every 16 steps, a step being an output looked up or
    a transaction read; a 503 as for the view's other reads, never a
    short list. A page's own 500 stay far below it, but what is spent
    and walked past isn't bounded by the page: at 1M each, about 4,000 of
    an address's UTXOs in a row spent in the mempool end it.
  - **The typed query** (2026-12-18, `Query.withMempool`): a script's
    `utxos` stay the set's, paged by the same cursor, each with its
    `spender` in the mempool (`Query.Spender`, as a transaction's outputs
    have it: the txid, its input, and the block that holds it if one
    does); `outputsIn`'s `spender` names the live one, a block's first.
    Its `mempool` part has, beside what the mempool pays and spends of it
    (counts, sums, the newest 50 transactions), the list's mempool outputs
    (`utxos`, the first 50, with the height of the block that holds one
    that a block does; `more` past them). So the route's list is the
    mempool's `utxos`, then the page's UTXOs without a spender. It's read
    last, as before, and it's all there or none: null where the budget
    ran out (the stop, or the reply's bytes: 64 an output, 64 a
    spender), and then no UTXO has a spender. Until then the frontend's
    address page showed the set's outputs as unspent while a mempool
    transaction spent them, and never what one paid back.
  - **Tests:** `test/MempoolUtxo.test.mo`.
- **The typed query:** `mempool_blocks` (the projected blocks and the
  estimates); a mempool transaction's `view` (its package, counted, the
  vsize in front, its projected block), also in `mempool_entry`; a
  script's `mempool` beside its UTXOs, each after what it was asked
  for (a transaction's place after every transaction the call asks for,
  so that one's place doesn't spend the budget another's body needs).
  **They stop where the budget runs out** (`Mempool.viewer`'s `stop`,
  asked every 16 steps: a transaction of what a block holds, a pick or a
  skip of the projection, a package that waited or a descendant keyed
  again, a parked transaction checked, an input a package's walk reads,
  an entry walked), and are then null,
  as is every read of the view after it in the call; `mempool_entry`'s
  view stops at the same 4B. An up-front estimate can't bound them
  soundly and stay useful: how many transactions three blocks take
  depends on their sizes, and what a block holds on its transactions'
  inputs. Metrics `mempool_trimmed`, `mempool_counted`,
  `mempool_counted_vsize`.
- **The frontend:** the Mempool page's "Next block" card (the rate to get
  in, from the lowest taken to the highest left out; the block's vsize,
  count and fees; blocks 2 and 3 with their rate ranges; the estimates
  as a table), dashed lines over the fee-rate histogram where each full
  projected block ends, an unconfirmed transaction's projected block and
  the vsize ahead of it, and an address's unconfirmed transactions.
  Updated in place, as #93's parts: no part is rebuilt for a poll that
  doesn't change it.
- **Left as they were:** the histogram's bands and the Mempool page's
  list stay by each transaction's own rate (the lines are by package
  rate). The node that feeds the mempool relays from 1 sat/vB (Core
  26.2's default), so while mempool.space's first projected block
  reaches below that, ours isn't full and the advice is the min relay
  fee.
- **Tests** (`test/MempoolView.test.mo`, "the mempool view"): packages and
  CPFP; the projected blocks with a small template, and the estimates; a
  child re-keyed once a block takes its parent; the cap's eviction
  (descendants along, a CPFP parent kept, "mempool full") and the cap in
  a batch; a conflict group ranked by package, and its ranking flipped
  once a block takes a parent; the address index and its routes; what a
  block holds left out; the empty routes.
- **Bench** (`bench/mempool.bench.mo`, `bench/mempool-view.bench.mo`):
  Appendix A, "Calibration, step 2e".

**2f. The per-transaction record.** As specified under "Per-transaction
record".
- **The Region starts at this step's upgrade:** F₀ is the F of the first
  block applied after it.
- **The raw upload writes** each transaction's seconds pending and
  history flags, from its mempool entry.
- **After a reorg:**
  - the displaced transactions' records are copied back into mempool
    entries before the Region is truncated;
  - the displaced transactions re-enter from the raw buffer, through the
    admission checks, with their first-seen times.
- **A reorg below the Region's first block:** blocks applied before this
  step's upgrade have no records.
  - Their displaced transactions re-enter with the reorg's time as first
    seen and no history.
  - The Region is emptied, after its records are copied back. F₀ becomes
    the F of the next block applied, since the new branch's blocks need
    not start at the old F₀.
- **Routes:** a confirmed transaction's time pending and history, in the
  typed query. Esplora has no such field.
- **Built** (`TxRecords.mo`; `Mempool.mo`'s "Step 2f" section;
  `main.mo`):
  - **The Region** (`TxRecords.State`, main.mo's stable `txRecords`):
    F₀ with its block's height, and the count of records. The first
    coinbase written sets F₀: a block in progress at the upgrade gets
    no records. A write below the end drops what's above it (an undo
    that didn't truncate, defensively); a gap is filled with "not
    seen".
  - **The engine reports** each transaction applied, after its spends
    (`BlockEngine.Apply`'s `#tx`: its F, position and block, and its
    replaceability, which `parseIO` reads), and each block whose undo
    is done (`#undone`: its hash, height and count, and its F if it was
    the block in progress). `Mempool.applied` writes the record
    (`recordTx`): the transaction's entry is in the journal, where its
    spends put it (`lastF`), with the versions it beat (`beaten`,
    `beatDouble`).
  - **The block in progress undone:** its records go (truncated to its
    F). Its spends come back as since 2c; its transactions aren't
    displaced.
  - **A block applied whole undone** (`displaced`): its transactions but
    the coinbase go into `returning`, each with its record, or with the
    undo's time and no history where the Region doesn't cover the
    block. Then the Region is truncated to the block's F, from its body
    (`Chain.firstTxOfHash`: a demoted block keeps it), and emptied at or
    below F₀.
  - **The re-entry** (main.mo, decided at 2f): part of the apply chain,
    before any step that applies, while a returning transaction is
    untried and the set can be read (so after the undo). Batches of at
    most 300 transactions and MEMPOOL_ARG_LIMIT bytes, parents first
    (by height and position), the filter's prefix within BATCH_LIMIT
    (`Mempool.affordable`), then `push_mempool`'s path
    (`checkAndAdmit`). The bytes come from the raw buffer
    (`RawBlocks.txBytes`); one whose bytes left the ring isn't tried,
    and waits for its record only. Each is tried once. A verifier
    failure holds the re-entry, so that applying goes on, until the
    chain's next start (the next `push_raw`, or `resume`).
    - **Why before the new branch:** its blocks then find the displaced
      transactions in the mempool, as for any mempool transaction: one
      a block double-spends is lost with its descendants and logged
      (2d.1). That ends 2c's "Until 2f, such a child can wait for good"
      for a parent the re-entry admits. Bitcoin Core re-adds them after
      connecting the new blocks and evicts the descendants of those that
      fail; for those, the outcome for the mempool is the same, and the
      double-spend is logged. Since 2d.2, so is that of a displaced
      transaction the re-entry doesn't admit, or not in time.
    - **The children of one that doesn't come back**
      (`Mempool.orphaned`, 2026-12-15; until then they waited, an input
      of theirs in neither the set nor the mempool, until they were
      mined or the canister upgraded):
      - **Which parents:** an undo notes the transactions of its block,
        the coinbase too, that the mempool spends from (`awaited`). It
        evicts nothing for them yet, as most come back.
      - **When:** a parent is settled once the re-entry has tried it, or
        never will (its bytes gone from the ring, LOST_KEPT past, a
        coinbase). If it's then neither in the mempool nor in a block
        whose txids the chain has, its children are evicted with their
        descendants (counted in `evicted`), as Core does. That's checked
        after each batch of the re-entry, and at the end of an undo and
        of a block applied whole.
      - **Not within a block that has taken any out of the mempool** (a
        re-entry held, then let go): a descendant the block double-spent
        is lost to it and logged (2d.1), not evicted. The block's end or
        its undo evicts the rest.
      - **Why a parent is rejected:** the new branch double-spent it
        while the re-entry was held; a policy it no longer meets; the
        mempool full, which Core bypasses on a reorg; or more than 63
        transactions linked below it in the mempool. The last needs no
        bad luck: a confirmed payout's outputs have no cluster limit,
        unconfirmed they do, and the parent could never come back while its children stayed.
      - **A parent a block of the new branch holds** is rejected too
        ("in a block"). Its children stay: its outputs come back with
        that block. If the block leaves the chain before it's applied,
        they go at the end of the next block applied.
      - **They come back** as any transaction does: the uploader's next
        pass sends what the node has and the canister doesn't, parents
        first.
      - **About 1,000 evictions at a time** (`ORPHAN_WALK`), the chain
        going on with the rest: a parent with thousands of children (a
        batch of mints) mustn't trap the message that ends a block.
    - **The cost:** a reorg's blocks are applied after the re-entry, a
      verifier round a batch: about 15 batches for a block of 4,000
      transactions.
  - **Routes:** `get`'s `Tx.record`, for a transaction of a block whose
    txids are indexed: `#ok` the record; `#err #not_found` before the
    records start, naming the first block with records; `#unavailable`
    while the set is in transition or hasn't applied it. Null for a
    mempool transaction. `SyncInfo.records_from`. Metrics `tx_records`,
    `tx_records_from`, `mempool_returning`, `mempool_returning_untried`,
    `mempool_reentered`, `mempool_reentry_held`; `status`'s
    `mempool.reentry` (held, the last error).
  - **The frontend:** a confirmed transaction's Block tile says how long
    it was pending before its block (or not seen, or seen within a
    second of its block's header or after it); the Details table's
    History row says what it
    replaced, a double-spend, another witness and its replaceability,
    or why there's no record. The Canister page names the first block
    with records.
  - **The upgrade:** adds the stable field `txRecords` and nothing else
    (`--stable-compatible` with deployed/'s .most). Back-out: the
    previous module refuses the upgrade, as it would drop the field
    (M0169): a migration that drops it, or the snapshot taken before.
  - **The first-seen index** (the Mempool page's sort, the summary's
    oldest) sorts by first-seen time, ties by admission: a transaction
    that comes back with its record's time takes its place by it.
  - **What an upgrade still drops:** the mempool, with its first-seen
    times and the `returning` queue. A transaction pending across an
    upgrade is sent again by the uploader and takes that admission's
    time, so its time pending is understated: 21 to 170 seconds for
    transactions of 979,676, the first block after the 10:43 upgrade of
    2026-12-11. One mined before it's sent again is "not seen". (Until
    2026-12-11 this line said both were "not seen".) Step 2h keeps the
    times.
- **Tests** (`test/TxRecords.test.mo`): the encoding and its reserved
  values; the Region (F₀ at a coinbase, a gap, truncation); the record
  from an entry (time pending, seen after the header, replacements with
  a double-spend, another witness, BIP125), one never seen that beat
  ours, the coinbase, a spender taken out by an earlier input; a reorg
  above F₀ (the copy back, the truncation, a new branch that takes one
  first, the re-entry with time and history, the record again); the
  re-entry's rejections; a displaced parent re-entering before the new
  branch double-spends it, its child dropped with it; one mined again
  with another witness, and one re-entered first in first-seen order; a
  block in progress that took a returning transaction, undone, and
  LOST_KEPT before a sweep; a reorg below F₀; the block in progress
  undone; the children of a parent that doesn't come back (over the
  cluster limits, double-spent before it was tried, its bytes gone,
  LOST_KEPT past, a coinbase), of one the new branch holds, and a child
  or a child's child in the journal meanwhile; the typed query.
- **Bench** (`bench/mempool.bench.mo`): Appendix A, "Calibration, step
  2f".

**2g. `POST /api/tx`.** Still open (see the list above).
- **The upgrade:** `http_request` answers with an upgrade, and
  `http_request_update` takes the body as a single upload, through
  `inspect`'s filter.
- **A hex body** doubles the byte fee (see "Cost").
- **Single uploads share** one verifier call per round.
- **The reply** is the txid, once admitted. The explorer doesn't relay:
  a transaction sent here reaches the network only if someone else
  broadcasts it.

**2h. First-seen times kept (optional, added 2026-12-11).** Not
scheduled. The mempool stays transient, so its format can still change
without a migration; only its first-seen times are kept, in a map of
their own.
- **Why:** the steps' plan accepted that an upgrade drops first-seen
  times (see "Why this order"). From 2f on, they go into permanent
  records. After every upgrade, the next block or two are recorded with
  times pending of seconds, or "not seen" (see 2f, "What an upgrade still
  drops").
- **The map:** a stable field, txid → first-seen time (`Entry.time`, in
  ns, so the first-seen index keeps its order). On the heap, about 100
  bytes an entry: about 20 MB at the global cap, 100 MB of transactions
  of about 500 bytes each.
- **Written** at admission, when the map doesn't have the txid. A
  transaction a reorg displaced writes its record's time too, when the
  undo copies the record into the `returning` queue (its history flags
  stay transient). That entry also keeps the undo's time: LOST_KEPT
  after it, the entry gives nothing and is deleted, as the queue's entry
  would, whether or not an upgrade came between.
- **Read:**
  - **at admission:** a txid the map has takes the map's time, not
    now's. So the uploader's resend after an upgrade restores the times;
  - **by the raw upload:** a transaction the mempool doesn't hold, but
    the map does, is recorded with the map's time, not "not seen": it
    was pending before the upgrade and mined before the resend.
- **Deleted:**
  - when the block that records it is finished (`#finish`), not when
    the record is written: an undo of the block in progress truncates
    the record, and the map still has the time. From then on the record
    holds it;
  - whenever the mempool forgets it for good: a lost version past
    LOST_KEPT (`expired`), an eviction under the global cap, a
    descendant dropped with its parent;
  - **after an upgrade,** for txids the resend didn't bring back: a
    sweep in bounded slices, LOST_KEPT after the upgrade. Only an
    upgrade leaves entries the mempool doesn't hold, since every other
    way out deletes them.
- **Where the time comes from:** our own clock, as now. The node's
  mempool knows when each transaction entered it, and the uploader
  could send that. But anyone can upload and no relay is trusted (see
  "Admission"), so a time an uploader sends can't go into a permanent
  record.
- **Not chosen:** a stable mempool. It would keep everything, the
  history flags included, but freeze the store's format behind
  migrations.
- **Cost:** a map insert at each admission and a delete at each
  departure, a few thousand instructions each: under 0.01T cycles a day.
- **The upgrade:** adds the map's stable field. Back-out as for 2f: the
  previous module refuses the upgrade (M0169), so a migration that drops
  the field.
- **Tests:** an upgrade simulated by a new mempool over the same map:
  the resend takes the old times, a transaction mined before the resend
  is recorded with its time, the sweep after LOST_KEPT; the deletes at
  `#finish`, on `expired` and on eviction; the block in progress undone
  after it recorded one that only the map had; a reorg's displaced
  transaction through an upgrade, before and after LOST_KEPT from the
  undo.

**Address queries (decided 2026-12-05).** The explorer serves them from
Stage 1 on, with the address-linked UTXO set at the start of this
section.

## Appendix A: the UTXO set at height 977,370

Measured with `dumptxoutset` on a Bitcoin Core 26.2 node (block
`000000000000000000010cced745f374c7cc865af0753f0d844cf5a46af9939b`):
162,749,821 outputs in 112,338,232 transactions.

| Type | Outputs | Share | Script size, each | Script bytes, total |
|---|---|---|---|---|
| P2TR | 52,659,494 | 32.4% | 34 B | 1,790,422,796 |
| P2WPKH | 49,818,326 | 30.6% | 22 B | 1,096,003,172 |
| P2PKH | 43,231,293 | 26.6% | 25 B | 1,080,782,325 |
| P2SH | 11,479,821 | 7.1% | 23 B | 264,035,883 |
| P2WSH | 2,827,691 | 1.7% | 34 B | 96,141,494 |
| Bare multisig | 2,569,896 | 1.6% | 69–201 B | 268,549,230 |
| Other witness programs | 97,979 | 0.06% | 4–42 B | 2,603,362 |
| P2PK, uncompressed key | 34,366 | 0.02% | 67 B | 2,302,522 |
| P2PK, compressed key | 10,176 | 0.006% | 35 B | 356,160 |
| P2PK, invalid key | 467 | <0.001% | 35 or 67 B | 31,065 |
| Other scripts | 20,312 | 0.01% | up to 9,954 B | 433,574 |
| **Total** | **162,749,821** | **100%** | | **4,601,661,583** |

Outputs whose scripts go to the allocator as long scripts (type 40:
33 bytes or more, no template), allocated whole. The counts are outputs;
the totals under "Address record" (267 MB in 337 MB) count distinct
scripts, at 978,844. Scripts up to 32 bytes without a template are types
7–39, kept in the record.

| Script | Outputs | Allocation | Class |
|---|---|---|---|
| 105 B multisig, 3 compressed keys | 2,339,266 | 105 B | 128 B |
| 71 B multisig, 2 compressed keys | 132,606 | 71 B | 128 B |
| 137 B multisig, 2 compressed + 1 uncompressed key | 53,132 | 137 B | 256 B |
| 67 B P2PK, uncompressed key | 34,366 | 67 B | 128 B |
| 103 B multisig, 1 compressed + 1 uncompressed key | 26,696 | 103 B | 128 B |
| 201 B multisig, 3 uncompressed keys | 16,857 | 201 B | 256 B |
| 69 B multisig, 1 uncompressed key | 752 | 69 B | 128 B |
| 33–42 B witness programs and other scripts | 21,564 | 33–42 B | 64 B |
| Rest: invalid-key P2PK that match no template (at most 467; a 35 B one with an `02` or `03` prefix is type 5 or 6), 587 multisig of other sizes, 122 other scripts up to 9,954 B | at most 1,176 | up to 9,954 B | up to 16 KiB |

Other facts from the dump:
- The largest vout is 13,106; 10.8M outputs have a vout over 255.
- The dump file is 11.25 GB. Core 26's format stores the full outpoint
  (36 bytes) with every output, plus a compressed amount and script.

### Distinct scripts at height 978,844

Measured on 2026-12-05 with `dumptxoutset` on the same node (block
`00000000000000000001718ace6c5251dee5d0bc6d4fbaae1460d879363ec6a1`):
161,967,486 outputs. Scripts are compared by an 8-byte BLAKE2b of Core's
compressed form, which is one-to-one with the script. Classes are by the
payload an address record would hold:

| Class | UTXOs | Distinct scripts | UTXOs per script | Most UTXOs on one script |
|---|---|---|---|---|
| 20-byte payload (P2PKH, P2SH, P2WPKH) | 104,109,051 | 50,774,291 | 2.05 | 1,533,184 |
| 32-byte payload (P2TR, P2WSH, compressed P2PK) | 55,136,427 | 6,379,682 | 8.64 | 233,610 |
| Other scripts up to 32 B | 96,677 | 84,733 | 1.14 | 11,173 |
| Longer scripts (multisig, uncompressed P2PK, ...) | 2,625,331 | 2,572,352 | 1.02 | 908 |
| **Total** | **161,967,486** | **59,811,058** | **2.71** | |

- **Distinct long scripts:** 267,183,461 bytes of script, or 336,846,016 B
  in power-of-two blocks of at least 16 B.
- **The ten largest UTXO counts on one script:** 1,533,184, 392,433,
  372,144, 236,019, 233,610, 215,464, 196,029, 188,267, 180,819, 179,580.

Scripts by how many UTXOs they hold:

| UTXOs per script | Scripts | Share of scripts | UTXOs | Share of UTXOs |
|---|---|---|---|---|
| 1 | 51,519,497 | 86.14% | 51,519,497 | 31.81% |
| 2 | 3,548,642 | 5.93% | 7,097,284 | 4.38% |
| 3–9 | 3,316,508 | 5.54% | 15,167,903 | 9.36% |
| 10–99 | 1,300,594 | 2.17% | 32,160,862 | 19.86% |
| 100–999 | 118,195 | 0.20% | 28,560,875 | 17.63% |
| 1,000–9,999 | 7,293 | 0.01% | 16,133,793 | 9.96% |
| 10,000–99,999 | 311 | <0.01% | 6,590,183 | 4.07% |
| 100,000 and more | 18 | <0.01% | 4,737,089 | 2.92% |

### Short scripts without a template, height 978,982

Measured on 2026-12-06 with `dumptxoutset` on the same node (block
`000000000000000000016b2d57c581176c0109ae98449d675ca33f83266ec8d4`):
the scripts of 0–32 bytes that match no template, which become address
types 7–39 and are zero-padded to 32 bytes.

| Length | Distinct scripts | UTXOs |
|---|--:|--:|
| 0–16 B | 146 | 11,670 |
| 17–20 B | 5,576 | 5,621 |
| 21–23 B | 48,445 | 48,702 |
| 24–29 B | 5,529 | 5,635 |
| 30–32 B | 25,046 | 25,058 |
| **Total** | **84,742** | **96,686** |

- **What they are:** 84,276 (99.4%) are `OP_12` followed by one push of
  6–30 bytes, mostly 16–30: segwit version-12 witness programs, `bc1v…`
  addresses. What creates them is unknown. They make the peaks at 21–23
  and 30–32 bytes.
- **The largest:** the one-byte `51` (`OP_TRUE`), 11,173 UTXOs on one
  script.
- **The rest:** a few hundred, mostly witness programs of other versions
  or lengths (version 1 with a 2-, 10-, 19- or 20-byte program;
  versions 2, 3 and 14–16), a 6-byte `736372697074` ("script" in ASCII)
  with 182 UTXOs, and malformed P2PKH lookalikes.
- **No P2A anchors** (`51 02 4e73`) are in the set; they are normally
  spent at once.
- **Padding:** 2.10 MB of script in 2.71 MB of payload slots, so about
  0.6 MB of zeros.

### Address churn, blocks 974,848 to 978,879

Measured on 2026-12-05 over 4,032 blocks (16,330,316 transactions), every
transaction counted.
- **Method:** a dump at 978,879 gave each script's UTXO count. The blocks
  were undone to their start, then replayed in the canister's order: each
  transaction's inputs, then its outputs. OP_RETURN outputs aren't
  counted.
- **Check:** the dump and the blocks agreed; no count went negative.

| Map | Spends | Spends that empty their address | Outputs | Outputs to an address without UTXOs | Of those, emptied earlier in the same block |
|---|--:|--:|--:|--:|--:|
| Addresses with 20-byte payloads | 26,430,879 | 11,676,407 (44.2%) | 25,449,078 | 11,577,878 (45.5%) | 906,030 |
| Other addresses | 5,705,712 | 3,075,277 (53.9%) | 4,876,518 | 3,113,399 (63.8%) | 1,313,171 |
| **All** | **32,136,591** | **14,751,684 (45.9%)** | **30,325,596** | **14,691,277 (48.4%)** | **2,219,201** |

- **Per block:** 7,970 spends and 7,521 outputs; 3,659 address records
  deleted and 3,644 created.
- **Spread over blocks** (10th, 50th and 90th percentile):
  - spends that empty their address: 11.8%, 51.8%, 67.3%;
  - outputs to a new address: 10.8%, 56.1%, 67.4%.
- **Emptied and paid again in the same block:** 15% of the records
  created, and 42% for other addresses.

### Calibration, 2026-12-06

Step 1a's measurements, on PocketIC 16.1.0 (moc 2.2.4, Wasm64, wasm-opt
-O3, sha2 0.4.0, stable-trie 0.2.0) and from the chunk uploader's log.
The bench and the full findings are on branch
`claude/stage1a-calibration-bcdb2a` (`bench/calibration/`,
`docs/stage1-calibration.md`).

| Quantity | Assumed | Measured |
|---|---|---|
| Page charge | 80K per 4 KiB page read, 160K written | 80K per 64 KiB page accessed, 160K written; a first read of untouched pages is free |
| Cycles per instruction | 1 | 2.0 (Wasm64) |
| UTXO map lookup, pages | 2.64 present, 1.52 absent | 2.49 and 1.51 |
| UTXO map insert, pages read + written | 2.5 | 0.51 + 2.38 |
| UTXO map delete, pages read + written | about 2.6 | 0.12 + 2.36 |
| UTXO map, the trie's own work | not modeled | 1.2–6.8K per operation |
| sha2 `Digest`, per byte | 130 | 131 |
| sha2 `Digest`, per hash | about 13K | 10.9K, plus 5.6K for a double hash |
| sha2 `Hasher`, 64-byte message | 88 per byte | 11.2K, or 87.5 per byte compressed |
| Candid, a blob argument | not modeled | 6.8 per byte, and 0.9K per element of a `vec blob` |
| Counting walk over a transaction | not modeled | 1.6K, plus 0.72K per input and 0.64K per output |
| `inspect`, a 1 MiB middle piece | about 136M | 142.5M |
| `inspect`, a 1 MiB head | not modeled | 159.7M with 24,000 inputs; over 200M with 111,000 outputs |
| `inspect`, whole transactions | 1.4 MB | 1.03 MB of 521-byte ones, 0.80 MB of 223-byte ones, 0.47 MB of 82-byte ones |
| Truncating and re-indexing a block of 4,000 txids | 1–2B | 1.80B, or 2.71B if every read were charged |
| Displaced blocks per header push | 20–40 | about 21, or about 15 if every read were charged |
| One upload call in sequence | 1 s | 1.68 s median, over 2,737 calls |

- **How the tries were measured:** tries of mainnet size don't fit a
  16 GB machine. Smaller tries with the same number of keys per root slot
  stand in: 10.1M keys over a 4^12 root for the UTXO map, and 23.3M txids
  over 4^11 for the txid trie. Each operation is priced as if alone in
  its message.
- **Not measured:** the address maps, the links and the allocator, which
  don't exist yet; the real parser, for which a simple walk stood in;
  deterministic time slicing; and on mainnet, the free first reads and
  the 2 cycles per instruction.

### Calibration, step 1c (2026-12-07)

Step 1c's end-to-end run, on a local replica (icp-cli 1.9.0, PocketIC
16.1.0; moc 2.2.4, wasm-opt -O3), with the set's mainnet roots: a
snapshot of 354,846 coins at 979,147, then blocks 979,148 to 979,153
(50,243 inputs, 65,612 outputs). Each update records
`performanceCounter(0)` at its end (`test/e2e/SetHarness.mo`), and
`set-e2e` fits the terms by least squares.

| Quantity | Modeled | Measured |
|---|---|---|
| Loading, per coin, address maps included | 780K | 153K |
| Loading, per byte | 130 | 132 |
| A load chunk, about 2,275 coins and 155 KB | at most 1.8B | 204–390M, 0.18–0.22 of the formula |
| Applying, per input | 1.42M | about 220K |
| Applying, per output | 0.8M | about 86K |
| An apply call, sized to the 1.8B estimate | at most 1.8B | 22–326M, 0.12–0.29 of the estimate |
| Calls per block, about 8,400 inputs and 10,900 outputs | about 10 | 12.7 |

- **A floor, not the mainnet figure:**
  - **The set was sparse:** 355K coins under roots sized for 161M, so
    nearly every page an operation touched was new, and a first read of
    an untouched page is free. A full set's pages are written already.
  - **Per message:** step 1a priced each operation alone. Here a chunk's
    operations share pages: leaves are appended, and the txid trie is
    read in F order.
- **The apply fit is loose:** inputs, outputs and bytes rise together
  from call to call, so the split between them is uncertain. The
  residuals run from −33% to +20%.
- **What it settles:** the cost formulas hold with a wide margin. No call
  came near 2B, and none needed `continue_raw`. Lowering the terms waits
  for a measurement on a full-size set (step 1d).

### Calibration, step 1d (2026-12-07)

The snapshot at 979,170 (161.6M coins) is too large for a local replica:
the set doesn't fit a 16 GB machine. So `utxo-snapshot.py sample` kept
every coin of 1 in k scripts, each address with all its coins, and the
harness loaded those at the set's mainnet roots (`set-e2e`, load only;
PocketIC 16.1.0 on the Mac, moc 2.2.5, wasm-opt -O3). The table is the
first cut, for one round a chunk (70,837 chunks, about 2,280 coins each);
the published cut, for several rounds a chunk, follows below.

| Quantity | k = 256 | k = 64, first 280 chunks |
|---|---|---|
| Coins (chunks) | 593,930 (261) | 638,455 (280) of 2,600,146 (1,142) |
| A chunk, median and largest | 332M, 358M | 324M, 373M |
| Per coin, the chunk less 130 per byte | 136K (129–139K by quarter of the load) | 133K (132–134K) |
| Largest chunk against the formula | 0.20 | 0.21 |
| `inspect`'s check of a chunk (every 10th) | at most 80M | not read |
| The set against the sample | equal, 593,930 coins; the invariants hold | stopped |

- **The k = 64 run was stopped** at 280 chunks, by hand: PocketIC held
  4.5 GB and kept growing, the Mac's swap was 7 of its 8 GB, and its disk
  was running low (a first attempt had died at about 240 chunks). A run
  with k = 16 (9.7M coins) was not tried for the same reason.
- **The per-coin term doesn't move with the set's size** at these
  sizes: a chunk's inserts land on pages of their own at either density
  (random UTXO and address keys), so a chunk shares almost no page
  between its coins. A full set adds about a level to some paths.
- **What it means for mainnet:** the Mac charges a quarter of mainnet's
  page price (step 1a). Reading about 30K of the 133–136K as work (the
  script's hash, the two inserts, the links), the rest is page charges,
  so about 0.45M a coin on mainnet today, with first reads free: about
  1.05B a chunk. With every access charged it comes to the formula's
  0.78M. These are estimates; the mainnet load's `load_chunk_insns`
  gauge gives the real figure.
- **`inspect`** stayed under its 200M on the first cut's chunks: at most
  80M (every 10th chunk of the k = 256 run), mostly the proof's hash and
  one txid lookup per transaction. For the published cut it makes no
  check of `load_chunk` (see "The published hash and who may load" under
  "Initial fill").
- **Kept:** 780K per coin and 130 per byte (see "Initial fill").
- **The digests** of `utxo-snapshot.py digest` and `set-compare` agree
  on the k = 256 sample's coins in all 65,536 buckets. On the full dump
  the digest takes 401 s on the DAppNode; buckets hold 2,253 to 2,663
  coins.

**The published cut, several rounds a chunk.** The same records cut at
24B and 2 MB: 5,687 chunks (see "Chunks" under "Initial fill"). The
sample with k = 256, cut the same way, is 23 chunks of 593,930 coins,
about 25,800 coins and 1.96 MB each. `set-e2e` loaded it with each call
counted in rounds: PocketIC's auto-progress stopped, the call submitted
through its REST API, and the instance ticked by hand until the answer
(`pocketic-rounds.ts`, `POCKETIC=…`). An application subnet with the
production configuration.

| Quantity | k = 256, published cut |
|---|---|
| A chunk, median and largest | 3.32B, 3.60B |
| Per coin, the chunk less 130 per byte | 117K (109–126K) |
| Largest chunk against the formula | 0.17 |
| Rounds a call, sent as soon as the last answered | 6 (one 7, the first 2, the last 5) |
| Rounds a call after k idle rounds | max(2, 6 − k) for k = 0 to 8 |
| The checks before any hash, what a stray call costs (every 10th) | at most 5.4M |
| The set against the sample | equal, 593,930 coins; the invariants hold |

- **The rounds of execution:** 2 for a chunk of 3.3B, as DTS's slices of
  2B give.
- **The wait:** after a chunk the canister runs nothing for 4 rounds. An
  idle round before the next call shortens it by one; after 4 the call
  takes only its 2. Its cause is the replica's heap-delta rate limit: a
  message that dirties more memory than a round allows makes its
  canister wait until it is paid off. The amount the inserts write is
  the same however the coins are cut, so the wait is a property of the
  set, not of the cut.
- **The per-coin term is lower than the first cut's** (117K against
  133–136K): a message charges a page once, and a chunk of 26,000 coins
  shares more pages between its coins than one of 2,300 (the tries' upper
  levels, the txids read in order).
- **What it means for mainnet:** reading the same 30K as work, the rest,
  about 87K, is page charges at a quarter of mainnet's price. That is
  about 0.38M a coin on mainnet today, about 11B for an average chunk of
  28,415 coins and 1.94 MB, so about 6 rounds of execution and the wait
  after it. The formula's all-charged price, 0.78M, would take 12 rounds.
  See "Throughput" under "One round per call".

### Calibration, step 1e (2026-12-07)

Step 1e's runs of `set-e2e` on step 1c's data (the snapshot of 354,846
coins at 979,147, blocks 979,148 to 979,153), on a local replica
(icp-cli 1.9.0, PocketIC 16.1.0; moc 2.2.5, wasm-opt -O3), with the
set's mainnet roots and the log's window and ring. The undo figures are
`REORG=3`'s, the rest the run without a reorg.

| Quantity | Modeled | Measured |
|---|---|---|
| The log, per block (about 8,400 inputs and 10,900 outputs) | about 0.52 MB | 0.49 MB: 2,944,546 bytes for the six blocks |
| Applying the six blocks | — | 19.98B in 76 calls, against 18.66B without a log in step 1c: +7% |
| The largest apply call | at most 1.8B | 343M |
| Undoing a block | about 1.25 times applying it (150K pages against 120K, Appendix B) | about 1.64B, half of applying it: 4.92B for 979,151 to 979,149, in 3 calls |
| The header push that displaces 979,149 to 979,151 | — | 221M, with no bodies on the new branch |
| The header push back, re-indexing 979,149 to 979,152 | — | 126M |
| A header push, per displaced block of 4,000 txids (`reorg-depth`) | 1.8B (step 1a, priced at mainnet density) | 53–55M on the harness's small trie, linear up to 20 blocks |

- **Undo is cheaper than applying here:** it reads no txid trie (the
  forward path looks up each input's txid), and parses and hashes
  nothing. Its extra lookups (neighbors and addresses by key) land on a
  sparse set's pages, which cost little on a local replica. On mainnet
  page charges dominate both ways, so Appendix B's page counts are the
  better guide there: undo about 1.25 times applying. Either way an undo
  call stops at the budget, between two groups.
- **A first run took 7.1B a block:** finding the transaction of the log's
  last record walked down from the block's last transaction each time,
  quadratic in its transactions. `undoStep` now goes on from where the
  last search stopped.
- **The header pushes** are the trie's own work here. Step 1a's 1.8B a
  block is the mainnet estimate, and with it about 21 displaced blocks
  a push (see "A reorg too deep for one push").

### Calibration, step 1g (2026-12-08)

Step 1g's `mops bench` runs (moc 2.2.5, wasm-opt -O3, PocketIC 16.1.0),
on synthetic worlds (`test/support/World`, a two-block window) and, for
the lookups, a window of 100 sealed blocks of 3,700 entries built
directly. Not on a replica with the mainnet set: there a log record or an
address record read is a page charge (Appendix A, "Calibration, step
1d"), so the reads of `SpentOutputs` cost more.

| Quantity | Modeled | Measured |
|---|---|---|
| Adding an entry (the map's insert, the filter's bits) | — | about 16K |
| Sealing a block's entries (`seal`) | under 50M at 24,000 entries | 20M at 3,700; 122M at 24,000 |
| The fee percentiles' sort, at 24,000 rates | — | 54M (81M by weight since; "Calibration, after step 1g") |
| A lookup, the key in no block of a full window | 100 binary searches | 39K with the filters; 846K without |
| A lookup, the key in the first block searched | — | 21K |
| `/tx/:txid`, 1 / 100 / 1,000 P2WPKH inputs with their witnesses (a 72-byte signature, a 33-byte key) | — | 1.33M / 32M / 310M |
| `/tx/:txid`, 1,000 P2PKH inputs with their scriptSigs (107 bytes) | — | 377M |
| `/tx/:txid`, 1 / 100 / 1,000 inputs without witness or scriptSig (prevouts a third each P2WPKH, P2TR, P2PKH) | — | 1.25M / 27M / 248M |
| `/tx/:txid`, 1,000 inputs without witness, P2WPKH prevouts | — | 232M |
| `/tx/:txid`, 1,000 inputs without scriptSig, P2PKH prevouts | — | 259M (272M with a17ea0d's Base58, 363M with Core's) |
| `/block/:hash/txs`, 25 transactions of 40 inputs without witness or scriptSig | — | 252M |
| `/block/:hash/txs/25`, 3 transactions of 1,101 such inputs | — | 285M |
| The JSON, a byte of a witness (hex) / of a scriptSig or witness script (hex and disassembly) | — | about 480 / 1,100 |
| Parsing, a byte of a large witness item | — | about 170 |
| The JSON of an output: OP_RETURN / P2WPKH / P2PKH / P2TR | — | 18K / 92K / 119K / 127K |
| `Base58.encode`, 25 bytes / 82 bytes | — | 23K / 101K (Core's algorithm: 146K / 1.43M) |
| `Base58.decode`, 25 bytes / 82 bytes | — | 25K / 107K (Core's algorithm: 146K / 1.43M) |

- **Where 1,000 inputs' 232M go** (P2WPKH prevouts, the inputs without
  their witnesses): the JSON 146M, of which the prevouts 94M (an address
  44K, disassembly 21K, hex); the spent outputs 43M (`SpentOutputs`, no
  lookup: each input emptied its address); parsing 9M; the txid lookups
  for the outpoints 4M. With their witnesses (105 bytes each) the same
  inputs cost 52M more, in a block of their own bench (258M to 310M):
  the witnesses' hex and parsing.
- **A reply holds about 13,000 inputs at most** (`leastJson`), with the
  smallest scriptSigs. An input with a P2PKH prevout, its scriptSig (107
  bytes) and a key no later block deleted costs about 430K, and its
  scriptSig leaves room for about 7,000: 3.0B. The smallest inputs (no
  witness, a scriptSig of a byte or two) spend P2SH outputs of a
  one-byte redeem script, anchors, or scripts without an address: about
  250K each at most, 3.3B for 13,000. They are the dearest per byte of
  the bound (about 1,040 instructions); a P2PKH input with its scriptSig
  is about 950, a P2TR output about 880, a scriptSig byte about 640 and
  a witness byte about 330 (each byte counts twice in the bound, as hex).

### Calibration, after step 1g (2026-12-08)

**Routes,** `mops bench routes --query` (`bench/routes.bench.mo`; moc
2.2.5, wasm-opt -O3, PocketIC 16.1.0; each cell a query). A synthetic
world (`test/support/World`): one transaction of 10,000 outputs, its
first 500 to one script, then 100 blocks of 5 transactions, each paying
a second script once. The work only: the world's stable memory is a few
pages, where the mainnet set's reads each touch pages of their own.

| Quantity | Modeled | Measured |
|---|---|---|
| `/scripthash/:hash`, 500 UTXOs | — | 0.84M |
| `/scripthash/:hash/utxo`, a page of 500 UTXOs of one transaction | under 0.5B, with the page reads | 48M |
| The same, 500 UTXOs of 500 transactions in 100 blocks | under 0.5B, with the page reads | 48M |
| `/tx/:txid/outspends`, 10,000 outputs | under 3B, with the page reads | 207M |
| `/tx/:txid/outspend/:vout`, an output of that transaction | — | 84M |
| `/blocks`, 10 blocks with their fee fields | — | 3.1M |
| `/block/:hash`, with its fee fields | — | 0.91M |
| The fee percentiles by weight, 24,000 transactions, as `finishBlock` makes them (the pairs from the block's list, the sort, the walk) | — | 81M |

- **Where `/outspends` goes:** parsing the transaction's outputs, 84M
  (as for one `/outspend/:vout`), and 10,000 lookups of about 12K each.
- **The percentiles:** about 3.4K a transaction, against step 1g's 2.25K
  for sorting plain rates: the pairs are 64-bit, and read from the list.
- **To run it:** PocketIC isn't in the root's `[toolchain]`, so CI
  doesn't fetch it. Add it for the run (`mops toolchain use pocket-ic
  16.1.0`) and leave it out of the commit.

**Streaming, through a local HTTP gateway** (icp-cli 1.9.0's network,
read from `x-instructions`): the first piece of block 774,628's `/raw`
(3 MiB) 4.9M; of its 3.9 MB transaction's `/raw` 5.0M, and of its
`/hex` (1.5 MiB of bytes as hex) 752M, about 480 a byte, as a witness's
hex in step 1g. Each later piece is a query of its own and costs the
same.

**The mainnet load** (step 1d's code at `c3a9230`, the published cut;
read from `/metrics`, nothing else touched):

| Quantity | Estimated | Measured |
|---|---|---|
| A chunk, on average (5,498 of 5,687 chunks, 2026-12-08 09:09 UTC) | about 11B | 7.82B (42,997.6B in all) |
| Per coin, the chunk less 130 per byte (155,859,296 coins, 10.66 GB) | 0.38M | 267K |
| The 48 chunks from 09:10 to 09:18 UTC | — | 9.65B a chunk, 309K a coin |
| Cycles per instruction | 2.0 (PocketIC, step 1a) | about 2.2 at most |

- **Below the estimate:** reading step 1d's 30K a coin as work, the page
  charges come to about 237K a coin, against the 350K estimated. They
  rise as the set grows: 309K a coin in the last chunks read.
- **Cycles per instruction:** over those 48 chunks the balance fell
  1.208T while the instruction count grew 463.4B. Less the storage
  (about 3.84T a day, 21G in the 8 minutes) and the ingress (91.2 MB at
  2,000 cycles a byte, 182G), about 1,004G remain for 463.4B
  instructions: 2.17. An upper bound: the cost of the memory the load
  grew isn't separated.

### Calibration, the typed query (2026-12-08)

`mops bench query --query` (`bench/query.bench.mo`; moc 2.2.5, wasm-opt
-O3, PocketIC 15.0.0; each cell a query, the part with its Candid
encoding, `to_candid`). A synthetic world (`test/support/World`):
- a transaction of 14,000 outputs to 7,000 scripts, two each (P2WPKH,
  P2TR and P2PKH in turn);
- a block X of transactions spending one output of each script;
- 90 blocks after X, each emptying an address and paying one script 11
  or 12 times (1,000 UTXOs in all).

No input of X empties its address, so each prevout's script is found by
searching the deletion index through the 90 blocks after X, the dearest
path. The work only: the world's stable memory is a few pages, where the
mainnet set's reads each touch pages of their own.

| Quantity | The typed query | The JSON route |
|---|---|---|
| A transaction, 1 input with a 107-byte witness | 0.58M | — |
| A transaction, 100 such inputs | 10.8M | — |
| A transaction, 1,000 such inputs | 104M | 347M (`/tx/:txid`) |
| A page of 25 transactions of 40 inputs without witness | 85M | 275M (`/block/:hash/txs/25`) |
| A page of 1,000 transactions of 1 input and 2 outputs | 166M | — |
| A transaction's 14,000 outputs with their spent flags | 262M | 207M for 10,000 (`/tx/:txid/outspends`, "after step 1g") |
| A script's count, balance and a page of 1,000 UTXOs | 10.6M | 48M for 500 (`/scripthash/:hash/utxo`, "after step 1g") |
| 100 blocks with their fee fields | 10.3M | 3.1M for 10 (`/blocks`, "after step 1g") |

- **An input** costs 85K (without witness, in the page) to 103K (with
  its witness): the prevout's lookups (its txid's F, its Removed record,
  the index's search through 90 blocks, the script), the parsing and the
  encoding. `/tx/:txid`'s other 240K an input is the JSON: the prevout's
  address, disassembly and hex. A witness byte costs about 170.
- **A small transaction in a page,** about 166K: its input's 85K, its
  two outputs' flags, and about 60K for its own lookups (its txid's F,
  its record in the raw buffer).
- **A spent flag,** about 10K a lookup; the rest of the 18.7K an output
  is parsing (as `/outspends`, 84M at 10,000 outputs) and encoding.
- **The estimates** (`Query.mo`): `COST_TX` 0.5M, `COST_BYTE` 400,
  `COST_INPUT` 400K, `COST_OUTPUT` 50K, against a budget of 4B. Each is
  2.3 to 5 times the work measured, for the mainnet page reads: at about
  80K a page first read in a message, an input's prevout reads two or
  three pages at random (the txid map, the address map), while a
  transaction's outputs are neighbors in the UTXO map and share theirs.
  So a page of 1,000 small transactions stays under about 0.5B with its
  page reads, and the estimates cut a transaction's prevouts at about
  9,500 inputs.
- **To run it:** add PocketIC for the run (`mops toolchain use pocket-ic
  15.0.0`) and leave it out of the commit, as for the routes' bench.

### Calibration, step 2a (2026-12-09)

Step 2a's measurements. The interpreter, the signature hashes and the
Motoko checks: bitcoin-primitives' `mops bench` (`interpreter`,
`checks`, `legacy-sighash`) on its branch `script-interpreter`, moc
2.2.8, wasm-opt -O3 as the explorer builds, PocketIC 15.0.0, on mainnet
inputs with their prevouts (`bench/fixtures/Inputs.mo`). The package's
own runs skip wasm-opt and count about 10% more for the interpreter, 1%
for the checks. The Rust checks: the verifier built with
`--features bench`, on a local replica (icp-cli 1.9.0), whose
`verify_counted` reads the instruction counter.

| Quantity | Modeled | Measured |
|---|---|---|
| The interpreter and the signature hashes, per transaction | part of 10M, the update's own work | 1.1M for 2.2 P2WPKH inputs |
| An ECDSA or Schnorr check, Motoko | about 50M | 52.8M ECDSA, 51.6M Schnorr |
| An ECDSA or Schnorr check, Rust | 1.5M (ECDSA, `experiments/ecdsa-rust`) | 1.54M, in a call of 100 |
| A verifier call of 1,000 checks | about 1.5B | 1.54B, and 16.5M to decode its argument |

Per input, checks collected and not verified. The first input of a
transaction also computes its shared hashes; for a transaction of one
input, it is the whole cost.

| Input type (a mainnet transaction's) | The first input | Each next input |
|---|---|---|
| P2PKH | 563K | 478K |
| P2PKH, uncompressed key | 618K | 506K |
| P2SH 2-of-3 multisig | 1.16M | 1.05M |
| P2SH-P2WPKH | 647K | 503K |
| P2SH-P2WSH 2-of-3 | 1.06M | 866K |
| P2WPKH | 576K | 436K |
| P2WSH 2-of-3 | 964K | 791K |
| P2TR key path | 260K | 99K |
| P2TR script path, an inscription | 364K | — |

A check of each kind. Rust: verification only; decoding the argument
adds 0.32M a call and 16K a check.

| Check | Motoko | Rust, in a call of 100 | Rust, alone in a call |
|---|---|---|---|
| ECDSA, compressed key | 52.8M | 1.54M | 1.90M |
| ECDSA, uncompressed key | 47.4M | 1.40M | 1.71M |
| ECDSA, failing | — | 1.54M | 1.81M |
| Multisig 2-of-3, 3 verifications | 155M | 4.69M | 5.06M |
| Schnorr, key path | 51.6M | 1.54M | 1.79M |
| Schnorr, tapscript | 53.5M | — | — |
| Taproot commitment | 31.9M | 1.31M | 1.60M |

The legacy signature hash's worst case: synthetic transactions of copies
of a mainnet P2PKH input (a 106-byte scriptSig), each spending its own
outpoint, and one output.

| Transaction | The first input | All inputs |
|---|---|---|
| 10 kB, 67 inputs | 2.49M | 75.8M |
| 50 kB, 339 inputs | 10.5M | 1.27B |
| 100 kB, 679 inputs | 20.5M | 4.75B |

- **The interpreter is cheap** next to the verification: an input costs
  0.1M to 1.2M, a check 1.5M in Rust. The update's own work was
  estimated at 10M a transaction, interpreter included. The rest of it,
  parsing, the prevouts' lookups and the store, is now modeled at about
  1M cycles, and 2c measures it.
- **The legacy hash grows with the square of the size,** about 7M an
  input at 100 kB. Alone, such a transaction is over a batch's 1.8B from
  about 60 kB, and at 100 kB it is near a query's 5B. Hashing the part
  of the transaction that precedes each input once, for all inputs that
  follow, would about halve it.
- **Motoko against Rust:** 34 times for ECDSA and Schnorr, 24 for the
  taproot commitment. Three Motoko checks, `inspect`'s sample, take
  about 160M of its 200M. (The sample was dropped on 2026-12-10.)
- **A call:** 1,000 ECDSA checks of block 450,000 take 1.54B, and 300
  multisig 2-of-3 units (900 verifications) 1.41B. So the cap of 1,000
  verifications held a call to about 1.6B, well within a query's 5B. A
  check alone in a call costs about 0.35M more, the first check's
  setup.
  - **The cap raised to 2,500 (2026-12-09),** after the mainnet scans
    in 2a's "Done": 2,000 ECDSA checks of block 450,000 take 3.07B, and
    32.7M to decode them; 2,500 take 3.84B and 40.7M. That is within
    the 5B of a query (replicated ones included, as the explorer's call
    is) and just under the 4B of a round.
- **Whatever the input:** the query is public, so its cost must not
  depend on what a caller sends. An ECDSA signature over 519 bytes fails
  before it is parsed (no script can pass one: a push holds 520 bytes,
  the hash type included), and a multisig unit parses each signature
  once. A unit of 1,000 keys against a 511-byte signature that parses
  but matches nothing takes 1.49B, one of 2,500 keys 3.73B; against a
  1 MB signature, 72K and 5.8M to decode it.
- **Not measured:** the rest of the update's work (2c); the mainnet
  inputs per transaction in the mempool (2c). The verifier, a Wasm32
  canister, pays 1 cycle per instruction by the IC's cost table, half of
  the explorer's rate; 2b confirmed it (see "Calibration, step 2b"). The
  staged blocks average 2.4 (450,000), 5.0 (700,000), 2.8 (900,000) and
  4.4 (979,340).

### Calibration, step 2b (2026-12-09)

Mainnet, the deployed explorer's `script_checks` and verifier: blocks
979,336 to 979,435, all 381,486 transactions after the coinbases, under
Core's standard flags (`scripts/script-check`). The interpreter's
instructions per input, checks collected and not verified. The first
input of a transaction computes its shared signature-hash data, so its
cost grows with the transaction.

| Input type | Inputs (first + next) | The first input, mean (p99) | Each next input, mean (p99) |
|---|---|---|---|
| P2WPKH | 304,925 + 170,654 | 579K (728K) | 475K (520K) |
| P2TR key path | 17,375 + 53,951 | 313K (1.89M) | 113K (202K) |
| P2PKH | 8,860 + 44,025 | 687K (1.77M) | 2.27M (7.03M) |
| P2SH-P2WPKH | 6,482 + 27,506 | 714K (2.61M) | 546K (587K) |
| P2WSH | 8,061 + 11,811 | 3.65M (15.2M) | 875K (1.10M) |
| P2TR script path | 4,351 + 933 | 4.93M (97.6M) | 833K (1.22M) |
| P2SH multisig | 433 + 2,715 | 1.56M (3.15M) | 1.75M (3.31M) |
| P2SH-P2WSH | 608 + 2,483 | 1.04M (1.88M) | 883K (1.30M) |
| Witness program Core doesn't define | 30,379 + 1,351 | 20K (98K) | 19K (98K) |
| P2PK | 9 + 20 | 621K | 546K |
| Other P2SH | 2 + 0 | 937K | — |
| Bare, not standard | 1 + 0 | 28.6M | — |

Per transaction, besides its inputs: `read`, its bytes, its parsing and
its prevouts, 314K on average (p99 2.25M, at most 143M); `context`, 66K
(p99 418K, at most 40.6M). All told, a transaction takes 1.60M on
average, 775K at the median, 16.0M at p99, and 3.87B at most.

- **Against 2a's sample:** the typical input matches. A P2WPKH input
  takes 579K first and 475K next (576K and 436K in 2a), a P2TR key path
  313K and 113K (260K and 99K).
- **The means are skewed by large transactions:**
  - A P2PKH input next in its transaction averages 2.27M, against 478K
    in 2a, because legacy inputs sit in large transactions and each
    hashes all of it.
  - A P2WSH or P2TR script path first input averages 3.65M or 4.93M,
    since it computes the shared data. A script path also hashes and
    runs its leaf script: the largest took 130M.
- **The largest transactions are legacy:**

  | Transaction | Block | Size | Inputs | Instructions |
  |---|---|---|---|---|
  | `315c5aae…b1fd58` | 979,404 | 104,189 B (359,780 WU) | 499 P2PKH, 172 P2SH-P2WPKH | 3.87B, in two answers |
  | `5574735f…e43645` | 979,370 | 73,288 B | 498 P2PKH | 2.75B |
  | `36a91190…007f27` | 979,371 | 68,586 B | 466 P2PKH | 2.43B |
  | `dce52034…bccdd5` | 979,360 | 59,786 B | 405 P2PKH | 1.90B |

  They follow 2a's square law (1.27B at 50 kB, 4.75B at 100 kB of P2PKH
  inputs). Each is over 2c's batch of 1.8B, and about one in 25 blocks
  holds such a transaction.
- **Per transaction:**
  - **Against "Cost":** the interpreter takes 1.22M instructions on
    average, read and context aside, against the 1.1M modeled. The
    checks need 2.02 verifications, against 2.2 modeled.
  - **Cycles:** at 2 cycles an instruction in the explorer and 1.55M in
    the verifier, that is 2.44M + 3.13M, against the modeled 2.2M +
    3.4M. The 5.6M is unchanged.
  - **Inputs:** a transaction has 1.83 on average, and 1.91 checks.
- **The verifier's rate,** in one replicated call (an update call of
  `verify`) of 2,000 ECDSA checks of block 979,435, 279,040 bytes of
  argument:
  - **What it cost:** the verifier's balance fell by 3.67B cycles.
  - **The fees:** 0.56B for the argument at 2,000 a byte, and 6.2M for
    the ingress message and the execution.
  - **The instructions:** about 3.1B, as 2,000 checks and their decoding
    take. So 1 cycle per instruction, as for Wasm32; at 2 the call would
    have cost about 6.8B.
  - **Idle:** the verifier burns about 2.2M cycles per 20 seconds,
    about 9B a day.

### Calibration, step 2c (2026-12-09)

Bench (`bench/mempool.bench.mo`, PocketIC 15.0.0): a synthetic world
whose coins are P2WPKH outputs of one key, and 300 transactions signed
for real, 4 in 5 with two inputs and 1 in 5 with three (2.2 on
average), of two outputs each. The work only: the world's stable memory
is a few pages, where a mainnet lookup reads several. Each row from a
fresh call; "collect" includes the filter, and "admit" both.

| Batch | Filter | `inspect`'s filter | `inspect` | Collect | Admit |
|---|---|---|---|---|---|
| 300 | 149.4M | 145.8M | 25.2M, rejected | 491.2M | 566.8M |
| 100 | 48.0M | 46.8M | 25.1M, rejected | 162.0M | 185.5M |
| 50 | 23.5M | 22.9M | 182.5M, passes | 80.5M | 91.9M |
| 25 | 11.5M | 11.2M | 171.4M, passes | 40.0M | 45.5M |

A single transaction of two inputs: `inspect` 106.4M, of which its 2
checks take about 104M.

- **Per transaction:** the filter 0.50M (`inspect`'s, without the
  header reads, 0.49M); the interpreter 1.14M (collect, its 2.2 inputs);
  admission 0.25M, with the set unchanged since the filter. The
  estimate (`costOf`, the cost a batch is limited by) is about 6.2M,
  three times what the three take.
- **`inspect`:** with the sample at 3, it stops its filter at about 25M
  (190M less 3 times 55M) and rejects, so 300 and 100 are rejected
  there, at no cost. 50 and 25 pass, with 3 checks of about 52M each.
- **`inspect` without the sample** (2026-12-10): its filter and the
  batch's checks, 0.52M a transaction. 300 pass at 157.0M, 100 at
  50.4M, 50 at 24.7M, 25 at 12.1M; a single transaction of two inputs
  at 0.43M. On mainnet, with the sample, 4 transactions of one input
  passed and 5 didn't (see "No sample in `inspect`").
- **The update's own work, against "Cost":** 1.89M instructions a
  transaction, about 3.8M cycles at 2 cycles an instruction, against
  the 2.2M + 1M modeled. On mainnet the filter's lookups add their
  stable pages.
- **The heap,** what a batch of 300 allocates: the filter 8.0 MiB, the
  checks collected 30.5 MiB, admission 3.4 MiB more.
- **After the family lookups were kept per batch** (CodeRabbit's
  review): the batch of 300 takes 159.9M to filter and 586.9M to admit,
  6% and 3% more, for the range read of each transaction's children.
  200 children of one mempool transaction with 2,000 outputs, each
  spending one of them (24 passed the descendant limit then, 63 pass the
  cluster limit now): the filter
  45.6M, 0.23M a child, as for any transaction, and admission 150.2M;
  the parent's family is looked up once, its 2,000 outputs not at all.
  Before, each child looked up the spender of each of the parent's
  outputs again.
- **The Mempool page's indexes** (2026-12-10): admission keeps three
  ordered maps, the fee-rate bands and the minute ring as well. That
  adds about 25K instructions a transaction, 1% of the update and the
  callback. On the same bench, with and without them:
  - a batch of 300 took 594.6M to admit, against 586.9M;
  - a batch of 100 took 194.5M, against 192.1M;
  - collect, which the indexes don't touch, stayed at 501.5M.

### Calibration, step 2d (2026-12-10)

The same bench (`bench/mempool.bench.mo`, PocketIC 15.0.0), with rows
for conflicts: 100 replacements, each a fee bump of one of 100
transactions in the mempool (its change 2,000 less); a 26th version of
a coin 25 versions spend, at a higher fee rate than all; and that
group's reads and sync. "Admission only" measures the callback's work
alone, the batch filtered and its checks collected outside the cell.
main (73d7765) on the same toolchain for comparison.

| Row | main | 2d |
|---|---|---|
| filter, 300 | 159.9M | 148.6M |
| admit, 300 (with filter and collect) | 594.6M | 565.4M |
| filter, 100 | 51.4M | 47.7M |
| admit, 100 (with filter and collect) | 194.5M | 184.0M |
| `inspect`, a single transaction | 0.43M | 0.40M |
| admission only, 100 | | 22.3M |
| filter, 100 replacements | | 60.2M |
| `inspect`, 100 replacements | | 59.1M |
| admission only, 100 replacements | | 47.9M |
| filter, a 26th version of 25 | | 1.03M |
| admission only, the 26th, evicting the last | | 1.73M |
| conflicts of a version of 25 | | 1.01M |
| the replacement tree of 25 versions | | 0.60M |
| a block of 1 transaction, an empty mempool | | 4.11M |
| a block mining 1 of 25 versions (24 lost) | | 6.77M |

- **Without conflicts, 2d costs less than 2c:** the filter keeps each
  input's outpoint key for the recheck, the store and the batch, where
  2c built it again (`Policy.outpoint`, a 36-byte tabulate). That
  saves more than the conflict lookups cost: 7% of the filter, 5% of
  the update and callback together. The family check (`familyCheck`,
  each ancestor's outpoints) runs only for a transaction with
  ancestors or descendants in the mempool.
- **A replacement** adds 0.13M to the filter and to `inspect` (its
  spenders, its group's walk, the cap's check) and 0.26M to admission
  (the group ranked before and after, what it displaces and their
  descendants, the label), about 0.4M in all on 2c's 1.9M a
  transaction. A batch of replacements fits as one of new
  transactions does.
- **A full group** (25 versions): a 26th costs 0.6M more to filter
  than a transaction without conflicts (its group ranked, to find what
  it would evict), and 1.7M to admit, its 25 rivals ranked twice and
  the last evicted. The cap keeps that bounded:
  25 versions, a walk of at most 100.
- **The reads:** a version's conflicts in a group of 25, 1.0M; the
  replacement tree, 0.6M. The typed query budgets 5M for the
  conflicts (`Query.COST_CONFLICTS`).
- **The sync:** a block that mines one of 25 versions takes 2.7M more
  than a block of one transaction against an empty mempool: about
  0.1M for each version lost and kept.
- **Storage:** each entry keeps its prevouts (each input's spent
  output, its value and script), for the lost versions' answers and a
  child whose parent an undo took. The kept versions use only what the
  100 MB cap leaves.

### Calibration, step 2d.1 (2026-12-10)

The same bench (PocketIC 15.0.0) with a row for a block whose
transaction, never in the mempool, double-spends one that is: it is
lost, kept 24 hours and logged. The bench's coins gained one for it;
every other row is within 0.5% of 2d's.

| Row | 2d.1 |
|---|---|
| a block of 1 transaction, an empty mempool | 4.09M |
| a block double-spending 1 transaction, kept | 4.25M |

- **A logged double-spend** costs the sync 0.15M: the lost version
  journaled, the winner's outputs parsed from the raw buffer (it isn't
  in the mempool) for `relation`, the kept copy and the log's record.
  A winner the mempool had (a replacement mined) skips the parse.
- **A fee bump's loss** costs nothing more than in 2d: one comparison
  of its relation.

### Calibration, step 2d.2 (2026-12-15)

`bench/mempool-reorg.bench.mo` (PocketIC 15.0.0): a block of 250
transactions of 2 inputs and 2 outputs, never in the mempool, is undone;
then the new branch's block holds the same transactions, or double-spends
each of them. "No notes": the mempool isn't told what the undo puts back,
as before 2d.2.

| Row | no notes | notes | the notes |
|---|---|---|---|
| undone | 91.6M | 114.7M | 46K an input |
| held again | 185.4M | 198.6M | 53K a transaction |
| double-spent | 172.3M | 261.4M | 356K a transaction |

- **A mainnet block** of 4,000 transactions and 7,000 inputs: some 0.3B
  more for its undo, within the undo's steps, and 0.2B more for the new
  branch's block that holds them again. Were every one double-spent, 1.4B.
  The step's budget of 20B leaves as much again in its message, so a
  block's end has room for it.
- **Not in it:** the pages touched, charged on mainnet, and the engine's
  read of the script for each output put back, which both columns have.

### Calibration, step 2e (2026-12-10)

The same bench (`bench/mempool.bench.mo`, PocketIC 15.0.0) for the
upload's rows, main (889cc21) on the same toolchain for comparison; and
a bench of its own for the view (`bench/mempool-view.bench.mo`, the same
synthetic world; the first's init is near the 40B of a message, mostly
signing):
- the global cap at the bytes of transactions 100 to 199 of the 300;
  100 fee bumps of transactions 0 to 99 (fee 4,000, not in the
  mempool), each evicting the lowest ranked;
- the reads of a mempool of the 300, with a template of 20,000 vB so
  that three projected blocks fill; the lowest ranked transaction's
  place; a script that all 300 pay and spend from; a place read again
  (the projection read), at the top and the bottom of a band of 240;
- a block mining the first 100 of the 300: its header and txids, what
  it holds read from them (`heldOf`), the projected blocks (three of
  10,000 vB) and the estimates with it (target 4 ending at the band of
  240's end, so that it's walked whole, the 100 the block holds checked
  on the way), then its apply.

| Row | main | 2e |
|---|---|---|
| filter, 300 | 148.6M | 142.5M |
| admit, 300 (with filter and collect) | 565.4M | 649.8M |
| filter, 100 | 47.7M | 45.6M |
| admit, 100 (with filter and collect) | 184.0M | 209.5M |
| `inspect`, a single transaction | 0.40M | 0.38M |
| admission only, 100 | 22.3M | 49.8M |
| admission only, 100 replacements | 47.9M | 88.5M |
| admission only, the 26th of 25, evicting the last | 1.73M | 2.90M |
| a block of 1 transaction, an empty mempool | 4.11M | 4.14M |
| a block mining 1 of 25 versions (24 lost) | 6.77M | 6.74M |
| admission only, 100, the cap full (each evicting one) | | 85.8M |
| the projected blocks, 300 | | 38.6M |
| the fee estimates, 300 (with the projected blocks) | | 39.6M |
| `/mempool`, 300 | | 3.5M |
| a transaction's place, 300 | | 39.3M |
| a script's mempool, 300 | | 2.7M |
| a place read again (the projection read), the top of a band of 240 | | 0.04M |
| a place read again, the lowest of that band | | 2.61M |
| a block of 100 of 300: its header and txids | | 8.2M |
| what that block holds (`heldOf`) | | 8.9M |
| the projected blocks, 3 of 10,000 vB, that block holding 100 | | 32.4M |
| the estimates read again, the band of 240 walked to its end and the 60 below, that block holding 100 | | 7.50M |
| a block mining 100 of 300 (its apply) | | 108.3M |

- **Admission** costs 0.27M more a transaction: its package (the
  ancestors' lookups), its scripthashes (two SHA-256 here) and their
  index, its conflict groups checked, its key in the ranking and its
  band. Filter, collect and admission together, 15% more. The filter
  costs 4% less: the walks of a transaction's spenders seek the
  spent-by map by its txid, which sorts before its outpoints, where 2d
  built the 36-byte key of output 0 (`Policy.outpoint`) for each.
- **A replacement** costs 0.4M more to admit: its group is ranked by
  package, and the versions it displaces leave the ranking.
- **The cap:** a newcomer that evicts one costs 0.36M more than one
  admitted under the cap: the walk up the ranking, the victim and its
  descendants out, the room planned again by admission.
- **The projected blocks are computed when read:** 0.14M a
  transaction they take (a package's ancestors, the descendants
  re-keyed once their ancestors are taken, what waits re-keyed as each
  block closes; with this bench's small template, most of the 300 wait
  at each close), computed once per read and shared by the estimates
  and a transaction's place. A mainnet mempool of 10,000 transactions
  within three blocks: about 1.4B, in a query's 5B. A block closes
  after 2,000 misses in all (`MAX_MISSES`). `/mempool` costs 11K a
  transaction (its histogram; the ranking carries each one's vsize and
  fee), a script's mempool its transactions' lookups.
- **What a block holds** (`heldOf`): 89K a transaction it holds, its
  txids read, its conflicts and its descendants walked. Two mainnet
  blocks of 4,000 transactions: about 0.7B.
- **The walks within a band:** a band can hold the whole mempool, so
  both are bounded.
  - "In front" costs 10.9K an entry (2.61M for the lowest of 240): it
    stops at 20,000 entries (`IN_FRONT_WALK`; past them, not answered).
    What a block holds is taken off by a search in a list sorted once
    per read, not a walk per transaction.
  - The estimates cost 0.95M for the bands' sums, and 22K an entry
    walked where a block holds 100 (7.50M for about 300 entries): each
    entry is checked against what the block holds. They walk 10,000 in
    all (`ESTIMATE_WALK`): 0.3B at most.
- **The typed query's guard** (`STOP_EVERY`): its stop is asked every
  16 steps, so it overruns the budget by 16 steps at most (a few M);
  the query keeps 1B of its 5B for the rest of the reply. Counting the
  steps costs about 200 instructions a step: 2% of a walk, 0.4% of the
  projection (the routes count them too, and stop at the same budget
  since 2026-12-14).
- **The sync:** a block mining 100 of the 300, 1.1M a transaction in
  the synthetic world, the block's apply (its header and txids apart,
  8.2M): each mined
  transaction out of the store, its descendants' packages and its
  groups again.
- **Storage:** each entry keeps its view (package, place) and its
  scripthashes' changes, and the index its scripthashes: a few hundred
  bytes. At the 100 MB cap (about 250,000 transactions), under 0.2 GB,
  under 0.01T cycles a day.

### Calibration, projected blocks of chains (2026-12-14)

On 2026-12-14 the relay's node went to a 0.1 sat/vB floor, and the
mempool filled with chains of 6 to 25 links at 0.1 to 0.2 sat/vB.
`/api/fee-estimates` then trapped past a query's 5B, and the typed query's
`mempool_blocks` was null at its 4B, while `/api/mempool` answered in
133M (15,324 transactions, 2.08 MvB, all of them within three blocks).
What it was: each package taken keyed its members' descendants again,
each one's ancestors walked again (`ancestorEntries`). For a chain of L
links taken link by link, that is L³ in its length.

Measured on Linux PocketIC (page charges as on mainnet) with a scratch
canister on Mempool.mo. The mempool is chains of 25 links of 142 vB,
each spending the link before and paying a 330-sat side output, all of
them within three blocks. Fees are either random (15 to 29 sat, 1 in
20 links 260 to 1,299) or falling (40 sat at the chain's head, one
less a link: each link is taken alone, after its parent). The blocks
and each transaction's block are the same as main's (ad8f4cd) in every
row (the rounding's ties above aside, which none of these hit).

| Mempool | Read | main | now |
|---|---|---|---|
| 800 chains, random fees (20,000) | projection (an update) | 20.0B | 2.26B |
| | fee estimates (a query) | 19.3B | 2.13B |
| 800 chains, falling fees (20,000) | projection (an update) | over 40B | 2.90B |
| | fee estimates (a query) | | 2.78B |
| 100 chains, falling fees (2,500) | projection (an update) | 12.0B | 0.31B |
| 200 chains, falling fees (5,000) | projection (an update) | 24.8B | 0.64B |

- **A package now** (`remaining`) is kept for each transaction it's
  computed for, while none of its members is taken. One with one parent
  not taken is that parent's with it: a chain's link costs a lookup,
  not a walk to what's taken.
- **Below the transaction picked,** the packages lose all of that one's,
  whose rate was the highest, so their rates can only fall. Their keys
  stay, and are put right when popped. Below the package's other members
  their rates may rise, so those are keyed again at once, walked down
  from those members (the walk stops at what's below the one picked).
- **Parked:** a popped transaction whose one parent not taken keys at
  least its own rate (or has an own rate at least its own, where that
  parent is parked too) waits below it, until that parent is taken,
  waits, or keys lower. A falling chain is then one park, one return and
  one take a link. Without parking, a deep link was popped about log L
  times, each time walking to what's taken: 4.87B for the 800 falling
  chains.
- **Asks of the budget** (a chain of n falling links,
  test/MempoolView.test.mo), for n = 5, 10, 15, 20, 25: main 75, 450,
  1,375, 3,100, 5,875; now 25, 60, 95, 130, 165 (7 a link).
- **What's left** is about 0.11M a transaction (random) to 0.14M
  (falling): the hash index's and the ranking maps' operations, about
  thirty a link. That is no more than the projection cost a transaction
  in 2e's bench. A mempool whose three blocks take 28,000 of the
  smallest transactions comes to about 4B, which the routes and the
  typed query stop at (above).
- **The view's bench** (`bench/mempool-view.bench.mo`, PocketIC 15.0.0,
  Mac), main against now: the projected blocks of 300, 35.2M to 25.6M;
  with a block holding 100, 30.0M to 23.4M; the estimates, 36.2M to
  26.5M; a transaction's place, 35.9M to 26.2M (each with the
  projection). The other rows are unchanged.

### Calibration, chains at the cluster limit (2026-12-16)

`bench/mempool-chains.bench.mo` (PocketIC 15.0.0, Mac; the work only, no
page charges), on the code with the limits of 25 and with Core's cluster
limits: chains of 24 transactions, the 25th coming, and of 63, the 64th
coming. The transactions are Taproot key-path spends.

| Row | 24, before | 24, now | 63, now |
|---|---|---|---|
| filter, one after the last | 7.30M | 2.03M | 4.97M |
| admission only, one after the last | 7.73M | 2.14M | 5.10M |
| filter, a fee bump of the last | 7.28M | 2.05M | 5.03M |
| admission only, a fee bump of the last | 7.87M | 2.34M | 5.33M |
| filter, the chain in one batch | 12.8M | 5.25M | 15.1M |
| `inspect`, the chain in one batch | 12.8M | 5.21M | 15.0M |
| admission only, the chain in one batch | 19.7M | 9.78M | 38.6M |
| filter, a fee bump, 100 descendants | | | 9.51M |
| admission only, the same, the lowest evicted | | | 10.2M |
| projected blocks, 20 chains, random fees | 43.8M | 43.8M | 108.5M |
| projected blocks, 20 chains, falling fees | 45.8M | 45.8M | 127.5M |
| a block confirming the first of 20 chains | 120.8M | 70.8M | 171.5M |
| the same block, no mempool | 10.8M | 10.8M | 10.8M |

- **A link in one batch** costs about the same at both lengths (0.22M to
  0.24M in the filter): its ancestors' list and package are its parent's
  with it, and the cluster is walked once for the batch (`clusterAt`),
  each link then joining it (`accepted`). Walked again for each link, a
  chain of 63 took 147M in the filter and as much in `inspect`, near its
  200M.
- **A link alone** pays for the walk of its cluster: about 80K a
  transaction in it.
- **The projection** costs 86K to 101K a transaction in chains of 63,
  against 91K to 95K in chains of 24. So the figures above for 20,000
  transactions hold for longer chains, within about a tenth.
- **A block that confirms the first of a chain** gives the rest their
  packages again (`settle`), a step a link instead of a walk to the
  chain's head: 0.13M a transaction left, at both lengths. Each link
  walking, it was 0.48M in chains of 63.
- **The other benches,** before against now: a batch of 300 without
  chains, 119.4M to 119.0M (filter) and 586.4M to 588.8M (admission with
  its checks); 100 replacements, 45.0M to 44.7M and 66.8M to 67.9M; with
  the cap full, 63.3M to 65.0M. 200 children of one parent, 63 of them
  admitted instead of 24: 34.0M to 38.1M, 150.0M to 188.2M. 50 chains of
  24, 20 links of each confirmed in one step: 598.6M to 594.4M, and in
  100 steps 768.3M to 692.6M.

### Calibration, step 2f (2026-12-11)

The same bench (`bench/mempool.bench.mo`, PocketIC 15.0.0), its block
rows now writing each transaction's record; 2e's column from above.

| Row | 2e | 2f |
|---|---|---|
| a block of 1 transaction, an empty mempool | 4.14M | 4.14M |
| a block mining 1 of 25 versions (24 lost) | 6.74M | 7.38M |
| a block double-spending 1 transaction, kept | | 4.30M |

- **A transaction the mempool didn't have** costs its record's write
  and nothing more: a 4-byte store, a page grown every 16,384
  records.
- **A version that beat 24 others** costs 0.63M more: the replacement
  walk (`replacedOf`) reads each version it beat, as kept, and its
  relation to the winner, for the count and the double-spend flag. It
  stops at 64 versions (`REPLACED_WALK`), so about 1.7M at most; the
  count stops at 15.
- **The re-entry** isn't benched: its batches go through the
  admission's path, `filter` to `admit`, as `push_mempool`'s at 2e (a
  batch of 300 in the upload's 649.8M).

### Calibration, a large transaction (2026-12-11)

What one transaction of many inputs costs the filter
(`bench/mempool-large.bench.mo`, PocketIC 15.0.0, the synthetic world):
N Taproot key-path inputs (a 64-byte witness item each, verified by
nothing here) to one output, at 400 and 683 inputs (one of each was
tried on mainnet, step 2c) and 1,200 (two of about that many were
refused in `inspect` on 2026-12-11).

| Row | 400 | 683 | 1,200 |
|---|---|---|---|
| parse and txid | 11.3M | 19.3M | 33.9M |
| `inspect` | 59.6M | 104.0M | 187.5M |
| the filter (`full`, the precheck's and the update's) | 61.4M | 107.1M | 193.0M |
| collect (the interpreter on every input) | 56.2M | 95.8M | 168.2M |

`inspect`'s parts at 1,200 inputs, those a bench can call one by one:

| Part | Instructions | An input |
|---|---|---|
| `BitcoinTx.parse` | 26.1M | 21.7K |
| the txid | 7.9M | 6.5K |
| `Policy.checkTx` (each input's outpoint built, then sorted) | 38.3M | 31.9K |
| `Policy.outpoint` again, each input's key in the filter | 26.5M | 22.1K |
| the coins' lookups (`txIndexOf`, the set's `get`) | 37.0M | 30.8K |
| `Policy.standardInputs` | 12.0M | 10.0K |
| `Policy.sigopCost` | 9.8M | 8.2K |
| `costOf` | 3.4M | 2.8K |
| `Policy.standardTx` | 0.3M | |
| the rest: the mempool's spenders, the family's and the cap's checks (an empty mempool) | 26.4M | 22.0K |

- **Linear:** 156K an input on the bench, at all three sizes.
- **The coins' lookups are the heaviest part on mainnet:** `inspect`
  takes about 0.4M an input there (step 2c), 2.5 times the bench. The
  bench's set is a few pages, while each of mainnet's lookups reads
  stable pages of its own. So mainnet's lookups take about 0.27M an
  input, two thirds of it (an inference: the difference is put on the
  lookups, the only part that reads the set).
- **So 1,200 inputs take about 480M on mainnet,** 2.4 times the 200M;
  about 500 inputs fit.
- **`Policy.outpoint` was the heaviest part of the work itself:** 22K
  an outpoint (an `Array.tabulate` over 36 bytes, a power for each),
  and the filter built each input's twice, in `checkTx` and for its
  key: 53M of the bench's 187M at 1,200 inputs, about a tenth of
  mainnet's cost.
- **Since then (2026-12-11) it takes 7.6K,** its bytes written into an
  array in a loop, the vout's by shifts; and the filter builds each
  input's once and gives them to the duplicate check
  (`Policy.checkTxWith`). The bench's rows that change:

  | Row | 400 | 683 | 1,200 |
  |---|---|---|---|
  | `inspect` | 44.7M | 78.6M | 143.0M |
  | the filter (`full`) | 46.6M | 81.8M | 148.4M |
  | `Policy.checkTx` (its outpoints and their sort) | | | 21.0M |
  | `Policy.outpoint`, each input's once | | | 9.1M |

  119K an input on the bench, 37K less; on mainnet about 0.36M, so
  1,200 inputs take about 435M, and about 550 fit.
- **Sampled since then (2026-12-11, step 2c's "Large transactions,
  sampled"):** `inspect` on a transaction of more than 100 inputs that
  comes alone looks up only its first 100 coins. On the bench 20.7M at
  400 inputs, 33.8M at 683, 58.4M at 1,200: 46K an input for its
  parsing, txid and CheckTransaction, and 3.1M for the 100 lookups. On
  mainnet, with the lookups at about 0.27M, about 83M at 1,200 inputs;
  the largest standard transaction, about 1,740 Taproot key-path inputs
  in 400,000 weight units, about 110M. The precheck's and the update's
  filter still look up every coin (148.4M at 1,200 on the bench, about
  0.44B on mainnet, under the update's FILTER_LIMIT of 0.9B).
- **No signature is in `inspect`:** collect, the interpreter with each
  input's BIP341 signature hash, is the update's (140K an input), and
  the Schnorr checks are the verifier's.

### Calibration, storing apart from applying (2026-12-09)

The measurements that "Storing apart from applying" waited for.
PocketIC 16.1.0's Linux arm64 build, in a container: 4 KiB pages, so the
page charges and the heap delta are mainnet's. One application subnet
with the production configuration; moc 2.2.8. Two canisters, neither
kept:
- **a probe:** the proposed loop and flag (`chain`, `resume`, the start
  timer), its steps synthetic work of a set number of instructions and
  written pages;
- **SetHarness with a step chain,** on main at 19897c0: `push_raw`
  stores only (its chunks still cut by the apply estimate), and
  `run_chain` applies a stored block by the loop, its step
  `continue_raw`'s work under a budget of 0.5B, 1B or 1.8B. Step 1c's
  `set-e2e` on new data from the node: a snapshot at 979,448 (389,055
  coins: every 485th height, and the coins the next ten blocks spend),
  then blocks 979,449 to 979,458 (26,696 transactions, 70,806 inputs,
  71,267 outputs; 979,451 holds only its coinbase). Each block's chain
  is counted in rounds, ticked by hand (`pocketic-rounds`). Every run
  ended with the set equal to the node's `dumptxoutset` at 979,458.

**1. Stopping, upgrading, a step that traps (the probe):**

| Case | What happened |
|---|---|
| `stop_canister` while the chain runs | Stopped after 3 rounds. The next step was rejected ("Canister … is stopping"); the `catch` kept that message and the `finally` cleared the flag. |
| `start_canister` after that | The chain stays stopped: no timer runs on a start. `resume()` starts it. |
| Stop, upgrade, start | The timer that the actor's body sets started the chain in the first round after the start. It went on from where it stopped. |
| A step that traps | Its changes were rolled back. The loop got the reject with the trap's message (IC0503) and ended; the flag was cleared. `resume()` with the cause still there traps again in the same step; once it's fixed, the chain goes on. |
| 3,001 steps in one chain | 62 rounds, no error: call contexts don't pile up. |
| An update from outside while the chain runs | Answered in the round that inducted it, 8 times of 8 at each step size. |

So stopping ends the chain, and the design stands as proposed.

**2. Steps a round (the probe, instructions only):**

| Step | Steps a round | Instructions a round |
|---|---|---|
| 0.5B | 4 | 2.0B |
| 1B | 1 and 2 in turn | 1.5B on average |
| 1.8B | 1 | 1.8B |
| 20M | about 48 | about 1B |

A canister's round ends once it has used about 2B, not at the 2.5B to
3.6B that the proposal first estimated.

**3. The heap delta (the probe):**
- **A written page counts 4 KiB toward the limit,** though its
  instructions are charged by the 64 KiB Wasm page. 1,000 pages written
  a step, each in its own Wasm page (161M a step), ran 11 steps a round,
  43 MiB, and no round was skipped. At 64 KiB a page that would have
  been 688 MiB a round.
- **The limit acts as modeled:** 25,000 pages a step written in
  sequence (97.7 MiB) ran one step a round, and every fourth round was
  skipped; 10,000 (39 MiB) ran two steps a round, and none was skipped.
  A canister runs messages in a round while its debit is under 75 MiB,
  and the debit drops by 75 MiB a round.
- **Each message counts its own pages,** even those an earlier message
  of the same round wrote. Steps that wrote the same 10,000 pages each
  ran two a round, as steps of 10,000 new pages did; 5,000, four a
  round either way. So what every step writes (the log's and the
  leaves' last pages, the maps' busy pages) counts once a step, like
  its instructions.
- **Random writes alone can't reach it:** a page written at random
  costs at least 160K instructions, so a round's 2B writes at most
  12,500 of them, 49 MiB. Writes in sequence can: the heap's
  allocations, the raw ring, the undo log, new leaves.

**4. Applying blocks (SetHarness):** the ten blocks, applied four ways.
Today's `push_raw` stores and applies in one call. The other three
store first (98 calls, 9.55B in all: about 600 instructions a byte, at
most 385M a call) and then apply by the chain.

| | Today's calls | 0.5B steps | 1B | 1.8B |
|---|---|---|---|---|
| Calls or steps | 98 | 120 | 58 | 31 |
| Rounds of applying | one a call | 33 | 31 | 28 |
| Rounds a block, but 979,451 | — | 2–5 | 2–4 | 2–4 |
| Steps a round | — | 4 | 2 | 2 in a chain's first round, then 1 |
| Rounds that ran no step | — | 0 | 0 | 6 |
| Applying | — | 57.75B | 52.63B | 48.80B |
| Storing and applying | 64.22B | 67.30B | 62.18B | 58.35B |
| Against today | — | +5% | −3% | −9% |
| Instructions a transaction | 2.41M | 2.52M | 2.33M | 2.19M |

- **Every step ended within 1M of its budget,** so a 1.8B step never
  needs DTS.
- **A step pays to warm up.** The 1B run again, with the counter read
  at a step's 1st, 2nd, 4th, … input or output: the first check came
  at 1.8M, the first 8 operations took about 1M each, the first 128
  about 550K each, and from about the 1,000th each took about 350K. The
  pages that the operations share (the block's txids, the leaves and the
  log appended to, the maps' busy pages) are paid again in each
  message: about 60M to 80M a step. Today's calls pay it too: the
  least-squares fit of their 98 gives a base of 108M a call. So a step
  costs less the larger it is.
- **The rounds that ran no step** each followed a round of two 1.8B
  steps: about 3.6B of applying dirties more than the limit allows
  (see 5).

**5. The heap delta of applying:** the 1B run again, each step also
writing 75 MiB of padding in sequence (19,200 pages of 4 KiB) after its
work. So every step meets the limit: one step a round, and the skipped
rounds tell the step's own heap delta, D = 75 MiB × (rounds ÷ steps − 1).

| Steps | Rounds | D, a 1B step | A block (5.85B of applying, on average) |
|---|---|---|---|
| 57 | 87 | about 40 MiB | about 230 MiB, about 59,000 pages of 4 KiB |

- **About 15 KiB an input or output,** close to Appendix B's upper
  estimate for the linked layout (a third to a half of about 120K pages
  written, 40K to 60K).
- **So the harness applies at about the limit:** 2B of applying a round
  dirties about 80 MiB.

**What it means for mainnet:**
- **Instructions:** mainnet's blocks take about 12.3B today (the 71
  calls of 2026-12-09, blocks 979,436 to 979,441: 1.04B a call, about 12
  a block), about 1.7 times the harness's 7.1B a block (98 calls for
  nine blocks). The dense set's pages cost more to read; the work is
  otherwise the same. At that ratio, applying a block in 1.8B steps
  takes about 9.4B, about 5 to 6 rounds, and storing about 1B in 2 to 3
  calls.
- **The heap delta:** mainnet writes about the pages the harness writes,
  over about 1.7 times the instructions: about 25 MiB per 1B, 45 MiB a
  1.8B step. A round of one step stays under the limit; a round of two
  costs the next round.
- **The step:** 1.8B, `APPLY_LIMIT` kept as the step's budget. It takes
  the fewest rounds and the fewest instructions, needs no DTS, and
  delays no outside call.
- **The step's budget, 20B (decided 2026-12-14):** DTS is fine, and a
  block may take more. A mainnet block, 12–17B with the mempool's sync,
  is applied in one step, a message over several rounds; the worst block
  consensus allows, about 111K outputs of 9 bytes (34B at mainnet's 305K
  an output, about 45B once a first read of a page is charged), takes
  two or three, each within the message's 40B.
  - **What it saves:** each message pays again for the pages its
    operations share, 60M to 80M a step: about 0.5B of some nine 1.8B
    steps a block.
  - **What it doesn't:** rounds. A DTS slice is about 2B a round, as a
    1.8B step was. A 20B step writes about 500 MiB (25 MiB per 1B),
    within the message's 2 GiB, but over the heap-delta rate limit's 75
    MiB a round: how the limit debits a message that runs over several
    rounds isn't measured.
  - **What it costs:** while a step runs, the canister's other updates
    (`push_raw`, `push_mempool`, the headers, the verifier's replies)
    wait, about ten rounds a block. Queries don't.
  - **The mempool's settle** (once a block and once a step) runs after
    the budget's last check, at most about 1.6B (Gate A's heaviest
    block): within the room the 40B leaves.

### Calibration, transactions from the mempool (2026-12-14)

A scratch canister on Linux PocketIC (page charges as on mainnet; the
side-session notes' `raw-held/`): zscale's world (the mempool's hash
index, PR #121), the mempool grown to 20,000 and then 60,000 transactions
of 181 bytes (1 input, 2 outputs, a 64-byte witness), and a committed
block of 3,000 of them, every 6th in the order they were admitted, its
wtxids in. Instructions per entry, the coinbase's chunk subtracted
(medians of three):

| `push_raw`'s inspect | 500 entries | 1,500 | 3,000 |
|---|---:|---:|---:|
| placeholders, mempool of 20,000 | 36.3K | 34.5K | 34.0K |
| placeholders, mempool of 60,000 | 39.0K | 35.4K | 34.3K |
| whole, mempool of 20,000 | 42.8K | 42.8K | 42.8K |

- **Whole entries match the model:** 134 × 181 + 21K = 45.3K.
- **The update** (`full`, storing): 1,000 placeholders 40.9M, 1,000 whole
  146.9M (parsing, both digests, the stripped form's hash), so a
  placeholder saves about 106K of the update's instructions, more for
  larger transactions, besides its ingress.
- **`raw_held` over the block:** 97–98M for 3,001 positions, 32K a
  position, all 3,000 held.
- **Why `COST_PER_HELD` is 120K, not 40K:** the scratch mempool's entries
  were admitted in batches with little else on the heap, so a lookup
  rarely touches a 64 KiB page another hasn't. On mainnet the mempool
  shares a heap of about 400 MB with everything else; a placeholder is
  priced at one page charge (80K) more. `raw_held`'s instructions on
  mainnet show whether that holds.
- **On mainnet** (2026-12-14 20:22 to 2026-12-15 04:58 UTC, blocks
  980,184 to 980,236): the raw upload cost 3.50B cycles a block, against
  6.25B in the 16 blocks before placeholders (14:41–17:16 on 2026-12-14,
  of the same size, 1.63 MB): ingress 1.14B against 3.26B, instructions
  1.33B against 2.12B, collections 1.01B against 0.85B. The mempool held
  62.6% of the 254,535 transactions, and 43.8% came as placeholders.
- **The decoder's limit:** the rest of those held, 48,047 transactions,
  came whole, in 15 of the 53 blocks: a chunk of placeholders with no
  whole transaction to speak of trapped in decoding, twice, and the rest
  of the block went whole, 14.1 MB of the 30.3 MB uploaded. Reproduced on
  PocketIC (moc 2.2.8) with `push_raw`'s types: an argument decodes while
  two values an entry and three more (the hash, the position, the list)
  are at most its bytes plus 1,024. 1,136 placeholders decode at position
  0 and 1,137 don't; 1,246 do with one whole transaction of 110 bytes,
  and not with one of 108. Hence `MAX_HELD`.

## Appendix B: access paths and page counts

A page here is a 4 KiB page of stable memory, counted once per message
however often it's touched. The IC limits an update message to 2 GiB read
and 2 GiB written, and a query to 1 GiB read. The numbers are modeled
(random keys, arity-4 tries below a flat root).

**The page model, calibrated in step 1a:**
- **The replica charges per 64 KiB Wasm page:** 80K instructions for a
  page accessed and 160K for one written, once per message. A random
  access lands on a page of its own at either size, so the counts below
  hold for the tries. Sequential data, such as the raw buffer or txids
  read by index, costs a sixteenth of what a count of 4 KiB pages
  suggests.
- **A first read of untouched pages is free today.** It goes through a
  host call that maps nothing. Only a second touch of a page, and every
  write, is charged. The costs here don't count on that.
- **The UTXO map matches the model:** at mainnet density, the lookup of
  a present key touches 2.49 pages (2.64 modeled for the 4^14 root), and
  of an absent one 1.51 (1.52). The trie's own work is at most 2% of its
  page charges.
- **The 2 GiB limits** are counted in 4 KiB pages.

Two designs are compared:
- **Linked:** the design above (decided).
- **Inline:** the earlier layout, without address queries.
  - **Entries:** 33 B: the 6-byte key, 7 bytes of amount and script type,
    and 20 bytes of the script.
  - **In the allocator:** the 16-byte tails of 32-byte payloads, and the
    rest of longer scripts.

Sizes at height 978,844, from the counts in Appendix A, with trie nodes at
10.57 B per leaf:

| Design | Size |
|---|---|
| Inline, no address queries | 8.3 GB |
| Inline plus a separate address index | 13.9 GB |
| Linked, one address map | 10.2 GB: UTXOs 5.6, addresses 4.3, long scripts 0.34 |
| Linked, a separate map for 20-byte payloads | 9.6 GB, or 10.6 GB with the larger roots chosen |

The page counts below assume roots of 4^13 for the UTXO map and for one
address map. The design chose larger ones (see "Root sizes" below), so
the counts are high by about 0.9 page per UTXO lookup and 0.4–0.5 page
per address lookup.

### Lookups

A lookup by key reads the root slot, the internal nodes and the leaf,
typically each on its own page.

| Lookup | Nodes passed | Pages |
|---|---|---|
| Txid trie: txid → txno (1.49B keys, root 4^14) | 2.2 | ≈ 4 |
| UTXO set, present (162M keys, root 4^13 = 256 MiB) | 1.6 | ≈ 3.5 |
| UTXO set, absent (an insert, or "is it spent?") | 0.8 | ≈ 2.5 |
| Address map, present (60M keys, root 4^13) | 0.9 | ≈ 3 |
| Address map, absent (a new address) | 0.3 | ≈ 2 |
| By index: header by height, txid by txno, UTXO or address by leaf index | 0 | 1 |

- **Root sizes:** see "Root sizes" below.
- **Txid leaves** are stored in txno order, so one block's txids are
  neighbors, about 117 per page.
- **UTXO leaves** are reused last-in, first-out. A transaction's outputs
  take the leaves its own inputs just freed, which are on pages already
  touched.

### 1. Looking up an output (txid:vout)

| Step | Structure | Inline | Linked |
|---|---|---|---|
| txid → txno, height | txid trie | 4 | 4 |
| (txno, vout) → entry; absent means spent or never existed | UTXO set | 3.5 | 3.5 |
| Script: inline, in the entry, with the tail in the allocator for 32-byte types; linked, the address record by index, plus the allocator for long scripts | | 0–1 | 1–2 |
| Block hash and time | header trie by height | 1 | 1 |
| **Total** | | **≈ 9** | **≈ 10** |

### 2. Looking up an address (linked only)

| Step | Structure | Pages |
|---|---|---|
| Decode the address, build the script, SHA-256 | none | 0 |
| Script hash → record: balance, count, oldest UTXO | address map | 3 |
| Per UTXO: follow the link | UTXO leaves | 1 |
| Per UTXO: txno → txid, height | txid trie by index | ≤ 1, shared within a block |
| Per UTXO: block hash and time | header trie by height | ≤ 1, shared per block |

- **Balance and count alone:** 3 pages.
- **A page of 100 UTXOs:** about 200–300 pages, about 1 MB.
- **Resuming** after the last UTXO key returned: one UTXO-set lookup
  (3.5 pages), then the walk continues. This matters for the largest
  address, with 1.5M UTXOs.
- **A separate index instead:** about 5–6 pages per UTXO, because each
  index entry needs another lookup in the UTXO set.

### 3. Adding a block (the raw upload)

**Per input:**

| Step | Structure | Inline | Linked |
|---|---|---|---|
| Previous txid → txno | txid trie | 4 | 4 |
| Remove the entry: read it, unlink the leaf, free it | UTXO set | 3.5 | 3.5 |
| Relink the two neighbors, if the address has other UTXOs (54%, measured) | UTXO leaves | none | ≈ 1.1 |
| Balance and count | address record | none | 1 |
| Delete the address if its count reaches 0 (46% of spends, measured) | address map | none | ≈ 1.4 |
| Undo record | heap | 0 | 0 |
| **Total** | | **≈ 7.5** | **≈ 11** |

**Per output:**

| Step | Structure | Inline | Linked |
|---|---|---|---|
| Classify; linked also hashes the script | none | 0 | 0 |
| Find or insert the address | address map | none | ≈ 2.5 |
| Insert the entry; the new leaf is usually on a page already touched | UTXO set | 2.5 | 2.5 |
| Link after the newest: the oldest UTXO and the old newest (0 for a new address) | UTXO leaves | none | ≈ 1 |
| Allocator: 16-byte tails of 32-byte types (about a third of outputs) for inline; long scripts of new addresses for linked | allocator | ≈ 0.4 | ≈ 0 |
| **Total** | | **≈ 3** | **≈ 6–7** |

- **Per transaction:** checking its txid by index costs about 0.01 page,
  since the block's txids are sequential.
- **Per block:**
  - the raw buffer, written sequentially: about 400 pages for 1.6 MB;
  - the per-block record: 1 page.
- **A block of about 7K inputs and 7K outputs:**
  - inline: about 75K pages (300 MB);
  - linked: about 120K pages (490 MB).

  Roughly a third to a half are writes. They are spread over about 5
  single-round calls inline, or 8.5 linked (see "One round per call" under
  "Block uploads").

### 4. Undoing a block (reorg)

The block's log is replayed in reverse.

| Record | Steps | Inline | Linked |
|---|---|---|---|
| Added | Find and remove the entry (3.5). Linked also: unlink it, as the newest, from the old newest and the oldest (2); update the address (1), deleting it if empty (+3) | 3.5 | ≈ 7 |
| Removed | Re-insert the entry (2.5); inline's tail pointer is still valid, because tails are freed late. Linked also: find the address by key, re-creating it if deleted (3); find both neighbors by key (2 × 3.5); relink (0–1) | 2.5 | ≈ 13 |

- **Not in the undo:** truncating the block's txids, about 3–4 pages per
  transaction, so about 12–16K for a block of 4,050 transactions.
  `Chain.maybeReorg` does it in the
  header push, with the re-indexing of the new branch: about 1.8B
  instructions per displaced block, on DTS (see "One round per call" under
  "Block uploads"). Dropping the per-block record costs nothing.
- **A block:** inline about 60K pages, linked about 150K, spread over
  messages by the undo cursor. Reorgs are rare.

### 5. Other paths

- **A block leaving the 100-block window:**
  - inline frees the late-freed tails, 1 page each, about 2–3K per block;
  - linked frees only the long scripts of deleted addresses: few
    normally, but up to about 24K in a block that empties that many
    multisig addresses, so the frees are budgeted across raw-upload calls
    ("Window" under "Undo log").
- **`/tx/:txid/status`:** a txid lookup and the header by height,
  5 pages.
- **`/block/:hash/txids`:** a sequential read by index, about 35 pages
  for 4,050 txids.
- **Snapshot load, per coin:**
  - **Sorted by txno:** our snapshot can be sorted by txno and include
    the txno, so the txid check becomes a sequential read by index,
    nearly free.
  - **What remains:** the UTXO insert, about 2.5 pages inline, or about 7
    linked with the address and the link.
  - **Over 162M coins:** about 400M page touches inline, about 1.2B
    linked.
  - **Calls:** at 80K per page read and 160K per page written, about 0.38M
    per coin inline and 0.78M linked. With single-round calls of 1.8B,
    that's about 34,000 calls (about 9.5 hours at one per round) inline,
    and about 70,000 (about 19.5 hours) linked. Hashing each chunk and
    each script adds about 3%: about 72,000 calls and 20 hours (see
    "Initial fill"). At the measured 1.68 s per call, the linked load
    takes about 34 hours. Cut for several rounds a chunk (step 1d), it is
    5,687 calls and about 16 hours, bound by the rounds of execution and
    the heap-delta rate limit (see "Throughput" under "One round per
    call").

### With address queries: three designs

Inline and linked don't offer the same features: inline has no address
queries at all. With address queries taken as given, two choices are
independent:
1. **Where the script lives:** in every UTXO entry, or once in the
   address record.
2. **How an address finds its UTXOs:** a second trie keyed by address
   (an index), or links inside the UTXO entries.

Three designs result. Costs use 80K instructions per page read, 160K per
page written, and 1.8B per call.

| | Index, scripts inline | Index, scripts deduplicated | Linked |
|---|---|---|---|
| UTXO entry | 33 B (script inline) | 16 B (key, amount, address) | 24 B (key, amount, address, 2 links) |
| Extra per UTXO | index entry (10 B + trie nodes) | index entry (14 B + trie nodes) | none |
| Size at 978,844 | 13.9 GB | 12.9 GB | 10.2 GB, or 9.6 with two address maps |
| Per input / per output | ~1.7M / ~0.9M | 1.54M / 0.85M | 1.32M / 0.73M |
| Average transactions per call | ~300 | ~320 | ~370 |
| Address listing, pages per UTXO | ~5–6 | ~4 | ~2–3 |
| Undo, pages per block (7K inputs, 7K outputs) | ~140K: inverse operations on the UTXO and index tries, the address by script hash | ~130K: the same, with the address found by key if it was deleted | ~150K: inverse operations on the UTXO trie, the neighbors and the address found by key |
| stable-trie additions | iteration from a key | iteration from a key, access by leaf index | access by leaf index |
| Can wait until after Stage 1 | yes | no | no |

- **The index key** is the address id followed by the UTXO key. In the
  deduplicated form, its value is the UTXO's leaf index, so listing reads
  the UTXO entry directly.
- **Deduplicating always pays** once address queries exist. The address
  map is needed anyway, with one entry per script, so the script costs
  little there and leaves each of the 162M UTXO entries.
- **Links beat an index:**
  - **Size:** two links (8 B) in the entry replace an index entry of
    about 14 B plus trie nodes per UTXO.
  - **Work:** a direct write replaces a trie descent on every input and
    every output.
- **Undo costs about the same in all three.** Each does the inverse
  operations on the UTXO trie and truncates the txid trie. On top of
  that:
  - **The index designs** add one index-trie operation per record.
  - **Linked** adds two neighbor lookups by key per re-inserted UTXO,
    because a re-inserted entry need not get its old leaf back, so the
    leaf indexes saved in the log could be stale.
  - **Both deduplicated designs** find an address deleted in the block by
    key, for the same reason.
- **Keeping removed leaves reserved** until their block leaves the window
  would avoid the lookups by key. The log would shrink to a 4-byte leaf
  index per spent output. But every new output would then take a leaf
  freed 100 blocks earlier, on a random page: about one more written page
  per output on every block, to save work on rare reorgs. Not worth it.
- **The index's only advantages:**
  - **Somewhat simpler undo code,** at about the same cost.
  - **Adding it later,** which only the inline-scripts form allows, and
    that form loses on every other row.
- **Per-address arrays** (UTXO leaf indexes in the buddy allocator,
  removed by swapping with the last) come out no better than links:
  - about the same size: a position field instead of two links, plus the
    arrays and their growth slack;
  - no creation order;
  - copying megabytes when a hot address's array grows;
  - the same stale-index problem on undo.

### Root sizes

The same model as above: random keys, arity 4, every node on its own page.
It matches the live txid trie: 984,604,441 internal nodes for 1,491,717,910
txids on 2026-12-05, against 985M modeled. Overhead is the root plus the
16-byte internal nodes; the leaves don't depend on the root.

| Map, keys at 978,844 | Root | Overhead | Pages, present / absent key |
|---|---|---|---|
| UTXOs, 162.0M | 4^13 | 1.78 GB | 3.55 / 2.37 |
| | **4^14 (chosen)** | **1.84 GB** | **2.64 / 1.52** |
| | 4^15 | 4.54 GB | 2.19 / 1.14 |
| Addresses with 20-byte payloads, 50.8M | 4^12 | 0.57 GB | 3.72 / 2.54 |
| | 4^13 | 0.55 GB | 2.76 / 1.62 |
| | **4^14 (chosen)** | **1.17 GB** | **2.23 / 1.18** |
| Other addresses, 9.0M | 4^12 | 0.11 GB | 2.59 / 1.47 |
| | **4^13 (chosen)** | **0.28 GB** | **2.17 / 1.13** |
| | 4^14 | 1.08 GB | 2.04 / 1.03 |
| Txids, 1.49B | 4^13 | 17.1 GB | 5.15 / 3.97 |
| | **4^14 (live)** | **16.8 GB** | **4.15 / 2.97** |
| | 4^15 | 15.9 GB | 3.16 / 1.98 |
| | 4^16 | 21.8 GB | 2.41 / 1.32 |

- **Below about one key per slot,** a smaller root saves little or no
  memory: the extra internal nodes cost about as much as the root slots
  saved.
- **The txid trie's root isn't optimal.** 4^15 would be 0.9 GB smaller and
  save one page per lookup. That's one page per input on the chain path,
  about 4% of an average transaction's cost.
  - **Changing it means rebuilding the trie:** 1.49B inserts, roughly 500T
    cycles (about $700) and 3–4 days of single-round calls, with a second
    copy of about 68 GB alongside.
  - **It would pay for itself** in cycles only after decades, so the root
    stays unless the trie is rebuilt for another reason.
  - **One such reason:** its 4-byte pointers cap it at 2^31 txids, which
    it reaches in about 3.1 years at about 213M a year (Appendix A's
    4,050 per block). F in the UTXO keys is 4 bytes and lasts until
    2^32.

### Summary

- **Decided (2026-12-05):** the explorer serves address queries, so the
  design uses linked, the best design for them. It's the smallest, the cheapest
  to apply and the cheapest to list. Its undo costs about the same as the
  index designs' but needs a bit more code.
- **What address queries cost,** comparing inline (none) with linked page
  by page:
  - **Lookups of outputs** cost about the same.
  - **Adding a block** costs about 60% more pages linked: about 11
    against 7.5 per input, and 6–7 against 3 per output.
  - **Undo** costs about 2.5 times as much linked, because neighbors and
    addresses are found by key.
- **Measured** (Appendix A, "Address churn"): 46% of spends empty their
  address and 48% of outputs go to a new one, close to the "about half"
  assumed in the model.
