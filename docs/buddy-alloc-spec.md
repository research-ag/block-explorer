# BuddyAlloc: specification

`BuddyAlloc` (suggested mops package name: `buddy-alloc`) is a
general-purpose buddy allocator for variable-size byte strings in a single
Motoko `Region` (IC stable memory). Its first user will be the block
explorer's UTXO set (section 9), but nothing in sections 1–8 is specific to
it.

It is a buddy allocator in structure:
- Blocks are aligned to their own size.
- Blocks are split in halves.
- A block's buddy is at its offset XOR its size.

The first version doesn't merge freed buddies back together. Merging can be
added later without changing the layout (section 5, "Adding merging later").

Status: design agreed, not implemented. The numbers come from a dump of the
Bitcoin UTXO set at height 977,370 (appendix A) and from simulations of a
reference model (appendix B).

## 1. Goals

- Store byte strings of any size in stable memory. Allocate and free in a
  small, bounded number of steps.
- Reuse freed space.
- No per-entry heap objects and no per-block header: an allocated block holds
  only the caller's bytes.
- Use exactly one Region for every size.

### Why one Region

Motoko gives a Region physical stable memory in blocks of 128 pages (8 MiB),
so every Region costs at least 8 MiB, even if it is grown by a single page.
Regions never shrink and can't be freed. A Region per size class would
therefore waste up to 8 MiB per class. Instead, all size classes share one
Region, with blocks of different sizes interleaved.

## 2. Constants and terms

| Name | Value | Meaning |
|---|---|---|
| unit | 16 bytes | Smallest block; all sizes are rounded up to a multiple of it |
| class n | n = 0 … 12 | Blocks of `16 · 2^n` bytes: 16 B, 32 B, 64 B, … 64 KiB |
| page | 64 KiB = class 12 | One Wasm page; the Region grows one page at a time |
| pointer | `Nat32` | Byte offset ÷ 16. Reaches 64 GiB |
| NIL | `0xFFFF_FFFF` | "No block" (empty free list) |

**Alignment:** a block of class n always starts at a byte offset that is a
multiple of its own size (`16 · 2^n`). Pages start at multiples of 64 KiB.

**Class of a size:** `u = size rounded up to 16`; class n is the smallest n
with `16 · 2^n ≥ u`. Sizes from 1 to 16 bytes are class 0, 17–32 class 1, and
so on.

## 3. Interface

It is a **sized allocator**: the caller passes the size on every call and
keeps it. Rust's standard allocator interface works the same way: freeing
requires the size you allocated. Because the allocator gets the size from the
caller, blocks need no header and store no length.

```motoko
module BuddyAlloc {
  public type Ptr = Nat32;
  public type State;                                 // section 4

  public func new() : State;
  public func alloc(s : State, size : Nat) : Ptr;    // size >= 1; traps if the Region can't grow
  public func free(s : State, p : Ptr, size : Nat);  // size: exactly what was passed to alloc
  public func offset(p : Ptr) : Nat64;               // byte offset in the Region = p * 16
  public func region(s : State) : Region;            // for Region.loadBlob / storeBlob at offset(p)
  public func stats(s : State) : Stats;              // section 4, for metrics
}
```

- The caller reads and writes its bytes directly in the Region at `offset(p)`,
  within the first `size` bytes of the block.
- Freeing with a wrong size, freeing twice, or freeing an unknown pointer is
  undefined: there is no header to check against. Tests can use a debug
  variant that tracks live blocks (section 7).
- `alloc` may also be offered as `allocChecked : ... -> ?Ptr`, returning
  `null` when `Region.grow` fails, instead of trapping.

## 4. State

```motoko
public type State = {
  region : Region;
  heads : [var Nat32];  // 13 free-list heads, one per class; NIL when empty
  // counters for stats(): free blocks per class, live blocks and bytes per class, pages in runs
};
```

- **Free lists:** singly linked and last-in first-out. A free block's first 4
  bytes hold the pointer to the next free block of the same class
  (little-endian `Nat32`, or NIL). Allocated blocks hold no list data.
- **Where the state lives:** the list heads and counters are in this Motoko
  record, persisted with the actor (the way stable-trie keeps its own
  metadata), not in the Region. *This is a choice made while writing the
  spec, not something discussed. Keeping them in a header at the start of the
  Region would work too.*
- **No end offset:** the whole Region is always in use, as free or live
  blocks.
  - The Region grows only when an allocation needs fresh pages, and then by
    exactly those pages.
  - `Region.grow` returns the previous size in pages, which is where the new
    pages start.
  - It returns `0xFFFF_FFFF_FFFF_FFFF` on failure, for example at the
    canister's `--max-stable-pages` limit.

## 5. Algorithms

### Allocation, size up to 64 KiB

```
alloc(size):
  u = roundUp(size, 16)
  if u > 64 KiB: return allocRun(u)
  n = classOf(u)
  m = smallest class >= n whose free list is not empty
  if there is none:
    block = grow(1)                     // one fresh page
    m = 12
  else:
    block = pop(m)
  while m > n:                          // split down to class n
    m -= 1
    push(block + 16 * 2^m, m)           // the upper half goes on the free list of class m
  return block / 16
```

The caller gets the lower half at every split. The upper halves wait on their
free lists until a request of that class, or of a smaller one, needs them.

### Freeing, size up to 64 KiB

```
free(p, size):
  u = roundUp(size, 16)
  if u > 64 KiB: return freeRun(p, u)
  push(p * 16, classOf(u))              // the whole class block, as allocated
```

### Allocations over 64 KiB: runs of whole pages

```
allocRun(u):
  k = ceil(u / 64 KiB)
  block = grow(k)                       // always fresh pages at the end
  return block / 16

freeRun(p, u):
  for each of the k pages of the run: push(page, 12)

grow(k):                                // k new pages at the end of the Region
  old = Region.grow(region, k)          // previous size, in pages
  if old == 0xFFFF_FFFF_FFFF_FFFF: trap // allocChecked returns null instead
  return old * 64 KiB                   // byte offset of the first new page
```

- A run is never taken from the free lists: nothing tracks which free pages
  are adjacent.
- A freed run's pages go onto the class-12 list one by one. From there they
  serve requests of 64 KiB or less, which split them as needed.
- Waste per run is under one page: about 5% for a 1 MB object.

### No trimming

A request uses its whole class block, and freeing returns the whole block. For
example, a 91-byte request takes a 128-byte block and leaves 37 bytes unused.
The rejected alternative ("trimming") would give the unused end of the block
back to smaller free lists. In simulation that leaked badly when blocks are
freed and reallocated (appendix B):
- A freed trimmed block comes back as smaller pieces, such as 64 + 32 for a
  96-byte tail.
- The next request of the original size can't use those pieces.

Replaying 10 weeks of real Bitcoin churn showed no such leak, because long
scripts are rarely created or spent (appendix B). For the UTXO set, trimming
would save about 76 MB: 6% of the Region, under 1% of the total. No trimming
is kept anyway, for two reasons:
- It stays safe if that churn pattern ever changes.
- Freeing stays a single push.

### No merging

Freed blocks are never merged with their neighbors: free space only moves to
smaller classes, by splitting. This works because each class mostly reuses its
own freed blocks.

### Adding merging later

The layout already supports merging. Turning it on adds three things: a
bitmap, doubly linked free lists, and a merge loop in `free`. The rules below
were checked against a Python model, both with merging from the start and
with the bitmap built later.

**The bitmap**
- **Pairs:** at class n, two buddies together form an aligned region of
  `2^(n+5)` bytes. The block at offset `o` belongs to pair `o >> (n + 5)`,
  and its buddy is at `o XOR (16 << n)`.
- **One bit per pair per class:** "left buddy is free at class n" XOR "right
  buddy is free at class n". "Free at class n" means sitting on the class-n
  free list as a whole block. A buddy that is allocated, or split into
  smaller blocks, counts as not free.
- **Why one bit per pair is enough:** at the moment a block is freed, it is
  known not to be free yet, so the bit gives its buddy's state exactly.
- **When a bit flips:** every time a block of class n < 12 enters or leaves a
  free list: every push, pop and unlink, including the upper halves pushed
  while splitting. Nothing else changes the bitmap.
- **Each class has its own bits, half as many per class:** class 0 has a bit
  for every 32 bytes, class 1 for every 64 bytes, and so on. Class 12 has
  none, because merging stops at one page.

**Layout: one 512-byte record per page,** in a Region of its own. Record i
sits at byte `i · 512` of the bitmap Region and covers page i of the
allocator's Region. It holds the bits of all classes for that page, so the
classes are interleaved page by page:
- **Growing stays append-only:** the bitmap grows by one record per new
  page. Twelve separate per-class arrays would each have to grow in the
  middle of the Region, or need a Region each.
- **Merging stays local:** a merge chain only touches bits of one page, all
  in the same 512 bytes.

A record's bits:

| Class | Pairs per page | Bits in the record |
|---|---|---|
| 0 (16 B) | 2048 | 0–2047 |
| 1 (32 B) | 1024 | 2048–3071 |
| 2 (64 B) | 512 | 3072–3583 |
| … | … | … |
| 11 (32 KiB) | 1 | 4094 |

- **Bit address:** `page · 4096 + base(n) + ((o mod 64 KiB) >> (n + 5))`, with
  `page = o / 64 KiB` and `base(n) = 4096 − (4096 >> n)`. Bit 4095 is unused.
- **Growth:** when the allocator's Region grows by k pages, the bitmap gets k
  zeroed records. Zero is the right state for a fresh page and for the pages
  of a run: no part of them is free below class 12.
- **Size:** 512 bytes per 64 KiB page, or 0.78%. That's about 9.5 MB for the
  UTXO set's 1.21 GB Region.

**Doubly linked free lists:** merging unlinks the free buddy from the middle
of its list, so a free block also holds a pointer to the previous block in its
list. The smallest block (16 bytes) has room for both 4-byte pointers.

**Freeing with merging** (size up to 64 KiB):

```
free(p, size):
  o = p * 16
  n = classOf(roundUp(size, 16))
  while n < 12 and bit(n, o) == 1:      // 1: the buddy is free at class n
    unlink(o XOR (16 << n), n)          // flips the bit back to 0: neither half is free now
    o = o AND NOT (16 << n)             // the merged block starts at the lower buddy
    n += 1
  push(o, n)                            // flips bit(n, o), unless n == 12
```

Example, with two allocated 16-byte buddies at 0 and 16 (bit 0):
1. Freeing 0 finds bit 0 and pushes 0, which sets the bit to 1.
2. Freeing 16 finds bit 1. It unlinks 0, which sets the bit back to 0, and
   continues at class 1 with the merged 32-byte block at 0.

**Building it later,** for an allocator that has run without merging:
1. Create a zeroed record for every page. Then flip the bit of every block on
   the free lists of classes 0–11.
2. Run a merge pass, class by class from 0 upward. Without merging, two
   buddies can both be free; their bit is then 0. That bit is still correct,
   but the pair would never merge. So unlink both and push their parent one
   class up.
3. Relink the free lists as doubly linked while walking them.

**Cost:**
- **Every push and pop:** one extra bit flip.
- **`free`:** at most 12 levels, each a bit read plus an unlink of a few
  stores.

Page runs over 64 KiB stay outside merging. They aren't power-of-two blocks,
and their pages are freed one by one onto the class-12 list anyway.

**Rejected alternative:** a reserved bitmap block at the start of each page. It
would keep pages from ever being whole free blocks, which page runs need.

### Worked examples

They follow one another, starting from an empty allocator. They were
checked against a Python model of this spec (not included).

1. `alloc(91)`:
   - Class 3 (128 B).
   - No free blocks, so the Region grows to one page (64 KiB).
   - The page is split down: blocks of 32 KiB at 32 KiB, 16 KiB at 16 KiB, …,
     256 B at 256, 128 B at 128 go on their lists.
   - Returns offset 0.
2. Then `free(0, 91)`: the 128-byte block at 0 goes on the class-3 list.
3. Then `alloc(16)`:
   - Classes 0–2 are empty, so the 128-byte block at 0 is taken.
   - Split: 64 B at 64, 32 B at 32 and 16 B at 16 go on their lists.
   - Returns offset 0.
4. Then `alloc(100 KiB)`:
   - A run of 2 pages at offset 64 KiB; the Region grows to 3 pages
     (192 KiB).
   - Freeing it puts the pages at 64 KiB and 128 KiB on the class-12 list.

## 6. Invariants

These must hold after every operation:

1. Every free block of class n starts at a multiple of `16 · 2^n` and lies
   within the Region.
2. Free blocks and live blocks never overlap, and together they cover the
   whole Region exactly.
   - A live block's extent is its whole class block, or its k whole pages for
     a run.
3. `alloc` never returns a block that overlaps a live block.

## 7. Testing

- **Worked examples:** the examples in section 5 as unit tests.
- **Randomized test against a model:**
  - Random alloc/free sequences, with sizes drawn from the UTXO mix in
    appendix A plus a few large sizes (300 B, 9,986 B, 70,000 B).
  - Check the invariants periodically.
  - Write distinct bytes into every allocation and check them before each
    free.
  - A debug variant that tracks live blocks catches wrong sizes and double
    frees.
- **Churn measurement:**
  - Fill, then run 50/50 alloc/free.
  - Report the Region's size against the live bytes over time (utilization), to confirm
    appendix B on the real implementation.
- **Upgrade test:** state and contents survive a canister upgrade.
- **Benchmark:** instructions per `alloc` and `free`, cold and with warm free
  lists.

## 8. Costs

- **alloc:** at most 13 free-list checks and 12 splits (each split is one
  4-byte store), or one Region grow. Constant time.
- **free:** one 4-byte store, or k stores for a run of k pages.
- **Space:** no per-block overhead. The only waste is rounding up to the
  class size (up to half a block) and under one page per run.

## 9. First user: the UTXO set (context)

The block explorer will keep the live Bitcoin UTXO set (unspent outputs only,
no spend graph) and serve address queries from it.

**Design (decided 2026-12-05): the address-linked UTXO set.** Each UTXO entry
points to an address record that holds the script once. Each address's UTXOs
form a doubly linked list through their entries. Appendix C compares this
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
- **Roots (decided 2026-12-05;** the model is in Appendix C, "Root
  sizes"):
  - **UTXOs, 4^14** (1 GiB, like the txid trie's): about one page fewer
    per lookup than 4^13, for 0.06 GB more. The larger root replaces most
    internal nodes.
  - **Addresses with 20-byte payloads, 4^14:** about half a page fewer per
    lookup than 4^13, for 0.62 GB more, with room to grow.
  - **Other addresses, 4^13:** about 0.4 page fewer per lookup than 4^12,
    for 0.17 GB more. 4^14 would buy only another 0.1 page, for 0.8 GB.

### UTXO entry

| Part | Size | Notes |
|---|---|---|
| Key | 6 B | The creating transaction's index F in the txid trie (4 B) + vout (2 B), scrambled with a reversible mix (e.g. multiply by an odd constant mod 2^48) so keys spread like random ones |
| Amount | 6 B | The amount in the low 47 bits, the large-amount flag in bit 47 |
| Address | 4 B | Link to the address record |
| Previous and next | 4 + 4 B | Links to the neighbors in the address's list |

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

### Address record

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
| 7–39 | any other script of 0–32 bytes (for example P2A anchors); its length is the type − 7 | the script, zero-padded |
| 40 | any other script of 33–10,000 bytes: bare multisig, uncompressed P2PK, non-standard | allocator pointer (4) and length (2), the rest zero |

- **Types 0–2** go in the first address map, all others in the second. 41
  of the 128 values are used.
- **Templates are byte patterns,** not key checks. A P2PK whose key isn't
  on the curve is still type 5 or 6, and a script that matches a template
  never takes a length type.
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
  - **The allocator holds nothing else.** In the earlier layout of
    Appendix B's simulations, it also held 16-byte tails of P2TR and P2WSH
    scripts. These now fit in the record.

**Lists.** Each address's UTXOs form a circular doubly linked list, sorted
by outpoint (F, then vout), which is creation order.
- **Both ends are one read away:** `oldest` points to the smallest, and
  its previous link is the newest.
- **Why lists stay sorted:**
  - New outputs get the largest F, so they go at the newest end.
  - Undo re-inserts in place.
  - The snapshot is loaded in txno order.
  - A reorg undoes every displaced block before the F values are reused.
- **Spending a UTXO:**
  - Remove the entry, and link its neighbors to each other.
  - Move `oldest` on if it was the oldest.
  - Subtract from the balance and the count.
  - Delete the record when its count reaches 0, unless it's probed.
- **Creating a UTXO:**
  - Hash the script, and find or insert the record.
  - Insert the entry, and link it between the newest and the oldest.
  - Add to the balance and the count.

**Collisions.** Accidental collisions in 12 bytes are negligible: about
10^-14 at 60M addresses. But anyone can find two scripts with the same key
in about 2^48 hashes, hours on a GPU, and pay to both. So:
- **Every find compares the script:** the type and the payload, and for
  long scripts the bytes in the allocator.
- **On a mismatch it probes:** key i is the first 12 bytes of
  SHA-256(scripthash ‖ i), with i one byte, for i = 1, 2, … It stops at a
  match or an absent key.
- **An insert sets the probed flag** on every record it passes. A probed
  record is never deleted: at count 0 it stays, empty. So no probe sequence
  ever has a gap.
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
- **`/address/:address/utxo` and `/scripthash/:hash/utxo`:** a walk of the
  list, newest first, in pages.
  - **Resuming:** a page resumes after the last outpoint returned, with
    one lookup in the UTXO map, then the walk continues.
  - **If that outpoint was spent** in the meantime, the client starts over.
  - **The largest address** holds 1,533,184 UTXOs, so its full listing
    takes many pages.

### stable-trie additions

The links need `Map` to expose leaf indexes, as `Enumeration` already
does:
- `insert` and `lookup` return the leaf index;
- `get` and `put` work by leaf index; `put` overwrites the value.

A leaf index stays valid while its entry lives:
- leaves never move;
- a removal puts the leaf on a last-in, first-out free list;
- the pointer-size resize keeps every pointer.

### Sizes at height 978,844

| Part | Size |
|---|---|
| UTXO map: 24-byte leaves 3.89, root and nodes 1.84 | 5.7 GB |
| Addresses with 20-byte payloads: 49-byte leaves 2.49, root and nodes 1.17 | 3.7 GB |
| Other addresses: 61-byte leaves 0.55, root and nodes 0.28 | 0.8 GB |
| Allocator: long scripts | 0.34 GB |
| **Total** | **about 10.6 GB** |

The earlier layout, without address queries ("Inline" in Appendix C), came
to 8.3 GB.

### Undo log (decided)

A reorg must put spent outputs back into the set. But an input names only
the outpoint it spends. Once the entry is removed, its value, its place in
its address's list and maybe its address record exist nowhere else. The
canister therefore keeps a log of the changes each of the last 100
canonical blocks made:

| Record | Size | Content |
|---|---|---|
| Added | 1 + 6 B | Flags; the key of an output the block added |
| Removed | 1 + 36 B | Flags; the entry's key (6) and amount (6), its address's key (12), and the keys of its previous and next UTXO (6 + 6) |
| Address deleted | 1 + 45 B | Flags; the record's key (12), type (1) and payload (32) |

- **Flags:**
  - the record's kind;
  - which address map;
  - which keys are 7-byte keys of the vout ≥ 65,536 map (each adds a
    byte);
  - a large amount (the amount is then 8 bytes);
  - whether the entry was its address's oldest.

  An address's only UTXO has itself as both neighbors.
- **Keys, not leaf indexes:** a re-inserted entry or a re-created record
  lands on a new leaf. Leaf indexes saved in the log would go stale, so
  undo finds neighbors and addresses by key (Appendix C, path 4).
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
  - **Address deleted:** its key is free. Undo re-creates the record with
    count 0. The Removed records logged before it, which undo replays
    next, refill it.
  - **An output created and spent in the same block** appears as Added
    followed by Removed, and the reverse replay handles it without a
    special case.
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
  - **For 100 blocks:** about 52 MB, kept on the heap as a ring of
    per-block logs.
- **Window:** each newly applied canonical block adds a log. The oldest
  log is dropped once the block is more than 100 deep: first free its
  pending long scripts, then discard it.
- **Per-block counters** (fees, sizes) are stored per block and are simply
  dropped on undo.
- **Order within a reorg:** undo all displaced blocks, newest first, before
  applying any block of the new branch. The txid trie reuses the displaced
  blocks' indexes for the new branch, so no old key may still be in the
  set by then. A block whose transactions were only partly applied is
  undone from its partial log in the same way.
- **Undo runs in steps:** undoing a block touches about 150K pages
  (Appendix C), several messages' worth. It runs from a cursor across
  messages, like the chunk uploads. Until it's done, the set is marked as
  in transition, and new blocks wait.
- **Reorgs deeper than the window (decided 2026-12-05): halt.** The header
  chain handles reorgs of any depth, but the set can undo only the blocks
  in its window.
  - **When:** a header push moves the fork point below the oldest block
    in the window.
  - **What happens:** the push sets a persistent `halted` flag and
    returns an error. From then on every update and every query of the
    block explorer traps.
  - **Why a flag:** a trap alone would roll the push back. The explorer
    would then keep serving the old branch while the header fetcher
    retried.
  - **Recovery** is manual: an upgrade that rebuilds the set from a new
    snapshot.
  - **Not counted:** a reorg above the last applied block, for example
    during the catch-up, doesn't touch the set.

### Block uploads and the mempool (decided)

**The chain path never takes transactions from the mempool.** Every
transaction of every block after the snapshot (see "Initial fill" below)
is uploaded in full, with its witness, by a dedicated body uploader. The
UTXO set, the block statistics and the raw-transaction buffer of the last
100 blocks are built only from these uploads. The mempool is a separate,
optional view: it can be dropped, rebuilt or never built without affecting
chain state, and the uploader stays stateless.

**Three stages per block.** Merkle proofs cover only hash arrays; raw
transactions are checked by equality against hashes already stored for
their position.

1. **Txids** (the existing chunked body upload, unchanged): verified
   against the header's merkle root and added to the txid trie. The
   coinbase is stored witness-stripped, as today.
2. **Wtxids:** the same chunked upload and the same chunk verifier as the
   txids, with the witness root W as the root.
   - **The first chunk carries W and the coinbase's witness reserved
     value.** The canister checks SHA256d(W ‖ reserved value) against the
     commitment in the stored coinbase, and the two values go into the
     per-block record (see "Per-block record" below).
   - **The tree** has the same shape as the txid tree. Its leaf count is
     the block's transaction count from stage 1, and the coinbase's wtxid
     is zero.
   - **Blocks without a witness commitment skip this stage.** They may
     contain no witnesses, so every wtxid equals its txid.
   - **Storage:** the wtxids, 32 B per transaction, are kept only until
     stage 3 has checked the block. So stage 2 runs at most a few blocks
     ahead of stage 3. A chunk holds up to about 10,000 wtxids, like a
     txid chunk.
3. **Raw transactions, with witnesses, in block order:**
   - **Each transaction is checked by hashing.** Its serialization without
     witness must hash to the txid at its index F in the trie, and its full
     serialization to the wtxid stored in stage 2. No proofs.
   - **The coinbase is the exception:** its wtxid is defined as zero, so its
     witness isn't covered by the wtxid tree. It must consist of exactly
     one 32-byte item equal to the reserved value from stage 2.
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

**Strict block order.** Stage 3 applies transactions with one cursor over
the block's positions. The block is complete when the cursor reaches the
end, and every state mid-block is a real prefix of the block. The
alternative, applying the transactions we already have in the mempool
first, no longer applies.

**Exact sizes.** For every block after the snapshot: total size, size
without witnesses, weight, and each transaction's vsize. So Esplora's
block `size` and `weight` are exact, and so are the per-block fee-rate
statistics. They are kept in the per-block record.

**Cost:**
- **Upload volume:** every transaction is uploaded twice if the mempool
  view runs, once into the mempool and once with its block. A full-weight
  block of 1.6 MB has about 0.8 MB without witnesses and 0.8 MB of
  witness; 144 blocks a day is roughly 250–300 MB/day. The wtxids add
  32 B per transaction.
- **Calls:** stage 2 adds as many calls per segwit block as the txids
  take. The merkle work it does (about 16.6K instructions per wtxid) would
  otherwise sit in the raw chunks, so the total work is the same.
- **Hashing:** about 88 instructions per byte (sha2 0.4, measured with
  the merkle bench).

**Raw-transaction chunks (decided):**
- **Encoding:** a list of entries, one blob per transaction. A
  transaction too big for one message is split (see "Big transactions"
  below). No proofs.
- **Verification in `inspect`,** so bad uploads are rejected before the
  canister pays for them. How much fits in the 200M budget:
  - **Ordinary chunks: about 1.3–1.4 MB.** A segwit transaction's
    non-witness part is hashed twice (once for the txid, once for the
    wtxid), its witness once: about 1.5 hashes per byte, roughly 130M per
    MB. This no longer limits ordinary chunks: applying them does (see
    "One round per call" below).
  - **Pieces of a big transaction: up to about 2 MB.** They are hashed
    once, so about 176M for 2 MB. The 2 MiB message limit caps them
    anyway.
- **Stages stay separate, and stage 1 may run ahead.**
  - **Why separate:** txids alone often fill a call's budget, and knowing
    a block's txids early confirms its mempool transactions sooner.
    Uploading only raw transactions would make every block's txids known
    later.
  - **Why ahead:** during the catch-up from the snapshot, stage 1 is
    already at the tip, thousands of blocks ahead. Stages 2 and 3 of a
    block only need stage 1 of that block to be complete.
  - **What the lag costs:** blocks whose txids are known but whose raw
    transactions aren't applied yet leave the UTXO set behind. Outputs
    those blocks create, from transactions we never had, are unknown to
    mempool admission. Outpoints they spend still look unspent. So during
    the lag the mempool can reject a valid transaction, or admit one
    that's already double-spent and gets evicted as a conflict once
    stage 3 catches up.

**One round per call (decided).** No call relies on deterministic time
slicing (DTS). A round gives a canister about 2B instructions, and chunks
are sized for 1.8B, leaving 10% headroom.
- **What applying costs (modeled):** 80K instructions per page read and
  160K per page written, each page counted once per message, with the page
  counts of Appendix C.

  | | Instructions |
  |---|---|
  | Per input (about 11 pages) | 1.32M |
  | Per output (about 6–7 pages) | 0.73M |
  | Per average transaction (2.2 inputs, 2.2 outputs, about 0.3M for everything else) | 4.8M |

- **Pages are about 94% of it.** The rest is estimated:
  - **Hashing** is the largest part. sha2 0.4.0 costs about 130
    instructions per byte, plus about 13K per hash of a 32-byte value. The
    txid and the wtxid of an average transaction (about 510 bytes, about
    300 without the witness) cost about 130K. Its outputs' script hashes
    cost about 30K.
  - **Parsing, trie code and bookkeeping** make up the rest.
  - **Even at twice the estimate,** pages would still be about 88%. The
    uncertain part is the page charge itself, which calibration will
    settle.
- **So instructions limit a chunk, not bytes:** about 360 average
  transactions per call (about 180 KB). A recent block, with about 8,000
  inputs and 7,500 outputs (Appendix A, "Address churn"), takes about 10
  calls, so about 1,400 calls a day.
- **The chunk limit is an estimated cost:** at most 1.8B, at
  - 1.42M per input;
  - 0.8M per output;
  - about 250 per byte: SHA-256 over the full and the stripped form, and
    the raw buffer.

  The uploader sizes chunks with the same formula, and `inspect` rejects
  a chunk over it. The constants are to be calibrated by measurement.
- **Per call:** up to about 1,270 inputs or 2,250 outputs.
- **The largest standard transactions don't fit.** At 100 kvB, about 1,700
  P2TR inputs cost about 2.5B, and about 3,200 P2WPKH outputs about 2.6B.
- **A transaction over the limit** is applied from a cursor inside it,
  across several calls.
  - **Which:** these large standard ones, and the non-standard ones
    consensus allows, up to about 24K inputs or 111K outputs.
  - **A partly applied transaction** is a real prefix, like a partly
    applied block, and undo treats it the same way.
- **Throughput:** at most one full call per round, about one a second. The
  catch-up of 13,800 blocks then takes about 38 hours. Loading the
  snapshot takes about 19.5 hours (Appendix C, "Other paths").

**Big transactions, uploaded back to front.** Consensus allows a single
transaction of nearly 4 MB, and one has been mined: the "Taproot Wizards"
inscription at height 774,628 is 3,938,383 bytes, of which 94 are not
witness. That's more than one message. Uploading it front to back would
let a wrong piece go unnoticed until the end. So it goes back to front,
and each piece is checked on arrival:
- **The tail:** the end of the full serialization, the SHA-256 midstate
  M_k before it (32 bytes, after a multiple of 64 bytes), and the total
  length L (needed for SHA-256's padding). The canister finishes the hash
  from M_k, hashes the result once more for the wtxid, and compares it
  with the stored wtxid at the transaction's position. That
  authenticates M_k.
- **Each middle piece:** an earlier midstate M_(i−1) and the bytes between
  it and M_i. The canister hashes the bytes from M_(i−1) and checks that
  it arrives at M_i, which authenticates M_(i−1).
- **The head:** hashed from SHA-256's standard initial value. Once it
  arrives at the last trusted midstate, every byte is authenticated.
  - **The head must contain the whole non-witness part** (version,
    marker, flag, inputs, outputs). That part is at most 1 MB, because
    weight counts it four times, so it always fits.
  - **The head call does the rest:** it hashes version, inputs, outputs and
    the locktime (the tail's last 4 bytes) and compares the result with the
    txid at F, parses the inputs and outputs, and applies the transaction.
    The hashing is at most about 2 × 88M instructions, inside `inspect`'s
    budget. Applying it continues from a cursor if it exceeds the chunk
    limit (see "One round per call").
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
2. **Middle pieces,** back to front, one per call. They fill the message,
   and nothing after j can come before j's head.
3. **A raw chunk starting with j's head,** which completes and applies j,
   followed by whole transactions j + 1, … if there is room. It can end
   with the next big transaction's tail.

An entry is a variant with three forms:

| Form | Allowed where |
|---|---|
| Whole transaction | anywhere |
| Tail, with its midstate and the total length | only as a chunk's last entry |
| Head | only as a chunk's first entry |

So a chunk can be [head of j, whole j + 1 … k − 1, tail of k]. A
transaction that needs only a tail and a head, up to about 2.5–3 MB, then
takes no call of its own. The budget of a chunk that starts with a head
counts the head's bytes, plus its non-witness part once more (hashed for
the txid), plus the whole transactions after it.

- **Pieces start on 64-byte boundaries,** because a midstate exists only
  after whole 64-byte blocks. Only the tail ends anywhere.
- **The uploader stays stateless:** a query returns what's expected next
  (transaction j, bytes ending at offset o), so a restarted uploader picks
  up there.
- **Anyone can call:** a tail is checked against the stored wtxid, each
  piece against the stored midstate, and a piece that isn't the expected
  one is rejected in `inspect`.
- **A reorg that displaces the block** drops the in-progress state together
  with the block's stage-3 progress.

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
- **Order:** a child comes after its parent.

**`inspect` (Motoko) is the spam filter.**
- **What it checks:**
  - it parses every transaction;
  - it checks that every input exists, in the UTXO set, the mempool or
    earlier in the batch;
  - it applies the fee rules;
  - it verifies a sample of signatures: inputs chosen at random across
    the batch, seeded from the node's time, while their worst-case check
    count stays at 3 or below.

  An ECDSA or Schnorr check takes about 50M instructions in our Motoko
  code, and `inspect` has 200M. A rejected message costs nothing.
- **Worst-case checks per input:**
  - 1 for a single signature, or a taproot key path;
  - n for legacy m-of-n `CHECKMULTISIG`, since it may try every key;
  - the number of non-empty signatures for tapscript's `CHECKSIGADD`.
- **What the sample buys:**
  - **The odds:** a batch with a share f of bad signatures passes with a
    chance of about (1 − f)³.
  - **A batch of garbage is rejected for free.** Anyone could otherwise
    cite other people's outputs with made-up signatures and make every
    message cost us an update and a verifier call.
  - **Getting through half the time** takes about 80% valid signatures,
    which needs the keys of the outputs spent.
  - **For a single transaction** it checks up to its first 3 signatures,
    as in the earlier design.
- **What it doesn't buy:** a batch with a few bad transactions usually
  passes, and costs us the whole update.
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
- **The verifier gets only the checks:** no transactions, no prevouts. The
  explorer computes every signature hash itself, from the transaction and
  the spent outputs in its own UTXO set or mempool.
- **The verifier** is a stateless Rust canister on the explorer's subnet.
  - **Speed:** C libsecp256k1 takes about 1.5M instructions per check
    (`experiments/ecdsa-rust`), about 33 times less than our Motoko code.
  - **One call** holds up to about 1,000 checks, a batch's worth, so
    both sides stay within one round.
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

**Cost.** Figures for a 13-node subnet: 1 cycle per instruction, 1T
cycles = 1 XDR ≈ $1.37; a 34-node subnet costs 2.6 times as much.
- **Per transaction in a batch of about 300: about 15M cycles:**
  - 2,000 per byte, about 1.2M for an average 600-byte transaction;
  - about 10M for the update's own work, interpreter and signature hashes
    included (an estimate, not measured);
  - about 3.3M in the verifier, at 1.5M per check;
  - under 0.1M as its share of the per-call fees: ingress 1.2M, the
    update's base fee 5M, two message executions for the verifier and the
    callback at 5M each, and the call fees of 260K plus 1,000 per byte.
- **A single upload: about 31M,** since it pays the per-call fees alone,
  or about 20M when the update shares the verifier call.
- **Per day, at 500k transactions,** mostly in batches: about 7.5T cycles,
  $10.
- **Comparison:** verifying the same signatures in Motoko in the update
  would add about 50T cycles ($68) a day.
- **Latency:** the uploader's call returns 1–2 rounds later.
- **Hex bodies:** through `POST /api/tx` the body is hex, which doubles
  the byte fee.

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

**Valid spam (open).** Anyone can sign any number of conflicting
versions of their own spend. Each version that passes `inspect` costs
about 15M cycles in a batch. The per-group cap bounds storage, not this
cost. Whether to apply Bitcoin Core's fee rule (below) in `inspect`
against it is open; it would make each new version raise the fee.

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
  rejected. N is open.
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
  We can use it to label a conflicting transaction that Core nodes would
  have refused.
- **A global cap:** a total mempool size, with the lowest package fee
  rates evicted first. Its value is open.

**Mempool sync, one way (chain → mempool):**
- **When a block's txids are complete** (stage 1): mark its transactions
  that are in the mempool as confirmed. They leave the ranking and the fee
  view at once, but stay stored, with their outputs still available to
  their children, until stage 3 applies them.
- **When a block's wtxids are complete** (stage 2): a confirmed mempool
  transaction whose wtxid differs from the block's can be shown as mined
  with a different witness.
- **When a raw transaction is applied** (stage 3):
  - Remove it from the mempool for good, since its outputs now live in
    the UTXO set. Its first-seen time and history go into the
    per-transaction record (see "Per-transaction record" below).
  - Every other transaction that spends one of the same outpoints, ours
    or not, is marked as lost (replaced or double-spent), with its
    descendants. Lost transactions stay visible for a while, then are
    dropped.
  - Since the mempool keeps conflicts, this can hit transactions we had
    as well as ones we never had. Inputs of block transactions we never
    had are known only from the raw transaction, so this happens in
    stage 3, not earlier.
- **After a reorg:** undo the confirmed marks of the displaced blocks.
  Their transactions are in the raw-transaction buffer, with witnesses, and
  can re-enter the mempool through the normal admission checks, with their
  first-seen times restored from the per-transaction record.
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
- **Witness size:** with script checks, a third party can hardly change a
  transaction's witness size. The taproot annex is covered by the
  signature, segwit v0 witnesses must leave exactly one stack item, and
  ECDSA signature tweaks keep the size. If the transaction confirms with a
  different witness anyway, the block's own upload has the right one; the
  mempool copy only affected the view.

### Per-block record (decided)

The header trie's 80-byte value has no room left: it is the raw header,
with the 32-byte prev_hash window reused for F, height, cumulative work,
first-seen time and the coinbase's end offset. So every block after the
snapshot gets a fixed-size record in its own Region:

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

- **Addressing:** record i belongs to height snapshot + 1 + i. About
  6.4 MB a year.
- **Cumulative counts (decided):** the outputs and inputs of every block
  from the snapshot up to the end of this one, like `coinbaseEnd` in the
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
- **Weight is redundant (open):** BIP141 defines a block's weight as
  3 × size without witnesses + total size, so the 4-byte field could be
  dropped.
- **Written** when stage 3 completes the block, so the number of records
  is the stage-3 cursor. W and the reserved value come from stage 2 and
  wait in the block's in-progress state until then.
- **Blocks without a witness commitment** get zero in both witness
  fields. Zero can't mean "absent", because the reserved value is
  normally zero. The stored coinbase says whether the block has a
  commitment (`Coinbases.witnessCommitted`).
- **Reorgs:** the records from the fork height on are dropped, like the
  txid trie's entries, and rewritten as the new branch's blocks complete.
- **What it serves:**
  - Esplora's block `size` and `weight`.
  - mempool.space-style fee fields (`totalFees`, `medianFee`,
    `feeRange`).
  - The coinbase's `/hex` and `/raw`.

**Coinbases before the snapshot** get no record and no backfill. Their
`/hex` and `/raw` are rebuilt from fixed knowledge:
- **No witness:** pre-activation blocks (below 481,824) and the
  post-activation blocks without a commitment. Their stored bytes are
  the whole transaction.
- **Reserved value zero:** every committed coinbase, except 36 whose
  value is `[P2Pool]` four times in ASCII (`5b5032506f6f6c5d` × 4).
- **Where that comes from:** a scan of a Bitcoin Core node on
  2026-11-24, up to height 977,357, which covers every snapshot height up
  to that. The 36 heights become a constant in the code. The scan
  recorded only their count and range (483,802 to 955,609), so the exact
  list still has to be extracted.
- **Trust:** without W the canister can't check these values itself.
  Anyone with a node can.
- **Superseded:** this replaces the separate Region and the
  `push_coinbase_witnesses` backfill endpoint of the coinbase-witness
  design (`docs/coinbase-witness.md` on the branch of
  [research-ag/block-explorer#17](https://github.com/research-ag/block-explorer/pull/17)).

### Per-transaction record (decided)

Each transaction applied in stage 3 gets a 4-byte record in its own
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
- **Seconds pending:** 3 bytes cover 194 days. The block's first-seen time
  is already in its header record, so the absolute time is that minus
  this value.
  - **Reserved values:** one for "not seen before the block" (the
    coinbase, and transactions we never had), and one for "pending longer
    than that".
  - **Seen only after the block's header arrived:** stored as 0.
- **History flags (proposal):**
  - **bits 0–3:** how many earlier versions this transaction replaced,
    capped at 15;
  - **bit 4:** it replaced or beat a double-spend (different outputs),
    not just a fee bump;
  - **bit 5:** it was mined with a different witness than we first saw;
  - **bit 6:** it signaled replaceability (BIP125). That's in its inputs'
    sequence numbers, but the raw transaction is kept only for 100
    blocks;
  - **bit 7:** reserved.
- **Size:** recent blocks average about 3,160 transactions, so about 166M
  a year and about 665 MB a year.
- **On a reorg:** the displaced transactions' records are copied back into
  their mempool entries before the Region is truncated.

### Initial fill (decided)

Load a UTXO snapshot of our own making, then replay every later block in
full. Block sizes, fee statistics and the cumulative counts exist only
for the replayed blocks.
- **Our own snapshot, not Core's assumeutxo:**
  - **Any height:** not tied to Core's assumeutxo heights.
  - **A format made for loading:** full scripts, without Core's
    compression, which for an uncompressed P2PK key needs a modular
    square root to undo.
  - **No Core hash:** the canister doesn't recompute Core's
    `hash_serialized`.
- **Made by our own node:** for example `dumptxoutset` rolled back to the
  chosen height, then converted by our script.
- **Trust:** there is no independent value to check the snapshot against,
  so the canister trusts the node that made it. It still checks:
  - **Each coin's txid** is in the txid trie, at the height the coin
    claims, and not above the snapshot height.
  - **A published hash:** it hashes everything it loaded, in a documented
    order and format, and publishes the result. Anyone with a node can
    recompute it with our script and compare.
- **A deeply buried height:** the set can't undo the snapshot block or any
  below it, so the height should be well over 100 blocks below the tip
  when loading.
- **Catch-up:** a recent height keeps the replay short. From 965,000 to
  the tip on 2026-12-04 (978,780), it would be about 13,800 blocks,
  roughly 20–25 GB of full blocks.
- **Mapping:** each snapshot outpoint's txid is mapped to its index F
  through the txid trie.
- **Old coinbases:** the 2026-11-24 scan behind the 36 P2Pool heights
  went up to 977,357. A snapshot above that height needs the scan
  extended up to it.

### Implementation stages (decided)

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
  coinbase pays at most subsidy plus fees. If one fails, the block is
  invalid or the set is wrong. Stage 3 then stops at that block and flags
  it, rather than skipping it. A reorg that replaces the block lets it
  continue.
- **Parts:**
  - **Uploads:**
    - Stages 2 and 3 as above: the three entry forms, and big
      transactions back to front, which needs SHA-256 resumable from a
      midstate.
    - A query that tells the uploader what's expected next.
    - Uploaders on the DAppNode for stages 2 and 3 and for the snapshot.
  - **Applying a block:**
    - **For each input:**
      - map the previous txid to its txno through the trie;
      - remove the entry, unlink it, and update its address, deleting
        the record at count 0;
      - log Removed, and Address deleted if the record went.
    - **For each spendable output:**
      - classify it, hash its script, and find or insert its address;
      - insert the entry and link it at the newest end;
      - log Added.
    - Add up the sizes, the counts, and each transaction's fee and vsize.
    - Write the per-block record at the block's end.
  - **Reorgs:** the undo log and the reorg order above.
  - **Storage:**
    - the UTXO and address maps, with the stable-trie additions;
    - the buddy-alloc package (branch `initial-package-16`, 0.1.0, no
      merging), for long scripts;
    - the raw-transaction buffer of the last 100 blocks;
    - the per-block record.
  - **`Chain.txidAtIndex`** returns (txid, height).
  - **The initial fill.**
- **Routes it unlocks:**
  - In `/block/:hash`: `size` and `weight`, plus mempool.space-style fee
    fields, for blocks after the snapshot.
  - Coinbase `/hex` and `/raw` for every block.
  - For the last 100 blocks:
    - `/tx/:txid/hex` and `/raw`;
    - `/block/:hash/raw`;
    - `/tx/:txid` and `/block/:hash/txs`, which also need script
      disassembly and address encoding. The spent outputs they show come
      from the undo log and the address records.
  - `/tx/:txid/outspend(s)`, only partly: whether an output is unspent,
    not who spent it.
  - The address and scripthash routes of §9: balance, UTXO count and
    UTXO lists, no history.
- **Open in this stage:** the exact list of the 36 P2Pool heights.

**Stage 2: the mempool.** Everything that needs a script interpreter:
- the upload endpoint, batches of about 300 transactions per call or a
  single one, with the spam filter in `inspect`;
- the script interpreter, the three signature-hash algorithms, and ECDSA
  and Schnorr verification in Motoko, for `inspect`;
- the Rust verifier canister, and admission in the callback of the call
  to it;
- conflict groups, ranking, fee advice and the mempool sync;
- the per-transaction record;
- `POST /api/tx` through the HTTP upgrade (open).

**Address queries (decided 2026-12-05).** The explorer serves them from
stage 1 on, with the address-linked UTXO set at the start of this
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

Scripts that go to the allocator as long scripts (over 20 bytes, no template):

| Script | Count | Allocation (length − 14) | Class |
|---|---|---|---|
| 105 B multisig, 3 compressed keys | 2,339,266 | 91 B | 128 B |
| 71 B multisig, 2 compressed keys | 132,606 | 57 B | 64 B |
| 137 B multisig, 2 compressed + 1 uncompressed key | 53,132 | 123 B | 128 B |
| 67 B P2PK, uncompressed key | 34,366 | 53 B | 64 B |
| 103 B multisig, 1 compressed + 1 uncompressed key | 26,696 | 89 B | 128 B |
| 201 B multisig, 3 uncompressed keys | 16,857 | 187 B | 256 B |
| 69 B multisig, 1 uncompressed key | 752 | 55 B | 64 B |
| 33–42 B witness programs and other scripts | 21,564 | 19–28 B | 32 B |
| Rest: 467 invalid-key P2PK, 587 multisig of other sizes, 122 other scripts up to 9,954 B | 1,176 | up to 9,940 B | up to 16 KiB |
| 21–32 B scripts without a template | not measured (at most 96,605) | 7–18 B | 16 or 32 B |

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

## Appendix B: simulations of trimming and merging

### Synthetic churn

A Python model of the allocator.
- **Workload:** 150,000 allocations, then 1.5M operations, half allocations
  and half frees.
- **Sizes:** 16, 91, 57, 123 and 187 bytes, allocated 2100 : 90 : 5 : 2 : 1
  times as often.
- **Columns:** the Region's size at the finish, with utilization (live bytes
  ÷ Region size) in parentheses.

| Workload | Trimming, no merging | No trimming, no merging (chosen) | Trimming + merging |
|---|---|---|---|
| All sizes freed equally often (2.92 MB live) | 6.95 MB (0.42), still growing | 3.21 MB (0.91) | 3.80 MB (0.77) |
| Long tails freed 1/20 as often (5.11 MB live) | 7.01 MB (0.73) | 6.55 MB (0.78) | 6.49 MB (0.79) |

Without trimming, each class mostly reuses its own freed blocks, so the
Region stays close to the live data. Trimming leaks whenever trimmed sizes churn.
These runs are small (a few MB), and which blocks get freed is made up.

### Real churn

**Setup:**
- **Initial set:** the allocator's share of the UTXO set at height 967,404.
  It was rebuilt from a dump at 977,404 by taking out outputs created after
  967,404 and putting back outputs spent after it.
- **Sampling:** 1 in 8 transactions, chosen by txid, so an output's creation
  and its spend are sampled together.
- **Initial layout:** allocated in creation order with no frees, so it starts
  compact.
- **Replay:** every output created or spent by an allocator user in the
  10,000 blocks 967,405–977,404 (about 10 weeks), in block order: 2.38M
  events.
- **Consistency:** no spend was missing its output and no output was created
  twice, so the dump and the blocks agree.

**Events in the sample (multiply by 8 for the whole chain):**

| | Created | Spent |
|---|---|---|
| 16-byte tails (P2TR, P2WSH, P2PK) | 1,095,871 | 1,278,473 |
| Long scripts | 506 | 9,430 |

Most long-script spends were 71- and 137-byte multisig created in 2014–2015
(median creation height 328,108). New long scripts
were mostly 105-byte multisig, about 2,800 in 10 weeks across the whole
chain.

**Region size in the sample:**

| Policy | Region at 967,404 | Region at 977,404 | Live at 977,404 | Utilization |
|---|---|---|---|---|
| No trimming, no merging (chosen) | 157.5 MB | 157.5 MB | 144.2 MB | 0.915 |
| No trimming + merging | 157.5 MB | 157.5 MB | 144.2 MB | 0.915 |
| Trimming, no merging | 147.9 MB | 148.0 MB | 144.2 MB | 0.975 |
| Trimming + merging | 147.9 MB | 148.0 MB | 144.2 MB | 0.975 |

- **Almost no growth in any policy:** the Region grew by about 0.1 MB (two
  pages). The set shrank by 2.5% over the window, so freed blocks served
  nearly every new allocation.
- **Trimming saves 6%:** 9.5 MB in the sample, about 76 MB on the whole
  chain. It leaked nothing, because long scripts barely churn.
- **Merging changed nothing:** no merged block was ever needed.
- **Caveat:** the window had a shrinking set, so it didn't test a phase of
  growth.

## Appendix C: access paths and page counts

A page here is a 4 KiB page of stable memory, counted once per message
however often it's touched. The IC limits an update message to 2 GiB read
and 2 GiB written, and a query to 1 GiB read. The numbers are modeled
(random keys, arity-4 tries below a flat root), not measured. Two designs
are compared:
- **Linked:** the design of §9 (decided).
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
| Linked, a separate map for 20-byte payloads | 9.6 GB, or 10.6 GB with §9's larger roots |

The page counts below assume roots of 4^13 for the UTXO map and for one
address map. §9 chose larger ones (see "Root sizes" below), so the counts
are high by about 0.9 page per UTXO lookup and 0.4–0.5 page per address
lookup.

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

### 3. Adding a block (stage 3)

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
  single-round calls inline, or 8.5 linked (see "One round per call" in
  §9).

### 4. Undoing a block (reorg)

The block's log is replayed in reverse.

| Record | Steps | Inline | Linked |
|---|---|---|---|
| Added | Find and remove the entry (3.5). Linked also: unlink it, as the newest, from the old newest and the oldest (2); update the address (1), deleting it if empty (+3) | 3.5 | ≈ 7 |
| Removed | Re-insert the entry (2.5); inline's tail pointer is still valid, because tails are freed late. Linked also: find the address by key, re-creating it if deleted (3); find both neighbors by key (2 × 3.5); relink (0–1) | 2.5 | ≈ 13 |

- **Plus:** truncating the block's txids, about 3–4 pages per transaction,
  so about 11K per block. Dropping the per-block record costs nothing.
- **A block:** inline about 60K pages, linked about 150K, spread over
  messages by the undo cursor. Reorgs are rare.

### 5. Other paths

- **A block leaving the 100-block window:**
  - inline frees the late-freed tails, 1 page each, about 2–3K per block;
  - linked frees only the long scripts of deleted addresses, which is
    rare.
- **`/tx/:txid/status`:** a txid lookup and the header by height,
  5 pages.
- **`/block/:hash/txids`:** a sequential read by index, about 27 pages
  for 3,150 txids.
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
    and about 70,000 (about 19.5 hours) linked.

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
| Can wait until after stage 1 | yes | no | no |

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
    because a re-inserted entry lands on a new leaf and the leaf indexes
    saved in the log go stale.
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
| | **4^14 (§9)** | **1.84 GB** | **2.64 / 1.52** |
| | 4^15 | 4.54 GB | 2.19 / 1.14 |
| Addresses with 20-byte payloads, 50.8M | 4^12 | 0.57 GB | 3.72 / 2.54 |
| | 4^13 | 0.55 GB | 2.76 / 1.62 |
| | **4^14 (§9)** | **1.17 GB** | **2.23 / 1.18** |
| Other addresses, 9.0M | 4^12 | 0.11 GB | 2.59 / 1.47 |
| | **4^13 (§9)** | **0.28 GB** | **2.17 / 1.13** |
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
    it reaches in about 4 years at about 166M a year.

### Summary

- **Decided (2026-12-05):** the explorer serves address queries, so §9
  uses linked, the best design for them. It's the smallest, the cheapest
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
