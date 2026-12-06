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
Bitcoin UTXO set at height 977,370 (Appendix A of
[utxo-set-spec.md](utxo-set-spec.md)) and from simulations of a reference
model (appendix A).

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
  public func alloc(self : State, size : Nat) : Ptr;    // size >= 1; traps if the Region can't grow
  public func free(self : State, p : Ptr, size : Nat);  // size: exactly what was passed to alloc
  public func offset(p : Ptr) : Nat64;                  // byte offset in the Region = p * 16
  public func region(self : State) : Region;            // for Region.loadBlob / storeBlob at offset(p)
  public func stats(self : State) : Stats;              // section 4, for metrics
}
```

The first parameter is named `self` so that calls can use dot notation
(`state.alloc(size)`).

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
freed and reallocated (appendix A):
- A freed trimmed block comes back as smaller pieces, such as 64 + 32 for a
  96-byte tail.
- The next request of the original size can't use those pieces.

Replaying 10 weeks of real Bitcoin churn showed no such leak, because long
scripts are rarely created or spent (appendix A). For the UTXO set, trimming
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
    Appendix A of [utxo-set-spec.md](utxo-set-spec.md), plus a few large
    sizes (300 B, 9,986 B, 70,000 B).
  - Check the invariants periodically.
  - Write distinct bytes into every allocation and check them before each
    free.
  - A debug variant that tracks live blocks catches wrong sizes and double
    frees.
- **Churn measurement:**
  - Fill, then run 50/50 alloc/free.
  - Report the Region's size against the live bytes over time (utilization), to confirm
    appendix A on the real implementation.
- **Upgrade test:** state and contents survive a canister upgrade.
- **Benchmark:** instructions per `alloc` and `free`, cold and with warm free
  lists.

## 8. Costs

- **alloc:** at most 13 free-list checks and 12 splits (each split is one
  4-byte store), or one Region grow. Constant time.
- **free:** one 4-byte store, or k stores for a run of k pages.
- **Space:** no per-block overhead. The only waste is rounding up to the
  class size (up to half a block) and under one page per run.

## 9. First user: the UTXO set

The block explorer's UTXO set ([utxo-set-spec.md](utxo-set-spec.md)) keeps
its long scripts here: every output script of 33 to 10,000 bytes that
matches no template (bare multisig, uncompressed P2PK, non-standard),
allocated whole, once per address.
- **At height 978,844:** 2,572,352 distinct long scripts, 267 MB of script
  in 337 MB of blocks.
- **The largest allocation** is 10,000 bytes, class 10 (16 KiB). It never
  makes runs.
- **Frees come late:** a script is freed only when the block that deleted
  its address leaves the explorer's 100-block undo window. The explorer
  spreads frees over calls, since one block can leave up to about 24K.
- **The allocator holds nothing else.** Appendix A's simulations used an
  earlier layout, in which it also held the 16-byte tails of P2TR and P2WSH
  scripts, in a Region of about 1.2 GB. Section 5's figures for that Region
  (trimming's 76 MB, the bitmap's 9.5 MB) are from that layout. In the
  current one the Region holds about 0.34 GB.

## Appendix A: simulations of trimming and merging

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
