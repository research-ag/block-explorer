// Region access costs, the same source for wasm32 (moc 1.x, --legacy-persistence)
// and wasm64 (moc 2.x, EOP). `op(kind, k, seed)` does k accesses in one message
// and returns the instructions between two performance-counter reads around
// them. Offsets come from a 64-bit LCG, so the k accesses land on k distinct
// pages of the region (with PAGES = 4,096 and k <= 100, a few may share).
//
// kinds:
//   0  the LCG alone (the baseline)
//   1  Region.loadNat64 at a random page
//   2  Region.storeNat64 at a random page
//   3  Region.loadBlob of 32 bytes at a random page
//   4  Region.storeBlob of 32 bytes at a random page
//   5  Region.loadNat64 within one page (page charge once per message)
//   6  Region.loadBlob of 32 bytes within one page
//   7  a hash-table probe: loadBlob 32 bytes at a random page, then compare
//      its first 8 bytes with a Nat64 (Blob indexing), as a lookup would
import Prim "mo:⛔";
import Region "mo:core/Region";

persistent actor {
  let PAGES : Nat64 = 4096; // 256 MiB
  let region = Region.new();

  public func setup() : async Nat64 {
    let have = Region.size(region);
    if (have < PAGES) ignore Region.grow(region, PAGES - have);
    Region.size(region);
  };

  public func op(kind : Nat, k : Nat, seed : Nat64) : async Nat64 {
    let key : Blob = "\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f\10\11\12\13\14\15\16\17\18\19\1a\1b\1c\1d\1e\1f";
    var s : Nat64 = seed;
    var acc : Nat64 = 0;
    var hits : Nat = 0;
    let t0 = Prim.performanceCounter(0);
    var i = 0;
    while (i < k) {
      s := s *% 6364136223846793005 +% 1442695040888963407;
      let page = (s >> 40) % PAGES;
      let within = ((s >> 8) & 0xfff8) % 65_496; // 8-aligned, room for 40 bytes
      let off = page * 65_536 + within;
      switch kind {
        case 0 { acc +%= off };
        case 1 { acc +%= Region.loadNat64(region, off) };
        case 2 { Region.storeNat64(region, off, s) };
        case 3 { acc +%= Prim.natToNat64(Region.loadBlob(region, off, 32).size()) };
        case 4 { Region.storeBlob(region, off, key) };
        case 5 { acc +%= Region.loadNat64(region, within) };
        case 6 { acc +%= Prim.natToNat64(Region.loadBlob(region, within, 32).size()) };
        case 7 {
          let b = Region.loadBlob(region, off, 32);
          if (b[0] == key[0] and b[1] == key[1] and b[2] == key[2] and b[3] == key[3]) hits += 1;
        };
        case _ {};
      };
      i += 1;
    };
    let t1 = Prim.performanceCounter(0);
    if (acc == 1 and hits == 7) Prim.debugPrint("never");
    t1 - t0;
  };
};
