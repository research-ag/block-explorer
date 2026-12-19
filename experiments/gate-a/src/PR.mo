// Region accesses through the profiler (Prof.mo): each counts its pages
// and runs in bucket `b`.
import Region "mo:core/Region";

import Prof "Prof";

module {
  type R = Region.Region;

  public func loadNat8(p : Prof.Prof, b : Nat, r : R, off : Nat64) : Nat8 {
    Prof.touch(p, b, r, off, 1, false);
    let v = Region.loadNat8(r, off);
    Prof.leave(p);
    v;
  };

  public func storeNat8(p : Prof.Prof, b : Nat, r : R, off : Nat64, x : Nat8) {
    Prof.touch(p, b, r, off, 1, true);
    Region.storeNat8(r, off, x);
    Prof.leave(p);
  };

  public func loadNat16(p : Prof.Prof, b : Nat, r : R, off : Nat64) : Nat16 {
    Prof.touch(p, b, r, off, 2, false);
    let v = Region.loadNat16(r, off);
    Prof.leave(p);
    v;
  };

  public func loadNat32(p : Prof.Prof, b : Nat, r : R, off : Nat64) : Nat32 {
    Prof.touch(p, b, r, off, 4, false);
    let v = Region.loadNat32(r, off);
    Prof.leave(p);
    v;
  };

  public func loadNat64(p : Prof.Prof, b : Nat, r : R, off : Nat64) : Nat64 {
    Prof.touch(p, b, r, off, 8, false);
    let v = Region.loadNat64(r, off);
    Prof.leave(p);
    v;
  };

  public func loadBlob(p : Prof.Prof, b : Nat, r : R, off : Nat64, n : Nat) : Blob {
    Prof.touch(p, b, r, off, n, false);
    let v = Region.loadBlob(r, off, n);
    Prof.leave(p);
    v;
  };

  public func storeNat16(p : Prof.Prof, b : Nat, r : R, off : Nat64, x : Nat16) {
    Prof.touch(p, b, r, off, 2, true);
    Region.storeNat16(r, off, x);
    Prof.leave(p);
  };

  public func storeNat32(p : Prof.Prof, b : Nat, r : R, off : Nat64, x : Nat32) {
    Prof.touch(p, b, r, off, 4, true);
    Region.storeNat32(r, off, x);
    Prof.leave(p);
  };

  public func storeNat64(p : Prof.Prof, b : Nat, r : R, off : Nat64, x : Nat64) {
    Prof.touch(p, b, r, off, 8, true);
    Region.storeNat64(r, off, x);
    Prof.leave(p);
  };

  public func storeBlob(p : Prof.Prof, b : Nat, r : R, off : Nat64, x : Blob) {
    Prof.touch(p, b, r, off, x.size(), true);
    Region.storeBlob(r, off, x);
    Prof.leave(p);
  };
};
