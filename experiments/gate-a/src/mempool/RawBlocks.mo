// Gate A: what Mempool.mo reads of block_explorer's RawBlocks.mo, with
// the same names. `newest` is the tip; the bytes are those of the block
// being applied (stripped: no witnesses, so no wtxids).
module {
  public type State = {
    var newest : ?(Blob, Nat);
    var applying : ?{ hash : Blob; raws : [Blob] };
  };

  public func new() : State = { var newest = null; var applying = null };

  public func txBytes(self : State, hash : Blob, pos : Nat) : ?Blob = switch (self.applying) {
    case (?a) if (a.hash == hash and pos < a.raws.size()) ?a.raws[pos] else null;
    case null null;
  };

  public func wtxidAt(self : State, hash : Blob, pos : Nat) : ?Blob { ignore (self, hash, pos); null };
};
