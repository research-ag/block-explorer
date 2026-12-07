// Inline actor migration: drops the stable `cyclesPerCall`, the cycle budget
// of the removed `import_next` (the pull from the IC's Bitcoin canister).
// Headers only arrive by push now, and the canister makes no outgoing calls.
//
// Nothing else changes; every other stable variable passes through.
//
// Delete this file and the `(with migration = ...)` clause in main.mo once
// the upgrade has run on mainnet.

module {

  public func run(_ : { var cyclesPerCall : Nat }) : {} = {};

};
