// Gate A: the events Mempool.applied takes, as block_explorer's
// BlockEngine.mo reports them. The prototype's block apply sends the same.
module {
  public type Apply = {
    #spend : (Nat, Blob, Nat);
    #tx : { f : Nat; pos : Nat; hash : Blob; height : Nat; rbf : Bool };
    #finish;
    #undo;
    #undone : { hash : Blob; height : Nat; txCount : Nat; inProgress : ?Nat };
  };
};
