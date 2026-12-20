// For headers_test only: two `push_headers` calls to Gate from a canister
// beside it, the second once Gate's tip has gone down (Gate undid a block
// of the undo the first started). An ingress message can't land between
// two blocks of an undo: PocketIC runs a whole short undo in the round
// that starts it. A canister's call goes in between Gate's own messages.
// For `two`, the relay must be one of Gate's feeders. And `one`: a
// stranger's call from a canister, which `inspect` doesn't see.
import Error "mo:core/Error";
import Principal "mo:core/Principal";

persistent actor {
  type Gate = actor {
    push_headers : shared [Blob] -> async { taken : Nat; switched : Nat };
    chain_state : shared query () -> async { tip : { height : Nat; hash : Blob } };
  };

  // One `push_headers` call: the headers Gate took, or why the call failed.
  public func one(gate : Principal, raws : [Blob]) : async { #ok : Nat; #err : Text } {
    let g : Gate = actor (Principal.toText(gate));
    try { #ok((await g.push_headers(raws)).taken) } catch (e) #err(Error.message(e));
  };

  // `first`, then, once Gate's tip is below its height before `first`,
  // `second`: those two heights, and whether each call switched Gate's
  // heaviest chain. After 100 looks at Gate's tip, `second` goes anyway.
  public func two(gate : Principal, first : [Blob], second : [Blob]) : async {
    before : Nat;
    sent : Nat;
    switched : (Nat, Nat);
  } {
    let g : Gate = actor (Principal.toText(gate));
    let before = (await g.chain_state()).tip.height;
    let a = await g.push_headers(first);
    var sent = before;
    var looks = 0;
    while (sent >= before and looks < 100) {
      sent := (await g.chain_state()).tip.height;
      looks += 1;
    };
    let b = await g.push_headers(second);
    { before; sent; switched = (a.switched, b.switched) };
  };
};
