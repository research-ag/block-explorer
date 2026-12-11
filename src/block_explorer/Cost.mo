/// What the canister's update messages cost, by source of work: counters
/// for `/metrics`, to read the cycles by source over a day without an
/// upgrade (rates in Grafana). Per source:
///   - `cost_messages_total`: the message parts measured (a method's
///     message, and each message after an `await`);
///   - `cost_instructions_total`: their instructions (`performanceCounter`
///     0 at each part's end: the argument's decoding included, the reply's
///     encoding and the garbage collection after it not);
///   - `cost_allocation_bytes_total`: the heap they allocated
///     (`rts_total_allocation`), the garbage collection's pressure;
///   - `cost_gc_instructions_total`: the garbage collection that ran at
///     the end of their messages, read at the start of the next part
///     measured (`rts_collector_instructions`, taken when it and
///     `rts_mutator_instructions` changed since the last reading);
///   - `cost_argument_bytes_total`: their arguments' bytes, for the ingress
///     fee (the blobs' sizes, without Candid's few bytes around them).
/// And the verifier: `verifier_calls_total`, `verifier_checks_total` and
/// `verifier_cycles_paid_total` (what `verify_paid` kept of the deposit).
///
/// Cycles follow from these at the IC's prices: per message, per
/// instruction, per ingress byte; storage from the memory size. Transient,
/// as the tracker they're in: an upgrade starts them at 0.
import Array "mo:core/Array";
import PT "mo:promtracker";
import Prim "mo:⛔";

module {
  public type Source = {
    #header; // push_header, push_header_hex, push_headers
    #txids; // push_body, push_body_chunk, push_bodies
    #coinbase; // push_coinbases_backfill, push_fork_coinbase
    #wtxids; // push_wtxids
    #raw; // push_raw
    #apply; // a step of the chain that applies (a self-call)
    #chain; // the chain's own messages between steps
    #reentry; // a re-entry batch's message, up to the verifier call
    #reentryCallback; // its messages after the verifier answers
    #mempool; // push_mempool, up to the verifier call
    #mempoolCallback; // its messages after the verifier answers
    #load; // load_chunk
    #other; // resume, and anything not measured
  };

  let SOURCES : [Source] = [#header, #txids, #coinbase, #wtxids, #raw, #apply, #chain, #reentry, #reentryCallback, #mempool, #mempoolCallback, #load, #other];

  public func name(s : Source) : Text = switch s {
    case (#header) "header";
    case (#txids) "txids";
    case (#coinbase) "coinbase";
    case (#wtxids) "wtxids";
    case (#raw) "raw";
    case (#apply) "apply";
    case (#chain) "chain";
    case (#reentry) "reentry";
    case (#reentryCallback) "reentry_callback";
    case (#mempool) "mempool";
    case (#mempoolCallback) "mempool_callback";
    case (#load) "load";
    case (#other) "other";
  };

  func index(s : Source) : Nat = switch s {
    case (#header) 0;
    case (#txids) 1;
    case (#coinbase) 2;
    case (#wtxids) 3;
    case (#raw) 4;
    case (#apply) 5;
    case (#chain) 6;
    case (#reentry) 7;
    case (#reentryCallback) 8;
    case (#mempool) 9;
    case (#mempoolCallback) 10;
    case (#load) 11;
    case (#other) 12;
  };

  type Counters = {
    messages : PT.Counter;
    instructions : PT.Counter;
    allocation : PT.Counter;
    gc : PT.Counter;
    argument : PT.Counter;
  };

  /// Where a part began: the instruction counter then (0 at a method's
  /// start, so that the argument's decoding counts) and the allocation.
  public type Part = { instructions : Nat; allocation : Nat };

  /// A method measured across its awaits (`begin`, `pause` before each
  /// await, `resume` after it, `end`): the part running, its source, its
  /// argument bytes (the first part's), and at the last pause the
  /// instruction counter and the offset (see Meter).
  public type Measure = {
    var part : Part;
    var source : Source;
    var argumentBytes : Nat;
    var paused : Nat;
    var offset : Nat;
  };

  // `instructions`: the message's instruction counter so far
  // (`performanceCounter(0)`; a test's own outside the IC). `offset`: the
  // call context's counter less the message's (`performanceCounter(1)`
  // less `(0)`), the instructions of the call context's earlier messages:
  // the same within a message, and higher in each new one.
  public class Meter(tracker : PT.Tracker, instructions : () -> Nat, offset : () -> Nat) {
    let counters : [Counters] = SOURCES.map<Source, Counters>(
      func s {
        let l = [("source", name(s))];
        {
          messages = tracker.newCounter("cost_messages_total", l);
          instructions = tracker.newCounter("cost_instructions_total", l);
          allocation = tracker.newCounter("cost_allocation_bytes_total", l);
          gc = tracker.newCounter("cost_gc_instructions_total", l);
          argument = tracker.newCounter("cost_argument_bytes_total", l);
        };
      }
    );
    let verifierCalls = tracker.newCounter("verifier_calls_total", []);
    let verifierChecks = tracker.newCounter("verifier_checks_total", []);
    let verifierPaid = tracker.newCounter("verifier_cycles_paid_total", []);

    // The garbage collector's last reading, and the source of the last
    // part measured: the collection at the end of its message is its.
    var lastGc : (Nat, Nat) = (0, 0);
    var lastSource : Source = #other;

    func seeGc() {
      let now = (Prim.rts_collector_instructions(), Prim.rts_mutator_instructions());
      if (now != lastGc) {
        lastGc := now;
        counters[index(lastSource)].gc.add(now.0);
      };
    };

    /// At a method's start (`entry`), or right after an `await`.
    public func start(entry : Bool) : Part {
      seeGc();
      {
        instructions = if entry 0 else instructions();
        allocation = Prim.rts_total_allocation();
      };
    };

    /// At the part's end: before an `await`, or the method's end.
    public func stop(p : Part, s : Source, argumentBytes : Nat) {
      let c = counters[index(s)];
      c.messages.add(1);
      c.instructions.add(instructions() - p.instructions : Nat);
      c.allocation.add(Prim.rts_total_allocation() - p.allocation : Nat);
      c.argument.add(argumentBytes);
      lastSource := s;
    };

    /// `stop`, then `x`: for a method's return.
    public func stopped<T>(p : Part, s : Source, argumentBytes : Nat, x : T) : T {
      stop(p, s, argumentBytes);
      x;
    };

    /// A method's measure, from its start, as `s`.
    public func begin(s : Source) : Measure = {
      var part = start(true);
      var source = s;
      var argumentBytes = 0;
      var paused = 0;
      var offset = 0;
    };

    /// Before an `await`: the part ends.
    public func pause(m : Measure) {
      stop(m.part, m.source, m.argumentBytes);
      m.argumentBytes := 0;
      m.paused := instructions();
      m.offset := offset();
    };

    /// After the `await`, a part as `s`: in a new message (the offset went
    /// up), from its start, the callback's setup and the reply's decoding
    /// included; in the same one (the await didn't yield), from the pause.
    public func resume(m : Measure, s : Source) {
      seeGc();
      m.part := {
        instructions = if (offset() > m.offset) 0 else m.paused;
        allocation = Prim.rts_total_allocation();
      };
      m.source := s;
    };

    /// At the method's return.
    public func end(m : Measure) = stop(m.part, m.source, m.argumentBytes);

    /// `end`, then `x`.
    public func ended<T>(m : Measure, x : T) : T {
      end(m);
      x;
    };

    /// A call of `verify_paid` with `checks` checks, sent.
    public func verifierCall(checks : Nat) {
      verifierCalls.add(1);
      verifierChecks.add(checks);
    };

    /// What a `verify_paid` call kept of `deposit`, `refunded` coming back.
    public func verifierKept(deposit : Nat, refunded : Nat) {
      if (deposit > refunded) verifierPaid.add(deposit - refunded : Nat);
    };
  };
};
