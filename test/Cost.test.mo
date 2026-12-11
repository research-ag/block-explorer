// @testmode wasi
// Tests for the cost counters by source (Cost.mo): what a part adds to its
// source's counters, the verifier's counters, and their rendering for
// `/metrics` (names with `_total`, a `source` label).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Iter "mo:core/Iter";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import PT "mo:promtracker";
import Cost "../src/block_explorer/Cost";

// The tracker's metrics as text lines, `name{labels} value` (rendering
// the exposition reads the time, which a test outside the IC can't).
func render(tracker : PT.Tracker) : Text {
  var t = "";
  for ((name, labels, v) in tracker.toValue().read().values()) {
    t #= name # (if (labels == "") "" else "{" # labels # "}") # " " # v.toText() # "\n";
  };
  t;
};

// The value of the metric line that starts with `prefix` (name and labels).
func value(text : Text, prefix : Text) : Nat {
  for (line in text.split(#char '\n')) {
    if (line.startsWith(#text(prefix # " "))) {
      let parts = line.split(#char ' ').toArray();
      switch (Nat.fromText(parts[1])) {
        case (?n) return n;
        case null Runtime.trap("not a number: " # line);
      };
    };
  };
  Runtime.trap("no metric " # prefix # " in:\n" # text);
};

suite(
  "Cost",
  func() {
    test(
      "a part counts a message, its argument bytes and its allocation",
      func() {
        let tracker = PT.Tracker.new();
        var counter = 0;
        var offset = 0;
        let meter = Cost.Meter(tracker, func() = counter, func() = offset);
        let p = meter.start(true);
        counter := 700;
        // Allocate something the part can see.
        let a = Array.tabulate<Nat>(1000, func i = i);
        assert a.size() == 1000;
        meter.stop(p, #mempool, 1234);
        // After an await, the part starts at the counter then.
        counter := 50;
        let q = meter.start(false);
        counter := 80;
        meter.stop(q, #mempoolCallback, 0);
        let t = render(tracker);
        assert value(t, "cost_messages_total{source=\"mempool\"}") == 1;
        assert value(t, "cost_argument_bytes_total{source=\"mempool\"}") == 1234;
        assert value(t, "cost_allocation_bytes_total{source=\"mempool\"}") >= 8000;
        assert value(t, "cost_instructions_total{source=\"mempool\"}") == 700;
        assert value(t, "cost_messages_total{source=\"mempool_callback\"}") == 1;
        assert value(t, "cost_instructions_total{source=\"mempool_callback\"}") == 30;
        assert value(t, "cost_messages_total{source=\"apply\"}") == 0;
        // Every source is rendered, at 0 until used.
        for (s in ["header", "txids", "coinbase", "wtxids", "raw", "apply", "chain", "reentry", "reentry_callback", "load", "other"].values()) {
          assert value(t, "cost_instructions_total{source=\"" # s # "\"}") == 0;
          ignore value(t, "cost_gc_instructions_total{source=\"" # s # "\"}");
        };
      },
    );
    test(
      "the verifier: calls, checks, and what it kept of the deposit",
      func() {
        let tracker = PT.Tracker.new();
        let meter = Cost.Meter(tracker, func() = 0, func() = 0);
        meter.verifierCall(3);
        meter.verifierCall(5);
        meter.verifierKept(5_000_000_000, 4_900_000_000);
        meter.verifierKept(5_000_000_000, 4_950_000_000);
        // A refund of all of it, or more, keeps nothing.
        meter.verifierKept(5_000_000_000, 5_000_000_000);
        let t = render(tracker);
        assert value(t, "verifier_calls_total") == 2;
        assert value(t, "verifier_checks_total") == 8;
        assert value(t, "verifier_cycles_paid_total") == 150_000_000;
      },
    );
    test(
      "stopped: a return measured, its value passed on",
      func() {
        let tracker = PT.Tracker.new();
        var counter = 0;
        var offset = 0;
        let meter = Cost.Meter(tracker, func() = counter, func() = offset);
        let p = meter.start(true);
        counter := 40;
        let r : { #err : Text } = meter.stopped(p, #header, 81, #err "refused");
        assert r == #err "refused";
        let t = render(tracker);
        assert value(t, "cost_messages_total{source=\"header\"}") == 1;
        assert value(t, "cost_instructions_total{source=\"header\"}") == 40;
        assert value(t, "cost_argument_bytes_total{source=\"header\"}") == 81;
      },
    );
    test(
      "a measure across awaits: a new message from its start, the same one from the pause",
      func() {
        let tracker = PT.Tracker.new();
        var counter = 0;
        var offset = 0;
        let meter = Cost.Meter(tracker, func() = counter, func() = offset);
        let m = meter.begin(#mempool);
        m.argumentBytes := 500;
        counter := 100;
        meter.pause(m);
        // A new message (the offset up by the last one's 130), its counter
        // below the pause's: from its start.
        offset += 130;
        counter := 20;
        meter.resume(m, #mempoolCallback);
        counter := 50;
        meter.pause(m);
        // Another new message, its counter at or above the pause's (its
        // setup took that long): still from its start.
        offset += 60;
        counter := 70;
        meter.resume(m, #mempoolCallback);
        counter := 80;
        meter.pause(m);
        // The same message (the await didn't yield): from the pause.
        counter := 95;
        meter.resume(m, #mempoolCallback);
        counter := 110;
        let r = meter.ended(m, 7);
        assert r == 7;
        let t = render(tracker);
        assert value(t, "cost_messages_total{source=\"mempool\"}") == 1;
        assert value(t, "cost_instructions_total{source=\"mempool\"}") == 100;
        assert value(t, "cost_argument_bytes_total{source=\"mempool\"}") == 500;
        assert value(t, "cost_messages_total{source=\"mempool_callback\"}") == 3;
        // 50, then 80, then 110 - 80.
        assert value(t, "cost_instructions_total{source=\"mempool_callback\"}") == 160;
        assert value(t, "cost_argument_bytes_total{source=\"mempool_callback\"}") == 0;
      },
    );
    test(
      "source names",
      func() {
        assert Cost.name(#reentryCallback) == "reentry_callback";
        assert Cost.name(#mempoolCallback) == "mempool_callback";
        assert Cost.name(#header) == "header";
      },
    );
  },
);
