#!/usr/bin/env python3
"""Generates the two page-cost canisters, identical but for the address type.

  python3 gen.py            # writes page32.wat and page64.wat
  wat2wasm page32.wat -o page32.wasm
  wat2wasm --enable-memory64 page64.wat -o page64.wasm

Each update method takes a Candid `nat32` n, touches n distinct 64 KiB pages
and replies with a Candid `nat64`: the instructions between two reads of
`ic0.performance_counter(0)` around the loop. Nothing else runs in the loop.

  heap_read n        load 4 bytes from each of n heap pages (written in setup)
  heap_write n       store 4 bytes into each of n heap pages (written in setup)
  heap_read_fresh n  load from n heap pages that were never written
  stable_read n      stable64_read 8 bytes from each of n stable pages (written in setup)
  stable_write n     stable64_write 8 bytes into each of n stable pages (written in setup)
  stable_read_fresh n  stable64_read from n stable pages that were never written
  loop n             the loop alone, no memory access (the baseline)
  setup              writes every page of the written regions once; grows stable memory

The same methods also exist as queries, with a `q_` prefix (`q_heap_read`...).
`balance` (query) returns the low 64 bits of the canister's cycle balance.

Layout (wasm pages of 64 KiB): page 0 holds the argument, reply and scratch
bytes. Heap pages 16 .. 16+N are written in setup, 16+N .. 16+2N never are.
Stable pages 0 .. N are written in setup, N .. 2N never are.
"""

N = 1024  # pages per region; n must be at most N
BASE_W = 16 * 65536  # first written heap page
BASE_F = (16 + N) * 65536  # first fresh heap page
MEM_PAGES = 16 + 2 * N + 1

TEMPLATE = r"""
(module
  (import "ic0" "msg_arg_data_copy" (func $arg_copy (param {A} {A} {A})))
  (import "ic0" "msg_reply_data_append" (func $reply_append (param {A} {A})))
  (import "ic0" "msg_reply" (func $reply))
  (import "ic0" "performance_counter" (func $perf (param i32) (result i64)))
  (import "ic0" "stable64_grow" (func $sgrow (param i64) (result i64)))
  (import "ic0" "stable64_size" (func $ssize (result i64)))
  (import "ic0" "stable64_read" (func $sread (param i64 i64 i64)))
  (import "ic0" "stable64_write" (func $swrite (param i64 i64 i64)))
  (import "ic0" "canister_cycle_balance128" (func $balance128 (param {A})))

  (memory {MEMDECL} {MEM_PAGES})
  ;; Candid header of a nat64 reply at 64: "DIDL" 0 types, 1 value, nat64 (0x78).
  (data ({A}.const 64) "DIDL\00\01\78")
  (global $sink (mut i32) (i32.const 0))

  ;; The n of the Candid nat32 argument: "DIDL" 00 01 79 <4 bytes>.
  (func $arg_n (result {A})
    (call $arg_copy ({A}.const 0) ({A}.const 0) ({A}.const 11))
    ({LOAD_N} ({A}.const 7)))

  ;; Reply with the nat64 v.
  (func $reply_nat64 (param $v i64)
    (i64.store ({A}.const 71) (local.get $v))
    (call $reply_append ({A}.const 64) ({A}.const 15))
    (call $reply))

  ;; Byte address in heap page i of a region starting at base.
  (func $page_addr (param $base {A}) (param $i {A}) (result {A})
    ({A}.add (local.get $base) ({A}.mul (local.get $i) ({A}.const 65536))))

  (func $heap_read_at (param $base {A})
    (local $n {A}) (local $i {A}) (local $t0 i64) (local $acc i32)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) (local.get $n)))
      (local.set $acc (i32.add (local.get $acc)
        (i32.load (call $page_addr (local.get $base) (local.get $i)))))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (global.set $sink (local.get $acc))
    (call $reply_nat64 (local.get $t0)))

  (func $heap_write_at (param $base {A})
    (local $n {A}) (local $i {A}) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) (local.get $n)))
      (i32.store (call $page_addr (local.get $base) (local.get $i)) ({WRAP_I} (local.get $i)))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $stable_read_at (param $base i64)
    (local $n {A}) (local $i {A}) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) (local.get $n)))
      ;; 8 bytes from stable page base+i into scratch at 128.
      (call $sread (i64.const 128)
        (i64.add (local.get $base) (i64.mul ({TO64} (local.get $i)) (i64.const 65536)))
        (i64.const 8))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $stable_write_at (param $base i64)
    (local $n {A}) (local $i {A}) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) (local.get $n)))
      (call $swrite
        (i64.add (local.get $base) (i64.mul ({TO64} (local.get $i)) (i64.const 65536)))
        (i64.const 128) (i64.const 8))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $loop_only
    (local $n {A}) (local $i {A}) (local $t0 i64) (local $acc {A})
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) (local.get $n)))
      (local.set $acc ({A}.add (local.get $acc) (call $page_addr (i{BITS}.const 0) (local.get $i))))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (global.set $sink ({WRAP_I} (local.get $acc)))
    (call $reply_nat64 (local.get $t0)))

  (func $heap_read (export "canister_update heap_read") (call $heap_read_at ({A}.const {BASE_W})))
  (func $heap_write (export "canister_update heap_write") (call $heap_write_at ({A}.const {BASE_W})))
  (func $heap_read_fresh (export "canister_update heap_read_fresh") (call $heap_read_at ({A}.const {BASE_F})))
  (func $stable_read (export "canister_update stable_read") (call $stable_read_at (i64.const 0)))
  (func $stable_write (export "canister_update stable_write") (call $stable_write_at (i64.const 0)))
  (func $stable_read_fresh (export "canister_update stable_read_fresh") (call $stable_read_at (i64.const {SBASE_F})))
  (func $loop (export "canister_update loop") (call $loop_only))

  (func (export "canister_query q_heap_read") (call $heap_read_at ({A}.const {BASE_W})))
  (func (export "canister_query q_heap_read_fresh") (call $heap_read_at ({A}.const {BASE_F})))
  (func (export "canister_query q_stable_read") (call $stable_read_at (i64.const 0)))
  (func (export "canister_query q_stable_read_fresh") (call $stable_read_at (i64.const {SBASE_F})))
  (func (export "canister_query q_loop") (call $loop_only))

  ;; Grows stable memory to 2N+1 pages and writes the first N stable pages and
  ;; the N written heap pages once, so that both exist in the page map.
  (func (export "canister_update setup")
    (local $i {A}) (local $t0 i64)
    (local.set $t0 (call $perf (i32.const 0)))
    (if (i64.lt_u (call $ssize) (i64.const {SPAGES}))
      (then (drop (call $sgrow (i64.sub (i64.const {SPAGES}) (call $ssize))))))
    (i64.store (i32.const 0) (i64.const 0x0123456789abcdef))
    (block $done (loop $l
      (br_if $done ({A}.ge_u (local.get $i) ({A}.const {N})))
      (i32.store (call $page_addr ({A}.const {BASE_W}) (local.get $i)) ({WRAP_I} (local.get $i)))
      (call $swrite (i64.mul ({TO64} (local.get $i)) (i64.const 65536)) (i64.const 0) (i64.const 8))
      (local.set $i ({A}.add (local.get $i) ({A}.const 1)))
      (br $l)))
    (call $reply_nat64 (i64.sub (call $perf (i32.const 0)) (local.get $t0))))

  (func (export "canister_query balance")
    (call $balance128 ({A}.const 256))
    (call $reply_nat64 (i64.load ({A}.const 256))))
)
"""


def render(bits):
    a = "i%d" % bits
    sub = {
        "A": a,
        "BITS": str(bits),
        "MEMDECL": "i64" if bits == 64 else "",
        "MEM_PAGES": str(MEM_PAGES),
        "LOAD_N": "i32.load" if bits == 32 else "i64.load32_u",
        "WRAP_I": "" if bits == 32 else "i32.wrap_i64",
        "TO64": "i64.extend_i32_u" if bits == 32 else "",
        "BASE_W": str(BASE_W),
        "BASE_F": str(BASE_F),
        "SBASE_F": str(N * 65536),
        "SPAGES": str(2 * N + 1),
        "N": str(N),
    }
    out = TEMPLATE
    for k, v in sub.items():
        out = out.replace("{%s}" % k, v)
    # `(i32.const 0)` as an address in setup's i64.store: make it the address type.
    out = out.replace("(i64.store (i32.const 0)", "(i64.store (%s.const 0)" % a)
    # Empty wrappers such as `( (local.get $i))` are fine in WAT folded form only
    # with an instruction; drop them.
    out = out.replace("( (local.get", "((local.get").replace("((local.get $i))", "(local.get $i)")
    out = out.replace("((local.get $acc))", "(local.get $acc)")
    return out


if __name__ == "__main__":
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    for bits in (32, 64):
        with open(os.path.join(here, "page%d.wat" % bits), "w") as f:
            f.write(render(bits))
