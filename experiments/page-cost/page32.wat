
(module
  (import "ic0" "msg_arg_data_copy" (func $arg_copy (param i32 i32 i32)))
  (import "ic0" "msg_reply_data_append" (func $reply_append (param i32 i32)))
  (import "ic0" "msg_reply" (func $reply))
  (import "ic0" "performance_counter" (func $perf (param i32) (result i64)))
  (import "ic0" "stable64_grow" (func $sgrow (param i64) (result i64)))
  (import "ic0" "stable64_size" (func $ssize (result i64)))
  (import "ic0" "stable64_read" (func $sread (param i64 i64 i64)))
  (import "ic0" "stable64_write" (func $swrite (param i64 i64 i64)))
  (import "ic0" "canister_cycle_balance128" (func $balance128 (param i32)))

  (memory  2065)
  ;; Candid header of a nat64 reply at 64: "DIDL" 0 types, 1 value, nat64 (0x78).
  (data (i32.const 64) "DIDL\00\01\78")
  (global $sink (mut i32) (i32.const 0))

  ;; The n of the Candid nat32 argument: "DIDL" 00 01 79 <4 bytes>.
  (func $arg_n (result i32)
    (call $arg_copy (i32.const 0) (i32.const 0) (i32.const 11))
    (i32.load (i32.const 7)))

  ;; Reply with the nat64 v.
  (func $reply_nat64 (param $v i64)
    (i64.store (i32.const 71) (local.get $v))
    (call $reply_append (i32.const 64) (i32.const 15))
    (call $reply))

  ;; Byte address in heap page i of a region starting at base.
  (func $page_addr (param $base i32) (param $i i32) (result i32)
    (i32.add (local.get $base) (i32.mul (local.get $i) (i32.const 65536))))

  (func $heap_read_at (param $base i32)
    (local $n i32) (local $i i32) (local $t0 i64) (local $acc i32)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $acc (i32.add (local.get $acc)
        (i32.load (call $page_addr (local.get $base) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (global.set $sink (local.get $acc))
    (call $reply_nat64 (local.get $t0)))

  (func $heap_write_at (param $base i32)
    (local $n i32) (local $i i32) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store (call $page_addr (local.get $base) (local.get $i)) (local.get $i))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $stable_read_at (param $base i64)
    (local $n i32) (local $i i32) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      ;; 8 bytes from stable page base+i into scratch at 128.
      (call $sread (i64.const 128)
        (i64.add (local.get $base) (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const 65536)))
        (i64.const 8))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $stable_write_at (param $base i64)
    (local $n i32) (local $i i32) (local $t0 i64)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (call $swrite
        (i64.add (local.get $base) (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const 65536)))
        (i64.const 128) (i64.const 8))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (call $reply_nat64 (local.get $t0)))

  (func $loop_only
    (local $n i32) (local $i i32) (local $t0 i64) (local $acc i32)
    (local.set $n (call $arg_n))
    (local.set $t0 (call $perf (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $acc (i32.add (local.get $acc) (call $page_addr (i32.const 0) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.set $t0 (i64.sub (call $perf (i32.const 0)) (local.get $t0)))
    (global.set $sink (local.get $acc))
    (call $reply_nat64 (local.get $t0)))

  (func $heap_read (export "canister_update heap_read") (call $heap_read_at (i32.const 1048576)))
  (func $heap_write (export "canister_update heap_write") (call $heap_write_at (i32.const 1048576)))
  (func $heap_read_fresh (export "canister_update heap_read_fresh") (call $heap_read_at (i32.const 68157440)))
  (func $stable_read (export "canister_update stable_read") (call $stable_read_at (i64.const 0)))
  (func $stable_write (export "canister_update stable_write") (call $stable_write_at (i64.const 0)))
  (func $stable_read_fresh (export "canister_update stable_read_fresh") (call $stable_read_at (i64.const 67108864)))
  (func $loop (export "canister_update loop") (call $loop_only))

  (func (export "canister_query q_heap_read") (call $heap_read_at (i32.const 1048576)))
  (func (export "canister_query q_heap_read_fresh") (call $heap_read_at (i32.const 68157440)))
  (func (export "canister_query q_stable_read") (call $stable_read_at (i64.const 0)))
  (func (export "canister_query q_stable_read_fresh") (call $stable_read_at (i64.const 67108864)))
  (func (export "canister_query q_loop") (call $loop_only))

  ;; Grows stable memory to 2N+1 pages and writes the first N stable pages and
  ;; the N written heap pages once, so that both exist in the page map.
  (func (export "canister_update setup")
    (local $i i32) (local $t0 i64)
    (local.set $t0 (call $perf (i32.const 0)))
    (if (i64.lt_u (call $ssize) (i64.const 2049))
      (then (drop (call $sgrow (i64.sub (i64.const 2049) (call $ssize))))))
    (i64.store (i32.const 0) (i64.const 0x0123456789abcdef))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (i32.const 1024)))
      (i32.store (call $page_addr (i32.const 1048576) (local.get $i)) (local.get $i))
      (call $swrite (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const 65536)) (i64.const 0) (i64.const 8))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $reply_nat64 (i64.sub (call $perf (i32.const 0)) (local.get $t0))))

  (func (export "canister_query balance")
    (call $balance128 (i32.const 256))
    (call $reply_nat64 (i64.load (i32.const 256))))
)
