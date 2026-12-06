;; Example WebAssembly Text Format (WAT) custom Admit wall implementing
;; `aep:extension-wall/wall@2.9.0` with zero host or WASI imports.
;;
;; Closes `ext.wat.no_bulk_export` whenever the envelope JSON contains
;; the substring `bulk_export`; opens otherwise.

(component
  (core module $m
    (memory (export "memory") 1)
    ;; Static UTF-8 data layout:
    ;;   1024: wall id "ext.wat.no_bulk_export" (22 bytes)
    ;;   1088: closed reason "envelope contains forbidden bulk_export action" (46 bytes)
    ;;   1152: needle "bulk_export" (11 bytes)
    ;;   1200: Canonical ABI return area (20 bytes)
    ;;   1280: bump allocator cursor initialized to 4096 (0x00001000 LE)
    (data (i32.const 1024) "ext.wat.no_bulk_export")
    (data (i32.const 1088) "envelope contains forbidden bulk_export action")
    (data (i32.const 1152) "bulk_export")
    (data (i32.const 1280) "\00\10\00\00")

    (func (export "cabi_realloc") (param $old i32) (param $old_len i32) (param $align i32) (param $new_len i32) (result i32)
      (local $ptr i32)
      (local.set $ptr (i32.load (i32.const 1280)))
      (i32.store (i32.const 1280) (i32.add (local.get $ptr) (i32.and (i32.add (local.get $new_len) (i32.const 7)) (i32.const -8))))
      (local.get $ptr)
    )

    ;; Return 1 if [ptr .. ptr + len) contains "bulk_export" (11 bytes at offset 1152).
    (func $contains_needle (param $ptr i32) (param $len i32) (result i32)
      (local $i i32)
      (local $j i32)
      (local $limit i32)
      (if (i32.lt_u (local.get $len) (i32.const 11))
        (then (return (i32.const 0)))
      )
      (local.set $limit (i32.sub (local.get $len) (i32.const 11)))
      (block $done
        (loop $outer
          (local.set $j (i32.const 0))
          (block $mismatch
            (loop $inner
              (if (i32.ne
                    (i32.load8_u (i32.add (local.get $ptr) (i32.add (local.get $i) (local.get $j))))
                    (i32.load8_u (i32.add (i32.const 1152) (local.get $j))))
                (then (br $mismatch))
              )
              (local.set $j (i32.add (local.get $j) (i32.const 1)))
              (br_if $inner (i32.lt_u (local.get $j) (i32.const 11)))
              (return (i32.const 1))
            )
          )
          (br_if $done (i32.ge_u (local.get $i) (local.get $limit)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $outer)
        )
      )
      (i32.const 0)
    )

    ;; Canonical ABI layout for record wall-verdict { id: string, closed: bool, reason: string }:
    ;;   offset  0: id ptr (i32)
    ;;   offset  4: id len (i32)
    ;;   offset  8: closed (u8)
    ;;   offset 12: reason ptr (i32)
    ;;   offset 16: reason len (i32)
    (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
      (local $hit i32)
      (local.set $hit (call $contains_needle (local.get $ptr) (local.get $len)))
      (i32.store (i32.const 1200) (i32.const 1024))
      (i32.store (i32.const 1204) (i32.const 22))
      (i32.store8 (i32.const 1208) (local.get $hit))
      (if (local.get $hit)
        (then
          (i32.store (i32.const 1212) (i32.const 1088))
          (i32.store (i32.const 1216) (i32.const 46))
        )
        (else
          (i32.store (i32.const 1212) (i32.const 1088))
          (i32.store (i32.const 1216) (i32.const 0))
        )
      )
      (i32.const 1200)
    )
  )

  (core instance $i (instantiate $m))

  (type $verdict (record (field "id" string) (field "closed" bool) (field "reason" string)))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "cabi_realloc" (core func $realloc))
  (alias core export $i "evaluate" (core func $core_eval))

  (func $eval (param "envelope-json" string) (result $verdict)
    (canon lift (core func $core_eval) (memory $mem) (realloc $realloc))
  )

  (instance $wall_iface
    (export "wall-verdict" (type $verdict))
    (export "evaluate" (func $eval))
  )
  (export "aep:extension-wall/wall@2.9.0" (instance $wall_iface))
)
