/-
  Core-only Lean 4 formal invariants for `elynix-rs-dsl` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_DRV_ARGS : Nat := 128
def DSL_EPOCH_SHIFT : Nat := 32
def DSL_EPOCH_MASK : Nat := 0x7FFFFFFF
def DSL_COUNT_MASK : Nat := 0xFFFFFFFF

def isPciAllowed (vendor device : Nat) : Bool :=
  decide (¬ (vendor = 0x144d ∧ (device = 0xa80a ∨ device = 0xa80c)))

def validateArgsCount (count : Nat) : Bool :=
  decide (count <= MAX_DRV_ARGS)

theorem samsung_a80a_denied :
    isPciAllowed 0x144d 0xa80a = false := by
  decide

theorem samsung_a80c_denied :
    isPciAllowed 0x144d 0xa80c = false := by
  decide

theorem other_vendor_allowed (vendor device : Nat) (h : vendor ≠ 0x144d) :
    isPciAllowed vendor device = true := by
  simp [isPciAllowed, h]

theorem args_above_max_rejected (count : Nat) (h : MAX_DRV_ARGS < count) :
    validateArgsCount count = false := by
  have hnot : ¬ (count <= MAX_DRV_ARGS) := by omega
  simp [validateArgsCount, hnot]

theorem dsl_latch_constants_consistent :
    DSL_EPOCH_SHIFT = 32 ∧ DSL_EPOCH_MASK < DSL_COUNT_MASK := by
  decide
