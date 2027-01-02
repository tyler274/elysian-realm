/-
  Core-only Lean 4 formal invariants for `elynix-typed-ir` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_PATH_BYTES : Nat := 1024
def MAX_MODULE_DRVS : Nat := 256
def MAX_INPUT_REFS : Nat := 256
def MAX_ENV_VARS : Nat := 256
def MAX_OUTPUTS : Nat := 16
def LOWERING_EPOCH_SHIFT : Nat := 32
def LOWERING_EPOCH_MASK : Nat := 0x7FFFFFFF
def LOWERING_COUNT_MASK : Nat := 0xFFFFFFFF

def isPciDenied (vendor device : Nat) : Bool :=
  decide (vendor = 0x144d ∧ (device = 0xa80a ∨ device = 0xa80c))

def isValidOutputCount (cnt : Nat) : Bool :=
  decide (0 < cnt ∧ cnt <= MAX_OUTPUTS)

theorem denied_samsung_nvme_controllers :
    isPciDenied 0x144d 0xa80a = true ∧ isPciDenied 0x144d 0xa80c = true := by
  decide

theorem non_samsung_vendor_not_denied (vendor device : Nat) (h : vendor ≠ 0x144d) :
    isPciDenied vendor device = false := by
  simp [isPciDenied, h]

theorem zero_or_excess_outputs_rejected :
    isValidOutputCount 0 = false ∧ isValidOutputCount (MAX_OUTPUTS + 1) = false := by
  decide

theorem typed_ir_limits_and_masks_consistent :
    0 < MAX_OUTPUTS ∧
    MAX_OUTPUTS < MAX_MODULE_DRVS ∧
    MAX_INPUT_REFS = MAX_ENV_VARS ∧
    MAX_MODULE_DRVS < MAX_PATH_BYTES ∧
    LOWERING_EPOCH_SHIFT = 32 ∧
    LOWERING_EPOCH_MASK < LOWERING_COUNT_MASK := by
  decide
