/-
  Core-only Lean 4 formal invariants for `elynix-rs-dsl` (M48.2, DAB-3293).
  Zero external imports; core logic only.
-/

def MAX_DRV_ARGS : Nat := 128

def isPciAllowed (vendor device : Nat) : Bool :=
  !(vendor == 0x144d && (device == 0xa80a || device == 0xa80c))

inductive IfdState where
  | zeroIfd
  | hasIfd
  deriving DecidableEq

def canLowerZeroIfd (st : IfdState) : Bool :=
  st == IfdState.zeroIfd

def validateArgsCount (n : Nat) : Bool :=
  n <= MAX_DRV_ARGS

theorem max_drv_args_positive :
    MAX_DRV_ARGS > 0 := by
  decide

theorem samsung_a80a_blocked :
    isPciAllowed 0x144d 0xa80a = false := rfl

theorem samsung_a80c_blocked :
    isPciAllowed 0x144d 0xa80c = false := rfl

theorem amd_igpu_allowed :
    isPciAllowed 0x1002 0x13c0 = true := rfl

theorem zero_ifd_can_lower :
    canLowerZeroIfd IfdState.zeroIfd = true := rfl

theorem has_ifd_cannot_lower_zero_ifd :
    canLowerZeroIfd IfdState.hasIfd = false := rfl

theorem args_over_cap_rejected :
    validateArgsCount 129 = false := rfl

theorem dsl_fault_bit_absorbing (nextFault : Bool) :
    (true || nextFault) = true := rfl
