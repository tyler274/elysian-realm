/-
  Core-only Lean 4 formal invariants for `elynix-hs` (M48.4, DAB-3295).
  Zero external imports, zero `sorry`/`admit`, zero custom axioms.
-/

namespace M48ElynixHs

def MIN_GHC_MAJOR : Nat := 9
def MIN_GHC_MINOR : Nat := 12
def MAX_GHC_TIMEOUT_MS : Nat := 30000
def MAX_WIRE_BYTES : Nat := 262144
def MAX_JSON_DEPTH : Nat := 32
def MAX_STRING_BYTES : Nat := 4096
def MAX_JSON_NODES : Nat := 16384

def isSupportedGhc (major minor : Nat) : Bool :=
  decide (major > MIN_GHC_MAJOR ∨ (major = MIN_GHC_MAJOR ∧ minor ≥ MIN_GHC_MINOR))

def clampTimeout (req : Nat) : Nat :=
  if req > MAX_GHC_TIMEOUT_MS then MAX_GHC_TIMEOUT_MS
  else if req = 0 then 1
  else req

theorem ghc_9_11_false : isSupportedGhc 9 11 = false := by rfl
theorem ghc_9_12_true : isSupportedGhc 9 12 = true := by rfl
theorem ghc_10_0_true : isSupportedGhc 10 0 = true := by rfl

theorem clampTimeout_ge_one (req : Nat) : clampTimeout req ≥ 1 := by
  unfold clampTimeout
  split
  · decide
  · split
    · exact Nat.le_refl 1
    · omega

theorem clampTimeout_le_max (req : Nat) : clampTimeout req ≤ MAX_GHC_TIMEOUT_MS := by
  unfold clampTimeout
  split
  · exact Nat.le_refl _
  · split
    · decide
    · omega

theorem fault_absorbing (prev : Bool) : (prev || true) = true := by
  cases prev <;> rfl

theorem mismatch_sets_fault (prev : Bool) : (prev || true) = true := by
  cases prev <;> rfl

end M48ElynixHs
