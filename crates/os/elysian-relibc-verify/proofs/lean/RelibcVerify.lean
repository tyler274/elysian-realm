/-
  Core-only Lean 4 formal invariants for `elysian-relibc-verify` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def PAGE_SIZE_4K : Nat := 4096
def MAX_RPATH_LEN : Nat := 256
def MAX_SYMVER_ENTRIES : Nat := 1024

inductive RelocKind where
  | abs64
  | relative
  | abs32
deriving DecidableEq

def relocWidth : RelocKind → Nat
  | .abs64 => 8
  | .relative => 8
  | .abs32 => 4

def validateRelocation (offset : Nat) (kind : RelocKind) (symIndex mappedLen symCount : Nat) : Bool :=
  let w := relocWidth kind
  decide (offset % w = 0 ∧ offset + w <= mappedLen ∧ (kind == .relative ∨ symIndex < symCount))

def isValidRpathLen (len : Nat) : Bool :=
  decide (0 < len ∧ len <= MAX_RPATH_LEN)

theorem reloc_width_positive (k : RelocKind) :
    relocWidth k = 4 ∨ relocWidth k = 8 := by
  cases k <;> simp [relocWidth]

theorem accepted_reloc_in_bounds (offset : Nat) (kind : RelocKind) (symIndex mappedLen symCount : Nat)
    (h : validateRelocation offset kind symIndex mappedLen symCount = true) :
    offset + relocWidth kind <= mappedLen := by
  simp only [validateRelocation, decide_eq_true_eq] at h
  exact h.2.1

theorem accepted_non_relative_sym_in_bounds (offset symIndex mappedLen symCount : Nat)
    (h : validateRelocation offset .abs64 symIndex mappedLen symCount = true) :
    symIndex < symCount := by
  simp only [validateRelocation, decide_eq_true_eq] at h
  rcases h.2.2 with hrel | hsym
  · cases hrel
  · exact hsym

theorem empty_or_oversize_rpath_rejected :
    isValidRpathLen 0 = false ∧ isValidRpathLen (MAX_RPATH_LEN + 1) = false := by
  decide

theorem relibc_verify_bounds_positive :
    PAGE_SIZE_4K = 4096 ∧ 0 < MAX_RPATH_LEN ∧ 0 < MAX_SYMVER_ENTRIES := by
  decide
