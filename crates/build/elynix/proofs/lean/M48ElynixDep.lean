/-
  Core-only Lean 4 formal invariants for `elynix-dep` (M48.3, DAB-3294).
  Zero external imports, zero `sorry`/`admit`, zero custom axioms.
-/

namespace M48ElynixDep

def MAX_UNIVERSE_LEVEL : Nat := 8
def MAX_NBE_STEPS : Nat := 4096
def MAX_DEPTH : Nat := 128
def MAX_ROW_FIELDS : Nat := 64
def MAX_OPEN_DOCS : Nat := 64

inductive Mult where
  | zero
  | one
  | omega
  deriving DecidableEq

def multAdd : Mult → Mult → Mult
  | .zero, q => q
  | q, .zero => q
  | .one, .one => .omega
  | .omega, _ => .omega
  | _, .omega => .omega

def multMul : Mult → Mult → Mult
  | .zero, _ => .zero
  | _, .zero => .zero
  | .one, q => q
  | q, .one => q
  | .omega, .omega => .omega

def allowsUsage : Mult → Mult → Bool
  | .zero, .zero => true
  | .zero, _ => false
  | .one, .one => true
  | .one, _ => false
  | .omega, _ => true

def clampBudget (limit : Nat) : Nat :=
  if limit > MAX_NBE_STEPS then MAX_NBE_STEPS else limit

theorem multAdd_comm (a b : Mult) : multAdd a b = multAdd b a := by
  cases a <;> cases b <;> rfl

theorem multAdd_assoc (a b c : Mult) : multAdd (multAdd a b) c = multAdd a (multAdd b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem multMul_comm (a b : Mult) : multMul a b = multMul b a := by
  cases a <;> cases b <;> rfl

theorem multMul_one_left (a : Mult) : multMul .one a = a := by
  cases a <;> rfl

theorem multMul_zero_absorbs (a : Mult) : multMul .zero a = .zero ∧ multMul a .zero = .zero := by
  cases a <;> exact ⟨rfl, rfl⟩

theorem allowsUsage_zero_iff (u : Mult) : allowsUsage .zero u = true ↔ u = .zero := by
  cases u <;> simp [allowsUsage]

theorem allowsUsage_one_iff (u : Mult) : allowsUsage .one u = true ↔ u = .one := by
  cases u <;> simp [allowsUsage]

theorem allowsUsage_omega_true (u : Mult) : allowsUsage .omega u = true := by
  cases u <;> rfl

theorem clampBudget_le_max (n : Nat) : clampBudget n ≤ MAX_NBE_STEPS := by
  unfold clampBudget
  split
  · exact Nat.le_refl _
  · exact Nat.le_of_not_gt ‹_›

theorem fault_bit_absorbing (prev : Bool) : (prev || true) = true := by
  cases prev <;> rfl

end M48ElynixDep
