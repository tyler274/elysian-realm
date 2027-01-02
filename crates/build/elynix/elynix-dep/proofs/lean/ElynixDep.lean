/-
  Core-only Lean 4 formal invariants for `elynix-dep` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_UNIVERSE_LEVEL : Nat := 8
def MAX_NBE_STEPS : Nat := 4096
def MAX_DEPTH : Nat := 128
def MAX_AST_NODES : Nat := 8192
def MAX_SOURCE_BYTES : Nat := 262144
def MAX_TOKENS : Nat := 32768
def DEP_EPOCH_SHIFT : Nat := 32
def DEP_EPOCH_MASK : Nat := 0x7FFFFFFF
def DEP_HITS_MASK : Nat := 0xFFFFFFFF

inductive Mult where
  | zero
  | one
  | omega
deriving DecidableEq

def mAdd : Mult → Mult → Mult
  | .zero, q => q
  | q, .zero => q
  | .one, .one => .omega
  | .omega, _ => .omega
  | _, .omega => .omega

def mMul : Mult → Mult → Mult
  | .zero, _ => .zero
  | _, .zero => .zero
  | .one, q => q
  | q, .one => q
  | .omega, .omega => .omega

def allowsUsage : Mult → Mult → Bool
  | .zero, .zero => true
  | .one, .one => true
  | .omega, _ => true
  | _, _ => false

theorem mult_add_comm (a b : Mult) :
    mAdd a b = mAdd b a := by
  cases a <;> cases b <;> decide

theorem mult_add_assoc (a b c : Mult) :
    mAdd (mAdd a b) c = mAdd a (mAdd b c) := by
  cases a <;> cases b <;> cases c <;> decide

theorem mult_mul_comm (a b : Mult) :
    mMul a b = mMul b a := by
  cases a <;> cases b <;> decide

theorem mult_left_distrib (a b c : Mult) :
    mMul a (mAdd b c) = mAdd (mMul a b) (mMul a c) := by
  cases a <;> cases b <;> cases c <;> decide

theorem linear_rejects_erased_and_omega :
    allowsUsage .one .zero = false ∧ allowsUsage .one .omega = false := by
  decide

theorem omega_allows_all (u : Mult) :
    allowsUsage .omega u = true := by
  cases u <;> decide

theorem dep_limits_and_latch_masks_positive :
    0 < MAX_UNIVERSE_LEVEL ∧
    0 < MAX_NBE_STEPS ∧
    0 < MAX_DEPTH ∧
    0 < MAX_AST_NODES ∧
    MAX_TOKENS < MAX_SOURCE_BYTES ∧
    DEP_EPOCH_SHIFT = 32 ∧
    DEP_EPOCH_MASK < DEP_HITS_MASK := by
  decide
