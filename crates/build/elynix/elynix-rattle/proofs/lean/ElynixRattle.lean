/-
  Core-only Lean 4 formal invariants for `elynix-rattle` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_SOURCE_BYTES : Nat := 131072
def MAX_SOURCE_LINES : Nat := 2048
def MAX_CONFIGS : Nat := 64
def MAX_FIELDS : Nat := 64
def MAX_CLAUSES : Nat := 32
def MAX_INPUT_SET : Nat := 64
def RATTLE_FAULT_BIT : Nat := 1
def RATTLE_EPOCH_SHIFT : Nat := 1
def RATTLE_EPOCH_MASK : Nat := 0x7FFFFFFF

def rattlePackLatch (epoch : Nat) (active fault : Bool) : Nat :=
  (if active then 4294967296 else 0) + ((epoch % (RATTLE_EPOCH_MASK + 1)) * 2) + (if fault then RATTLE_FAULT_BIT else 0)

def rattleLatchFault (word : Nat) : Bool :=
  decide (word % 2 = 1)

theorem fault_latch_sets_low_bit (epoch : Nat) (active : Bool) :
    rattleLatchFault (rattlePackLatch epoch active true) = true := by
  unfold rattleLatchFault rattlePackLatch RATTLE_FAULT_BIT
  cases active <;> simp <;> omega

theorem clean_latch_clears_low_bit (epoch : Nat) (active : Bool) :
    rattleLatchFault (rattlePackLatch epoch active false) = false := by
  unfold rattleLatchFault rattlePackLatch
  cases active <;> simp <;> omega

theorem rattle_limits_positive :
    0 < MAX_SOURCE_BYTES ∧
    MAX_SOURCE_LINES < MAX_SOURCE_BYTES ∧
    0 < MAX_CONFIGS ∧
    0 < MAX_FIELDS ∧
    0 < MAX_CLAUSES ∧
    0 < MAX_INPUT_SET ∧
    RATTLE_EPOCH_SHIFT = 1 := by
  decide
