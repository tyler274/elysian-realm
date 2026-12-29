/-
  Core-only Lean 4 mechanization of `elysian-simpipe-oracle` invariants
  (`DAB-3443`, Milestone M51.5). Zero `sorry`, zero external imports.
-/

namespace M51_5SimpipeOracle

def PRESET_COUNT : Nat := 4
def SCHEMA_VERSION : Nat := 1
def MIN_TIMEOUT_SECS : Nat := 1
def MAX_TIMEOUT_SECS : Nat := 300
def MIN_OUTPUT_BYTES : Nat := 256
def MAX_OUTPUT_BYTES : Nat := 1048576
def MAX_PATH_LEN : Nat := 256
def MAX_ENV_ALLOWLIST : Nat := 0
def MAX_IPC_MILLI_DRIFT : Nat := 1
def ORACLE_READY_BIT : Nat := 1
def ORACLE_FAULT_BIT : Nat := 2
def ORACLE_EPOCH_STEP : Nat := 4

theorem timeout_bounds_ordered : MIN_TIMEOUT_SECS ≤ MAX_TIMEOUT_SECS := by
  decide

theorem output_bounds_ordered : MIN_OUTPUT_BYTES ≤ MAX_OUTPUT_BYTES := by
  decide

theorem env_allowlist_empty : MAX_ENV_ALLOWLIST = 0 := by
  rfl

theorem preset_count_positive : 0 < PRESET_COUNT := by
  decide

theorem ipc_milli_zero_insns (cycles : Nat) : (0 * 1000) / cycles = 0 := by
  simp

theorem budget_transitive
    (cycles max1 max2 : Nat)
    (h1 : cycles ≤ max1)
    (h2 : max1 ≤ max2) :
    cycles ≤ max2 := by
  exact Nat.le_trans h1 h2

theorem fault_bit_absorbs (state : Nat) :
    Nat.testBit (state ||| ORACLE_FAULT_BIT) 1 = true := by
  rw [Nat.testBit_or]
  have hf : Nat.testBit ORACLE_FAULT_BIT 1 = true := by decide
  rw [hf]
  exact Bool.or_eq_true _ _ |>.mpr (Or.inr rfl)

theorem ready_preserves_fault (state : Nat)
    (hf : Nat.testBit state 1 = true) :
    Nat.testBit (state ||| ORACLE_READY_BIT) 1 = true := by
  rw [Nat.testBit_or, hf]
  exact Bool.or_eq_true _ _ |>.mpr (Or.inl rfl)

#print axioms timeout_bounds_ordered
#print axioms output_bounds_ordered
#print axioms env_allowlist_empty
#print axioms preset_count_positive
#print axioms ipc_milli_zero_insns
#print axioms budget_transitive
#print axioms fault_bit_absorbs
#print axioms ready_preserves_fault

end M51_5SimpipeOracle
