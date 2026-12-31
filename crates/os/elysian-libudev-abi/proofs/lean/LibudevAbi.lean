/-
  Core-only Lean 4 formal invariants for `elysian-libudev-abi` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_HANDLES : Nat := 1024
def MAX_CSTR_BYTES : Nat := 4096
def MAX_ARENA_STRINGS : Nat := 1024
def ABI_EPOCH_STEP : Nat := 1
def DEFAULT_LOG_PRIORITY : Nat := 3

def handleSlotAllowed (liveHandles : Nat) : Bool :=
  decide (liveHandles < MAX_HANDLES)

def cstrLenAllowed (len : Nat) : Bool :=
  decide (len < MAX_CSTR_BYTES)

theorem handle_cap_blocks_at_max :
    handleSlotAllowed MAX_HANDLES = false := by
  decide

theorem handle_cap_blocks_above_max (n : Nat) (h : MAX_HANDLES <= n) :
    handleSlotAllowed n = false := by
  have hnot : ¬ (n < MAX_HANDLES) := by omega
  simp [handleSlotAllowed, hnot]

theorem cstr_nul_room_preserved (len : Nat) (h : cstrLenAllowed len = true) :
    len + 1 <= MAX_CSTR_BYTES := by
  unfold cstrLenAllowed at h
  simp only [decide_eq_true_eq] at h
  omega

theorem libudev_limits_positive :
    0 < MAX_HANDLES ∧ 0 < MAX_CSTR_BYTES ∧ 0 < MAX_ARENA_STRINGS ∧
    0 < ABI_EPOCH_STEP ∧ DEFAULT_LOG_PRIORITY <= 7 := by
  decide
