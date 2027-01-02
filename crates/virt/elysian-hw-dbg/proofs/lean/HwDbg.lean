/-
  Core-only Lean 4 formal invariants for `elysian-hw-dbg` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_CTI_CHANNELS : Nat := 4
def MAX_DAP_FRAME_BYTES : Nat := 16384
def MAX_TAP_COUNT : Nat := 16
def MAX_BSDL_CELLS : Nat := 512
def MAX_FRAME_READBACK_BYTES : Nat := 16777216

def isValidIdcode (idcode : Nat) : Bool :=
  decide (idcode ≠ 0 ∧ idcode ≠ 4294967295 ∧ idcode % 2 = 1)

def isValidCtiChannel (ch : Nat) : Bool :=
  decide (ch < MAX_CTI_CHANNELS)

def isValidTapCount (cnt : Nat) : Bool :=
  decide (0 < cnt ∧ cnt <= MAX_TAP_COUNT)

def isValidDapFrameLen (len : Nat) : Bool :=
  decide (0 < len ∧ len <= MAX_DAP_FRAME_BYTES)

theorem idcode_zero_and_all_ones_rejected :
    isValidIdcode 0 = false ∧ isValidIdcode 4294967295 = false := by
  decide

theorem idcode_even_rejected (id : Nat) (h : id % 2 = 0) :
    isValidIdcode id = false := by
  have hnot : ¬ (id ≠ 0 ∧ id ≠ 4294967295 ∧ id % 2 = 1) := by omega
  simp [isValidIdcode, hnot]

theorem cti_channel_oob_rejected (ch : Nat) (h : ch >= MAX_CTI_CHANNELS) :
    isValidCtiChannel ch = false := by
  have hnot : ¬ (ch < MAX_CTI_CHANNELS) := by omega
  simp [isValidCtiChannel, hnot]

theorem hw_dbg_limits_positive :
    isValidTapCount 1 = true ∧
    isValidTapCount 0 = false ∧
    isValidDapFrameLen 1 = true ∧
    MAX_DAP_FRAME_BYTES < MAX_FRAME_READBACK_BYTES ∧
    0 < MAX_BSDL_CELLS := by
  decide
