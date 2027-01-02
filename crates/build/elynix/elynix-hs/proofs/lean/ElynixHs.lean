/-
  Core-only Lean 4 formal invariants for `elynix-hs` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MIN_GHC_MAJOR : Nat := 9
def MIN_GHC_MINOR : Nat := 12
def MAX_GHC_TIMEOUT_MS : Nat := 30000
def MAX_WIRE_BYTES : Nat := 262144
def MAX_JSON_DEPTH : Nat := 32
def MAX_STRING_BYTES : Nat := 4096
def MAX_JSON_NODES : Nat := 16384
def ORACLE_MISMATCH_SHIFT : Nat := 32
def ORACLE_MISMATCH_MASK : Nat := 0x7FFFFFFF
def ORACLE_VERIFIED_MASK : Nat := 0xFFFFFFFF

def isSupportedGhcVersion (major minor : Nat) : Bool :=
  decide (major > MIN_GHC_MAJOR ∨ (major = MIN_GHC_MAJOR ∧ minor >= MIN_GHC_MINOR))

def clampTimeoutMs (ms : Nat) : Nat :=
  if ms > MAX_GHC_TIMEOUT_MS then MAX_GHC_TIMEOUT_MS else ms

theorem min_ghc_supported :
    isSupportedGhcVersion MIN_GHC_MAJOR MIN_GHC_MINOR = true := by
  decide

theorem old_ghc_rejected (major minor : Nat) (h : major < MIN_GHC_MAJOR) :
    isSupportedGhcVersion major minor = false := by
  have hnot : ¬ (major > MIN_GHC_MAJOR ∨ (major = MIN_GHC_MAJOR ∧ minor >= MIN_GHC_MINOR)) := by
    omega
  simp [isSupportedGhcVersion, hnot]

theorem clamped_timeout_bounded (ms : Nat) :
    clampTimeoutMs ms <= MAX_GHC_TIMEOUT_MS := by
  unfold clampTimeoutMs
  split <;> omega

theorem hs_wire_limits_consistent :
    0 < MAX_JSON_DEPTH ∧
    MAX_STRING_BYTES < MAX_WIRE_BYTES ∧
    MAX_JSON_NODES < MAX_WIRE_BYTES ∧
    ORACLE_MISMATCH_SHIFT = 32 ∧
    ORACLE_MISMATCH_MASK < ORACLE_VERIFIED_MASK := by
  decide
