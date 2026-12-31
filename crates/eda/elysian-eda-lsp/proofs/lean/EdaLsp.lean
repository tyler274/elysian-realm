/-
  Core-only Lean 4 formal invariants for `elysian-eda-lsp` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_FORMAT_BYTES : Nat := 65536
def MAX_FORMAT_LINES : Nat := 4096
def MIN_CDC_SYNC_STAGES : Nat := 2
def LSP_PHASE_SHIFT : Nat := 8

def cdcSyncSafe (stages : Nat) : Bool :=
  decide (MIN_CDC_SYNC_STAGES <= stages)

def formatInputAllowed (bytes lines : Nat) : Bool :=
  decide (bytes <= MAX_FORMAT_BYTES) && decide (lines <= MAX_FORMAT_LINES)

theorem single_stage_cdc_unsafe :
    cdcSyncSafe 1 = false := by
  decide

theorem zero_stage_cdc_unsafe :
    cdcSyncSafe 0 = false := by
  decide

theorem two_plus_stage_cdc_safe (s : Nat) (h : MIN_CDC_SYNC_STAGES <= s) :
    cdcSyncSafe s = true := by
  simp [cdcSyncSafe, h]

theorem oversized_format_bytes_rejected (bytes lines : Nat)
    (h : MAX_FORMAT_BYTES < bytes) :
    formatInputAllowed bytes lines = false := by
  have hnot : ¬ (bytes <= MAX_FORMAT_BYTES) := by omega
  simp [formatInputAllowed, hnot]

theorem eda_lsp_limits_positive :
    0 < MAX_FORMAT_BYTES ∧ 0 < MAX_FORMAT_LINES ∧
    0 < MIN_CDC_SYNC_STAGES ∧ 0 < LSP_PHASE_SHIFT := by
  decide
