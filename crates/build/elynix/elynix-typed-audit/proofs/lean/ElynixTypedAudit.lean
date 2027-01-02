/-
  Core-only Lean 4 formal invariants for `elynix-typed-audit` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_AUDIT_LSP_HEADERS : Nat := 64
def MAX_AUDIT_LSP_LINE_BYTES : Nat := 4096
def AUDIT_COUNT_MASK : Nat := 0xFFFFFFFF
def AUDIT_EPOCH_SHIFT : Nat := 32
def AUDIT_EPOCH_MASK : Nat := 0x7FFFFFFF

def checkLspHeaderBounds (headerCount maxLineBytes : Nat) : Bool :=
  decide (headerCount <= MAX_AUDIT_LSP_HEADERS ∧ maxLineBytes <= MAX_AUDIT_LSP_LINE_BYTES)

theorem header_count_overflow_rejected (cnt line : Nat) (h : MAX_AUDIT_LSP_HEADERS < cnt) :
    checkLspHeaderBounds cnt line = false := by
  have hnot : ¬ (cnt <= MAX_AUDIT_LSP_HEADERS ∧ line <= MAX_AUDIT_LSP_LINE_BYTES) := by omega
  simp [checkLspHeaderBounds, hnot]

theorem line_bytes_overflow_rejected (cnt line : Nat) (h : MAX_AUDIT_LSP_LINE_BYTES < line) :
    checkLspHeaderBounds cnt line = false := by
  have hnot : ¬ (cnt <= MAX_AUDIT_LSP_HEADERS ∧ line <= MAX_AUDIT_LSP_LINE_BYTES) := by omega
  simp [checkLspHeaderBounds, hnot]

theorem exact_header_bounds_accepted :
    checkLspHeaderBounds MAX_AUDIT_LSP_HEADERS MAX_AUDIT_LSP_LINE_BYTES = true := by
  decide

theorem audit_latch_masks_consistent :
    AUDIT_EPOCH_SHIFT = 32 ∧ AUDIT_EPOCH_MASK < AUDIT_COUNT_MASK := by
  decide
