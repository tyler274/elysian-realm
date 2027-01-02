/-
  Core-only Lean 4 formal invariants for `elysian-proof-referee` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_JSON_DEPTH : Nat := 128
def MAX_EXPR_DEPTH : Nat := 256

def isValidJsonDepth (depth : Nat) : Bool :=
  decide (depth <= MAX_JSON_DEPTH)

def isValidExprDepth (depth : Nat) : Bool :=
  decide (depth <= MAX_EXPR_DEPTH)

theorem json_depth_fits_in_expr_depth :
    0 < MAX_JSON_DEPTH ∧ MAX_JSON_DEPTH <= MAX_EXPR_DEPTH := by
  decide

theorem json_depth_overflow_rejected (d : Nat) (h : MAX_JSON_DEPTH < d) :
    isValidJsonDepth d = false := by
  have hnot : ¬ (d <= MAX_JSON_DEPTH) := by omega
  simp [isValidJsonDepth, hnot]

theorem expr_depth_overflow_rejected (d : Nat) (h : MAX_EXPR_DEPTH < d) :
    isValidExprDepth d = false := by
  have hnot : ¬ (d <= MAX_EXPR_DEPTH) := by omega
  simp [isValidExprDepth, hnot]

theorem valid_json_depth_implies_valid_expr_depth (d : Nat) (h : isValidJsonDepth d = true) :
    isValidExprDepth d = true := by
  simp only [isValidJsonDepth, decide_eq_true_eq] at h
  simp only [isValidExprDepth, decide_eq_true_eq]
  unfold MAX_JSON_DEPTH MAX_EXPR_DEPTH at *
  omega
