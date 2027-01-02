/-
  Core-only Lean 4 formal invariants for `elynix-lang` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def DEFAULT_MAX_DEPTH : Nat := 128

def spanMerge (s1 e1 s2 e2 : Nat) : Nat × Nat :=
  (min s1 s2, max e1 e2)

def parserDepthAllowed (depth maxDepth : Nat) : Bool :=
  decide (depth <= maxDepth)

theorem span_merge_comm (s1 e1 s2 e2 : Nat) :
    spanMerge s1 e1 s2 e2 = spanMerge s2 e2 s1 e1 := by
  unfold spanMerge
  exact Prod.ext (Nat.min_comm s1 s2) (Nat.max_comm e1 e2)

theorem span_merge_covers_both (s1 e1 s2 e2 : Nat) :
    (spanMerge s1 e1 s2 e2).1 <= s1 ∧
    (spanMerge s1 e1 s2 e2).1 <= s2 ∧
    e1 <= (spanMerge s1 e1 s2 e2).2 ∧
    e2 <= (spanMerge s1 e1 s2 e2).2 := by
  unfold spanMerge
  omega

theorem parser_depth_overflow_rejected (d maxD : Nat) (h : maxD < d) :
    parserDepthAllowed d maxD = false := by
  have hnot : ¬ (d <= maxD) := by omega
  simp [parserDepthAllowed, hnot]

theorem default_max_depth_positive :
    0 < DEFAULT_MAX_DEPTH := by
  decide
