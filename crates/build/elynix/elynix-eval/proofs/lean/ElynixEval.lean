/-
  Core-only Lean 4 formal invariants for `elynix-eval` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_JSON_DEPTH : Nat := 128

def ctxUnion (a b : Nat) : Nat :=
  a ||| b

def ctxContains (mask flag : Nat) : Bool :=
  decide (mask &&& flag = flag)

def isValidJsonDepth (depth : Nat) : Bool :=
  decide (depth <= MAX_JSON_DEPTH)

theorem ctx_union_comm (a b : Nat) :
    ctxUnion a b = ctxUnion b a := by
  unfold ctxUnion
  exact Nat.or_comm a b

theorem ctx_union_assoc (a b c : Nat) :
    ctxUnion (ctxUnion a b) c = ctxUnion a (ctxUnion b c) := by
  unfold ctxUnion
  exact Nat.or_assoc a b c

theorem ctx_empty_contains_zero :
    ctxContains 0 0 = true := by
  decide

theorem json_depth_limit_enforced (d : Nat) (h : MAX_JSON_DEPTH < d) :
    isValidJsonDepth d = false := by
  have hnot : ¬ (d <= MAX_JSON_DEPTH) := by omega
  simp [isValidJsonDepth, hnot]
