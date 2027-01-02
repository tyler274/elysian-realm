/-
  Core-only Lean 4 formal invariants for `elysian-oracle` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def swapDeadlockGatePass (deadlocks oomErrors completedOps : Nat) : Bool :=
  decide (deadlocks = 0 ∧ oomErrors = 0 ∧ 0 < completedOps)

theorem deadlock_fails_gate (d o c : Nat) (h : 0 < d) :
    swapDeadlockGatePass d o c = false := by
  have hnot : ¬ (d = 0 ∧ o = 0 ∧ 0 < c) := by omega
  simp [swapDeadlockGatePass, hnot]

theorem oom_error_fails_gate (d o c : Nat) (h : 0 < o) :
    swapDeadlockGatePass d o c = false := by
  have hnot : ¬ (d = 0 ∧ o = 0 ∧ 0 < c) := by omega
  simp [swapDeadlockGatePass, hnot]

theorem zero_ops_fails_gate (d o : Nat) :
    swapDeadlockGatePass d o 0 = false := by
  simp [swapDeadlockGatePass]

theorem gate_pass_implies_clean_progress (d o c : Nat)
    (h : swapDeadlockGatePass d o c = true) :
    d = 0 ∧ o = 0 ∧ 0 < c := by
  simp only [swapDeadlockGatePass, decide_eq_true_eq] at h
  exact h
