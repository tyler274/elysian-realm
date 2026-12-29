/-
  Core Lean 4 formal model for M53.2 (DAB-3454): elysian-dev-qa.
-/

namespace M53_2DevQa

def MAX_SCORE_BP : Nat := 10000
def SUITE_COUNT : Nat := 6

structure QaLatchState where
  faulted : Bool
  completed : Bool
  epoch : Nat

def packValid (s : QaLatchState) : Bool :=
  !(s.faulted && s.completed)

def latchFault (s : QaLatchState) : QaLatchState :=
  { faulted := true, completed := false, epoch := s.epoch }

def tryComplete (s : QaLatchState) : QaLatchState :=
  if s.faulted || s.completed then s else { s with completed := true }

def computeScoreBp (passed total : Nat) : Nat :=
  if total == 0 then
    0
  else
    let clamped := if passed > total then total else passed
    (clamped * MAX_SCORE_BP) / total

theorem fault_latch_absorbs_and_clears_complete (s : QaLatchState) :
    (latchFault s).faulted = true ∧ (latchFault s).completed = false := by
  simp [latchFault]

theorem fault_latch_preserves_epoch (s : QaLatchState) :
    (latchFault s).epoch = s.epoch := by
  rfl

theorem complete_after_fault_is_noop (s : QaLatchState) :
    tryComplete (latchFault s) = latchFault s := by
  simp [tryComplete, latchFault]

theorem score_zero_total : computeScoreBp 5 0 = 0 := by
  decide

theorem score_full_six_suites : computeScoreBp SUITE_COUNT SUITE_COUNT = MAX_SCORE_BP := by
  decide

theorem score_half_six_suites : computeScoreBp 3 SUITE_COUNT = 5000 := by
  decide

theorem score_clamps_above_total (passed total : Nat) (h : total > 0) (hp : passed ≥ total) :
    computeScoreBp passed total = MAX_SCORE_BP := by
  simp [computeScoreBp, Nat.ne_of_gt h]
  have hcl : (if passed > total then total else passed) = total := by
    split <;> omega
  rw [hcl]
  exact Nat.mul_div_cancel_left MAX_SCORE_BP h

theorem pack_valid_after_fault (s : QaLatchState) : packValid (latchFault s) = true := by
  simp [packValid, latchFault]

end M53_2DevQa
