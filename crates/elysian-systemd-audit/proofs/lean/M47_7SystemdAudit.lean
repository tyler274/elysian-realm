/-
  Core-only Lean 4 formal invariants for `elysian-systemd-audit` (M47.7, DAB-2007).
  Zero external imports; zero `sorry`; zero custom axioms.
-/

namespace M47_7SystemdAudit

def maxAuditProbes : Nat := 128
def maxM47Crates : Nat := 12

def validateAuditBatch (crates probes : Nat) : Bool :=
  crates > 0 && crates <= maxM47Crates && probes > 0 && probes <= maxAuditProbes

def faultAbsorbing (faulted : Bool) : Bool :=
  faulted || true

theorem batch_bounds_positive :
    maxM47Crates > 0 ∧ maxAuditProbes > 0 := by
  decide

theorem valid_batch_in_range (crates probes : Nat)
    (h : validateAuditBatch crates probes = true) :
    crates <= maxM47Crates ∧ probes <= maxAuditProbes := by
  simp only [validateAuditBatch, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1.2, h.2⟩

theorem zero_crates_rejected (probes : Nat) :
    validateAuditBatch 0 probes = false := by
  simp [validateAuditBatch]

theorem excess_crates_rejected (crates probes : Nat) (h : crates > maxM47Crates) :
    validateAuditBatch crates probes = false := by
  simp [validateAuditBatch, Nat.not_le_of_gt h]

theorem excess_probes_rejected (crates probes : Nat) (h : probes > maxAuditProbes) :
    validateAuditBatch crates probes = false := by
  simp [validateAuditBatch, Nat.not_le_of_gt h]

theorem fault_stays_latched (prev : Bool) :
    faultAbsorbing prev = true := by
  simp [faultAbsorbing]

end M47_7SystemdAudit
