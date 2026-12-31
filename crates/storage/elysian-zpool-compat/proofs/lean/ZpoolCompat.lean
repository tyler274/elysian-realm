/-
  Core-only Lean 4 formal invariants for `elysian-zpool-compat` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def UBERBLOCK_SIZE : Nat := 1024
def MAX_PLAUSIBLE_SPA_VERSION : Nat := 5000

def isPlausibleSpaVersion (ver : Nat) : Bool :=
  decide (0 < ver) && decide (ver <= MAX_PLAUSIBLE_SPA_VERSION)

theorem zero_spa_version_rejected :
    isPlausibleSpaVersion 0 = false := by
  decide

theorem huge_spa_version_rejected (v : Nat) (h : MAX_PLAUSIBLE_SPA_VERSION < v) :
    isPlausibleSpaVersion v = false := by
  have hnot : ¬ (v <= MAX_PLAUSIBLE_SPA_VERSION) := by omega
  simp [isPlausibleSpaVersion, hnot]

theorem openzfs_5000_accepted :
    isPlausibleSpaVersion 5000 = true := by
  decide

theorem uberblock_aligned_to_512 :
    UBERBLOCK_SIZE % 512 = 0 ∧ 0 < UBERBLOCK_SIZE := by
  decide
