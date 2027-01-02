/-
  Core-only Lean 4 formal invariants for `elynix-drv` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def isFixedOutputDrv (hasHash hasHashAlgo hasPath : Bool) : Bool :=
  hasHash && hasHashAlgo && hasPath

theorem fodo_requires_hash_and_algo (hh ha hp : Bool)
    (h : isFixedOutputDrv hh ha hp = true) :
    hh = true ∧ ha = true ∧ hp = true := by
  cases hh <;> cases ha <;> cases hp <;> simp [isFixedOutputDrv] at h ⊢

theorem missing_hash_not_fodo (ha hp : Bool) :
    isFixedOutputDrv false ha hp = false := by
  simp [isFixedOutputDrv]

theorem missing_algo_not_fodo (hh hp : Bool) :
    isFixedOutputDrv hh false hp = false := by
  simp [isFixedOutputDrv]

theorem missing_path_not_fodo (hh ha : Bool) :
    isFixedOutputDrv hh ha false = false := by
  simp [isFixedOutputDrv]
