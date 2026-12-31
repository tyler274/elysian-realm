/-
  Core-only Lean 4 formal invariants for `elysian-vmm-faultblk` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def SECTOR_SIZE : Nat := 512
def MAX_TORN_PREFIX_BYTES : Nat := 511

def validateTornPrefix (prefixBytes : Nat) : Bool :=
  decide (0 < prefixBytes) && decide (prefixBytes <= MAX_TORN_PREFIX_BYTES)

def sectorRangeInBounds (lba sectorCount capacity : Nat) : Bool :=
  decide (lba + sectorCount <= capacity)

theorem zero_torn_prefix_rejected :
    validateTornPrefix 0 = false := by
  decide

theorem full_sector_torn_prefix_rejected :
    validateTornPrefix SECTOR_SIZE = false := by
  decide

theorem valid_torn_prefix_strictly_partial (p : Nat)
    (h : validateTornPrefix p = true) :
    0 < p ∧ p < SECTOR_SIZE := by
  unfold validateTornPrefix at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  unfold MAX_TORN_PREFIX_BYTES SECTOR_SIZE at *
  omega

theorem sector_range_bounds_sound (lba count cap : Nat)
    (h : sectorRangeInBounds lba count cap = true) :
    lba <= cap ∧ count <= cap ∧ lba + count <= cap := by
  unfold sectorRangeInBounds at h
  simp only [decide_eq_true_eq] at h
  omega
