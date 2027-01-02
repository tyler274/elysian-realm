/-
  Core-only Lean 4 formal invariants for `elysian-cuda-p2p-oracle` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def CUDA_ALLOC_ALIGN : Nat := 256
def MAX_CUDA_ALLOCS : Nat := 32
def MAX_CUDA_STREAMS : Nat := 8
def BPS_SCALE : Nat := 10000

def percentileIndexBps (sortedLen quantileBps : Nat) : Option Nat :=
  if sortedLen = 0 ∨ quantileBps = 0 ∨ quantileBps > BPS_SCALE then
    none
  else
    let num := sortedLen * quantileBps
    let rank := (num + BPS_SCALE - 1) / BPS_SCALE
    if rank = 0 then
      some 0
    else
      let idx := rank - 1
      if idx >= sortedLen then some (sortedLen - 1) else some idx

theorem percentile_empty_rejected (q : Nat) :
    percentileIndexBps 0 q = none := by
  simp [percentileIndexBps]

theorem percentile_zero_or_overflow_rejected (len q : Nat) (h : q = 0 ∨ q > BPS_SCALE) :
    percentileIndexBps len q = none := by
  unfold percentileIndexBps
  rcases h with rfl | hgt
  · simp
  · have : len = 0 ∨ q = 0 ∨ q > BPS_SCALE := Or.inr (Or.inr hgt)
    simp [this]

theorem percentile_index_in_bounds (len q idx : Nat)
    (h : percentileIndexBps len q = some idx) :
    idx < len := by
  unfold percentileIndexBps at h
  split at h
  · cases h
  · rename_i hok
    have hpos : 0 < len := by omega
    dsimp only at h
    split at h
    · cases h; exact hpos
    · split at h
      · cases h; omega
      · cases h; omega

theorem cuda_oracle_limits_positive :
    CUDA_ALLOC_ALIGN = 256 ∧ 0 < MAX_CUDA_ALLOCS ∧ 0 < MAX_CUDA_STREAMS ∧ 0 < BPS_SCALE := by
  decide
