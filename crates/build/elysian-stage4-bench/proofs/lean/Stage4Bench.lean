/-
  Core-only Lean 4 formal invariants for `elysian-stage4-bench` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def BUCKET_COUNT : Nat := 65
def PMU_48BIT_MASK : Nat := 281474976710655

def bucketUpperBoundNs (bucket : Nat) : Nat :=
  if bucket = 0 then
    0
  else if bucket >= 64 then
    18446744073709551615
  else
    2 ^ bucket - 1

def pmuCounterDelta48 (start stop : Nat) : Nat :=
  let s := start % (PMU_48BIT_MASK + 1)
  let e := stop % (PMU_48BIT_MASK + 1)
  (e + (PMU_48BIT_MASK + 1) - s) % (PMU_48BIT_MASK + 1)

theorem pmu_mask_is_48_bits :
    PMU_48BIT_MASK = 2 ^ 48 - 1 := by
  decide

theorem pmu_delta_bounded (start stop : Nat) :
    pmuCounterDelta48 start stop <= PMU_48BIT_MASK := by
  unfold pmuCounterDelta48 PMU_48BIT_MASK
  dsimp only
  omega

theorem pmu_delta_self_zero (v : Nat) :
    pmuCounterDelta48 v v = 0 := by
  unfold pmuCounterDelta48 PMU_48BIT_MASK
  dsimp only
  omega

theorem histogram_bucket_zero_is_zero :
    bucketUpperBoundNs 0 = 0 := by
  decide

theorem histogram_bucket_count_covers_u64 :
    BUCKET_COUNT = 65 ∧ bucketUpperBoundNs 64 = 18446744073709551615 := by
  decide
