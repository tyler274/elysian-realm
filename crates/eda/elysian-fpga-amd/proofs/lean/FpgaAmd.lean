/-
  Core-only Lean 4 formal invariants for `elysian-fpga-amd` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def FAR_7SERIES_RESERVED_MASK : Nat := 0xFC000000
def FAR_USPLUS_RESERVED_MASK : Nat := 0xFC000000
def FAR_VERSAL_RESERVED_MASK : Nat := 0xF8000000
def AMD_IDCODE_MASK : Nat := 0x0FFFFFFF

def far7SeriesReservedClear (raw : Nat) : Bool :=
  decide (raw &&& FAR_7SERIES_RESERVED_MASK = 0)

def encode7SeriesFar (blockType topBottom row col minor : Nat) : Option Nat :=
  if blockType <= 7 ∧ topBottom <= 1 ∧ row <= 31 ∧ col <= 1023 ∧ minor <= 127 then
    some ((blockType * 8388608) + (topBottom * 4194304) + (row * 131072) + (col * 128) + minor)
  else
    none

theorem encode_7series_bounded (b tb r c m word : Nat)
    (h : encode7SeriesFar b tb r c m = some word) :
    word < 0x04000000 := by
  unfold encode7SeriesFar at h
  split at h
  · rename_i hok
    cases h
    omega
  · cases h

theorem far_reserved_masks_nonzero :
    0 < FAR_7SERIES_RESERVED_MASK ∧
    FAR_7SERIES_RESERVED_MASK = FAR_USPLUS_RESERVED_MASK ∧
    FAR_VERSAL_RESERVED_MASK < FAR_7SERIES_RESERVED_MASK ∧
    0 < AMD_IDCODE_MASK := by
  decide

theorem zero_far_clears_reserved :
    far7SeriesReservedClear 0 = true := by
  decide

theorem high_bit_far_rejected :
    far7SeriesReservedClear 0x04000000 = false := by
  decide
