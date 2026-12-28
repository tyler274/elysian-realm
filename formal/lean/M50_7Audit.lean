/-
  Core Lean 4 formal model for M50.7 (DAB-3420): elysian-m50-audit.
-/

namespace M50_7Audit

def PCI_BAR32_MAX : Nat := 0xFFFFFFFF

def bar32EndValid (base size : Nat) : Bool :=
  size > 0 && base + size <= PCI_BAR32_MAX + 1

def gopDimsValid (w h bpp : Nat) : Bool :=
  w > 0 && h > 0 && bpp > 0

def latchFail (s : Bool × Nat) : Bool × Nat :=
  (true, s.2)

theorem bar32_zero_size_rejected (base : Nat) : bar32EndValid base 0 = false := by
  simp [bar32EndValid]

theorem bar32_oversized_zero_base_rejected : bar32EndValid 0 0x200000000 = false := by
  decide

theorem bar32_valid_page : bar32EndValid 0x1000 0x1000 = true := by
  decide

theorem gop_zero_width_rejected (h bpp : Nat) : gopDimsValid 0 h bpp = false := by
  simp [gopDimsValid]

theorem fail_latch_absorbs (s : Bool × Nat) : (latchFail s).1 = true := by
  rfl

end M50_7Audit
