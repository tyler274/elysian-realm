/-
  Core Lean 4 formal model for M51.6 (DAB-3444): elysian-m51-audit.
-/

namespace M51_6Audit

def RISCV64_PAGE_ALIGN_MASK : Nat := 0xFFF

def paIsPageAligned (pa : Nat) : Bool :=
  pa % 4096 == 0

def memMapPtrConsistent (phys count : Nat) : Bool :=
  count == 0 || (phys != 0 && phys % 8 == 0)

def alignRelocInBounds (offset : Nat) (addend : Int) (removed sectionLen : Nat) : Bool :=
  if addend < 0 || offset > sectionLen then
    false
  else
    let add := addend.toNat
    let pad := if add > removed then add - removed else 0
    offset + pad <= sectionLen

def latchFail (s : Bool × Nat) : Bool × Nat :=
  (true, s.2)

theorem pa_aligned_page : paIsPageAligned 0x80200000 = true := by
  decide

theorem pa_unaligned_rejected : paIsPageAligned 0x80200001 = false := by
  decide

theorem mem_map_null_with_count_rejected : memMapPtrConsistent 0 1 = false := by
  decide

theorem mem_map_zero_count_ok (phys : Nat) : memMapPtrConsistent phys 0 = true := by
  simp [memMapPtrConsistent]

theorem align_reloc_negative_rejected (offset removed sectionLen : Nat) :
    alignRelocInBounds offset (-1) removed sectionLen = false := by
  simp [alignRelocInBounds]

theorem fail_latch_absorbs (s : Bool × Nat) : (latchFail s).1 = true := by
  rfl

end M51_6Audit
