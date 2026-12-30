/-
  Lean 4 Core-only invariants for DAB-3417 (M50.5):
  UEFI 2.10+ pre-boot machine model for PhiLia093 and ElyLD-PE.
-/

namespace M50_5UefiModel

def EFI_PAGE_SIZE : Nat := 4096
def MAX_MEMORY_DESCRIPTORS : Nat := 128
def MAX_DB_ENTRIES : Nat := 64
def NUM_PCRS : Nat := 8
def MAX_TPM_EVENTS : Nat := 64
def MAX_PE_SECTIONS : Nat := 32

def secureBootAllows (inDb inDbx sbatRevoked : Bool) : Bool :=
  (!inDbx) && inDb && (!sbatRevoked)

def rangesOverlap (aStart aEnd bStart bEnd : Nat) : Bool :=
  decide (aStart < bEnd) && decide (bStart < aEnd)

theorem constants_positive :
    EFI_PAGE_SIZE = 4096 ∧
    MAX_MEMORY_DESCRIPTORS = 128 ∧
    MAX_DB_ENTRIES = 64 ∧
    NUM_PCRS = 8 ∧
    MAX_TPM_EVENTS = 64 ∧
    MAX_PE_SECTIONS = 32 := by
  decide

theorem dbx_overrides_db (sbatRevoked : Bool) :
    secureBootAllows true true sbatRevoked = false := by
  cases sbatRevoked <;> rfl

theorem sbat_revocation_denies (inDb inDbx : Bool) :
    secureBootAllows inDb inDbx true = false := by
  cases inDb <;> cases inDbx <;> rfl

theorem overlap_symmetric (aStart aEnd bStart bEnd : Nat) :
    rangesOverlap aStart aEnd bStart bEnd = rangesOverlap bStart bEnd aStart aEnd := by
  simp [rangesOverlap, Bool.and_comm]

theorem adjacent_disjoint (aStart mid bEnd : Nat) (_h1 : aStart < mid) (_h2 : mid < bEnd) :
    rangesOverlap aStart mid mid bEnd = false := by
  simp [rangesOverlap]

theorem pcr_bound_implies_le_seven (idx : Nat) (h : idx < NUM_PCRS) :
    idx ≤ 7 := by
  exact Nat.le_of_lt_succ h

end M50_5UefiModel
