/-
Core Lean 4 Certificate: M50.4 Formal AArch64 Machine Model (`DAB-3416`,
`crates/elysian-aarch64-model`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms, zero `native_decide`.
-/

namespace M50_4AArch64Model

def spiMax : Nat := 1019
def spuriousIntid : Nat := 1023
def mteMaxTag : Nat := 15
def sveMinVl : Nat := 16
def sveMaxVl : Nat := 256

def validElTransition (fromEl toEl : Nat) : Bool :=
  fromEl <= 3 && toEl <= 3 && toEl >= fromEl

theorem el_transition_monotone (fromEl toEl : Nat)
    (h : validElTransition fromEl toEl = true) :
    fromEl <= toEl := by
  simp only [validElTransition, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2

def validEret (currentEl targetEl : Nat) : Bool :=
  currentEl >= 1 && currentEl <= 3 && targetEl <= currentEl

theorem eret_no_escalation (currentEl targetEl : Nat)
    (h : validEret currentEl targetEl = true) :
    targetEl <= currentEl ∧ currentEl >= 1 := by
  simp only [validEret, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.2, h.1.1⟩

theorem eret_from_el0_forbidden (targetEl : Nat) :
    validEret 0 targetEl = false := by
  simp [validEret]

def stage1ExecAllowed (wxn writable uxn pxn isEl0 : Bool) : Bool :=
  (!wxn || !writable) && (if isEl0 then !uxn else !pxn)

theorem wxn_denies_writable_exec (uxn pxn isEl0 : Bool) :
    stage1ExecAllowed true true uxn pxn isEl0 = false := by
  simp [stage1ExecAllowed]

def gicSignalable (intid prio pmr runPrio : Nat) (groupEn masked : Bool) : Bool :=
  !masked && groupEn && intid <= spiMax && prio < pmr && prio < runPrio

theorem spurious_never_signaled (prio pmr runPrio : Nat) (groupEn masked : Bool) :
    gicSignalable spuriousIntid prio pmr runPrio groupEn masked = false := by
  simp [gicSignalable, spuriousIntid, spiMax]

def checkBti (btype : Nat) (pad : Nat) : Bool :=
  match btype, pad with
  | 0, _ => true
  | 1, 1 => true
  | 1, 2 => true
  | 1, 3 => true
  | 2, 1 => true
  | 2, 3 => true
  | 3, 2 => true
  | 3, 3 => true
  | _, _ => false

theorem bti_call_rejects_jump_pad :
    checkBti 2 2 = false := by
  decide

theorem bti_jump_rejects_call_pad :
    checkBti 3 1 = false := by
  decide

def mteOk (ptrTag memTag : Nat) (tco : Bool) : Bool :=
  ptrTag <= mteMaxTag && memTag <= mteMaxTag && (tco || ptrTag == memTag)

theorem mte_mismatch_rejected (ptrTag memTag : Nat) (h : ptrTag ≠ memTag) :
    mteOk ptrTag memTag false = false := by
  simp [mteOk, h]

def validSveVl (vl : Nat) : Bool :=
  vl >= sveMinVl && vl <= sveMaxVl && vl % 16 == 0

theorem sve_vl_predicate_bounds (vl : Nat) (h : validSveVl vl = true) :
    2 <= vl / 8 ∧ vl / 8 <= 32 := by
  unfold validSveVl sveMinVl sveMaxVl at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  have h1 : 16 <= vl := by
    have := h.1.1
    omega
  have h2 : vl <= 256 := by
    have := h.1.2
    omega
  omega

theorem fault_bit_absorbs (word : Nat) :
    ((word ||| 2) &&& 2) = 2 := by
  apply Nat.eq_of_testBit_eq
  intro i
  simp [Nat.testBit_and, Nat.testBit_or]
  cases h : Nat.testBit 2 i <;> simp

#print axioms el_transition_monotone
#print axioms eret_no_escalation
#print axioms eret_from_el0_forbidden
#print axioms wxn_denies_writable_exec
#print axioms spurious_never_signaled
#print axioms bti_call_rejects_jump_pad
#print axioms bti_jump_rejects_call_pad
#print axioms mte_mismatch_rejected
#print axioms sve_vl_predicate_bounds
#print axioms fault_bit_absorbs

end M50_4AArch64Model
