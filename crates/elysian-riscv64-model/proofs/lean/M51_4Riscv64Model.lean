/-
  Core-only Lean 4 certificate for `elysian-riscv64-model` (`DAB-3442`, M51.4).
  Zero `sorry`, zero custom axioms, zero external imports.
-/

namespace ElysianRiscv64Model

def RV64_NUM_GPRS : Nat := 32
def MAX_PPN_BITS : Nat := 44
def MAX_PA_BITS : Nat := 56
def MAX_PMP_ENTRIES : Nat := 64
def MAX_SBI_HARTS : Nat := 64
def MAX_HWPROBE_PAIRS : Nat := 64
def RVV_MIN_VLEN_BITS : Nat := 128
def RVV_MAX_VLEN_BITS : Nat := 65536
def EXC_ECALL_M : Nat := 11

theorem pa_bits_eq_ppn_plus_offset : MAX_PPN_BITS + 12 = MAX_PA_BITS := rfl

theorem rvv_vlen_ordered : RVV_MIN_VLEN_BITS ≤ RVV_MAX_VLEN_BITS := by
  decide

theorem capacity_bounds_eq :
    MAX_PMP_ENTRIES = 64 ∧ MAX_SBI_HARTS = 64 ∧ MAX_HWPROBE_PAIRS = 64 := by
  decide

def routeTrap (currentPriv : Nat) (isIrq : Bool) (code : Nat) (delegBit : Bool) : Nat :=
  if currentPriv == 3 then 3
  else if !isIrq && code == EXC_ECALL_M then 3
  else if code >= 64 then 3
  else if delegBit then 1
  else 3

theorem mmode_trap_stays_mmode (isIrq : Bool) (code : Nat) (delegBit : Bool) :
    routeTrap 3 isIrq code delegBit = 3 := rfl

theorem ecall_m_stays_mmode (currentPriv : Nat) (delegBit : Bool) :
    routeTrap currentPriv false EXC_ECALL_M delegBit = 3 := by
  cases h : (currentPriv == 3) <;> simp [routeTrap, h, EXC_ECALL_M]

theorem vsetvl_bounded (avl vlmax : Nat) :
    Nat.min avl vlmax ≤ vlmax := by
  exact Nat.min_le_right avl vlmax

theorem fault_bit_absorbs (w : Nat) :
    (w ||| 2).testBit 1 = true := by
  rw [Nat.testBit_or]
  exact Bool.or_eq_true _ _ |>.mpr (Or.inr rfl)

end ElysianRiscv64Model

#print axioms ElysianRiscv64Model.pa_bits_eq_ppn_plus_offset
#print axioms ElysianRiscv64Model.rvv_vlen_ordered
#print axioms ElysianRiscv64Model.capacity_bounds_eq
#print axioms ElysianRiscv64Model.mmode_trap_stays_mmode
#print axioms ElysianRiscv64Model.ecall_m_stays_mmode
#print axioms ElysianRiscv64Model.vsetvl_bounded
#print axioms ElysianRiscv64Model.fault_bit_absorbs
