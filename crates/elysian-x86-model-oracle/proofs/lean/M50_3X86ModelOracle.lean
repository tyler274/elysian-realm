/-
  Core-only Lean 4 formal invariants for `elysian-x86-model-oracle` (M50.3, DAB-3415).
  Zero external imports; core logic only.
-/

def MAX_X86_RUN_STEPS : Nat := 10000000
def MAX_X86_RUN_MEM_MIB : Nat := 16384
def MAX_X86_RUN_TIMEOUT_MS : Nat := 300000
def MAX_X86_RUN_VCPUS : Nat := 64
def PAGE_SIZE_4K : Nat := 4096
def MAX_SVM_ASID : Nat := 65535
def MAX_PCID : Nat := 4095

def isPciDenylisted (vendor device : Nat) : Bool :=
  vendor == 0x144D && (device == 0xA80A || device == 0xA80C)

def effectiveMemTypeUc (mtrr pat : Nat) : Nat :=
  if mtrr == 0 || pat == 0 then 0 else mtrr

def wxAllowed (writable executable : Bool) : Bool :=
  !(writable && executable)

def vmcbEntryAllowed (asid : Nat) (svme vmrunIntercept cd nw : Bool) : Bool :=
  svme && vmrunIntercept && asid > 0 && asid <= MAX_SVM_ASID && !(!cd && nw)

theorem x86_run_bounds_positive :
    MAX_X86_RUN_STEPS > 0 ∧ MAX_X86_RUN_MEM_MIB > 0 ∧ MAX_X86_RUN_TIMEOUT_MS > 0 ∧ MAX_X86_RUN_VCPUS > 0 := by
  decide

theorem uc_mtrr_dominates (pat : Nat) :
    effectiveMemTypeUc 0 pat = 0 := by
  simp [effectiveMemTypeUc]

theorem uc_pat_dominates (mtrr : Nat) :
    effectiveMemTypeUc mtrr 0 = 0 := by
  simp [effectiveMemTypeUc]

theorem m28_6_denylist_blocks_a80a :
    isPciDenylisted 0x144D 0xA80A = true := by
  decide

theorem m28_6_denylist_blocks_a80c :
    isPciDenylisted 0x144D 0xA80C = true := by
  decide

theorem wx_rejects_writable_and_executable :
    wxAllowed true true = false := rfl

theorem vmcb_rejects_zero_asid (svme vmrunIntercept cd nw : Bool) :
    vmcbEntryAllowed 0 svme vmrunIntercept cd nw = false := by
  simp [vmcbEntryAllowed]

theorem vmcb_rejects_missing_vmrun_intercept (asid : Nat) (svme cd nw : Bool) :
    vmcbEntryAllowed asid svme false cd nw = false := by
  simp [vmcbEntryAllowed]

theorem oracle_fault_bit_absorbing (nextFault : Bool) :
    (true || nextFault) = true := rfl
