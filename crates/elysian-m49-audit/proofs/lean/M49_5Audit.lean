/-
  Core Lean 4 formal model for M49.5 (DAB-3412): elysian-m49-audit.
-/

namespace M49_5Audit

def LINUX_ERRNO_MIN : Int := -4095
def LINUX_ERRNO_MAX : Int := -1

def isLinuxErr (raw : Int) : Bool :=
  raw >= LINUX_ERRNO_MIN && raw <= LINUX_ERRNO_MAX

def disjointPair (offA szA offB szB : Nat) : Bool :=
  (offA + szA <= offB) || (offB + szB <= offA)

def latchFail (s : Bool × Nat) : Bool × Nat :=
  (true, s.2)

theorem errno_min_is_error : isLinuxErr (-4095) = true := by decide
theorem errno_max_is_error : isLinuxErr (-1) = true := by decide
theorem errno_zero_not_error : isLinuxErr 0 = false := by decide
theorem errno_below_min_not_error : isLinuxErr (-4096) = false := by decide

theorem disjoint_pair_comm (a sa b sb : Nat) :
    disjointPair a sa b sb = disjointPair b sb a sa := by
  simp [disjointPair, Bool.or_comm]

theorem fail_latch_absorbs (s : Bool × Nat) : (latchFail s).1 = true := by
  rfl

end M49_5Audit
