-- Core-only Lean 4 formal model for elysian-vmm-parity safety invariants (M46.6 / DAB-1948).
-- Zero Mathlib, zero sorry, zero admit, zero custom axioms, zero native_decide.

namespace M46_6VmmParity

def MAX_EPOCH_U32 : Nat := 4294967295
def LOCK_UNLOCKED : Nat := 0
def LOCK_SMM_ONLY : Nat := 1
def LOCK_LOCKED_DOWN : Nat := 2

structure ParityState where
  gfxDetached : Bool
  xhciDetached : Bool
  pflashLocked : Bool
  auditFailed : Bool
  epoch : Nat
  deriving Repr, DecidableEq

def satIncU32 (x : Nat) : Nat :=
  if x < MAX_EPOCH_U32 then x + 1 else MAX_EPOCH_U32

def detachAll (s : ParityState) : ParityState :=
  if s.gfxDetached && s.xhciDetached then s
  else {
    gfxDetached := true
    xhciDetached := true
    pflashLocked := s.pflashLocked
    auditFailed := s.auditFailed
    epoch := satIncU32 s.epoch
  }

def lockPflash (s : ParityState) : ParityState :=
  if s.pflashLocked then s
  else { s with pflashLocked := true, epoch := satIncU32 s.epoch }

def pflashWritePermitted (mode : Nat) (inSmm readOnly : Bool) : Bool :=
  !readOnly && (mode == LOCK_UNLOCKED || (mode == LOCK_SMM_ONLY && inSmm))

def capsetAllowed (id : Nat) : Bool :=
  id == 1 || id == 2 || id == 3

def advanceTrb (idx ringLen : Nat) (cycle : Bool) : Nat × Bool :=
  if ringLen == 0 then (0, cycle)
  else if idx + 1 >= ringLen then (0, !cycle)
  else (idx + 1, cycle)

theorem detach_all_establishes_flags (s : ParityState) :
    (detachAll s).gfxDetached = true ∧ (detachAll s).xhciDetached = true := by
  unfold detachAll
  by_cases h : (s.gfxDetached && s.xhciDetached) = true
  · have h' := h
    simp only [Bool.and_eq_true] at h'
    simp [h'.1, h'.2]
  · simp [h]

theorem lock_pflash_establishes_lock (s : ParityState) :
    (lockPflash s).pflashLocked = true := by
  unfold lockPflash
  by_cases h : s.pflashLocked = true
  · simp [h]
  · simp [h]

theorem lock_pflash_preserves_detach_and_audit (s : ParityState) :
    (lockPflash s).gfxDetached = s.gfxDetached ∧
    (lockPflash s).xhciDetached = s.xhciDetached ∧
    (lockPflash s).auditFailed = s.auditFailed := by
  unfold lockPflash
  by_cases h : s.pflashLocked = true
  · simp [h]
  · simp [h]

theorem detach_all_epoch_monotone (s : ParityState) (hb : s.epoch ≤ MAX_EPOCH_U32) :
    s.epoch ≤ (detachAll s).epoch := by
  unfold detachAll satIncU32
  by_cases h : (s.gfxDetached && s.xhciDetached) = true
  · simp [h]
  · by_cases hlt : s.epoch < MAX_EPOCH_U32
    · simp [h, hlt]
    · simp [h, hlt]
      exact hb

theorem lockdown_forbids_all_writes (inSmm readOnly : Bool) :
    pflashWritePermitted LOCK_LOCKED_DOWN inSmm readOnly = false := by
  cases inSmm <;> cases readOnly <;> rfl

theorem smm_only_requires_smm (readOnly : Bool) :
    pflashWritePermitted LOCK_SMM_ONLY false readOnly = false := by
  cases readOnly <;> rfl

theorem capset_denies_raw_host :
    capsetAllowed 99 = false ∧ capsetAllowed 1 = true := by
  decide

theorem trb_advance_in_bounds (idx ringLen : Nat) (cycle : Bool) (hpos : 0 < ringLen) :
    (advanceTrb idx ringLen cycle).1 < ringLen := by
  unfold advanceTrb
  have hne : (ringLen == 0) = false := by
    cases ringLen with
    | zero => omega
    | succ _ => rfl
  simp only [hne, Bool.false_eq_true, ↓reduceIte]
  by_cases hwrap : idx + 1 >= ringLen
  · simp [hwrap, hpos]
  · simp [hwrap]
    omega

end M46_6VmmParity
