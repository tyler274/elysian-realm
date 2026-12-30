-- Core-only Lean 4 formal model for elysian-vmm lifecycle and RPC lockout (M46.5 / DAB-1947).
-- Zero Mathlib, zero sorry, zero admit, zero custom axioms, zero native_decide.

namespace M46_5CloudHypervisorVmm

def PHASE_CREATED : Nat := 0
def PHASE_CONFIGURED : Nat := 1
def PHASE_RUNNING : Nat := 2
def PHASE_STOPPING : Nat := 3
def PHASE_STOPPED : Nat := 4
def PHASE_DETACHED : Nat := 5
def MAX_AUTH_FAILURES : Nat := 8
def MAX_EPOCH_U32 : Nat := 4294967295
def DENIED_VENDOR : Nat := 0x144d
def DENIED_DEV_A : Nat := 0xa80a
def DENIED_DEV_B : Nat := 0xa80c

structure VmmState where
  phase : Nat
  hotUnplugged : Bool
  poisoned : Bool
  authFailures : Nat
  epoch : Nat
  deriving Repr, DecidableEq

def satIncU32 (x : Nat) : Nat :=
  if x < MAX_EPOCH_U32 then x + 1 else MAX_EPOCH_U32

def isAuthLocked (s : VmmState) : Bool :=
  s.authFailures >= MAX_AUTH_FAILURES

def detach (s : VmmState) : VmmState :=
  if s.phase == PHASE_DETACHED && s.hotUnplugged then s
  else {
    phase := PHASE_DETACHED
    hotUnplugged := true
    poisoned := s.poisoned
    authFailures := s.authFailures
    epoch := satIncU32 s.epoch
  }

def setPoisoned (s : VmmState) (p : Bool) : VmmState :=
  if !p && s.phase == PHASE_DETACHED then s
  else {
    phase := s.phase
    hotUnplugged := s.hotUnplugged
    poisoned := p
    authFailures := s.authFailures
    epoch := satIncU32 s.epoch
  }

def shutdown (s : VmmState) : VmmState :=
  if s.phase == PHASE_CONFIGURED || s.phase == PHASE_RUNNING || s.phase == PHASE_STOPPING then
    {
      phase := PHASE_STOPPED
      hotUnplugged := s.hotUnplugged
      poisoned := s.poisoned
      authFailures := s.authFailures
      epoch := satIncU32 s.epoch
    }
  else s

def recordAuthFailure (s : VmmState) : VmmState :=
  if s.authFailures >= MAX_AUTH_FAILURES then s
  else { s with authFailures := s.authFailures + 1 }

def resetAuthFailures (s : VmmState) : VmmState :=
  if s.authFailures >= MAX_AUTH_FAILURES then s
  else { s with authFailures := 0 }

def pciAllowed (vendor device : Nat) : Bool :=
  !((vendor == DENIED_VENDOR && device == DENIED_DEV_A) ||
    (vendor == DENIED_VENDOR && device == DENIED_DEV_B))

theorem detach_establishes_detached_and_hot_unplugged (s : VmmState) :
    (detach s).phase = PHASE_DETACHED ∧ (detach s).hotUnplugged = true := by
  unfold detach
  by_cases h : (s.phase == PHASE_DETACHED && s.hotUnplugged) = true
  · have h' := h
    simp only [Bool.and_eq_true, beq_iff_eq] at h'
    simp [h'.1, h'.2]
  · simp [h]

theorem detached_absorbing_shutdown (s : VmmState) (h : s.phase = PHASE_DETACHED) :
    shutdown s = s := by
  simp [shutdown, h, PHASE_DETACHED, PHASE_CONFIGURED, PHASE_RUNNING, PHASE_STOPPING]

theorem detached_absorbing_clear_poison (s : VmmState) (h : s.phase = PHASE_DETACHED) :
    setPoisoned s false = s := by
  simp [setPoisoned, h]

theorem detached_preserved_by_set_poison_true (s : VmmState) (h : s.phase = PHASE_DETACHED) :
    (setPoisoned s true).phase = PHASE_DETACHED ∧ (setPoisoned s true).poisoned = true := by
  simp [setPoisoned, h]

theorem detach_epoch_monotone (s : VmmState) (hb : s.epoch ≤ MAX_EPOCH_U32) :
    s.epoch ≤ (detach s).epoch := by
  unfold detach satIncU32
  by_cases h : (s.phase == PHASE_DETACHED && s.hotUnplugged) = true
  · simp [h]
  · by_cases hlt : s.epoch < MAX_EPOCH_U32
    · simp [h, hlt]
    · simp [h, hlt]
      exact hb

theorem auth_failure_bounded (s : VmmState) (hb : s.authFailures ≤ MAX_AUTH_FAILURES) :
    (recordAuthFailure s).authFailures ≤ MAX_AUTH_FAILURES := by
  unfold recordAuthFailure
  by_cases h : s.authFailures >= MAX_AUTH_FAILURES
  · simp [h]
    exact hb
  · simp [h]
    exact Nat.succ_le_of_lt (Nat.lt_of_not_ge h)

theorem auth_lockout_sticky_reset (s : VmmState) (h : isAuthLocked s = true) :
    resetAuthFailures s = s ∧ isAuthLocked (resetAuthFailures s) = true := by
  unfold isAuthLocked at h
  simp only [decide_eq_true_eq] at h
  have hr : resetAuthFailures s = s := by simp [resetAuthFailures, h]
  rw [hr]
  exact ⟨rfl, by simp [isAuthLocked, h]⟩

theorem m28_6_denied_nvme_rejected :
    pciAllowed DENIED_VENDOR DENIED_DEV_A = false ∧
    pciAllowed DENIED_VENDOR DENIED_DEV_B = false := by
  decide

end M46_5CloudHypervisorVmm
