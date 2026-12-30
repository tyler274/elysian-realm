-- Core-only Lean 4 formal model for elysian-vmm-nvme lifecycle safety (M46.3 / DAB-1945).
-- Zero Mathlib, zero sorry, zero admit, zero custom axioms, zero unsafe.

namespace M46_3VmmNvme

def STATE_DETACHED : Nat := 0
def STATE_RESET : Nat := 1
def STATE_READY : Nat := 2
def STATE_SHUTDOWN : Nat := 3
def STATE_FAULT : Nat := 4
def MMIO_POISON_32 : Nat := 4294967295
def MMIO_POISON_64 : Nat := 18446744073709551615
def MAX_INFLIGHT_DMA : Nat := 64
def MAX_EPOCH : Nat := 281474976710655

structure Lifecycle where
  state : Nat
  detached : Bool
  poisoned : Bool
  inflight : Nat
  epoch : Nat
  deriving Repr, DecidableEq

def dmaWritePermitted (s : Lifecycle) (expectedEpoch : Nat) : Bool :=
  s.state == STATE_READY && !s.detached && !s.poisoned && (0 < s.inflight) && (s.epoch == expectedEpoch)

def mmioRead32 (s : Lifecycle) (normalVal : Nat) : Nat :=
  if s.poisoned || s.detached then MMIO_POISON_32 else normalVal

def mmioRead64 (s : Lifecycle) (normalVal : Nat) : Nat :=
  if s.poisoned || s.detached then MMIO_POISON_64 else normalVal

def surprisePull (s : Lifecycle) : Lifecycle :=
  if s.detached then s
  else {
    state := STATE_DETACHED
    detached := true
    poisoned := true
    inflight := s.inflight
    epoch := if s.epoch < MAX_EPOCH then s.epoch + 1 else MAX_EPOCH
  }

def enable (s : Lifecycle) : Lifecycle :=
  if s.detached || s.poisoned || s.state != STATE_RESET then s
  else {
    state := STATE_READY
    detached := false
    poisoned := false
    inflight := s.inflight
    epoch := if s.epoch < MAX_EPOCH then s.epoch + 1 else MAX_EPOCH
  }

def disable (s : Lifecycle) : Lifecycle :=
  if s.detached || s.inflight != 0 || s.state == STATE_RESET then s
  else {
    state := STATE_RESET
    detached := false
    poisoned := s.poisoned
    inflight := 0
    epoch := if s.epoch < MAX_EPOCH then s.epoch + 1 else MAX_EPOCH
  }

def shutdown (s : Lifecycle) : Lifecycle :=
  if s.detached || s.state != STATE_READY then s
  else {
    state := STATE_SHUTDOWN
    detached := false
    poisoned := s.poisoned
    inflight := s.inflight
    epoch := if s.epoch < MAX_EPOCH then s.epoch + 1 else MAX_EPOCH
  }

def clearPoison (s : Lifecycle) : Lifecycle :=
  if s.detached then s else { s with poisoned := false }

def beginDma (s : Lifecycle) : Lifecycle :=
  if s.detached || s.poisoned || s.state != STATE_READY || s.inflight >= MAX_INFLIGHT_DMA then s
  else { s with inflight := s.inflight + 1 }

def endDma (s : Lifecycle) : Lifecycle :=
  if s.inflight == 0 then s else { s with inflight := s.inflight - 1 }

theorem detached_no_dma_write (s : Lifecycle) (ep : Nat)
    (h : s.detached = true) :
    dmaWritePermitted s ep = false := by
  simp [dmaWritePermitted, h]

theorem stale_epoch_no_dma_write (s : Lifecycle) (ep : Nat)
    (h : s.epoch ≠ ep) :
    dmaWritePermitted s ep = false := by
  simp [dmaWritePermitted, h]

theorem surprise_pull_establishes_detach (s : Lifecycle) (ep : Nat) :
    (surprisePull s).detached = true ∧
    dmaWritePermitted (surprisePull s) ep = false := by
  unfold surprisePull
  by_cases h : s.detached = true
  · simp [h, dmaWritePermitted]
  · simp [h, dmaWritePermitted]

theorem detached_absorbing_enable (s : Lifecycle) (h : s.detached = true) :
    enable s = s := by
  simp [enable, h]

theorem detached_absorbing_disable (s : Lifecycle) (h : s.detached = true) :
    disable s = s := by
  simp [disable, h]

theorem detached_absorbing_shutdown (s : Lifecycle) (h : s.detached = true) :
    shutdown s = s := by
  simp [shutdown, h]

theorem detached_absorbing_clear_poison (s : Lifecycle) (h : s.detached = true) :
    clearPoison s = s := by
  simp [clearPoison, h]

theorem detached_absorbing_begin_dma (s : Lifecycle) (h : s.detached = true) :
    beginDma s = s := by
  simp [beginDma, h]

theorem detached_absorbing_end_dma (s : Lifecycle) (h : s.detached = true) :
    (endDma s).detached = true := by
  unfold endDma
  by_cases hz : s.inflight == 0
  · simp [hz, h]
  · simp [hz, h]

theorem mmio_read_poison_all_ones (s : Lifecycle) (v : Nat)
    (h : s.poisoned = true ∨ s.detached = true) :
    mmioRead32 s v = MMIO_POISON_32 ∧ mmioRead64 s v = MMIO_POISON_64 := by
  cases h with
  | inl hp => simp [mmioRead32, mmioRead64, hp]
  | inr hd => simp [mmioRead32, mmioRead64, hd]

theorem surprise_pull_epoch_monotone (s : Lifecycle)
    (hb : s.epoch ≤ MAX_EPOCH) :
    s.epoch ≤ (surprisePull s).epoch := by
  unfold surprisePull
  by_cases hd : s.detached = true
  · simp [hd]
  · by_cases hlt : s.epoch < MAX_EPOCH
    · simp [hd, hlt]
    · simp [hd, hlt]
      exact hb

end M46_3VmmNvme
