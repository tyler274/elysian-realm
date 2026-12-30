/-
  Core-only Lean 4 formal invariants for `elysian-udevd` and
  `elysian-libudev-abi` (M47.3, DAB-2003).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_UEVENT_BYTES : Nat := 16384
def MAX_UEVENT_PROPS : Nat := 128
def MAX_SUBSCRIBERS : Nat := 64
def MAX_SUBSCRIBER_QUEUE : Nat := 128
def MAX_HANDLES : Nat := 1024
def MAX_CSTR_BYTES : Nat := 4096
def DEVNODE_MODE_MASK : Nat := 511 -- 0o0777

structure LatchState where
  seq : Nat
  running : Bool
  faulted : Bool
  deriving DecidableEq

def latchStart (s : LatchState) : Option LatchState :=
  if s.faulted then none
  else some { seq := s.seq + 1, running := true, faulted := false }

def latchFault (s : LatchState) : LatchState :=
  { seq := s.seq, running := false, faulted := true }

def queuePushLen (len : Nat) : Nat :=
  if len < MAX_SUBSCRIBER_QUEUE then len + 1 else len

def queuePushDropped (len dropped : Nat) : Nat :=
  if len < MAX_SUBSCRIBER_QUEUE then dropped else dropped + 1

def handleCanAlloc (live : Nat) : Bool :=
  decide (live < MAX_HANDLES)

def modeAllowed (mode : Nat) : Bool :=
  decide (mode <= DEVNODE_MODE_MASK)

theorem fault_preserves_seq (s : LatchState) :
    (latchFault s).seq = s.seq := rfl

theorem fault_clears_running (s : LatchState) :
    (latchFault s).running = false := rfl

theorem fault_sets_faulted (s : LatchState) :
    (latchFault s).faulted = true := rfl

theorem fault_blocks_start (s : LatchState) :
    latchStart (latchFault s) = none := by
  simp [latchStart, latchFault]

theorem queue_push_bounded (len : Nat) (h : len <= MAX_SUBSCRIBER_QUEUE) :
    queuePushLen len <= MAX_SUBSCRIBER_QUEUE := by
  unfold queuePushLen
  by_cases hlt : len < MAX_SUBSCRIBER_QUEUE
  · simp [hlt]
    omega
  · simp [hlt]
    exact h

theorem queue_full_increments_dropped (dropped : Nat) :
    queuePushDropped MAX_SUBSCRIBER_QUEUE dropped = dropped + 1 := by
  simp [queuePushDropped]

theorem handle_alloc_sound (live : Nat) (h : handleCanAlloc live = true) :
    live + 1 <= MAX_HANDLES := by
  simp [handleCanAlloc] at h
  omega

theorem mode_mask_in_range (mode : Nat) (h : modeAllowed mode = true) :
    mode <= 511 := by
  simp [modeAllowed, DEVNODE_MODE_MASK] at h
  exact of_decide_eq_true h
