/-
  Core-only Lean 4 formal invariants for `elysian-init` (`notify.rs` and
  `supervisor.rs`, `DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_NOTIFY_PAYLOAD_BYTES : Nat := 4096
def MAX_BACKOFF_MS : Nat := 300000

def notifyPayloadAccepted (len : Nat) : Bool :=
  decide (0 < len) && decide (len <= MAX_NOTIFY_PAYLOAD_BYTES)

def capBackoffMs (rawMs : Nat) : Nat :=
  if rawMs <= MAX_BACKOFF_MS then rawMs else MAX_BACKOFF_MS

theorem empty_notify_rejected :
    notifyPayloadAccepted 0 = false := by
  decide

theorem oversized_notify_rejected (len : Nat)
    (h : MAX_NOTIFY_PAYLOAD_BYTES < len) :
    notifyPayloadAccepted len = false := by
  have hnot : ¬ (len <= MAX_NOTIFY_PAYLOAD_BYTES) := by omega
  simp [notifyPayloadAccepted, hnot]

theorem valid_notify_accepted (len : Nat)
    (hpos : 0 < len) (hbound : len <= MAX_NOTIFY_PAYLOAD_BYTES) :
    notifyPayloadAccepted len = true := by
  simp [notifyPayloadAccepted, hpos, hbound]

theorem cap_backoff_bounded (rawMs : Nat) :
    capBackoffMs rawMs <= MAX_BACKOFF_MS := by
  unfold capBackoffMs
  split
  · assumption
  · exact Nat.le_refl _

theorem cap_backoff_monotone (a b : Nat) (h : a <= b) :
    capBackoffMs a <= capBackoffMs b := by
  unfold capBackoffMs
  split <;> split
  · exact h
  · assumption
  · omega
  · exact Nat.le_refl _

theorem init_limits_positive :
    0 < MAX_NOTIFY_PAYLOAD_BYTES ∧ 0 < MAX_BACKOFF_MS := by
  decide
