/-
  Core-only Lean 4 formal invariants for `elysian-audio-session` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_AUDIO_ENDPOINTS : Nat := 32
def MAX_AUDIO_STREAMS : Nat := 64
def MAX_GAIN_BPS : Nat := 10000
def MIN_PINNED_QUANTUM : Nat := 32
def MAX_PINNED_QUANTUM : Nat := 2048

def isValidGainBps (gainBps : Nat) : Bool :=
  decide (gainBps <= MAX_GAIN_BPS)

def isValidPinnedQuantum (q : Nat) : Bool :=
  q == 32 || q == 64 || q == 128 || q == 256 || q == 512 || q == 1024 || q == 2048

theorem gain_above_max_rejected (g : Nat) (h : MAX_GAIN_BPS < g) :
    isValidGainBps g = false := by
  have hnot : ¬ (g <= MAX_GAIN_BPS) := by omega
  simp [isValidGainBps, hnot]

theorem gain_in_bounds_accepted (g : Nat) (h : g <= MAX_GAIN_BPS) :
    isValidGainBps g = true := by
  simp [isValidGainBps, h]

theorem pinned_quantum_in_bounds (q : Nat) (h : isValidPinnedQuantum q = true) :
    MIN_PINNED_QUANTUM <= q ∧ q <= MAX_PINNED_QUANTUM := by
  unfold isValidPinnedQuantum at h
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl <;> decide

theorem audio_session_limits_positive :
    0 < MAX_AUDIO_ENDPOINTS ∧ 0 < MAX_AUDIO_STREAMS ∧ MIN_PINNED_QUANTUM <= MAX_PINNED_QUANTUM := by
  decide
