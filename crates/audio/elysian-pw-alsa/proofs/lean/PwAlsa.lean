/-
  Core-only Lean 4 formal invariants for `elysian-pw-alsa` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def ALSA_MAX_FRAMES_PER_CALL : Nat := 48000
def ALSA_MAX_CTL_ELEMS : Nat := 64
def ALSA_CTL_MIN_VOLUME : Nat := 0
def ALSA_CTL_MAX_VOLUME : Nat := 65536

def isValidCtlVolume (v : Nat) : Bool :=
  decide (ALSA_CTL_MIN_VOLUME <= v) && decide (v <= ALSA_CTL_MAX_VOLUME)

def isValidPcmFrames (frames : Nat) : Bool :=
  decide (0 < frames) && decide (frames <= ALSA_MAX_FRAMES_PER_CALL)

theorem ctl_volume_above_max_rejected (v : Nat) (h : ALSA_CTL_MAX_VOLUME < v) :
    isValidCtlVolume v = false := by
  have hnot : ¬ (v <= ALSA_CTL_MAX_VOLUME) := by omega
  simp [isValidCtlVolume, hnot]

theorem ctl_volume_in_bounds_accepted (v : Nat) (h : v <= ALSA_CTL_MAX_VOLUME) :
    isValidCtlVolume v = true := by
  simp [isValidCtlVolume, ALSA_CTL_MIN_VOLUME, h]

theorem pcm_zero_frames_rejected :
    isValidPcmFrames 0 = false := by
  decide

theorem pcm_oversized_frames_rejected (n : Nat) (h : ALSA_MAX_FRAMES_PER_CALL < n) :
    isValidPcmFrames n = false := by
  have hnot : ¬ (n <= ALSA_MAX_FRAMES_PER_CALL) := by omega
  simp [isValidPcmFrames, hnot]

theorem alsa_limits_valid :
    0 < ALSA_MAX_FRAMES_PER_CALL ∧ 0 < ALSA_MAX_CTL_ELEMS ∧
    ALSA_CTL_MIN_VOLUME < ALSA_CTL_MAX_VOLUME := by
  decide
