/-
  Core-only Lean 4 formal invariants for `elysian-systemd-core` and
  `elysian-init` (M47.1, DAB-2001).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_DROPIN_FILES : Nat := 64
def MAX_FDSTORE : Nat := 64
def MAX_LISTEN_FDS : Nat := 64
def MAX_RESTART_BURST : Nat := 100
def MAX_BACKOFF_MS : Nat := 300000

inductive JobState where
  | waiting
  | running
  | done
  | failed
  | canceled
  deriving DecidableEq

inductive JobEvent where
  | dispatch
  | complete
  | fail
  | cancel
  deriving DecidableEq

def jobIsTerminal (s : JobState) : Bool :=
  match s with
  | JobState.done => true
  | JobState.failed => true
  | JobState.canceled => true
  | _ => false

def transitionJob (s : JobState) (e : JobEvent) : Option JobState :=
  match s, e with
  | JobState.waiting, JobEvent.dispatch => some JobState.running
  | JobState.waiting, JobEvent.cancel => some JobState.canceled
  | JobState.running, JobEvent.complete => some JobState.done
  | JobState.running, JobEvent.fail => some JobState.failed
  | JobState.running, JobEvent.cancel => some JobState.canceled
  | _, _ => none

def backoffCap (rawMs : Nat) : Nat :=
  if rawMs <= MAX_BACKOFF_MS then rawMs else MAX_BACKOFF_MS

def fdstoreNextLen (currentLen : Nat) (alreadyPresent : Bool) : Nat :=
  if alreadyPresent then currentLen
  else if currentLen < MAX_FDSTORE then currentLen + 1
  else currentLen

def burstAllowed (windowStarts burstLimit : Nat) : Bool :=
  burstLimit == 0 || windowStarts < burstLimit

theorem job_terminal_absorbing (s : JobState) (e : JobEvent)
    (h : jobIsTerminal s = true) : transitionJob s e = none := by
  cases s <;> cases e <;> simp [jobIsTerminal, transitionJob] at h ⊢

theorem job_done_only_from_running (s : JobState) (e : JobEvent)
    (h : transitionJob s e = some JobState.done) :
    s = JobState.running ∧ e = JobEvent.complete := by
  cases s <;> cases e <;> simp [transitionJob] at h ⊢

theorem backoff_cap_bounded (rawMs : Nat) :
    backoffCap rawMs <= MAX_BACKOFF_MS := by
  unfold backoffCap
  split
  · assumption
  · exact Nat.le_refl _

theorem backoff_cap_monotone (a b : Nat) (h : a <= b) :
    backoffCap a <= backoffCap b := by
  unfold backoffCap
  split <;> split
  · exact h
  · assumption
  · omega
  · exact Nat.le_refl _

theorem fdstore_cap_preserved (currentLen : Nat) (present : Bool)
    (h : currentLen <= MAX_FDSTORE) :
    fdstoreNextLen currentLen present <= MAX_FDSTORE := by
  unfold fdstoreNextLen
  split
  · exact h
  · split <;> omega

theorem burst_limit_blocks_at_cap (limit : Nat) (h : 0 < limit) :
    burstAllowed limit limit = false := by
  unfold burstAllowed
  have hne : (limit == 0) = false := by
    cases limit with
    | zero => cases h
    | succ n => rfl
  rw [hne]
  simp

theorem limits_positive :
    0 < MAX_DROPIN_FILES ∧ 0 < MAX_FDSTORE ∧ 0 < MAX_LISTEN_FDS ∧ 0 < MAX_RESTART_BURST := by
  decide
