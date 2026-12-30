/-
  Core-only Lean 4 formal invariants for `elysian-logind` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_SEATS : Nat := 16
def MAX_SESSIONS : Nat := 256
def MAX_INHIBITORS : Nat := 128

def INHIBIT_SHUTDOWN : Nat := 1
def INHIBIT_SLEEP : Nat := 2
def INHIBIT_IDLE : Nat := 4
def INHIBIT_HANDLE_POWER_KEY : Nat := 8
def INHIBIT_ALL : Nat := 15

inductive SessionState where
  | opening
  | active
  | online
  | closing
  deriving DecidableEq

inductive SessionEvent where
  | activate
  | deactivate
  | terminate
  deriving DecidableEq

def isTerminal (s : SessionState) : Bool :=
  match s with
  | SessionState.closing => true
  | _ => false

def nextSessionState (fromState : SessionState) (ev : SessionEvent) : Option SessionState :=
  if isTerminal fromState then none
  else
    match fromState, ev with
    | SessionState.opening, SessionEvent.activate => some SessionState.active
    | SessionState.online, SessionEvent.activate => some SessionState.active
    | SessionState.opening, SessionEvent.deactivate => some SessionState.online
    | SessionState.active, SessionEvent.deactivate => some SessionState.online
    | SessionState.opening, SessionEvent.terminate => some SessionState.closing
    | SessionState.active, SessionEvent.terminate => some SessionState.closing
    | SessionState.online, SessionEvent.terminate => some SessionState.closing
    | _, _ => none

theorem closing_is_absorbing (ev : SessionEvent) :
    nextSessionState SessionState.closing ev = none := by
  cases ev <;> rfl

theorem closing_only_via_terminate (s : SessionState) (ev : SessionEvent)
    (h : nextSessionState s ev = some SessionState.closing) :
    ev = SessionEvent.terminate ∧ s ≠ SessionState.closing := by
  cases s <;> cases ev <;> simp [nextSessionState, isTerminal] at h ⊢

theorem inhibit_mask_exact :
    INHIBIT_SHUTDOWN + INHIBIT_SLEEP + INHIBIT_IDLE + INHIBIT_HANDLE_POWER_KEY = INHIBIT_ALL := by
  decide

theorem logind_limits_positive :
    0 < MAX_SEATS ∧ 0 < MAX_SESSIONS ∧ 0 < MAX_INHIBITORS ∧ MAX_SEATS <= MAX_SESSIONS := by
  decide
