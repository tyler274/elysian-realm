/-
  Core-only Lean 4 formal invariants for `elysian-journald`, `elysian-logind`,
  and `elysian-sysdaemons` (M47.2, DAB-2002).
  Zero external imports, zero escapes.
-/

def MAX_JOURNAL_ENTRIES : Nat := 4096
def MAX_SEATS : Nat := 16
def MAX_SESSIONS : Nat := 256
def MAX_INHIBITORS : Nat := 128
def SYS_ID_MIN : Nat := 100
def SYS_ID_MAX : Nat := 999
def MAX_DNS_CACHE_ENTRIES : Nat := 1024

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

def sessionIsTerminal (s : SessionState) : Bool :=
  match s with
  | SessionState.closing => true
  | _ => false

def nextSessionState (s : SessionState) (e : SessionEvent) : Option SessionState :=
  match s, e with
  | SessionState.opening, SessionEvent.activate => some SessionState.active
  | SessionState.online, SessionEvent.activate => some SessionState.active
  | SessionState.opening, SessionEvent.deactivate => some SessionState.online
  | SessionState.active, SessionEvent.deactivate => some SessionState.online
  | SessionState.opening, SessionEvent.terminate => some SessionState.closing
  | SessionState.active, SessionEvent.terminate => some SessionState.closing
  | SessionState.online, SessionEvent.terminate => some SessionState.closing
  | _, _ => none

def isSystemId (id : Nat) : Bool :=
  SYS_ID_MIN <= id && id <= SYS_ID_MAX

theorem closing_session_absorbing (e : SessionEvent) :
    nextSessionState SessionState.closing e = none := by
  cases e <;> rfl

theorem terminate_reaches_closing (s : SessionState) (h : sessionIsTerminal s = false) :
    nextSessionState s SessionEvent.terminate = some SessionState.closing := by
  cases s <;> simp [sessionIsTerminal, nextSessionState] at h ⊢

theorem root_not_system_id : isSystemId 0 = false := by
  decide

theorem user_1000_not_system_id : isSystemId 1000 = false := by
  decide

theorem sys_id_bounds_valid : isSystemId SYS_ID_MIN = true ∧ isSystemId SYS_ID_MAX = true := by
  decide

theorem daemon_limits_positive :
    0 < MAX_JOURNAL_ENTRIES ∧ 0 < MAX_SEATS ∧ 0 < MAX_SESSIONS ∧
    0 < MAX_INHIBITORS ∧ 0 < MAX_DNS_CACHE_ENTRIES := by
  decide
