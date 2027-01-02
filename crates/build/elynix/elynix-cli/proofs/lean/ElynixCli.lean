/-
  Core-only Lean 4 formal invariants for `elynix-cli` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def EXIT_OK : Nat := 0
def EXIT_GENERAL : Nat := 1
def EXIT_USAGE : Nat := 2
def EXIT_VERIFY : Nat := 3
def EXIT_IO : Nat := 4
def EXIT_UNSUPPORTED : Nat := 5

def JOB_PENDING : Nat := 0
def JOB_RUNNING : Nat := 1
def JOB_DONE : Nat := 2
def JOB_FAILED : Nat := 3

inductive JobState where
  | pending
  | running
  | done
  | failed
deriving DecidableEq

def jobFromRaw (raw : Nat) : JobState :=
  match raw with
  | 0 => .pending
  | 1 => .running
  | 2 => .done
  | _ => .failed

def jobToRaw : JobState → Nat
  | .pending => JOB_PENDING
  | .running => JOB_RUNNING
  | .done => JOB_DONE
  | .failed => JOB_FAILED

def jobIsTerminal : JobState → Bool
  | .done | .failed => true
  | _ => false

def jobCanTransition (cur next : JobState) : Bool :=
  match cur, next with
  | .pending, .running => true
  | .running, .done => true
  | .running, .failed => true
  | _, _ => false

theorem job_raw_roundtrip (s : JobState) :
    jobFromRaw (jobToRaw s) = s := by
  cases s <;> decide

theorem terminal_job_absorbing (cur next : JobState) (h : jobIsTerminal cur = true) :
    jobCanTransition cur next = false := by
  cases cur <;> cases next <;> simp [jobIsTerminal, jobCanTransition] at h ⊢

theorem exit_codes_strictly_ordered :
    EXIT_OK < EXIT_GENERAL ∧
    EXIT_GENERAL < EXIT_USAGE ∧
    EXIT_USAGE < EXIT_VERIFY ∧
    EXIT_VERIFY < EXIT_IO ∧
    EXIT_IO < EXIT_UNSUPPORTED := by
  decide
