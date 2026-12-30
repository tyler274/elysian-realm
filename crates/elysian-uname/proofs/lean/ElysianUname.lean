/-
  Core-only Lean 4 formal invariants for `elysian-uname` (M45.14, DAB-1961).
  Zero external imports, zero sorry/admit/axiom/unsafe.
-/

def MAX_UNAME_ARGS : Nat := 64
def MAX_UTS_FIELD_BYTES : Nat := 65

inductive KernelSys where
  | elysia
  | linux
  | empty
  | other
  deriving DecidableEq

inductive OsLabel where
  | elyOS
  | gnuLinux
  | unknown
  | passthrough
  deriving DecidableEq

def operatingSystem (s : KernelSys) : OsLabel :=
  match s with
  | KernelSys.elysia => OsLabel.elyOS
  | KernelSys.linux => OsLabel.gnuLinux
  | KernelSys.empty => OsLabel.unknown
  | KernelSys.other => OsLabel.passthrough

def sanitizeLen (rawLen : Nat) : Nat :=
  if rawLen <= MAX_UTS_FIELD_BYTES then rawLen else MAX_UTS_FIELD_BYTES

def emitPi (explicitPi allMode isUnknown : Bool) : Bool :=
  explicitPi && !(allMode && isUnknown)

theorem elysia_reports_elyos :
    operatingSystem KernelSys.elysia = OsLabel.elyOS := rfl

theorem linux_reports_gnu_linux :
    operatingSystem KernelSys.linux = OsLabel.gnuLinux := rfl

theorem empty_reports_unknown :
    operatingSystem KernelSys.empty = OsLabel.unknown := rfl

theorem elysia_distinct_from_linux_os :
    operatingSystem KernelSys.elysia ≠ operatingSystem KernelSys.linux := by
  decide

theorem sanitize_len_bounded (rawLen : Nat) :
    sanitizeLen rawLen <= MAX_UTS_FIELD_BYTES := by
  unfold sanitizeLen
  split
  · assumption
  · exact Nat.le_refl _

theorem all_mode_omits_unknown_pi :
    emitPi true true true = false := rfl

theorem explicit_pi_kept_when_not_all :
    emitPi true false true = true := rfl

theorem args_limit_positive :
    0 < MAX_UNAME_ARGS := by
  decide
