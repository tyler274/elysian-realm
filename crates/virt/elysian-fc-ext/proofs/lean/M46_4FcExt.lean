/-
  Core-only Lean 4 formal invariants for `elysian-fc-ext` (M46.4, DAB-1946).
  Zero external imports, zero sorry/admit/axiom/unsafe.
-/

def GDB_PORT_MIN : Nat := 1024
def GDB_PORT_MAX : Nat := 65535
def MAX_GDB_SOCKET_PATH : Nat := 108
def MAX_VCPUS : Nat := 64
def MIN_MEM_MIB : Nat := 16
def MAX_MEM_MIB : Nat := 65536

inductive FcExtLifecycle where
  | draft
  | validated
  | launched
  | aborted
  deriving DecidableEq

def validateTransition (s : FcExtLifecycle) : Option FcExtLifecycle :=
  match s with
  | FcExtLifecycle.draft => some FcExtLifecycle.validated
  | _ => none

def launchTransition (s : FcExtLifecycle) : Option FcExtLifecycle :=
  match s with
  | FcExtLifecycle.validated => some FcExtLifecycle.launched
  | _ => none

theorem aborted_cannot_validate :
    validateTransition FcExtLifecycle.aborted = none := rfl

theorem aborted_cannot_launch :
    launchTransition FcExtLifecycle.aborted = none := rfl

theorem draft_cannot_launch_unvalidated :
    launchTransition FcExtLifecycle.draft = none := rfl

theorem validated_cannot_revalidate :
    validateTransition FcExtLifecycle.validated = none := rfl

theorem gdb_port_bounds_nonempty :
    GDB_PORT_MIN <= GDB_PORT_MAX := by
  decide

theorem vm_mem_bounds_nonempty :
    MIN_MEM_MIB <= MAX_MEM_MIB := by
  decide
