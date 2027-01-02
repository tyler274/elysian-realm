/-
  Core-only Lean 4 formal invariants for `elysian-eda-view` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_RENDER_COMMANDS : Nat := 4096
def VIEW_PHASE_SHIFT : Nat := 8
def VIEW_PHASE_MASK : Nat := 255
def VIEW_PHASE_DETACHED : Nat := 0
def VIEW_PHASE_MOUNTED : Nat := 1
def VIEW_PHASE_STREAMING : Nat := 2
def VIEW_PHASE_LOST_SURFACE : Nat := 3
def VIEW_PHASE_FAULTED : Nat := 4

inductive ViewportPhase where
  | detached
  | mounted
  | streaming
  | lostSurface
  | faulted
deriving DecidableEq

def isAbsorbing : ViewportPhase → Bool
  | .lostSurface | .faulted => true
  | _ => false

def canTransitionTo (cur next : ViewportPhase) : Bool :=
  if isAbsorbing cur then
    false
  else
    match cur, next with
    | .detached, .mounted => true
    | .mounted, .streaming => true
    | .detached, .lostSurface | .detached, .faulted => true
    | .mounted, .lostSurface | .mounted, .faulted => true
    | .streaming, .lostSurface | .streaming, .faulted => true
    | _, _ => false

theorem absorbing_phases_have_no_outgoing (cur next : ViewportPhase) (h : isAbsorbing cur = true) :
    canTransitionTo cur next = false := by
  simp [canTransitionTo, h]

theorem no_self_transitions (p : ViewportPhase) :
    canTransitionTo p p = false := by
  cases p <;> decide

theorem phase_codes_fit_mask :
    VIEW_PHASE_DETACHED < VIEW_PHASE_MOUNTED ∧
    VIEW_PHASE_MOUNTED < VIEW_PHASE_STREAMING ∧
    VIEW_PHASE_STREAMING < VIEW_PHASE_LOST_SURFACE ∧
    VIEW_PHASE_LOST_SURFACE < VIEW_PHASE_FAULTED ∧
    VIEW_PHASE_FAULTED <= VIEW_PHASE_MASK ∧
    VIEW_PHASE_SHIFT = 8 ∧
    0 < MAX_RENDER_COMMANDS := by
  decide
