/-
  Core-only Lean 4 formal invariants for `elynix-build` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

inductive SlotState where
  | ready
  | building
  | done
  | failed
deriving DecidableEq

def slotCanTransition (cur next : SlotState) : Bool :=
  match cur, next with
  | .ready, .building => true
  | .building, .done => true
  | .building, .failed => true
  | _, _ => false

def isTerminalSlot : SlotState → Bool
  | .done | .failed => true
  | _ => false

theorem terminal_slot_has_no_outgoing (cur next : SlotState) (h : isTerminalSlot cur = true) :
    slotCanTransition cur next = false := by
  cases cur <;> cases next <;> simp [isTerminalSlot, slotCanTransition] at h ⊢

theorem no_self_transition (s : SlotState) :
    slotCanTransition s s = false := by
  cases s <;> decide

theorem only_ready_can_be_claimed (s : SlotState) (h : slotCanTransition s .building = true) :
    s = .ready := by
  cases s <;> simp [slotCanTransition] at h ⊢
