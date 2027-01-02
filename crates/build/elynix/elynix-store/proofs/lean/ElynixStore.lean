/-
  Core-only Lean 4 formal invariants for `elynix-store` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def WORKER_MAGIC_1 : Nat := 0x6e697863
def WORKER_MAGIC_2 : Nat := 0x6478696f
def PROTOCOL_VERSION_1_35 : Nat := 0x0123
def PROTOCOL_VERSION_1_37 : Nat := 0x0125
def STDERR_NEXT : Nat := 0x6f6c6d67
def STDERR_LAST : Nat := 0x616c7473

def negotiateProtocol (client server : Nat) : Option Nat :=
  let v := min client server
  if v >= PROTOCOL_VERSION_1_35 then some v else none

theorem negotiate_below_min_rejected (client server : Nat)
    (h : min client server < PROTOCOL_VERSION_1_35) :
    negotiateProtocol client server = none := by
  unfold negotiateProtocol
  have hnot : ¬ (min client server >= PROTOCOL_VERSION_1_35) := by omega
  simp [hnot]

theorem negotiate_symmetric (client server : Nat) :
    negotiateProtocol client server = negotiateProtocol server client := by
  unfold negotiateProtocol
  rw [Nat.min_comm]

theorem negotiate_never_exceeds_either (client server v : Nat)
    (h : negotiateProtocol client server = some v) :
    v <= client ∧ v <= server ∧ PROTOCOL_VERSION_1_35 <= v := by
  unfold negotiateProtocol at h
  dsimp only at h
  split at h
  · rename_i hge
    cases h
    omega
  · cases h

theorem worker_protocol_constants_distinct :
    WORKER_MAGIC_1 ≠ WORKER_MAGIC_2 ∧
    STDERR_NEXT ≠ STDERR_LAST ∧
    PROTOCOL_VERSION_1_35 < PROTOCOL_VERSION_1_37 := by
  decide
