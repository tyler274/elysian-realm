/-
  Core-only Lean 4 formal invariants for `elysian-dogfood-telemetry` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_TELEMETRY_EVENTS : Nat := 256
def MAX_TELEMETRY_TEXT_BYTES : Nat := 4096

def outboundWriteAllowed (shadowMode transportEnabled : Bool) : Bool :=
  (!shadowMode) && transportEnabled

def telemetryTextLenOk (len : Nat) : Bool :=
  decide (len <= MAX_TELEMETRY_TEXT_BYTES)

theorem shadow_mode_blocks_outbound_write (transportEnabled : Bool) :
    outboundWriteAllowed true transportEnabled = false := by
  simp [outboundWriteAllowed]

theorem disabled_transport_blocks_outbound_write (shadowMode : Bool) :
    outboundWriteAllowed shadowMode false = false := by
  simp [outboundWriteAllowed]

theorem outbound_write_requires_both_conditions (shadowMode transportEnabled : Bool)
    (h : outboundWriteAllowed shadowMode transportEnabled = true) :
    shadowMode = false ∧ transportEnabled = true := by
  cases shadowMode <;> cases transportEnabled <;> simp [outboundWriteAllowed] at h ⊢

theorem oversize_telemetry_text_rejected (len : Nat) (h : MAX_TELEMETRY_TEXT_BYTES < len) :
    telemetryTextLenOk len = false := by
  have hnot : ¬ (len <= MAX_TELEMETRY_TEXT_BYTES) := by omega
  simp [telemetryTextLenOk, hnot]

theorem telemetry_bounds_positive :
    0 < MAX_TELEMETRY_EVENTS ∧ 0 < MAX_TELEMETRY_TEXT_BYTES := by
  decide
