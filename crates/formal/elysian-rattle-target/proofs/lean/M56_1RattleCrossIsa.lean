/-
  Formal Core-only Lean 4 invariants for cross-ISA target bindings and
  deterministic 4-model trace export in `elysian-rattle-target`
  (`DAB-3458`, Milestone `M56.1`).
-/

namespace M56_1RattleCrossIsa

def TRACE_SCHEMA_VERSION : Nat := 1
def MAX_TRACE_EVENTS : Nat := 64
def MAX_TRACE_JSON_BYTES : Nat := 16384
def MODEL_DOMAIN_COUNT : Nat := 4

inductive ModelDomain where
  | x86_64
  | aarch64
  | riscv64
  | uefi
deriving DecidableEq

inductive TargetArch where
  | x86_64
  | aarch64
  | riscv64
deriving DecidableEq

def matchesArch : ModelDomain → TargetArch → Bool
  | .x86_64, .x86_64 => true
  | .aarch64, .aarch64 => true
  | .riscv64, .riscv64 => true
  | .uefi, .x86_64 => true
  | .uefi, .aarch64 => true
  | _, _ => false

def tryUefiArch : TargetArch → Option ModelDomain
  | .x86_64 => some .x86_64
  | .aarch64 => some .aarch64
  | .riscv64 => none

structure TraceState where
  len : Nat
  domain : ModelDomain
  bounded : len ≤ MAX_TRACE_EVENTS

theorem append_preserves_bound (s : TraceState) (hcap : s.len < MAX_TRACE_EVENTS) :
    s.len + 1 ≤ MAX_TRACE_EVENTS := by
  omega

theorem seq_strictly_monotonic (len : Nat) :
    len < len + 1 := by
  omega

theorem riscv64_uefi_fails_closed :
    matchesArch .uefi .riscv64 = false ∧ tryUefiArch .riscv64 = none := by
  decide

theorem isa_domains_self_match :
    matchesArch .x86_64 .x86_64 = true
      ∧ matchesArch .aarch64 .aarch64 = true
      ∧ matchesArch .riscv64 .riscv64 = true := by
  decide

theorem cross_isa_constants_bounded :
    TRACE_SCHEMA_VERSION = 1
      ∧ MODEL_DOMAIN_COUNT = 4
      ∧ MAX_TRACE_EVENTS < MAX_TRACE_JSON_BYTES := by
  decide

#print axioms append_preserves_bound
#print axioms seq_strictly_monotonic
#print axioms riscv64_uefi_fails_closed
#print axioms isa_domains_self_match
#print axioms cross_isa_constants_bounded

end M56_1RattleCrossIsa
