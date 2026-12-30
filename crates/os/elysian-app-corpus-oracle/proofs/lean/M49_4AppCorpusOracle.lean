/-
  Core-only Lean 4 formal invariants for `elysian-app-corpus-oracle` (M49.4, DAB-3411).
  Zero external imports; core logic only.
-/

def MAX_ELF_PHDRS : Nat := 64
def MAX_PE_SECTIONS : Nat := 64
def MAX_FAT_SLICES : Nat := 8
def MAX_RUNNER_ARGS : Nat := 64
def MAX_RUNNER_RUNTIME_MS : Nat := 300000
def MAX_RUNNER_MEM_MIB : Nat := 16384

def runnerDecision (optIn requiresGpu gpuAttached : Bool) : Nat :=
  if !optIn then 0
  else if requiresGpu && !gpuAttached then 1
  else 2

def aaglAllowed (caseInsensitive extOptIn : Bool) : Bool :=
  caseInsensitive && extOptIn

theorem corpus_bounds_positive :
    MAX_ELF_PHDRS > 0 ∧ MAX_PE_SECTIONS > 0 ∧ MAX_FAT_SLICES > 0 ∧ MAX_RUNNER_ARGS > 0 := by
  decide

theorem runner_skips_without_opt_in (reqGpu attached : Bool) :
    runnerDecision false reqGpu attached = 0 := rfl

theorem runner_blocks_unattached_gpu :
    runnerDecision true true false = 1 := rfl

theorem aagl_rejects_case_sensitive (extOptIn : Bool) :
    aaglAllowed false extOptIn = false := rfl

theorem aagl_requires_external_opt_in :
    aaglAllowed true false = false := rfl

theorem corpus_fault_bit_absorbing (nextFault : Bool) :
    (true || nextFault) = true := rfl
