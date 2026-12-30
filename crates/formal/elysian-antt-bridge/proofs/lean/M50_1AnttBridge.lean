/-
  Core-only Lean 4 formal invariants for `elysian-antt-bridge`
  (M50.1, DAB-3414).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_CACHE_PATH_BYTES : Nat := 512
def MAX_CONCURRENT_JOBS : Nat := 64
def MAX_MODULES : Nat := 256
def MAX_LSP_HEADERS : Nat := 32
def MAX_LSP_BODY_BYTES : Nat := 524288

structure AnttLatch where
  faulted : Bool
  epoch : Nat
  active : Nat
  deriving DecidableEq

def latchEnter (s : AnttLatch) : Option AnttLatch :=
  if s.faulted then none
  else some { faulted := false, epoch := s.epoch, active := s.active + 1 }

def latchFault (s : AnttLatch) : AnttLatch :=
  { faulted := true, epoch := s.epoch, active := s.active }

def cacheConfigOk (maxBytes maxJobs : Nat) (offline : Bool) : Bool :=
  (maxBytes > 0) && (maxJobs > 0) && (maxJobs <= MAX_CONCURRENT_JOBS) && offline

def policyGateOk (errors : Nat) (axiomsOk extsOk : Bool) : Bool :=
  (errors == 0) && axiomsOk && extsOk

theorem fault_sets_faulted (s : AnttLatch) :
    (latchFault s).faulted = true := rfl

theorem fault_preserves_epoch (s : AnttLatch) :
    (latchFault s).epoch = s.epoch := rfl

theorem fault_blocks_enter (s : AnttLatch) :
    latchEnter (latchFault s) = none := by
  simp [latchEnter, latchFault]

theorem online_cache_rejected (maxBytes maxJobs : Nat) :
    cacheConfigOk maxBytes maxJobs false = false := by
  simp [cacheConfigOk]

theorem zero_jobs_rejected (maxBytes : Nat) (offline : Bool) :
    cacheConfigOk maxBytes 0 offline = false := by
  simp [cacheConfigOk]

theorem policy_rejects_nonzero_errors (errors : Nat) (a e : Bool) (h : errors > 0) :
    policyGateOk errors a e = false := by
  unfold policyGateOk
  have hne : (errors == 0) = false := by
    cases errors with
    | zero => omega
    | succ _ => rfl
  simp [hne]
