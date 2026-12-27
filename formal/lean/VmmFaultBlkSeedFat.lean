/-
  Core-only Lean 4 formal invariants for `elysian-vmm-faultblk` and
  `elysian-vmm-seedfat` (M46.1, DAB-1943).
  Zero external imports, zero sorry/admit/axiom/unsafe.
-/

def SECTOR_SIZE : Nat := 512
def MAX_TORN_PREFIX_BYTES : Nat := 511
def MAX_FAULT_BUDGET : Nat := 1024
def MAX_IMAGE_BYTES : Nat := 134217728
def MIN_FAT32_DATA_CLUSTERS : Nat := 65525
def FAT32_DATA_CLUSTERS : Nat := 65536
def TOTAL_DISK_SECTORS : Nat := 68675

inductive FaultBlkPhase where
  | active
  | cut
  | aborted
  deriving DecidableEq

def consumeFault (phase : FaultBlkPhase) (count budget : Nat) : Option Nat :=
  match phase with
  | FaultBlkPhase.active =>
      if count < budget then some (count + 1) else none
  | _ => none

def resumeAfterCut (phase : FaultBlkPhase) (epoch maxEpoch : Nat) : Option Nat :=
  match phase with
  | FaultBlkPhase.cut =>
      if epoch < maxEpoch then some (epoch + 1) else none
  | _ => none

theorem aborted_cannot_consume (count budget : Nat) :
    consumeFault FaultBlkPhase.aborted count budget = none := rfl

theorem aborted_cannot_resume (epoch maxEpoch : Nat) :
    resumeAfterCut FaultBlkPhase.aborted epoch maxEpoch = none := rfl

theorem consume_within_budget (phase : FaultBlkPhase) (count budget next : Nat)
    (h : consumeFault phase count budget = some next) :
    next <= budget := by
  cases phase with
  | active =>
      simp [consumeFault] at h
      omega
  | cut => simp [consumeFault] at h
  | aborted => simp [consumeFault] at h

theorem resume_advances_epoch (epoch maxEpoch next : Nat)
    (h : resumeAfterCut FaultBlkPhase.cut epoch maxEpoch = some next) :
    next = epoch + 1 ∧ next <= maxEpoch := by
  simp [resumeAfterCut] at h
  omega

theorem torn_prefix_strictly_partial (p : Nat)
    (h1 : 1 ≤ p) (h2 : p ≤ MAX_TORN_PREFIX_BYTES) :
    1 ≤ p ∧ p < SECTOR_SIZE := by
  unfold MAX_TORN_PREFIX_BYTES SECTOR_SIZE at *
  omega

theorem fat32_cluster_count_valid :
    MIN_FAT32_DATA_CLUSTERS ≤ FAT32_DATA_CLUSTERS := by
  decide

theorem fat32_image_size_bounded :
    TOTAL_DISK_SECTORS * SECTOR_SIZE ≤ MAX_IMAGE_BYTES := by
  decide

inductive SeedSealState where
  | open
  | sealed
  | retired
  deriving DecidableEq

def sealOnce (s : SeedSealState) : Option SeedSealState :=
  match s with
  | SeedSealState.open => some SeedSealState.sealed
  | _ => none

def isReadable (s : SeedSealState) : Bool :=
  s == SeedSealState.sealed

theorem retired_is_not_readable :
    isReadable SeedSealState.retired = false := rfl

theorem sealed_cannot_reseal :
    sealOnce SeedSealState.sealed = none := rfl

theorem retired_cannot_reseal :
    sealOnce SeedSealState.retired = none := rfl
