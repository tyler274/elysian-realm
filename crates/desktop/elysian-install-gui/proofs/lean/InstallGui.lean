/-
  Core-only Lean 4 formal invariants for `elysian-install-gui` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def CAPACITY_POISON_32 : Nat := 4294967295
def MIN_INSTALL_DISK_BYTES : Nat := 17179869184
def SECTOR_ALIGN_BYTES : Nat := 4096
def MAX_PARTITIONS : Nat := 8
def MAX_MIRROR_URL_LEN : Nat := 256
def MAX_VOICE_CMD_LEN : Nat := 128

def isValidInstallDisk (bytes : Nat) : Bool :=
  decide (bytes >= MIN_INSTALL_DISK_BYTES ∧ bytes % SECTOR_ALIGN_BYTES = 0)

theorem min_disk_exceeds_32bit_poison :
    CAPACITY_POISON_32 < MIN_INSTALL_DISK_BYTES := by
  decide

theorem min_disk_sector_aligned :
    isValidInstallDisk MIN_INSTALL_DISK_BYTES = true := by
  decide

theorem poison_32bit_rejected :
    isValidInstallDisk CAPACITY_POISON_32 = false := by
  decide

theorem install_limits_positive :
    0 < MAX_PARTITIONS ∧ 0 < MAX_VOICE_CMD_LEN ∧ MAX_VOICE_CMD_LEN <= MAX_MIRROR_URL_LEN := by
  decide
