/-
  Core-only Lean 4 formal invariants for `elysian-vmm-seedfat` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_AUTHORIZED_KEYS_BYTES : Nat := 65536
def MAX_ENTRY_BYTES : Nat := 65536
def MAX_SEED_ENTRIES : Nat := 15
def MIN_FAT32_DATA_CLUSTERS : Nat := 65525
def SECTOR_SIZE : Nat := 512
def PRIMARY_GPT_HEADER_LBA : Nat := 1

def isValidFat32ClusterCount (clusters : Nat) : Bool :=
  decide (MIN_FAT32_DATA_CLUSTERS <= clusters)

def isValidSeedEntryCount (count : Nat) : Bool :=
  decide (count <= MAX_SEED_ENTRIES)

theorem fat16_cluster_count_rejected (c : Nat) (h : c < MIN_FAT32_DATA_CLUSTERS) :
    isValidFat32ClusterCount c = false := by
  have hnot : ¬ (MIN_FAT32_DATA_CLUSTERS <= c) := by omega
  simp [isValidFat32ClusterCount, hnot]

theorem seed_entry_overflow_rejected (n : Nat) (h : MAX_SEED_ENTRIES < n) :
    isValidSeedEntryCount n = false := by
  have hnot : ¬ (n <= MAX_SEED_ENTRIES) := by omega
  simp [isValidSeedEntryCount, hnot]

theorem seedfat_limits_valid :
    0 < MAX_AUTHORIZED_KEYS_BYTES ∧
    0 < MAX_ENTRY_BYTES ∧
    0 < MAX_SEED_ENTRIES ∧
    0 < SECTOR_SIZE ∧
    0 < PRIMARY_GPT_HEADER_LBA ∧
    MAX_SEED_ENTRIES < MIN_FAT32_DATA_CLUSTERS := by
  decide
