/-
  Core-only Lean 4 formal invariants for `elysian-vk-hw-accel/runner` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def VK_SUCCESS : Nat := 0
def VK_TRUE : Nat := 1
def RTLD_NOW : Nat := 2
def RTLD_LOCAL : Nat := 0
def STYPE_APPLICATION_INFO : Nat := 0

def vkMakeApiVersion (variant major minor patch : Nat) : Nat :=
  (variant * 536870912) + (major * 4194304) + (minor * 4096) + patch

def vkApiMajor (ver : Nat) : Nat :=
  (ver / 4194304) % 128

def vkApiMinor (ver : Nat) : Nat :=
  (ver / 4096) % 1024

theorem vk_api_1_3_decodes_cleanly :
    let v := vkMakeApiVersion 0 1 3 0
    vkApiMajor v = 1 ∧ vkApiMinor v = 3 := by
  decide

theorem vk_success_is_zero_and_true_is_one :
    VK_SUCCESS = 0 ∧ VK_TRUE = 1 ∧ STYPE_APPLICATION_INFO = 0 := by
  decide

theorem dlopen_flags_local_now :
    RTLD_NOW = 2 ∧ RTLD_LOCAL = 0 ∧ RTLD_NOW ≠ RTLD_LOCAL := by
  decide

theorem vk_make_version_roundtrip_minor (major minor patch : Nat)
    (hmaj : major < 128) (hmin : minor < 1024) (hpat : patch < 4096) :
    vkApiMajor (vkMakeApiVersion 0 major minor patch) = major ∧
    vkApiMinor (vkMakeApiVersion 0 major minor patch) = minor := by
  unfold vkMakeApiVersion vkApiMajor vkApiMinor
  omega
