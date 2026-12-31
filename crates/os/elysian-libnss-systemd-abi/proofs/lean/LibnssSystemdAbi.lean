/-
  Core-only Lean 4 LP64 ABI layout invariants for `elysian-libnss-systemd-abi`
  (`Passwd` and `Group`, `DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def PTR_SIZE : Nat := 8
def U32_SIZE : Nat := 4

def PW_NAME_OFF : Nat := 0
def PW_PASSWD_OFF : Nat := 8
def PW_UID_OFF : Nat := 16
def PW_GID_OFF : Nat := 20
def PW_GECOS_OFF : Nat := 24
def PW_DIR_OFF : Nat := 32
def PW_SHELL_OFF : Nat := 40
def PASSWD_SIZE : Nat := 48
def PASSWD_ALIGN : Nat := 8

def GR_NAME_OFF : Nat := 0
def GR_PASSWD_OFF : Nat := 8
def GR_GID_OFF : Nat := 16
def GR_MEM_OFF : Nat := 24
def GROUP_SIZE : Nat := 32
def GROUP_ALIGN : Nat := 8

theorem passwd_layout_disjoint_and_aligned :
    PW_NAME_OFF + PTR_SIZE <= PW_PASSWD_OFF ∧
    PW_PASSWD_OFF + PTR_SIZE <= PW_UID_OFF ∧
    PW_UID_OFF + U32_SIZE <= PW_GID_OFF ∧
    PW_GID_OFF + U32_SIZE <= PW_GECOS_OFF ∧
    PW_GECOS_OFF + PTR_SIZE <= PW_DIR_OFF ∧
    PW_DIR_OFF + PTR_SIZE <= PW_SHELL_OFF ∧
    PW_SHELL_OFF + PTR_SIZE = PASSWD_SIZE ∧
    PASSWD_SIZE % PASSWD_ALIGN = 0 := by
  decide

theorem group_layout_disjoint_and_aligned :
    GR_NAME_OFF + PTR_SIZE <= GR_PASSWD_OFF ∧
    GR_PASSWD_OFF + PTR_SIZE <= GR_GID_OFF ∧
    GR_GID_OFF + U32_SIZE <= GR_MEM_OFF ∧
    GR_MEM_OFF + PTR_SIZE = GROUP_SIZE ∧
    GROUP_SIZE % GROUP_ALIGN = 0 := by
  decide

theorem passwd_size_exceeds_group_size : GROUP_SIZE < PASSWD_SIZE := by
  decide
