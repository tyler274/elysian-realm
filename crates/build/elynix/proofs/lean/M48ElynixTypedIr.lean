/-
  Core-only Lean 4 formal invariants for `elynix-typed-ir` (M48.1, DAB-3292).
  Zero external imports; core logic only.
-/

def MAX_PATH_BYTES : Nat := 1024
def MAX_MODULE_DRVS : Nat := 256
def MAX_INPUT_REFS : Nat := 256
def MAX_ENV_VARS : Nat := 256
def MAX_OUTPUTS : Nat := 16

def isDeniedPci (vendor device : Nat) : Bool :=
  vendor == 0x144d && (device == 0xa80a || device == 0xa80c)

def zeroIfdAccepted (allowIfd isIfdInput : Bool) : Bool :=
  !(!allowIfd && isIfdInput)

inductive LicenseTag where
  | mit
  | apache2
  | mitOrApache2
  | bsd2
  | bsd3
  | isc
  | restricted
  deriving DecidableEq

def isPermissive (lic : LicenseTag) : Bool :=
  lic != LicenseTag.restricted

theorem bounds_positive :
    MAX_PATH_BYTES > 0 ∧ MAX_MODULE_DRVS > 0 ∧ MAX_INPUT_REFS > 0 ∧ MAX_ENV_VARS > 0 ∧ MAX_OUTPUTS > 0 := by
  decide

theorem samsung_a80a_denied :
    isDeniedPci 0x144d 0xa80a = true := rfl

theorem samsung_a80c_denied :
    isDeniedPci 0x144d 0xa80c = true := rfl

theorem zero_ifd_rejects_ifd :
    zeroIfdAccepted false true = false := rfl

theorem zero_ifd_accepts_pure :
    zeroIfdAccepted false false = true := rfl

theorem restricted_license_rejected :
    isPermissive LicenseTag.restricted = false := rfl

theorem mit_apache2_permissive :
    isPermissive LicenseTag.mitOrApache2 = true := rfl

def latchFaultBit (faulted : Bool) (nextFault : Bool) : Bool :=
  faulted || nextFault

theorem fault_bit_absorbing (nextFault : Bool) :
    latchFaultBit true nextFault = true := rfl
