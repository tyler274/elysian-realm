/-
  Core-only Lean 4 formal invariants for `elysian-sass-decode` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def SASS_INST_BYTES : Nat := 16
def MAX_DECODE_INSTS : Nat := 65536
def OPCODE_TAG_IADD3 : Nat := 0x0010
def OPCODE_TAG_FFMA : Nat := 0x0022
def OPCODE_TAG_LDG : Nat := 0x0030
def OPCODE_TAG_SHFL : Nat := 0x0040
def OPCODE_TAG_EXIT : Nat := 0x0053
def OPCODE_TAG_WMMA : Nat := 0x0060

def isValidStreamSize (byteLen : Nat) : Bool :=
  decide (byteLen % SASS_INST_BYTES = 0 ∧ byteLen <= MAX_DECODE_INSTS * SASS_INST_BYTES)

def instCount (byteLen : Nat) : Nat :=
  byteLen / SASS_INST_BYTES

theorem valid_stream_count_bounded (byteLen : Nat) (h : isValidStreamSize byteLen = true) :
    instCount byteLen <= MAX_DECODE_INSTS := by
  simp only [isValidStreamSize, decide_eq_true_eq] at h
  unfold instCount SASS_INST_BYTES MAX_DECODE_INSTS at *
  omega

theorem valid_stream_exact_multiple (byteLen : Nat) (h : isValidStreamSize byteLen = true) :
    instCount byteLen * SASS_INST_BYTES = byteLen := by
  simp only [isValidStreamSize, decide_eq_true_eq] at h
  unfold instCount SASS_INST_BYTES at *
  omega

theorem opcode_family_tags_strictly_ordered :
    OPCODE_TAG_IADD3 < OPCODE_TAG_FFMA ∧
    OPCODE_TAG_FFMA < OPCODE_TAG_LDG ∧
    OPCODE_TAG_LDG < OPCODE_TAG_SHFL ∧
    OPCODE_TAG_SHFL < OPCODE_TAG_EXIT ∧
    OPCODE_TAG_EXIT < OPCODE_TAG_WMMA := by
  decide
