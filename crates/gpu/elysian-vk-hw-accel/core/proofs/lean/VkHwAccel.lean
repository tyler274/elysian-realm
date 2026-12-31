/-
  Core-only Lean 4 formal invariants for `elysian-vk-hw-accel` core
  (`align_up_u64`, `DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def alignUpNat (size align : Nat) : Nat :=
  if size % align = 0 then size else size + (align - size % align)

theorem align_up_zero_align_ge (size : Nat) :
    size <= alignUpNat size 0 := by
  simp [alignUpNat]

theorem align_up_ge (size align : Nat) :
    size <= alignUpNat size align := by
  unfold alignUpNat
  split <;> omega

theorem align_up_divisible (size align : Nat) (h : 0 < align) :
    alignUpNat size align % align = 0 := by
  unfold alignUpNat
  split
  · assumption
  · rename_i hne
    have hlt : size % align < align := Nat.mod_lt size h
    have hsum : size + (align - size % align) = (size / align + 1) * align := by
      have hd := Nat.div_add_mod size align
      rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm (size / align) align]
      omega
    rw [hsum]
    simp [Nat.mul_mod_left]

theorem align_up_minimal (size align : Nat) (h : 0 < align) :
    alignUpNat size align < size + align := by
  unfold alignUpNat
  split
  · omega
  · rename_i hne
    have hpos : 0 < size % align := Nat.pos_of_ne_zero hne
    omega
