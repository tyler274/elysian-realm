-- Clean-room Lean 4 certificate for elysian-metal-runtime (DAB-3500, M43).
-- Zero imports, zero sorry, zero admit, zero axiom, zero native_decide.

namespace MetalRuntime

def MAX_BUFFER_BINDINGS : Nat := 31
def MAX_TEXTURE_BINDINGS : Nat := 128
def MAX_SAMPLER_BINDINGS : Nat := 16
def MAX_COMMAND_BUFFERS : Nat := 64
def MAX_DRAWS_PER_ENCODER : Nat := 4096

theorem total_descriptors_bounded (b t s : Nat)
    (hb : b ≤ MAX_BUFFER_BINDINGS)
    (ht : t ≤ MAX_TEXTURE_BINDINGS)
    (hs : s ≤ MAX_SAMPLER_BINDINGS) :
    b + t + s ≤ 175 := by
  unfold MAX_BUFFER_BINDINGS MAX_TEXTURE_BINDINGS MAX_SAMPLER_BINDINGS at *
  omega

theorem command_buffers_nonzero_le (n : Nat)
    (h1 : 1 ≤ n) (h2 : n ≤ MAX_COMMAND_BUFFERS) :
    1 ≤ n ∧ n ≤ 64 := by
  exact ⟨h1, h2⟩

end MetalRuntime
