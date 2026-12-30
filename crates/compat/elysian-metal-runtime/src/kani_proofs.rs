//! Assume-free Kani harnesses for `elysian-metal-runtime`.

use crate::air::{
    MAX_BUFFER_BINDINGS, MAX_SAMPLER_BINDINGS, MAX_TEXTURE_BINDINGS, MetalSlotBindings,
    validate_slot_bindings,
};
use crate::latch::{METAL_EPOCH_MASK, pack_metal_latch, unpack_metal_latch};
use crate::pipeline::{
    MAX_COMMAND_BUFFERS, MAX_DRAWS_PER_ENCODER, MAX_HEAP_BYTES, MetalHeapKind,
    MetalPipelineDescriptor, MetalStorageMode, validate_pipeline_descriptor,
};

#[kani::proof]
fn kani_metal_latch_roundtrip() {
    let epoch: u32 = kani::any();
    let compiled: u32 = kani::any();
    let faulted: bool = kani::any();
    let packed = pack_metal_latch(epoch, compiled, faulted);
    let (e2, c2, f2) = unpack_metal_latch(packed);
    assert_eq!(e2, epoch & METAL_EPOCH_MASK);
    assert_eq!(c2, compiled);
    assert_eq!(f2, faulted);
}

#[kani::proof]
fn kani_metal_slot_bindings_exact_bound() {
    let buffers: u16 = kani::any();
    let textures: u16 = kani::any();
    let samplers: u16 = kani::any();
    let ok = validate_slot_bindings(MetalSlotBindings {
        buffers,
        textures,
        samplers,
    })
    .is_ok();
    let expected = buffers <= MAX_BUFFER_BINDINGS
        && textures <= MAX_TEXTURE_BINDINGS
        && samplers <= MAX_SAMPLER_BINDINGS;
    assert_eq!(ok, expected);
}

#[kani::proof]
fn kani_metal_pipeline_descriptor_bounds() {
    let heap_bytes: u64 = kani::any();
    let command_buffers: usize = kani::any();
    let draws_per_encoder: usize = kani::any();
    let ok = validate_pipeline_descriptor(MetalPipelineDescriptor {
        heap_bytes,
        storage_mode: MetalStorageMode::Shared,
        heap_kind: MetalHeapKind::Automatic,
        command_buffers,
        draws_per_encoder,
    })
    .is_ok();
    let expected = heap_bytes > 0
        && heap_bytes <= MAX_HEAP_BYTES
        && (heap_bytes & 0xfff) == 0
        && command_buffers > 0
        && command_buffers <= MAX_COMMAND_BUFFERS
        && draws_per_encoder <= MAX_DRAWS_PER_ENCODER;
    assert_eq!(ok, expected);
}
