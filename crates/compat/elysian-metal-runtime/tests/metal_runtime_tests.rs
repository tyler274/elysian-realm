//! Integration tests for `elysian-metal-runtime`.

use elysian_metal_runtime::{
    AIR_BC_MAGIC, AtomicMetalLatch, MAX_AIR_FUNCTIONS, MAX_BUFFER_BINDINGS, MAX_COMMAND_BUFFERS,
    MAX_DRAWS_PER_ENCODER, MAX_HEAP_BYTES, MAX_SAMPLER_BINDINGS, MAX_TEXTURE_BINDINGS,
    METALLIB_MAGIC, MetalContainerKind, MetalError, MetalHeapKind, MetalPipelineDescriptor,
    MetalShaderStage, MetalSlotBindings, MetalStorageMode, map_storage_mode, pack_metal_latch,
    plan_air_to_vulkan, unpack_metal_latch, validate_container_header,
    validate_pipeline_descriptor, validate_slot_bindings,
};

#[test]
fn container_validation_and_lowering_plan() {
    let mut bc = [0u8; 16];
    bc[..4].copy_from_slice(&AIR_BC_MAGIC);
    assert_eq!(
        validate_container_header(&bc),
        Ok(MetalContainerKind::AirBitcode)
    );

    let mut mlib = [0u8; 16];
    mlib[..4].copy_from_slice(&METALLIB_MAGIC);
    mlib[4] = 2;
    assert_eq!(
        validate_container_header(&mlib),
        Ok(MetalContainerKind::MetalLib)
    );

    mlib[4] = 9;
    assert_eq!(
        validate_container_header(&mlib),
        Err(MetalError::UnsupportedContainerVersion)
    );
    assert_eq!(
        validate_container_header(&[0u8; 4]),
        Err(MetalError::InvalidContainerSize)
    );
    assert_eq!(
        validate_container_header(&[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]),
        Err(MetalError::InvalidContainerMagic)
    );

    let slots = MetalSlotBindings {
        buffers: 4,
        textures: 8,
        samplers: 2,
    };
    let plan = plan_air_to_vulkan(&bc, MetalShaderStage::Kernel, 3, slots).unwrap();
    assert_eq!(plan.container, MetalContainerKind::AirBitcode);
    assert_eq!(plan.stage, MetalShaderStage::Kernel);
    assert_eq!(plan.descriptor_count, 14);
    assert_eq!(plan.spirv_minor, 3);

    assert_eq!(
        plan_air_to_vulkan(&bc, MetalShaderStage::Vertex, 0, slots),
        Err(MetalError::InvalidFunctionCount)
    );
    assert_eq!(
        plan_air_to_vulkan(
            &bc,
            MetalShaderStage::Fragment,
            MAX_AIR_FUNCTIONS + 1,
            slots
        ),
        Err(MetalError::InvalidFunctionCount)
    );
    assert_eq!(
        validate_slot_bindings(MetalSlotBindings {
            buffers: MAX_BUFFER_BINDINGS + 1,
            textures: 0,
            samplers: 0,
        }),
        Err(MetalError::BindingLimitExceeded)
    );
    assert_eq!(
        validate_slot_bindings(MetalSlotBindings {
            buffers: 0,
            textures: MAX_TEXTURE_BINDINGS + 1,
            samplers: 0,
        }),
        Err(MetalError::BindingLimitExceeded)
    );
    assert_eq!(
        validate_slot_bindings(MetalSlotBindings {
            buffers: 0,
            textures: 0,
            samplers: MAX_SAMPLER_BINDINGS + 1,
        }),
        Err(MetalError::BindingLimitExceeded)
    );
}

#[test]
fn pipeline_storage_mapping_and_latch_invariants() {
    let shared = map_storage_mode(MetalStorageMode::Shared);
    assert!(shared.device_local && shared.host_visible && shared.host_coherent);
    let memless = map_storage_mode(MetalStorageMode::Memoryless);
    assert!(memless.device_local && memless.lazily_allocated && !memless.host_visible);

    let ok_desc = MetalPipelineDescriptor {
        heap_bytes: 64 * 1024,
        storage_mode: MetalStorageMode::Private,
        heap_kind: MetalHeapKind::Automatic,
        command_buffers: 2,
        draws_per_encoder: 128,
    };
    let flags = validate_pipeline_descriptor(ok_desc).unwrap();
    assert!(flags.device_local && !flags.host_visible);

    assert_eq!(
        validate_pipeline_descriptor(MetalPipelineDescriptor {
            heap_bytes: 4097,
            ..ok_desc
        }),
        Err(MetalError::InvalidHeapSize)
    );
    assert_eq!(
        validate_pipeline_descriptor(MetalPipelineDescriptor {
            heap_bytes: MAX_HEAP_BYTES + 4096,
            ..ok_desc
        }),
        Err(MetalError::InvalidHeapSize)
    );
    assert_eq!(
        validate_pipeline_descriptor(MetalPipelineDescriptor {
            command_buffers: MAX_COMMAND_BUFFERS + 1,
            ..ok_desc
        }),
        Err(MetalError::CommandLimitExceeded)
    );
    assert_eq!(
        validate_pipeline_descriptor(MetalPipelineDescriptor {
            draws_per_encoder: MAX_DRAWS_PER_ENCODER + 1,
            ..ok_desc
        }),
        Err(MetalError::CommandLimitExceeded)
    );

    let raw = pack_metal_latch(42, 7, true);
    assert_eq!(unpack_metal_latch(raw), (42, 7, true));
    let latch = AtomicMetalLatch::new(3, 1);
    assert_eq!(latch.record_shader_compiled(), (3, 2, false));
    assert_eq!(latch.latch_fault(), (3, 2, true));
    assert!(latch.is_faulted());
    assert_eq!(latch.record_shader_compiled(), (3, 3, true));
}
