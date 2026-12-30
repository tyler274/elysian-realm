//! MetalLib/AIR container header validation and Vulkan 1.3 lowering plan checks.

use crate::MetalError;

/// LLVM bitcode container magic (`b"BC\xc0\xde"` little-endian).
pub const AIR_BC_MAGIC: [u8; 4] = [0x42, 0x43, 0xc0, 0xde];
/// MetalLib container magic (`b"MTLB"`).
pub const METALLIB_MAGIC: [u8; 4] = *b"MTLB";
/// Maximum accepted AIR or MetalLib container size in bytes (`1 MiB`).
pub const MAX_AIR_BYTES: usize = 1_048_576;
/// Maximum number of shader functions permitted inside one container.
pub const MAX_AIR_FUNCTIONS: usize = 256;
/// Metal argument-table buffer binding slot limit.
pub const MAX_BUFFER_BINDINGS: u16 = 31;
/// Metal argument-table texture binding slot limit.
pub const MAX_TEXTURE_BINDINGS: u16 = 128;
/// Metal argument-table sampler binding slot limit.
pub const MAX_SAMPLER_BINDINGS: u16 = 16;

/// Recognized Metal shader container format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalContainerKind {
    /// Raw LLVM/AIR bitcode payload.
    AirBitcode,
    /// Packaged MetalLib archive (`MTLB` header).
    MetalLib,
}

/// Supported Metal shader entry-point stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalShaderStage {
    /// Vertex stage (`VK_SHADER_STAGE_VERTEX_BIT`).
    Vertex,
    /// Fragment stage (`VK_SHADER_STAGE_FRAGMENT_BIT`).
    Fragment,
    /// Compute kernel stage (`VK_SHADER_STAGE_COMPUTE_BIT`).
    Kernel,
}

/// Validated resource binding counts declared by one shader entry point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalSlotBindings {
    /// Buffer binding count (`0..=MAX_BUFFER_BINDINGS`).
    pub buffers: u16,
    /// Texture binding count (`0..=MAX_TEXTURE_BINDINGS`).
    pub textures: u16,
    /// Sampler binding count (`0..=MAX_SAMPLER_BINDINGS`).
    pub samplers: u16,
}

/// Deterministic AIR-to-Vulkan 1.3 lowering plan output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalLoweringPlan {
    /// Detected container format.
    pub container: MetalContainerKind,
    /// Shader stage mapped to Vulkan execution model.
    pub stage: MetalShaderStage,
    /// Total Vulkan descriptors reserved (`buffers + textures + samplers`).
    pub descriptor_count: u16,
    /// Target SPIR-V minor version (`3` for SPIR-V 1.3 / Vulkan 1.3 baseline).
    pub spirv_minor: u8,
}

/// Validates a MetalLib or AIR bitcode container header and byte bounds.
pub fn validate_container_header(bytes: &[u8]) -> Result<MetalContainerKind, MetalError> {
    if bytes.len() < 8 || bytes.len() > MAX_AIR_BYTES {
        return Err(MetalError::InvalidContainerSize);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic == AIR_BC_MAGIC {
        return Ok(MetalContainerKind::AirBitcode);
    }
    if magic == METALLIB_MAGIC {
        let major = u16::from_le_bytes([bytes[4], bytes[5]]);
        if major == 0 || major > 4 {
            return Err(MetalError::UnsupportedContainerVersion);
        }
        return Ok(MetalContainerKind::MetalLib);
    }
    Err(MetalError::InvalidContainerMagic)
}

/// Validates Metal buffer, texture, and sampler slot counts.
pub const fn validate_slot_bindings(bindings: MetalSlotBindings) -> Result<(), MetalError> {
    if bindings.buffers > MAX_BUFFER_BINDINGS
        || bindings.textures > MAX_TEXTURE_BINDINGS
        || bindings.samplers > MAX_SAMPLER_BINDINGS
    {
        return Err(MetalError::BindingLimitExceeded);
    }
    Ok(())
}

/// Produces a validated AIR-to-Vulkan 1.3 lowering plan without unsafe lowering.
pub fn plan_air_to_vulkan(
    bytes: &[u8],
    stage: MetalShaderStage,
    function_count: usize,
    bindings: MetalSlotBindings,
) -> Result<MetalLoweringPlan, MetalError> {
    let container = validate_container_header(bytes)?;
    if function_count == 0 || function_count > MAX_AIR_FUNCTIONS {
        return Err(MetalError::InvalidFunctionCount);
    }
    validate_slot_bindings(bindings)?;
    let descriptor_count = bindings
        .buffers
        .saturating_add(bindings.textures)
        .saturating_add(bindings.samplers);
    Ok(MetalLoweringPlan {
        container,
        stage,
        descriptor_count,
        spirv_minor: 3,
    })
}
