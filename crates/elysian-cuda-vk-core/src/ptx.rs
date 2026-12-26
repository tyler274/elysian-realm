//! Bounded pure-safe PTX parser, IR, and NVIDIA `.nv_fatbin` PTX extractor.

/// Maximum accepted explicit `.ptr .align N` parameter alignment (4096).
pub const MAX_PTR_ALIGN: u32 = 4096;

/// Kernel ISA feature bitmask flags extracted by [`extract_kernel_metadata`].
pub const FEAT_RED: u32 = 1 << 0;
/// Kernel uses atomic memory instructions (`atom`).
pub const FEAT_ATOM: u32 = 1 << 1;
/// Kernel uses `.f16` / `.f16x2` types or instructions.
pub const FEAT_FP16: u32 = 1 << 2;
/// Kernel uses `.bf16` / `.bf16x2` types or instructions.
pub const FEAT_BF16: u32 = 1 << 3;
/// Kernel uses FP8 (`e4m3` / `e5m2`) modifiers.
pub const FEAT_FP8: u32 = 1 << 4;
/// Kernel uses matrix multiply-accumulate (`mma` / `wmma` / `wgmma`).
pub const FEAT_MMA: u32 = 1 << 5;
/// Kernel uses warp shuffle (`shfl.sync`).
pub const FEAT_SHFL_SYNC: u32 = 1 << 6;
/// Kernel uses warp vote (`vote.sync`).
pub const FEAT_VOTE_SYNC: u32 = 1 << 7;
/// Kernel uses surface instructions (`suld` / `sust` / `sured` / `suq`).
pub const FEAT_SURFACE: u32 = 1 << 8;
/// Kernel uses discard sink operands (`_`).
pub const FEAT_SINK: u32 = 1 << 9;
/// Kernel uses predicated instructions (`@%p` / `@!%p`).
pub const FEAT_PREDICATED: u32 = 1 << 10;
/// Kernel uses barrier instructions (`bar` / `barrier`).
pub const FEAT_BARRIER: u32 = 1 << 11;

/// Returns `true` iff `align` is a valid PTX `.align` power-of-two in `1..=MAX_PTR_ALIGN`.
#[must_use]
pub const fn is_valid_ptr_align(align: u32) -> bool {
    align >= 1 && align <= MAX_PTR_ALIGN && align.is_power_of_two()
}

/// Returns `true` iff `tok` is an FP8 type modifier (`e4m3`, `e5m2`, or packed variants).
#[must_use]
pub fn is_fp8_modifier(tok: &str) -> bool {
    let t = tok.strip_prefix('.').unwrap_or(tok);
    matches!(
        t,
        "e4m3" | "e5m2" | "e4m3x2" | "e5m2x2" | "e4m3x4" | "e5m2x4" | "fp8"
    )
}

/// High-level PTX 7-9 instruction classification used by normalization and metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtxIsaClass {
    /// Atomic reduction without destination (`red`).
    Red,
    /// Atomic memory op with return value (`atom`).
    Atomic,
    /// Conversion (`cvt`).
    Cvt,
    /// Tensor-core / matrix multiply-accumulate (`mma`, `wmma`, `wgmma`).
    Mma,
    /// Warp shuffle (`shfl.sync`).
    ShflSync,
    /// Warp vote (`vote.sync`).
    VoteSync,
    /// Surface load/store/reduce/query (`suld`, `sust`, `sured`, `suq`).
    Surface,
    /// Predicate computation/select (`setp`, `selp`, `slct`).
    PredOp,
    /// Control flow (`bra`, `call`, `ret`, `exit`).
    Branch,
    /// Memory ops (`ld`, `st`, `cp`, `prefetch`).
    Mem,
    /// Synchronization barrier (`bar`, `barrier`, `membar`, `fence`).
    Barrier,
    /// General arithmetic / bitwise / move / other.
    Other,
}

/// Classifies a parsed PTX instruction opcode and its dot-modifiers.
#[must_use]
pub fn classify_ptx_inst(opcode: &str, modifiers: &[String]) -> PtxIsaClass {
    match opcode {
        "red" => PtxIsaClass::Red,
        "atom" => PtxIsaClass::Atomic,
        "cvt" => PtxIsaClass::Cvt,
        "mma" | "wmma" | "wgmma" => PtxIsaClass::Mma,
        "shfl" if modifiers.iter().any(|m| m == "sync") => PtxIsaClass::ShflSync,
        "vote" if modifiers.iter().any(|m| m == "sync") => PtxIsaClass::VoteSync,
        "suld" | "sust" | "sured" | "suq" => PtxIsaClass::Surface,
        "setp" | "selp" | "slct" => PtxIsaClass::PredOp,
        "bra" | "call" | "ret" | "exit" => PtxIsaClass::Branch,
        "ld" | "st" | "cp" | "prefetch" => PtxIsaClass::Mem,
        "bar" | "barrier" | "membar" | "fence" => PtxIsaClass::Barrier,
        _ => PtxIsaClass::Other,
    }
}

/// Extracted metadata summary for a single `.entry` kernel (pure-safe).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelMetadata {
    /// Entry symbol name.
    pub name: String,
    /// Number of declared kernel parameters.
    pub param_count: usize,
    /// Total packed parameter bytes.
    pub param_bytes: u32,
    /// Count of parameters explicitly marked `.ptr`.
    pub explicit_ptr_count: usize,
    /// Total static shared memory bytes.
    pub static_shared_bytes: u32,
    /// Whether any `extern .shared` declaration is present.
    pub has_extern_shared: bool,
    /// Optional `.reqntid` launch hint.
    pub reqntid: Option<[u32; 3]>,
    /// Total declared virtual register count.
    pub reg_count: usize,
    /// Total instruction count (excluding labels).
    pub inst_count: usize,
    /// Bitmask of `FEAT_*` flags observed in declarations and body.
    pub features: u32,
}

/// Extracts [`KernelMetadata`] from a parsed [`PtxEntry`].
#[must_use]
pub fn extract_kernel_metadata(entry: &PtxEntry) -> KernelMetadata {
    let mut param_bytes = 0u32;
    let mut explicit_ptr_count = 0usize;
    for p in &entry.params {
        let end = p.byte_offset.saturating_add(p.byte_size);
        if end > param_bytes {
            param_bytes = end;
        }
        if p.is_explicit_ptr {
            explicit_ptr_count += 1;
        }
    }
    let has_extern_shared = entry.shared.iter().any(|s| s.is_extern);
    let mut features = 0u32;
    for reg in &entry.regs {
        if reg.ty == PtxType::F16 {
            features |= FEAT_FP16;
        } else if reg.ty == PtxType::BF16 {
            features |= FEAT_BF16;
        }
    }
    let mut inst_count = 0usize;
    for item in &entry.body {
        if let PtxItem::Inst {
            pred,
            opcode,
            modifiers,
            operands,
        } = item
        {
            inst_count += 1;
            if pred.is_some() {
                features |= FEAT_PREDICATED;
            }
            if operands.iter().any(|o| matches!(o, Operand::Sink)) {
                features |= FEAT_SINK;
            }
            for m in modifiers {
                if matches!(m.as_str(), "f16" | "f16x2") {
                    features |= FEAT_FP16;
                } else if matches!(m.as_str(), "bf16" | "bf16x2") {
                    features |= FEAT_BF16;
                } else if is_fp8_modifier(m) {
                    features |= FEAT_FP8;
                }
            }
            features |= match classify_ptx_inst(opcode, modifiers) {
                PtxIsaClass::Red => FEAT_RED,
                PtxIsaClass::Atomic => FEAT_ATOM,
                PtxIsaClass::Mma => FEAT_MMA,
                PtxIsaClass::ShflSync => FEAT_SHFL_SYNC,
                PtxIsaClass::VoteSync => FEAT_VOTE_SYNC,
                PtxIsaClass::Surface => FEAT_SURFACE,
                PtxIsaClass::Barrier => FEAT_BARRIER,
                PtxIsaClass::Cvt
                | PtxIsaClass::PredOp
                | PtxIsaClass::Branch
                | PtxIsaClass::Mem
                | PtxIsaClass::Other => 0,
            };
        }
    }
    KernelMetadata {
        name: entry.name.clone(),
        param_count: entry.params.len(),
        param_bytes,
        explicit_ptr_count,
        static_shared_bytes: entry.static_shared_bytes,
        has_extern_shared,
        reqntid: entry.reqntid,
        reg_count: entry.regs.len(),
        inst_count,
        features,
    }
}

/// Exact OCP FP8 E4M3FN (`0x7F`/`0xFF` = NaN, bias `7`, no infinity) to IEEE-754
/// `f32` raw bits widening.
#[must_use]
pub const fn fp8_e4m3_to_f32_bits(bits: u8) -> u32 {
    let sign = ((bits & 0x80) as u32) << 24;
    let exp = (bits >> 3) & 0x0F;
    let frac = bits & 0x07;
    if exp == 0x0F && frac == 0x07 {
        return sign | 0x7FC0_0000;
    }
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        // Normalize subnormal value with bias 7.
        let mut f = frac as u32;
        let mut e = 121u32; // 127 - 6
        while (f & 0x08) == 0 {
            f <<= 1;
            e -= 1;
        }
        return sign | (e << 23) | ((f & 0x07) << 20);
    }
    let f32_exp = (exp as u32) + (127 - 7);
    sign | (f32_exp << 23) | ((frac as u32) << 20)
}

/// Exact OCP FP8 E5M2 (bias `15`, IEEE-style Inf/NaN) to IEEE-754 `f32` raw bits widening.
#[must_use]
pub const fn fp8_e5m2_to_f32_bits(bits: u8) -> u32 {
    let sign = ((bits & 0x80) as u32) << 24;
    let exp = (bits >> 2) & 0x1F;
    let frac = bits & 0x03;
    if exp == 0x1F {
        return if frac == 0 {
            sign | 0x7F80_0000
        } else {
            sign | 0x7FC0_0000
        };
    }
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        let mut f = frac as u32;
        let mut e = 113u32; // 127 - 14
        while (f & 0x04) == 0 {
            f <<= 1;
            e -= 1;
        }
        return sign | (e << 23) | ((f & 0x03) << 21);
    }
    let f32_exp = (exp as u32) + (127 - 15);
    sign | (f32_exp << 23) | ((frac as u32) << 21)
}

/// Recognizes extended PTX 7-9 special registers (for normalization & metadata
/// without altering the core [`SpecialReg`] enum).
#[must_use]
pub fn is_extended_special_reg(tok: &str) -> bool {
    matches!(
        tok,
        "%laneid"
            | "%lanemask_eq"
            | "%lanemask_lt"
            | "%lanemask_le"
            | "%lanemask_gt"
            | "%lanemask_ge"
            | "%warpid"
            | "%nwarpid"
            | "%smid"
            | "%nsmid"
            | "%clock"
            | "%clock64"
            | "%globaltimer"
    ) || tok.starts_with("%envreg")
}

/// Maximum accepted PTX source size (16 MiB).
pub const MAX_PTX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum kernel entries parsed from one PTX module.
pub const MAX_ENTRIES: usize = 256;
/// Maximum parameters per kernel entry.
pub const MAX_PARAMS: usize = 64;
/// Maximum register declarations per kernel entry.
pub const MAX_REGS: usize = 512;
/// Maximum instructions per kernel entry.
pub const MAX_INSTS: usize = 16_384;
/// Maximum static shared memory bytes per kernel entry (64 KiB).
pub const MAX_SHARED_BYTES: u32 = 64 * 1024;
/// NVIDIA fatbin header magic (`0xBA55ED50`, little-endian).
pub const NV_FATBIN_MAGIC: u32 = 0xBA55_ED50;
/// NVIDIA fatbin entry kind for PTX text.
pub const NV_FATBIN_KIND_PTX: u16 = 1;
/// NVIDIA fatbin entry kind for SASS/ELF cubin binary.
pub const NV_FATBIN_KIND_ELF: u16 = 2;
/// Magic value for `__cudaRegisterFatBinary` wrapper structs (`0x466243B1`).
pub const FATBINC_WRAPPER_MAGIC: u32 = 0x4662_43B1;
/// Fatbin `bin_info` bit for legacy zlib or debug-info metadata.
///
/// Treated as zlib-compressed only when `uncompressed_size > 0` at entry offset
/// `0x38`; otherwise treated as an uncompressed debug-info marker.
pub const FATBIN_FLAG_DEBUG_OR_LEGACY_ZLIB: u64 = 0x0002;
/// Fatbin `bin_info` bit for zlib/DEFLATE compression (`nvfatbin`).
pub const FATBIN_FLAG_ZLIB: u64 = 0x1000;
/// Fatbin `bin_info` bit for raw LZ4 block compression (`nvfatbin`).
pub const FATBIN_FLAG_LZ4: u64 = 0x2000;
/// Fatbin `bin_info` bit for alternate LZ4 block compression (`nvfatbin`).
pub const FATBIN_FLAG_LZ4_V2: u64 = 0x4000;
/// Fatbin `bin_info` bit for ZSTD compression (currently rejected fail-closed).
pub const FATBIN_FLAG_ZSTD: u64 = 0x8000;
/// CUDA Driver API error code `CUDA_ERROR_NO_BINARY_FOR_GPU` (`209`).
pub const CUDA_ERROR_NO_BINARY_FOR_GPU: i32 = 209;
/// Minimum supported PTX ISA version (`6.0`).
pub const MIN_PTX_VERSION: (u32, u32) = (6, 0);
/// Maximum supported PTX ISA version (`9.9`).
pub const MAX_PTX_VERSION: (u32, u32) = (9, 9);
/// Minimum supported virtual/real SM target number (`sm_50` / `compute_50`).
pub const MIN_SM_ARCH: u32 = 50;
/// Maximum supported virtual/real SM target number (`sm_120` / `compute_120`).
pub const MAX_SM_ARCH: u32 = 120;

/// Errors returned by [`parse_ptx`], [`parse_fatbin_wrapper`], and
/// [`extract_ptx_from_image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtxError {
    /// Input exceeded safety bound.
    LimitExceeded(&'static str),
    /// Malformed PTX syntax or unexpected token.
    SyntaxError(String),
    /// Unsupported PTX feature, wrapper version, or compressed fatbin payload.
    Unsupported(String),
    /// Image did not contain valid PTX or fatbin data.
    NoPtxFound,
    /// Image contained SASS/ELF cubin binary code with no embedded PTX
    /// (`CUDA_ERROR_NO_BINARY_FOR_GPU = 209`; SASS lifting is tracked in `DAB-801`).
    NoBinaryForGpu(String),
    /// Integer overflow computing parameter or shared-memory layout.
    Overflow,
}

impl PtxError {
    /// Returns the mapped CUDA Driver API error code when this error has a
    /// canonical code (currently [`CUDA_ERROR_NO_BINARY_FOR_GPU`] for
    /// [`PtxError::NoBinaryForGpu`]).
    #[must_use]
    pub const fn cuda_error_code(&self) -> Option<i32> {
        match self {
            Self::NoBinaryForGpu(_) => Some(CUDA_ERROR_NO_BINARY_FOR_GPU),
            _ => None,
        }
    }
}

/// Parsed header of a `__cudaRegisterFatBinary` wrapper (`0x4662_43B1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatbinWrapperHeader {
    /// Wrapper magic (`0x4662_43B1`).
    pub magic: u32,
    /// Wrapper ABI version (`1` or `2`).
    pub version: u32,
    /// Pointer to the embedded `.nv_fatbin` payload (`data` field).
    pub data_ptr: u64,
    /// Auxiliary filename / fatbin table pointer.
    pub filename_or_fatbins: u64,
}

/// Returns `true` iff a fatbin wrapper `(magic, version)` pair is recognized
/// (`FATBINC_WRAPPER_MAGIC` with ABI version `1` or `2`).
#[must_use]
pub const fn is_supported_fatbin_wrapper(magic: u32, version: u32) -> bool {
    magic == FATBINC_WRAPPER_MAGIC && (version == 1 || version == 2)
}

/// Parses a 24-byte `__cudaRegisterFatBinary` wrapper header, accepting only
/// ABI versions `1` and `2` and failing closed on unknown versions or magic.
pub fn parse_fatbin_wrapper(bytes: &[u8]) -> Result<FatbinWrapperHeader, PtxError> {
    if bytes.len() < 24 {
        return Err(PtxError::SyntaxError(
            "truncated fatbin wrapper header".to_owned(),
        ));
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if !is_supported_fatbin_wrapper(magic, version) {
        return if magic != FATBINC_WRAPPER_MAGIC {
            Err(PtxError::SyntaxError(
                "invalid fatbin wrapper magic".to_owned(),
            ))
        } else {
            Err(PtxError::Unsupported(
                "unsupported fatbin wrapper version (expected 1 or 2)".to_owned(),
            ))
        };
    }
    let data_ptr = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let filename_or_fatbins = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    Ok(FatbinWrapperHeader {
        magic,
        version,
        data_ptr,
        filename_or_fatbins,
    })
}

/// Returns `true` iff `bytes` begins with the 4-byte ELF magic (`\x7fELF`).
#[must_use]
pub const fn is_elf_cubin(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == 0x7F && bytes[1] == b'E' && bytes[2] == b'L' && bytes[3] == b'F'
}

/// Returns `true` iff extraction found zero PTX entries while observing at
/// least one SASS/ELF cubin entry.
#[must_use]
pub const fn is_sass_only_result(has_ptx: bool, saw_elf_cubin: bool) -> bool {
    !has_ptx && saw_elf_cubin
}

/// Returns `true` iff a PTX ISA `(major, minor)` version is within the
/// supported `6.0..=9.9` range.
#[must_use]
pub const fn is_supported_ptx_version(major: u32, minor: u32) -> bool {
    major >= MIN_PTX_VERSION.0 && major <= MAX_PTX_VERSION.0 && minor <= MAX_PTX_VERSION.1
}

/// Returns `true` iff numeric SM architecture `arch` is within `50..=120`.
#[must_use]
pub const fn is_supported_sm_arch_num(arch: u32) -> bool {
    arch >= MIN_SM_ARCH && arch <= MAX_SM_ARCH
}

/// Extracts the numeric SM architecture from `sm_<N>[a|f]` or
/// `compute_<N>[a|f]` targets.
#[must_use]
pub fn parse_sm_arch_number(target: &str) -> Option<u32> {
    let rest = target
        .strip_prefix("sm_")
        .or_else(|| target.strip_prefix("compute_"))?;
    let digits = rest
        .strip_suffix('a')
        .or_else(|| rest.strip_suffix('f'))
        .unwrap_or(rest);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// Returns `true` iff `target` is a supported `sm_50..=sm_120` or
/// `compute_50..=compute_120` target (with optional `a` / `f` suffix).
#[must_use]
pub fn is_supported_sm_target(target: &str) -> bool {
    parse_sm_arch_number(target).is_some_and(is_supported_sm_arch_num)
}

/// Validates that a parsed [`PtxModule`] declares a supported PTX ISA version
/// (`6.x`-`9.x`) and target architecture (`sm_50`-`sm_120` / `compute_50`-`compute_120`,
/// with optional `a` or `f` suffix).
pub fn validate_ptx_compatibility(module: &PtxModule) -> Result<(), PtxError> {
    if !is_supported_ptx_version(module.version.0, module.version.1) {
        return Err(PtxError::Unsupported(format!(
            "unsupported PTX ISA version {}.{} (supported: {}.{}..={}.{})",
            module.version.0,
            module.version.1,
            MIN_PTX_VERSION.0,
            MIN_PTX_VERSION.1,
            MAX_PTX_VERSION.0,
            MAX_PTX_VERSION.1
        )));
    }
    if !is_supported_sm_target(&module.target) {
        return Err(PtxError::Unsupported(format!(
            "unsupported PTX target '{}' (supported: sm_{MIN_SM_ARCH}..=sm_{MAX_SM_ARCH} / compute_{MIN_SM_ARCH}..=compute_{MAX_SM_ARCH} with optional a/f suffix)",
            module.target
        )));
    }
    Ok(())
}

/// PTX scalar/vector value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtxType {
    /// Predicate bit (`.pred`).
    Pred,
    /// Unsigned 8-bit integer (`.u8`).
    U8,
    /// Signed 8-bit integer (`.s8`).
    S8,
    /// Untyped 8-bit (`.b8`).
    B8,
    /// Unsigned 16-bit integer (`.u16`).
    U16,
    /// Signed 16-bit integer (`.s16`).
    S16,
    /// Untyped 16-bit (`.b16`).
    B16,
    /// IEEE-754 binary16 float (`.f16`).
    F16,
    /// Brain Float 16 (`.bf16`).
    BF16,
    /// Unsigned 32-bit integer (`.u32`).
    U32,
    /// Signed 32-bit integer (`.s32`).
    S32,
    /// Untyped 32-bit (`.b32`).
    B32,
    /// IEEE-754 32-bit float (`.f32`).
    F32,
    /// Unsigned 64-bit integer / pointer (`.u64`).
    U64,
    /// Signed 64-bit integer (`.s64`).
    S64,
    /// Untyped 64-bit (`.b64`).
    B64,
    /// IEEE-754 64-bit float (`.f64`).
    F64,
}

impl PtxType {
    /// Parses a PTX type modifier token (with or without leading `.`).
    #[must_use]
    pub fn parse(tok: &str) -> Option<Self> {
        match tok.strip_prefix('.').unwrap_or(tok) {
            "pred" => Some(Self::Pred),
            "u8" => Some(Self::U8),
            "s8" => Some(Self::S8),
            "b8" => Some(Self::B8),
            "u16" => Some(Self::U16),
            "s16" => Some(Self::S16),
            "b16" => Some(Self::B16),
            "f16" => Some(Self::F16),
            "bf16" => Some(Self::BF16),
            "u32" => Some(Self::U32),
            "s32" => Some(Self::S32),
            "b32" => Some(Self::B32),
            "f32" => Some(Self::F32),
            "u64" => Some(Self::U64),
            "s64" => Some(Self::S64),
            "b64" => Some(Self::B64),
            "f64" => Some(Self::F64),
            _ => None,
        }
    }

    /// Size in bytes (1 for predicates when serialized).
    #[must_use]
    pub const fn byte_size(self) -> u32 {
        match self {
            Self::Pred | Self::U8 | Self::S8 | Self::B8 => 1,
            Self::U16 | Self::S16 | Self::B16 | Self::F16 | Self::BF16 => 2,
            Self::U32 | Self::S32 | Self::B32 | Self::F32 => 4,
            Self::U64 | Self::S64 | Self::B64 | Self::F64 => 8,
        }
    }

    /// Whether this type is 64-bit wide.
    #[must_use]
    pub const fn is_64bit(self) -> bool {
        matches!(self, Self::U64 | Self::S64 | Self::B64 | Self::F64)
    }

    /// Whether this type is floating-point.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F16 | Self::BF16 | Self::F32 | Self::F64)
    }

    /// Whether this type is a 16-bit floating-point format (`.f16` or `.bf16`).
    #[must_use]
    pub const fn is_16bit_float(self) -> bool {
        matches!(self, Self::F16 | Self::BF16)
    }

    /// Whether this type is signed integer.
    #[must_use]
    pub const fn is_signed_int(self) -> bool {
        matches!(self, Self::S8 | Self::S16 | Self::S32 | Self::S64)
    }
}

/// Special thread/CTA built-in register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialReg {
    /// `%tid.{x,y,z}` (`LocalInvocationId`).
    Tid(u8),
    /// `%ntid.{x,y,z}` (`WorkgroupSize`).
    Ntid(u8),
    /// `%ctaid.{x,y,z}` (`WorkgroupId`).
    Ctaid(u8),
    /// `%nctaid.{x,y,z}` (`NumWorkgroups`).
    Nctaid(u8),
}

/// One PTX instruction operand.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    /// Named scalar or vector register (e.g. `%r1`, `%f0`, `%rd2`, `%p1`).
    Reg(String),
    /// Special built-in register.
    Special(SpecialReg),
    /// Integer literal (signed 64-bit representation).
    IntImm(i64),
    /// Float literal (stored as raw f32 bits for exact `0f...` handling).
    FloatImm(f32),
    /// Double literal.
    DoubleImm(f64),
    /// Memory operand `[base + index_reg + offset]` (base is a reg or shared symbol name).
    Mem {
        /// Base register or shared symbol name.
        base: String,
        /// Optional dynamic register offset (e.g. `[sdata+%r1]`).
        index_reg: Option<String>,
        /// Signed constant byte offset.
        offset: i64,
    },
    /// Symbol name (parameter name, shared array name, or branch label).
    Symbol(String),
    /// Discard sink `_`.
    Sink,
}

/// Optional predicate guard on an instruction (`@%p` or `@!%p`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredicateGuard {
    /// Predicate register name (e.g. `%p1`).
    pub reg: String,
    /// `true` for `@!%p` (negated predicate).
    pub negated: bool,
}

/// One parsed PTX instruction (or label).
#[derive(Clone, Debug, PartialEq)]
pub enum PtxItem {
    /// Basic-block label (`LABEL:`).
    Label(String),
    /// Instruction with optional predicate guard, dot-modifiers, and operands.
    Inst {
        /// Optional `@%p` / `@!%p` guard.
        pred: Option<PredicateGuard>,
        /// Base opcode mnemonic (e.g. `add`, `ld`, `st`, `setp`, `bar`).
        opcode: String,
        /// Dot modifiers in order (e.g. `["global", "f32"]` or `["rn", "f32"]`).
        modifiers: Vec<String>,
        /// Instruction operands in source order.
        operands: Vec<Operand>,
    },
}

/// Kernel parameter metadata with aligned ABI offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtxParam {
    /// Parameter identifier.
    pub name: String,
    /// Parameter element type.
    pub ty: PtxType,
    /// Byte offset inside the packed parameter / push-constant block.
    pub byte_offset: u32,
    /// Total parameter byte size.
    pub byte_size: u32,
    /// True when declared as an array parameter (`.param .b8 arr[N]`).
    pub is_array: bool,
    /// True when explicitly annotated `.ptr`.
    pub is_explicit_ptr: bool,
}

/// Register declaration inside a kernel entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegDecl {
    /// Register name (e.g. `%r1`).
    pub name: String,
    /// Declared register type.
    pub ty: PtxType,
}

/// Shared memory declaration inside a kernel entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedDecl {
    /// Symbol name.
    pub name: String,
    /// Element type.
    pub ty: PtxType,
    /// Byte offset inside the workgroup shared buffer.
    pub byte_offset: u32,
    /// Total byte size (`0` if `extern .shared` dynamic).
    pub byte_size: u32,
    /// True for `extern .shared` dynamic shared memory.
    pub is_extern: bool,
}

/// One parsed `.entry` kernel function.
#[derive(Clone, Debug, PartialEq)]
pub struct PtxEntry {
    /// Entry symbol name.
    pub name: String,
    /// Whether marked `.visible`.
    pub visible: bool,
    /// Kernel parameter declarations in ABI order.
    pub params: Vec<PtxParam>,
    /// Register declarations (expanded from `%r<N>`).
    pub regs: Vec<RegDecl>,
    /// Static/extern shared memory declarations.
    pub shared: Vec<SharedDecl>,
    /// Total static shared memory bytes.
    pub static_shared_bytes: u32,
    /// Optional `.reqntid x, y, z`.
    pub reqntid: Option<[u32; 3]>,
    /// Body labels and instructions in program order.
    pub body: Vec<PtxItem>,
}

/// Parsed PTX module.
#[derive(Clone, Debug, PartialEq)]
pub struct PtxModule {
    /// PTX ISA version `(major, minor)`.
    pub version: (u32, u32),
    /// Target architecture string (e.g. `sm_89`).
    pub target: String,
    /// Address size in bits (`32` or `64`).
    pub address_size: u32,
    /// Kernel entry points.
    pub entries: Vec<PtxEntry>,
}

/// Computes aligned `(offset, next_offset)` for a parameter of `size` bytes
/// with natural alignment `align`.
#[must_use]
pub const fn align_param_offset(cur: u32, size: u32, align: u32) -> Option<(u32, u32)> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    let Some(sum) = cur.checked_add(mask) else {
        return None;
    };
    let offset = sum & !mask;
    let Some(next) = offset.checked_add(size) else {
        return None;
    };
    Some((offset, next))
}

/// Checks whether a shared-memory access `[offset, offset + access_bytes)` fits
/// strictly within `shared_bytes` and [`MAX_SHARED_BYTES`] without overflow.
#[must_use]
pub const fn is_shared_offset_in_bounds(offset: u32, access_bytes: u32, shared_bytes: u32) -> bool {
    if shared_bytes > MAX_SHARED_BYTES {
        return false;
    }
    match offset.checked_add(access_bytes) {
        Some(end) => end <= shared_bytes,
        None => false,
    }
}

/// Canonical quiet NaN bit pattern for IEEE-754 binary16 (`f16`).
pub const F16_CANONICAL_QNAN: u16 = 0x7E00;
/// Canonical quiet NaN bit pattern for Brain Float 16 (`bf16`).
pub const BF16_CANONICAL_QNAN: u16 = 0x7FC0;

/// Exact IEEE-754 binary16 (`f16`) to binary32 (`f32`) raw-bits widening.
///
/// Preserves signed zeroes, infinities, subnormals, and quiet NaNs without
/// panicking or platform-dependent intrinsics.
#[must_use]
pub const fn f16_to_f32_bits(bits: u16) -> u32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = (bits >> 10) & 0x1F;
    let frac = bits & 0x03FF;
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        // Subnormal: normalize leading 1 bit into implicit position.
        let mut f = frac as u32;
        let mut e: i32 = -14;
        while (f & 0x0400) == 0 {
            f <<= 1;
            e -= 1;
        }
        f &= 0x03FF;
        let f32_exp = ((e + 127) as u32) << 23;
        sign | f32_exp | (f << 13)
    } else if exp == 0x1F {
        if frac == 0 {
            sign | 0x7F80_0000
        } else {
            // Preserve NaN as quiet NaN (set quiet bit 22).
            sign | 0x7FC0_0000 | ((frac as u32) << 13)
        }
    } else {
        let f32_exp = ((exp as u32) + (127 - 15)) << 23;
        sign | f32_exp | ((frac as u32) << 13)
    }
}

/// Exact IEEE-754 binary32 (`f32`) to binary16 (`f16`) round-to-nearest-even narrowing.
///
/// Maps NaNs to quiet NaNs, handles overflow to signed infinity, underflow to
/// subnormals/signed zero, and preserves sign bit for all finite/infinite values.
#[must_use]
pub const fn f32_to_f16_rn(bits: u32) -> u16 {
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let frac = bits & 0x007F_FFFF;
    if exp == 0xFF {
        return if frac == 0 {
            sign | 0x7C00
        } else {
            sign | F16_CANONICAL_QNAN
        };
    }
    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7C00;
    }
    if unbiased >= -14 {
        // Normal range: round 13 dropped mantissa bits using round-to-nearest-even.
        let half_exp = ((unbiased + 15) as u16) << 10;
        let round_bit = 1u32 << 12;
        let sticky = frac & (round_bit - 1);
        let lsb = (frac >> 13) & 1;
        let mut mant = (frac >> 13) as u16;
        if (frac & round_bit) != 0 && (sticky != 0 || lsb != 0) {
            mant += 1;
        }
        let combined = half_exp + mant;
        return sign | combined;
    }
    if unbiased < -25 {
        return sign;
    }
    // Subnormal range (including rounding up from -25 into smallest subnormal).
    let shift = (-14 - unbiased) as u32;
    let mant_with_hidden = frac | 0x0080_0000;
    let total_shift = shift + 13;
    let round_bit = 1u32 << (total_shift - 1);
    let sticky = mant_with_hidden & (round_bit - 1);
    let mut sub = mant_with_hidden >> total_shift;
    let lsb = sub & 1;
    if (mant_with_hidden & round_bit) != 0 && (sticky != 0 || lsb != 0) {
        sub += 1;
    }
    sign | (sub as u16)
}

/// Exact Brain Float 16 (`bf16`) to IEEE-754 binary32 (`f32`) raw-bits widening.
#[must_use]
pub const fn bf16_to_f32_bits(bits: u16) -> u32 {
    (bits as u32) << 16
}

/// Exact IEEE-754 binary32 (`f32`) to Brain Float 16 (`bf16`) round-to-nearest-even narrowing.
///
/// Maps NaNs to [`BF16_CANONICAL_QNAN`] with sign preserved.
#[must_use]
pub const fn f32_to_bf16_rn(bits: u32) -> u16 {
    let exp = (bits >> 23) & 0xFF;
    let frac = bits & 0x007F_FFFF;
    if exp == 0xFF && frac != 0 {
        let sign = ((bits >> 16) & 0x8000) as u16;
        return sign | BF16_CANONICAL_QNAN;
    }
    let lsb = (bits >> 16) & 1;
    let rounding_bias = 0x7FFF_u32 + lsb;
    (bits.wrapping_add(rounding_bias) >> 16) as u16
}

/// Widens an IEEE-754 `f16` bit pattern to `f32`.
#[must_use]
pub const fn f16_to_f32(bits: u16) -> f32 {
    f32::from_bits(f16_to_f32_bits(bits))
}

/// Narrows an `f32` to IEEE-754 `f16` using round-to-nearest-even.
#[must_use]
pub const fn f32_to_f16(val: f32) -> u16 {
    f32_to_f16_rn(val.to_bits())
}

/// Widens a `bf16` bit pattern to `f32`.
#[must_use]
pub const fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(bf16_to_f32_bits(bits))
}

/// Narrows an `f32` to `bf16` using round-to-nearest-even.
#[must_use]
pub const fn f32_to_bf16(val: f32) -> u16 {
    f32_to_bf16_rn(val.to_bits())
}

/// Extracts raw PTX text from plain PTX bytes (possibly NUL-terminated) or an
/// NVIDIA `.nv_fatbin` container (`0xBA55ED50`), decompressing LZ4 and zlib
/// PTX payloads.
///
/// Fails closed with [`PtxError::NoBinaryForGpu`] (`CUDA_ERROR_NO_BINARY_FOR_GPU = 209`)
/// when given a raw ELF/cubin or a SASS-only fatbin with no embedded PTX.
pub fn extract_ptx_from_image(data: &[u8]) -> Result<String, PtxError> {
    if data.len() > MAX_PTX_BYTES {
        return Err(PtxError::LimitExceeded("image size"));
    }
    if data.is_empty() {
        return Err(PtxError::NoPtxFound);
    }

    if is_elf_cubin(data) {
        return Err(PtxError::NoBinaryForGpu(
            "SASS/ELF cubin image supplied without embedded PTX (CUDA_ERROR_NO_BINARY_FOR_GPU=209); SASS lifting is tracked in DAB-801".to_owned(),
        ));
    }

    if data.len() >= 4 {
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic == FATBINC_WRAPPER_MAGIC {
            let hdr = parse_fatbin_wrapper(data)?;
            return Err(PtxError::Unsupported(format!(
                "fatbin wrapper v{} passed directly; resolve data_ptr=0x{:x} before extraction",
                hdr.version, hdr.data_ptr
            )));
        }
        if magic == NV_FATBIN_MAGIC && data.len() >= 16 {
            return extract_ptx_from_fatbin(data);
        }
    }

    // Trim trailing NUL bytes if passed as a C string.
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let text = std::str::from_utf8(&data[..end]).map_err(|_| PtxError::NoPtxFound)?;
    if text.contains(".version") || text.contains(".entry") {
        Ok(text.to_owned())
    } else {
        Err(PtxError::NoPtxFound)
    }
}

fn extract_ptx_from_fatbin(data: &[u8]) -> Result<String, PtxError> {
    use crate::decompress::{decompress_lz4_block, decompress_zlib};

    let header_size = u16::from_le_bytes([data[6], data[7]]) as usize;
    let total_payload_size = u64::from_le_bytes([
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
    ]) as usize;
    let payload_end = header_size
        .checked_add(total_payload_size)
        .ok_or(PtxError::Overflow)?;
    if header_size < 16 || payload_end > data.len() {
        return Err(PtxError::SyntaxError("truncated fatbin header".to_owned()));
    }

    let mut pos = header_size;
    let mut saw_elf_cubin = false;
    let mut last_unsupported: Option<PtxError> = None;

    while pos + 16 <= payload_end {
        // FatBinEntry layout:
        //   0x00 kind (u16), 0x02 version (u16), 0x04 ent_hdr_size (u32),
        //   0x08 padded_payload_size (u64), 0x10 payload_size (u32),
        //   0x18 code_version_minor (u16), 0x1A code_version_major (u16),
        //   0x1C sm_arch (u32), 0x20 identifier_offset (u32),
        //   0x28 bin_info (u64), 0x38 uncompressed_size (u64).
        let kind = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let ent_hdr_size =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize;
        let padded_ent_size = u64::from_le_bytes([
            data[pos + 8],
            data[pos + 9],
            data[pos + 10],
            data[pos + 11],
            data[pos + 12],
            data[pos + 13],
            data[pos + 14],
            data[pos + 15],
        ]) as usize;

        let body_start = pos.checked_add(ent_hdr_size).ok_or(PtxError::Overflow)?;
        let body_end = body_start
            .checked_add(padded_ent_size)
            .ok_or(PtxError::Overflow)?;
        if ent_hdr_size < 16 || body_end > payload_end {
            return Err(PtxError::SyntaxError("truncated fatbin entry".to_owned()));
        }

        if kind == NV_FATBIN_KIND_ELF {
            saw_elf_cubin = true;
            pos = body_end;
            continue;
        }

        if kind == NV_FATBIN_KIND_PTX {
            let compressed_size = if ent_hdr_size >= 20 {
                u32::from_le_bytes([
                    data[pos + 0x10],
                    data[pos + 0x11],
                    data[pos + 0x12],
                    data[pos + 0x13],
                ]) as usize
            } else {
                0
            };
            let raw_len = if compressed_size > 0 {
                if compressed_size > padded_ent_size {
                    return Err(PtxError::SyntaxError(
                        "fatbin payload_size exceeds padded_payload_size".to_owned(),
                    ));
                }
                compressed_size
            } else {
                padded_ent_size
            };
            let bin_info = if ent_hdr_size >= 0x30 {
                u64::from_le_bytes([
                    data[pos + 0x28],
                    data[pos + 0x29],
                    data[pos + 0x2A],
                    data[pos + 0x2B],
                    data[pos + 0x2C],
                    data[pos + 0x2D],
                    data[pos + 0x2E],
                    data[pos + 0x2F],
                ])
            } else {
                0
            };
            let uncompressed_size = if ent_hdr_size >= 0x40 {
                u64::from_le_bytes([
                    data[pos + 0x38],
                    data[pos + 0x39],
                    data[pos + 0x3A],
                    data[pos + 0x3B],
                    data[pos + 0x3C],
                    data[pos + 0x3D],
                    data[pos + 0x3E],
                    data[pos + 0x3F],
                ])
            } else {
                0
            };
            if uncompressed_size > MAX_PTX_BYTES as u64 {
                return Err(PtxError::LimitExceeded("decompressed fatbin PTX size"));
            }
            let expected_len = (uncompressed_size > 0).then_some(uncompressed_size as usize);
            let raw_slice = &data[body_start..body_start + raw_len];

            let decoded: std::borrow::Cow<'_, [u8]> = if (bin_info & FATBIN_FLAG_ZSTD) != 0 {
                last_unsupported = Some(PtxError::Unsupported(
                    "zstd-compressed fatbin PTX entry is not supported".to_owned(),
                ));
                pos = body_end;
                continue;
            } else if (bin_info & (FATBIN_FLAG_LZ4 | FATBIN_FLAG_LZ4_V2)) != 0 {
                std::borrow::Cow::Owned(decompress_lz4_block(
                    raw_slice,
                    expected_len,
                    MAX_PTX_BYTES,
                )?)
            } else if (bin_info & FATBIN_FLAG_ZLIB) != 0
                || ((bin_info & FATBIN_FLAG_DEBUG_OR_LEGACY_ZLIB) != 0 && uncompressed_size > 0)
            {
                std::borrow::Cow::Owned(decompress_zlib(raw_slice, expected_len, MAX_PTX_BYTES)?)
            } else {
                std::borrow::Cow::Borrowed(raw_slice)
            };

            let nul = decoded
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(decoded.len());
            let ptx = std::str::from_utf8(&decoded[..nul])
                .map_err(|_| PtxError::SyntaxError("invalid UTF-8 in fatbin PTX".to_owned()))?;
            if ptx.contains(".version") || ptx.contains(".entry") {
                return Ok(ptx.to_owned());
            }
        }
        pos = body_end;
    }

    if let Some(err) = last_unsupported {
        return Err(err);
    }
    if is_sass_only_result(false, saw_elf_cubin) {
        return Err(PtxError::NoBinaryForGpu(
            "SASS-only fatbin contains ELF/cubin entries but no embedded PTX (CUDA_ERROR_NO_BINARY_FOR_GPU=209); SASS lifting is tracked in DAB-801".to_owned(),
        ));
    }
    Err(PtxError::NoPtxFound)
}

/// Strips `//` line comments and `/* ... */` block comments while preserving
/// newlines.
fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Parses a PTX module into structured IR.
pub fn parse_ptx(src: &str) -> Result<PtxModule, PtxError> {
    if src.len() > MAX_PTX_BYTES {
        return Err(PtxError::LimitExceeded("PTX source bytes"));
    }
    let clean = strip_comments(src);
    let mut version = (8, 0);
    let mut target = String::from("sm_80");
    let mut address_size = 64u32;
    let mut entries = Vec::new();

    let mut pos = 0;
    let bytes = clean.as_bytes();
    while pos < bytes.len() {
        skip_ws(&clean, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        let Some(tok) = read_word(&clean, &mut pos) else {
            pos += 1;
            continue;
        };
        match tok {
            ".version" => {
                skip_ws(&clean, &mut pos);
                if let Some(v) = read_word(&clean, &mut pos) {
                    let mut parts = v.split('.');
                    let maj = parts
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(8);
                    let min = parts
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    version = (maj, min);
                }
            }
            ".target" => {
                skip_ws(&clean, &mut pos);
                if let Some(t) = read_word(&clean, &mut pos) {
                    target = t.trim_end_matches(',').to_owned();
                }
                skip_to_newline(&clean, &mut pos);
            }
            ".address_size" => {
                skip_ws(&clean, &mut pos);
                if let Some(a) = read_word(&clean, &mut pos) {
                    address_size = a.parse::<u32>().unwrap_or(64);
                }
            }
            ".visible" => {
                skip_ws(&clean, &mut pos);
                if let Some(next) = read_word(&clean, &mut pos) {
                    if next == ".entry" {
                        if entries.len() >= MAX_ENTRIES {
                            return Err(PtxError::LimitExceeded("entries"));
                        }
                        entries.push(parse_entry(&clean, &mut pos, true)?);
                    } else {
                        skip_statement(&clean, &mut pos);
                    }
                }
            }
            ".entry" => {
                if entries.len() >= MAX_ENTRIES {
                    return Err(PtxError::LimitExceeded("entries"));
                }
                entries.push(parse_entry(&clean, &mut pos, false)?);
            }
            _ => {
                skip_to_newline(&clean, &mut pos);
            }
        }
    }

    Ok(PtxModule {
        version,
        target,
        address_size,
        entries,
    })
}

fn parse_entry(src: &str, pos: &mut usize, visible: bool) -> Result<PtxEntry, PtxError> {
    skip_ws(src, pos);
    let name = read_ident(src, pos)
        .ok_or_else(|| PtxError::SyntaxError("expected entry name".to_owned()))?
        .to_owned();

    skip_ws(src, pos);
    if !consume_char(src, pos, '(') {
        return Err(PtxError::SyntaxError(format!(
            "expected '(' after entry {name}"
        )));
    }
    let param_end = find_matching(src, *pos, '(', ')')
        .ok_or_else(|| PtxError::SyntaxError(format!("unclosed param list in {name}")))?;
    let param_str = &src[*pos..param_end];
    *pos = param_end + 1;
    let params = parse_params(param_str)?;

    // Optional entry directives before body `{` (e.g. `.reqntid 64, 1, 1`).
    let mut reqntid = None;
    loop {
        skip_ws(src, pos);
        if *pos >= src.len() {
            return Err(PtxError::SyntaxError(format!("expected '{{' for {name}")));
        }
        if src.as_bytes()[*pos] == b'{' {
            *pos += 1;
            break;
        }
        if let Some(dir) = read_word(src, pos) {
            if dir == ".reqntid" {
                let mut dims = [1u32; 3];
                for dim in &mut dims {
                    skip_ws(src, pos);
                    if let Some(w) = read_word(src, pos) {
                        *dim = w.trim_end_matches(',').parse::<u32>().unwrap_or(1).max(1);
                    }
                    skip_ws(src, pos);
                    let _ = consume_char(src, pos, ',');
                }
                reqntid = Some(dims);
            } else {
                skip_ws(src, pos);
                while *pos < src.len()
                    && src.as_bytes()[*pos] != b'{'
                    && src.as_bytes()[*pos] != b'\n'
                {
                    *pos += 1;
                }
            }
        } else {
            *pos += 1;
        }
    }

    let body_end = find_matching(src, *pos, '{', '}')
        .ok_or_else(|| PtxError::SyntaxError(format!("unclosed body for {name}")))?;
    let body_str = &src[*pos..body_end];
    *pos = body_end + 1;

    let parsed = parse_body(body_str)?;
    Ok(PtxEntry {
        name,
        visible,
        params,
        regs: parsed.regs,
        shared: parsed.shared,
        static_shared_bytes: parsed.static_shared_bytes,
        reqntid,
        body: parsed.body,
    })
}

fn parse_params(raw: &str) -> Result<Vec<PtxParam>, PtxError> {
    let mut params = Vec::new();
    let mut cur_offset = 0u32;
    for chunk in raw.split(',') {
        let trimmed = chunk.trim();
        if trimmed.is_empty() {
            continue;
        }
        if params.len() >= MAX_PARAMS {
            return Err(PtxError::LimitExceeded("kernel params"));
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.first().copied() != Some(".param") {
            return Err(PtxError::SyntaxError(format!(
                "expected .param, got {trimmed}"
            )));
        }
        let mut ty = None;
        let mut explicit_align: Option<u32> = None;
        let mut is_explicit_ptr = false;
        let mut name_tok: Option<&str> = None;
        let mut i = 1;
        while i < tokens.len() {
            let t = tokens[i];
            if t == ".align" {
                if i + 1 >= tokens.len() {
                    return Err(PtxError::SyntaxError(format!(
                        "missing value after .align: {trimmed}"
                    )));
                }
                let parsed_align = tokens[i + 1]
                    .parse::<u32>()
                    .map_err(|_| PtxError::SyntaxError(format!("bad .align value: {trimmed}")))?;
                if !is_valid_ptr_align(parsed_align) {
                    return Err(PtxError::SyntaxError(format!(
                        "invalid .align {parsed_align} (must be power of two in 1..={MAX_PTR_ALIGN})"
                    )));
                }
                explicit_align = Some(parsed_align);
                i += 2;
                continue;
            } else if t == ".ptr" {
                is_explicit_ptr = true;
            } else if matches!(t, ".global" | ".shared" | ".local" | ".const" | ".generic") {
                // PTX 7-9 explicit state-space qualifier on `.param .ptr`.
                is_explicit_ptr = true;
            } else if t.starts_with('.') {
                if let Some(parsed) = PtxType::parse(t) {
                    ty = Some(parsed);
                }
            } else {
                name_tok = Some(t);
            }
            i += 1;
        }
        let ty =
            ty.ok_or_else(|| PtxError::SyntaxError(format!("missing param type: {trimmed}")))?;
        let raw_name = name_tok
            .ok_or_else(|| PtxError::SyntaxError(format!("missing param name: {trimmed}")))?;
        let (name, array_len) = split_array_suffix(raw_name)?;
        let elem_size = ty.byte_size();
        let byte_size = match array_len {
            Some(n) => elem_size.checked_mul(n).ok_or(PtxError::Overflow)?,
            None => elem_size,
        };
        let align = explicit_align.unwrap_or(elem_size).max(1);
        let (byte_offset, next) =
            align_param_offset(cur_offset, byte_size, align).ok_or(PtxError::Overflow)?;
        cur_offset = next;
        params.push(PtxParam {
            name: name.to_owned(),
            ty,
            byte_offset,
            byte_size,
            is_array: array_len.is_some(),
            is_explicit_ptr,
        });
    }
    Ok(params)
}

struct ParsedBody {
    regs: Vec<RegDecl>,
    shared: Vec<SharedDecl>,
    static_shared_bytes: u32,
    body: Vec<PtxItem>,
}

fn parse_body(raw: &str) -> Result<ParsedBody, PtxError> {
    let mut regs = Vec::new();
    let mut shared = Vec::new();
    let mut shared_offset = 0u32;
    let mut body = Vec::new();

    for stmt in split_statements(raw) {
        let mut s = stmt.trim();
        if s.is_empty() {
            continue;
        }
        // Pull off any leading labels (`BB0_1: stmt`).
        while let Some((label, rest)) = split_leading_label(s) {
            body.push(PtxItem::Label(label.to_owned()));
            s = rest.trim();
            if s.is_empty() {
                break;
            }
        }
        if s.is_empty() {
            continue;
        }
        if s.starts_with(".reg") {
            parse_reg_decl(s, &mut regs)?;
        } else if s.starts_with(".shared") || s.starts_with("extern .shared") {
            parse_shared_decl(s, &mut shared, &mut shared_offset)?;
        } else if s.starts_with('.') {
            // Skip `.loc`, `.pragma`, `.file`, etc.
            continue;
        } else {
            if body.len() >= MAX_INSTS {
                return Err(PtxError::LimitExceeded("instructions"));
            }
            body.push(parse_instruction(s)?);
        }
    }

    Ok(ParsedBody {
        regs,
        shared,
        static_shared_bytes: shared_offset,
        body,
    })
}

fn parse_reg_decl(stmt: &str, regs: &mut Vec<RegDecl>) -> Result<(), PtxError> {
    let tokens: Vec<&str> = stmt.split_whitespace().collect();
    if tokens.len() < 3 {
        return Err(PtxError::SyntaxError(format!("invalid .reg: {stmt}")));
    }
    let ty = PtxType::parse(tokens[1])
        .ok_or_else(|| PtxError::SyntaxError(format!("unknown .reg type: {stmt}")))?;
    let rest = stmt
        .split_once(tokens[1])
        .map(|(_, r)| r.trim())
        .unwrap_or("");
    for part in rest.split(',') {
        let spec = part.trim();
        if spec.is_empty() {
            continue;
        }
        if let Some(lt) = spec.find('<') {
            let gt = spec
                .find('>')
                .ok_or_else(|| PtxError::SyntaxError(format!("unclosed '<' in {spec}")))?;
            let prefix = &spec[..lt];
            let count = spec[lt + 1..gt]
                .parse::<usize>()
                .map_err(|_| PtxError::SyntaxError(format!("bad reg count in {spec}")))?;
            if regs.len().saturating_add(count) > MAX_REGS {
                return Err(PtxError::LimitExceeded("registers"));
            }
            for idx in 0..count {
                regs.push(RegDecl {
                    name: format!("{prefix}{idx}"),
                    ty,
                });
            }
        } else {
            if regs.len() >= MAX_REGS {
                return Err(PtxError::LimitExceeded("registers"));
            }
            regs.push(RegDecl {
                name: spec.to_owned(),
                ty,
            });
        }
    }
    Ok(())
}

fn parse_shared_decl(
    stmt: &str,
    shared: &mut Vec<SharedDecl>,
    shared_offset: &mut u32,
) -> Result<(), PtxError> {
    let is_extern = stmt.starts_with("extern");
    let tokens: Vec<&str> = stmt.split_whitespace().collect();
    let mut ty = PtxType::B8;
    let mut align = 4u32;
    let mut name_tok: Option<&str> = None;
    let mut i = if is_extern { 2 } else { 1 };
    while i < tokens.len() {
        let t = tokens[i];
        if t == ".align" {
            if i + 1 < tokens.len() {
                align = tokens[i + 1].parse::<u32>().unwrap_or(4).max(4);
                i += 2;
                continue;
            }
        } else if t.starts_with('.') {
            if let Some(parsed) = PtxType::parse(t) {
                ty = parsed;
            }
        } else {
            name_tok = Some(t);
        }
        i += 1;
    }
    let raw_name =
        name_tok.ok_or_else(|| PtxError::SyntaxError(format!("missing .shared name: {stmt}")))?;
    let (name, count) = split_array_suffix(raw_name)?;
    let byte_size = if is_extern {
        0
    } else {
        let n = count.unwrap_or(1);
        ty.byte_size().checked_mul(n).ok_or(PtxError::Overflow)?
    };
    let (offset, next) = if is_extern {
        (0, *shared_offset)
    } else {
        let (off, nxt) =
            align_param_offset(*shared_offset, byte_size, align).ok_or(PtxError::Overflow)?;
        if nxt > MAX_SHARED_BYTES {
            return Err(PtxError::LimitExceeded("shared memory bytes"));
        }
        (off, nxt)
    };
    *shared_offset = next;
    shared.push(SharedDecl {
        name: name.to_owned(),
        ty,
        byte_offset: offset,
        byte_size,
        is_extern,
    });
    Ok(())
}

fn parse_instruction(stmt: &str) -> Result<PtxItem, PtxError> {
    let mut s = stmt.trim();
    let mut pred = None;
    if let Some(rest) = s.strip_prefix('@') {
        let (guard_tok, after) = rest
            .split_once(char::is_whitespace)
            .ok_or_else(|| PtxError::SyntaxError(format!("malformed predicate: {stmt}")))?;
        let (negated, reg) = if let Some(r) = guard_tok.strip_prefix('!') {
            (true, r)
        } else {
            (false, guard_tok)
        };
        pred = Some(PredicateGuard {
            reg: reg.to_owned(),
            negated,
        });
        s = after.trim();
    }

    let (op_full, ops_str) = match s.split_once(char::is_whitespace) {
        Some((o, rest)) => (o, rest.trim()),
        None => (s, ""),
    };
    let mut op_parts = op_full.split('.');
    let opcode = op_parts
        .next()
        .ok_or_else(|| PtxError::SyntaxError(format!("empty opcode: {stmt}")))?
        .to_owned();
    let modifiers: Vec<String> = op_parts.map(ToOwned::to_owned).collect();

    let mut operands = Vec::new();
    if !ops_str.is_empty() {
        for part in split_operands(ops_str) {
            operands.push(parse_operand(part.trim())?);
        }
    }

    Ok(PtxItem::Inst {
        pred,
        opcode,
        modifiers,
        operands,
    })
}

fn parse_operand(tok: &str) -> Result<Operand, PtxError> {
    if tok == "_" {
        return Ok(Operand::Sink);
    }
    if tok.starts_with('[') && tok.ends_with(']') {
        let inner = tok[1..tok.len() - 1].trim();
        let (base, index_reg, offset) = parse_mem_expr(inner)?;
        return Ok(Operand::Mem {
            base,
            index_reg,
            offset,
        });
    }
    if let Some(sp) = parse_special_reg(tok) {
        return Ok(Operand::Special(sp));
    }
    if tok.starts_with('%') {
        return Ok(Operand::Reg(tok.to_owned()));
    }
    if let Some(hex) = tok.strip_prefix("0f").or_else(|| tok.strip_prefix("0F")) {
        let bits = u32::from_str_radix(hex, 16)
            .map_err(|_| PtxError::SyntaxError(format!("bad f32 literal: {tok}")))?;
        return Ok(Operand::FloatImm(f32::from_bits(bits)));
    }
    if let Some(hex) = tok.strip_prefix("0d").or_else(|| tok.strip_prefix("0D")) {
        let bits = u64::from_str_radix(hex, 16)
            .map_err(|_| PtxError::SyntaxError(format!("bad f64 literal: {tok}")))?;
        return Ok(Operand::DoubleImm(f64::from_bits(bits)));
    }
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        let val = u64::from_str_radix(hex, 16)
            .map_err(|_| PtxError::SyntaxError(format!("bad hex literal: {tok}")))?;
        return Ok(Operand::IntImm(val as i64));
    }
    if let Ok(val) = tok.parse::<i64>() {
        return Ok(Operand::IntImm(val));
    }
    if (tok.contains('.') || tok.contains('e') || tok.contains('E'))
        && let Ok(f) = tok.parse::<f32>()
    {
        return Ok(Operand::FloatImm(f));
    }
    Ok(Operand::Symbol(tok.to_owned()))
}

fn parse_mem_expr(inner: &str) -> Result<(String, Option<String>, i64), PtxError> {
    if let Some(plus) = inner.find('+') {
        let base = inner[..plus].trim().to_owned();
        let off_str = inner[plus + 1..].trim();
        if off_str.starts_with('%') {
            Ok((base, Some(off_str.to_owned()), 0))
        } else {
            let offset = parse_signed_int(off_str)?;
            Ok((base, None, offset))
        }
    } else if let Some(minus) = inner[1..].find('-') {
        let idx = minus + 1;
        let base = inner[..idx].trim().to_owned();
        let off_str = inner[idx..].trim();
        let offset = parse_signed_int(off_str)?;
        Ok((base, None, offset))
    } else {
        Ok((inner.trim().to_owned(), None, 0))
    }
}

fn parse_signed_int(s: &str) -> Result<i64, PtxError> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let v = u64::from_str_radix(hex, 16)
            .map_err(|_| PtxError::SyntaxError(format!("bad hex offset: {s}")))?;
        Ok(v as i64)
    } else {
        s.parse::<i64>()
            .map_err(|_| PtxError::SyntaxError(format!("bad int offset: {s}")))
    }
}

fn parse_special_reg(tok: &str) -> Option<SpecialReg> {
    let (base, axis) = tok.split_once('.')?;
    let dim = match axis {
        "x" => 0,
        "y" => 1,
        "z" => 2,
        _ => return None,
    };
    match base {
        "%tid" => Some(SpecialReg::Tid(dim)),
        "%ntid" => Some(SpecialReg::Ntid(dim)),
        "%ctaid" => Some(SpecialReg::Ctaid(dim)),
        "%nctaid" => Some(SpecialReg::Nctaid(dim)),
        _ => None,
    }
}

fn split_array_suffix(raw: &str) -> Result<(&str, Option<u32>), PtxError> {
    if let Some(lb) = raw.find('[') {
        let rb = raw
            .find(']')
            .ok_or_else(|| PtxError::SyntaxError(format!("unclosed '[' in {raw}")))?;
        let name = &raw[..lb];
        let inner = raw[lb + 1..rb].trim();
        if inner.is_empty() {
            return Ok((name, Some(0)));
        }
        let len = inner
            .parse::<u32>()
            .map_err(|_| PtxError::SyntaxError(format!("bad array length in {raw}")))?;
        Ok((name, Some(len)))
    } else {
        Ok((raw, None))
    }
}

fn split_statements(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, ch) in body.char_indices() {
        if ch == ';' {
            out.push(&body[start..i]);
            start = i + 1;
        }
    }
    if start < body.len() {
        out.push(&body[start..]);
    }
    out
}

fn split_leading_label(s: &str) -> Option<(&str, &str)> {
    let colon = s.find(':')?;
    let candidate = s[..colon].trim();
    if candidate.is_empty()
        || candidate.contains(char::is_whitespace)
        || candidate.starts_with('.')
        || candidate.starts_with('@')
    {
        return None;
    }
    Some((candidate, &s[colon + 1..]))
}

fn split_operands(ops: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, ch) in ops.char_indices() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let slice = ops[start..i].trim();
                if !slice.is_empty() {
                    out.push(slice);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = ops[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn skip_ws(src: &str, pos: &mut usize) {
    let b = src.as_bytes();
    while *pos < b.len() && b[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn skip_to_newline(src: &str, pos: &mut usize) {
    let b = src.as_bytes();
    while *pos < b.len() && b[*pos] != b'\n' {
        *pos += 1;
    }
}

fn skip_statement(src: &str, pos: &mut usize) {
    let b = src.as_bytes();
    while *pos < b.len() && b[*pos] != b';' && b[*pos] != b'}' {
        if b[*pos] == b'{' {
            *pos += 1;
            if let Some(end) = find_matching(src, *pos, '{', '}') {
                *pos = end + 1;
                return;
            }
        }
        *pos += 1;
    }
    if *pos < b.len() && b[*pos] == b';' {
        *pos += 1;
    }
}

fn read_word<'a>(src: &'a str, pos: &mut usize) -> Option<&'a str> {
    let b = src.as_bytes();
    let start = *pos;
    while *pos < b.len() && !b[*pos].is_ascii_whitespace() && b[*pos] != b'(' && b[*pos] != b'{' {
        *pos += 1;
    }
    if *pos > start {
        Some(&src[start..*pos])
    } else {
        None
    }
}

fn read_ident<'a>(src: &'a str, pos: &mut usize) -> Option<&'a str> {
    let b = src.as_bytes();
    let start = *pos;
    while *pos < b.len()
        && (b[*pos].is_ascii_alphanumeric()
            || b[*pos] == b'_'
            || b[*pos] == b'$'
            || b[*pos] == b'.')
    {
        *pos += 1;
    }
    if *pos > start {
        Some(&src[start..*pos])
    } else {
        None
    }
}

fn consume_char(src: &str, pos: &mut usize, expected: char) -> bool {
    if *pos < src.len() && src.as_bytes()[*pos] == expected as u8 {
        *pos += 1;
        true
    } else {
        false
    }
}

fn find_matching(src: &str, start: usize, open: char, close: char) -> Option<usize> {
    let b = src.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < b.len() {
        if b[i] == open as u8 {
            depth += 1;
        } else if b[i] == close as u8 {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_vector_add_and_shared_reduce() {
        let ptx = r#"
        .version 8.0
        .target sm_89
        .address_size 64
        // vector add kernel
        .visible .entry vector_add(
            .param .u64 ptr_a,
            .param .u64 ptr_b,
            .param .u64 ptr_c,
            .param .u32 n
        )
        {
            .reg .pred %p<2>;
            .reg .f32 %f<4>;
            .reg .b32 %r<4>;
            .reg .b64 %rd<8>;
            mov.u32 %r0, %tid.x;
            mov.u32 %r1, %ctaid.x;
            mov.u32 %r2, %ntid.x;
            mad.lo.s32 %r0, %r1, %r2, %r0;
            ld.param.u32 %r3, [n];
            setp.ge.u32 %p1, %r0, %r3;
            @%p1 bra EXIT;
            ld.param.u64 %rd1, [ptr_a];
            mul.wide.u32 %rd2, %r0, 4;
            add.u64 %rd3, %rd1, %rd2;
            ld.global.f32 %f1, [%rd3];
            st.global.f32 [%rd3], %f1;
        EXIT:
            ret;
        }
        "#;
        let m = parse_ptx(ptx).unwrap();
        assert_eq!(m.version, (8, 0));
        assert_eq!(m.target, "sm_89");
        assert_eq!(m.address_size, 64);
        assert_eq!(m.entries.len(), 1);
        let e = &m.entries[0];
        assert_eq!(e.name, "vector_add");
        assert!(e.visible);
        assert_eq!(e.params.len(), 4);
        assert_eq!(e.params[0].byte_offset, 0);
        assert_eq!(e.params[1].byte_offset, 8);
        assert_eq!(e.params[2].byte_offset, 16);
        assert_eq!(e.params[3].byte_offset, 24);
        assert_eq!(e.params[3].byte_size, 4);
    }

    #[test]
    fn fp8_widening_and_ptr_align_validation() {
        assert_eq!(fp8_e4m3_to_f32_bits(0x00), 0x0000_0000);
        assert_eq!(fp8_e4m3_to_f32_bits(0x80), 0x8000_0000);
        // 1.0 in E4M3FN: exp = 7 (0b0111), frac = 0 -> 0x38
        assert_eq!(f32::from_bits(fp8_e4m3_to_f32_bits(0x38)), 1.0);
        // NaN in E4M3FN: 0x7F
        assert!(f32::from_bits(fp8_e4m3_to_f32_bits(0x7F)).is_nan());

        assert_eq!(fp8_e5m2_to_f32_bits(0x00), 0x0000_0000);
        // 1.0 in E5M2: exp = 15 (0b01111), frac = 0 -> 0x3C
        assert_eq!(f32::from_bits(fp8_e5m2_to_f32_bits(0x3C)), 1.0);
        // +Inf in E5M2: 0x7C
        assert!(f32::from_bits(fp8_e5m2_to_f32_bits(0x7C)).is_infinite());
        // NaN in E5M2: 0x7D
        assert!(f32::from_bits(fp8_e5m2_to_f32_bits(0x7D)).is_nan());

        assert!(is_valid_ptr_align(16));
        assert!(!is_valid_ptr_align(0));
        assert!(!is_valid_ptr_align(12));
        assert!(!is_valid_ptr_align(8192));
        assert!(is_extended_special_reg("%laneid"));
        assert!(is_extended_special_reg("%globaltimer"));
        assert!(!is_extended_special_reg("%not_a_special"));

        let bad_align_ptx =
            ".version 8.0\n.target sm_89\n.entry k(.param .u64 .ptr .align 12 p) { ret; }";
        assert!(parse_ptx(bad_align_ptx).is_err());
    }

    #[test]
    fn extract_ptx_from_synthetic_fatbin() {
        let ptx = b".version 8.0\n.target sm_80\n.address_size 64\n.visible .entry k() { ret; }\0";
        let hdr_size: u16 = 16;
        let ent_hdr_size: u32 = 64;
        let ent_size = ptx.len() as u64;
        let payload_size = ent_hdr_size as u64 + ent_size;
        let mut buf = Vec::new();
        buf.extend_from_slice(&NV_FATBIN_MAGIC.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // version
        buf.extend_from_slice(&hdr_size.to_le_bytes());
        buf.extend_from_slice(&payload_size.to_le_bytes());
        // Entry header (64 bytes)
        buf.extend_from_slice(&NV_FATBIN_KIND_PTX.to_le_bytes());
        buf.extend_from_slice(&0x0101u16.to_le_bytes());
        buf.extend_from_slice(&ent_hdr_size.to_le_bytes());
        buf.extend_from_slice(&ent_size.to_le_bytes());
        buf.resize(16 + 64, 0);
        buf.extend_from_slice(ptx);

        let extracted = extract_ptx_from_image(&buf).unwrap();
        assert!(extracted.contains(".entry k()"));
    }

    #[test]
    fn fp16_bf16_conversions_and_shared_bounds() {
        assert_eq!(PtxType::parse(".f16"), Some(PtxType::F16));
        assert_eq!(PtxType::parse(".bf16"), Some(PtxType::BF16));
        assert!(PtxType::F16.is_float() && PtxType::F16.is_16bit_float());
        assert!(PtxType::BF16.is_float() && PtxType::BF16.is_16bit_float());
        assert_eq!(PtxType::F16.byte_size(), 2);
        assert_eq!(PtxType::BF16.byte_size(), 2);

        // Signed zeroes, exact values, infinities, NaNs.
        for &v in &[
            0.0_f32,
            -0.0,
            1.0,
            -2.5,
            0.5,
            65504.0,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            let h = f32_to_f16(v);
            assert_eq!(
                f16_to_f32(h).to_bits(),
                v.to_bits(),
                "f16 roundtrip for {v}"
            );
            let b = f32_to_bf16(v);
            if v == 65504.0 {
                // 65504.0 has 10 mantissa bits; rounds to nearest even (65536.0) in 7-bit bf16.
                assert_eq!(bf16_to_f32(b), 65536.0);
            } else {
                assert_eq!(
                    bf16_to_f32(b).to_bits(),
                    v.to_bits(),
                    "bf16 roundtrip for {v}"
                );
            }
        }
        // Smallest positive f16 subnormal (2^-24).
        let sub_bits = 0x0001u16;
        let sub_f32 = f16_to_f32(sub_bits);
        assert_eq!(f32_to_f16(sub_f32), sub_bits);
        // NaN preservation (never becomes finite or zero).
        let qnan_h = f32_to_f16(f32::NAN);
        assert!(f16_to_f32(qnan_h).is_nan());
        let qnan_b = f32_to_bf16(f32::NAN);
        assert!(bf16_to_f32(qnan_b).is_nan());
        // Overflow rounds to infinity.
        assert!(f16_to_f32(f32_to_f16(1.0e20)).is_infinite());

        assert!(is_shared_offset_in_bounds(0, 256, 256));
        assert!(!is_shared_offset_in_bounds(252, 8, 256));
        assert!(!is_shared_offset_in_bounds(u32::MAX, 4, MAX_SHARED_BYTES));
        assert!(!is_shared_offset_in_bounds(0, 4, MAX_SHARED_BYTES + 4));
    }

    fn build_fatbin_entry(
        kind: u16,
        bin_info: u64,
        sm_arch: u32,
        payload: &[u8],
        uncompressed_size: u64,
        pad_to_8: bool,
    ) -> Vec<u8> {
        let ent_hdr_size: u32 = 64;
        let padded_len = if pad_to_8 {
            payload.len().div_ceil(8) * 8
        } else {
            payload.len()
        };
        let mut ent = vec![0u8; ent_hdr_size as usize + padded_len];
        ent[0x00..0x02].copy_from_slice(&kind.to_le_bytes());
        ent[0x02..0x04].copy_from_slice(&0x0101u16.to_le_bytes());
        ent[0x04..0x08].copy_from_slice(&ent_hdr_size.to_le_bytes());
        ent[0x08..0x10].copy_from_slice(&(padded_len as u64).to_le_bytes());
        ent[0x10..0x14].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        ent[0x18..0x1A].copy_from_slice(&0u16.to_le_bytes());
        ent[0x1A..0x1C].copy_from_slice(&12u16.to_le_bytes());
        ent[0x1C..0x20].copy_from_slice(&sm_arch.to_le_bytes());
        // Deliberately populate identifier_offset (0x20) with bits matching compression
        // flags to ensure we read bin_info from 0x28 and NOT 0x20.
        ent[0x20..0x24].copy_from_slice(&0xFFFF_u32.to_le_bytes());
        ent[0x28..0x30].copy_from_slice(&bin_info.to_le_bytes());
        ent[0x38..0x40].copy_from_slice(&uncompressed_size.to_le_bytes());
        ent[ent_hdr_size as usize..ent_hdr_size as usize + payload.len()].copy_from_slice(payload);
        ent
    }

    fn wrap_fatbin(entries: &[Vec<u8>]) -> Vec<u8> {
        let total_payload: usize = entries.iter().map(Vec::len).sum();
        let mut buf = Vec::with_capacity(16 + total_payload);
        buf.extend_from_slice(&NV_FATBIN_MAGIC.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&16u16.to_le_bytes());
        buf.extend_from_slice(&(total_payload as u64).to_le_bytes());
        for ent in entries {
            buf.extend_from_slice(ent);
        }
        buf
    }

    #[test]
    fn fatbin_reads_bin_info_at_0x28_and_decompresses_lz4_and_zlib() {
        let ptx = b".version 8.5\n.target sm_90a\n.entry k() { ret; }\0";

        // 1. Uncompressed PTX with misleading 0xFFFF in identifier_offset (0x20)
        //    and debug flag 0x02 (uncompressed_size=0) in bin_info (0x28).
        let e_plain = build_fatbin_entry(
            NV_FATBIN_KIND_PTX,
            FATBIN_FLAG_DEBUG_OR_LEGACY_ZLIB,
            90,
            ptx,
            0,
            true,
        );
        let got_plain = extract_ptx_from_image(&wrap_fatbin(&[e_plain])).unwrap();
        assert!(got_plain.contains(".entry k()"));

        // 2. LZ4-compressed PTX (0x2000) with padded entry size > compressed payload_size (0x10).
        let mut lz4 = Vec::new();
        lz4.push(15 << 4); // literal length >= 15
        lz4.push((ptx.len() - 15) as u8);
        lz4.extend_from_slice(ptx);
        let e_lz4 = build_fatbin_entry(
            NV_FATBIN_KIND_PTX,
            FATBIN_FLAG_LZ4,
            90,
            &lz4,
            ptx.len() as u64,
            true,
        );
        let got_lz4 = extract_ptx_from_image(&wrap_fatbin(&[e_lz4])).unwrap();
        assert!(got_lz4.contains(".target sm_90a"));

        // 3. Zlib-compressed PTX (0x1000) using a stored DEFLATE block.
        let mut stored = vec![0x01]; // BFINAL=1, BTYPE=00
        let len = ptx.len() as u16;
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&(!len).to_le_bytes());
        stored.extend_from_slice(ptx);
        let mut zlib = Vec::with_capacity(2 + stored.len() + 4);
        zlib.extend_from_slice(&[0x78, 0x9C]);
        zlib.extend_from_slice(&stored);
        zlib.extend_from_slice(&crate::decompress::adler32(ptx).to_be_bytes());
        let e_zlib = build_fatbin_entry(
            NV_FATBIN_KIND_PTX,
            FATBIN_FLAG_ZLIB,
            100,
            &zlib,
            ptx.len() as u64,
            true,
        );
        let got_zlib = extract_ptx_from_image(&wrap_fatbin(&[e_zlib])).unwrap();
        assert!(got_zlib.contains(".version 8.5"));

        // 4. ZSTD-compressed PTX (0x8000) fails closed as Unsupported.
        let e_zstd =
            build_fatbin_entry(NV_FATBIN_KIND_PTX, FATBIN_FLAG_ZSTD, 120, b"zstd", 16, true);
        assert!(matches!(
            extract_ptx_from_image(&wrap_fatbin(&[e_zstd])),
            Err(PtxError::Unsupported(_))
        ));
    }

    #[test]
    fn fatbin_wrapper_v1_v2_and_sass_only_fail_closed() {
        for version in [1u32, 2u32] {
            let mut wrap = [0u8; 24];
            wrap[0..4].copy_from_slice(&FATBINC_WRAPPER_MAGIC.to_le_bytes());
            wrap[4..8].copy_from_slice(&version.to_le_bytes());
            wrap[8..16].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
            wrap[16..24].copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
            let parsed = parse_fatbin_wrapper(&wrap).unwrap();
            assert_eq!(parsed.magic, FATBINC_WRAPPER_MAGIC);
            assert_eq!(parsed.version, version);
            assert_eq!(parsed.data_ptr, 0xDEAD_BEEF);
            assert_eq!(parsed.filename_or_fatbins, 0xCAFE_BABE);
        }

        // Unknown version 3 must fail closed.
        let mut bad_ver = [0u8; 24];
        bad_ver[0..4].copy_from_slice(&FATBINC_WRAPPER_MAGIC.to_le_bytes());
        bad_ver[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert!(matches!(
            parse_fatbin_wrapper(&bad_ver),
            Err(PtxError::Unsupported(_))
        ));

        // Raw ELF cubin returns NoBinaryForGpu (209).
        let err_elf =
            extract_ptx_from_image(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                .unwrap_err();
        assert_eq!(
            err_elf.cuda_error_code(),
            Some(CUDA_ERROR_NO_BINARY_FOR_GPU)
        );
        assert!(matches!(err_elf, PtxError::NoBinaryForGpu(_)));

        // SASS-only fatbin returns NoBinaryForGpu (209).
        let e_elf = build_fatbin_entry(
            NV_FATBIN_KIND_ELF,
            0,
            90,
            b"\x7fELF\x02\x01\x01\x00",
            0,
            true,
        );
        let err_sass = extract_ptx_from_image(&wrap_fatbin(&[e_elf])).unwrap_err();
        assert_eq!(
            err_sass.cuda_error_code(),
            Some(CUDA_ERROR_NO_BINARY_FOR_GPU)
        );
        assert!(matches!(err_sass, PtxError::NoBinaryForGpu(_)));
    }

    #[test]
    fn ptx_versions_6_to_9_and_sm_50_to_120_supported() {
        for (maj, min, target) in [
            (6, 0, "sm_50"),
            (6, 5, "compute_61"),
            (7, 8, "sm_75"),
            (8, 0, "sm_89"),
            (8, 5, "sm_90a"),
            (8, 7, "sm_100a"),
            (9, 0, "sm_120f"),
            (9, 9, "compute_120"),
        ] {
            let src = format!(
                ".version {maj}.{min}\n.target {target}\n.address_size 64\n.entry k() {{ ret; }}\n"
            );
            let m = parse_ptx(&src).unwrap();
            assert_eq!(m.version, (maj, min));
            assert_eq!(m.target, target);
            assert!(validate_ptx_compatibility(&m).is_ok());
        }

        for bad in [
            "sm_40",
            "sm_130",
            "sm_90z",
            "gfx1100",
            "sm_",
            "compute_12a_bad",
        ] {
            assert!(!is_supported_sm_target(bad), "expected reject for {bad}");
        }
        assert!(!is_supported_ptx_version(5, 9));
        assert!(!is_supported_ptx_version(10, 0));
    }
}
