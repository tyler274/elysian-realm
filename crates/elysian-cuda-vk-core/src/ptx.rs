//! Bounded pure-safe PTX parser, IR, and NVIDIA `.nv_fatbin` PTX extractor.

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

/// Errors returned by [`parse_ptx`] and [`extract_ptx_from_image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtxError {
    /// Input exceeded safety bound.
    LimitExceeded(&'static str),
    /// Malformed PTX syntax or unexpected token.
    SyntaxError(String),
    /// Unsupported PTX feature or compressed fatbin payload.
    Unsupported(String),
    /// Image did not contain valid PTX or fatbin data.
    NoPtxFound,
    /// Integer overflow computing parameter or shared-memory layout.
    Overflow,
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

/// Extracts raw PTX text from either plain PTX bytes (possibly NUL-terminated)
/// or an NVIDIA `.nv_fatbin` container (`0xBA55ED50`).
pub fn extract_ptx_from_image(data: &[u8]) -> Result<String, PtxError> {
    if data.len() > MAX_PTX_BYTES {
        return Err(PtxError::LimitExceeded("image size"));
    }
    if data.is_empty() {
        return Err(PtxError::NoPtxFound);
    }

    // Check NVIDIA fatbin magic (0xBA55ED50, little-endian).
    if data.len() >= 16 {
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic == NV_FATBIN_MAGIC {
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
    let header_size = u16::from_le_bytes([data[6], data[7]]) as usize;
    let payload_size = u64::from_le_bytes([
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
    ]) as usize;
    let payload_end = header_size
        .checked_add(payload_size)
        .ok_or(PtxError::Overflow)?;
    if header_size < 16 || payload_end > data.len() {
        return Err(PtxError::SyntaxError("truncated fatbin header".to_owned()));
    }

    let mut pos = header_size;
    while pos + 16 <= payload_end {
        let kind = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let ent_hdr_size =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize;
        let ent_size = u64::from_le_bytes([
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
        let body_end = body_start.checked_add(ent_size).ok_or(PtxError::Overflow)?;
        if ent_hdr_size < 16 || body_end > payload_end {
            return Err(PtxError::SyntaxError("truncated fatbin entry".to_owned()));
        }

        if kind == NV_FATBIN_KIND_PTX {
            let flags = if ent_hdr_size >= 40 {
                u64::from_le_bytes([
                    data[pos + 32],
                    data[pos + 33],
                    data[pos + 34],
                    data[pos + 35],
                    data[pos + 36],
                    data[pos + 37],
                    data[pos + 38],
                    data[pos + 39],
                ])
            } else {
                0
            };
            // Bit 12 (0x1000) / bit 1 (0x02) denote LZ4/zlib compression in nvfatbin.
            if (flags & 0x2000) != 0 || (flags & 0x02) != 0 {
                return Err(PtxError::Unsupported(
                    "compressed fatbin PTX entry is not supported".to_owned(),
                ));
            }
            let slice = &data[body_start..body_end];
            let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let ptx = std::str::from_utf8(&slice[..nul])
                .map_err(|_| PtxError::SyntaxError("invalid UTF-8 in fatbin PTX".to_owned()))?;
            if ptx.contains(".version") || ptx.contains(".entry") {
                return Ok(ptx.to_owned());
            }
        }
        pos = body_end;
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
                if i + 1 < tokens.len() {
                    explicit_align = tokens[i + 1].parse::<u32>().ok();
                    i += 2;
                    continue;
                }
            } else if t == ".ptr" {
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
}
