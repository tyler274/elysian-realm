//! Minimal pure-safe SPIR-V 1.6 word builder (`0x0001_0600`).

use alloc::vec;
use alloc::vec::Vec;

/// SPIR-V magic number (`0x07230203`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V version 1.6 (Vulkan 1.3 baseline).
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600;

/// Minimal section-ordered SPIR-V 1.6 module builder.
#[derive(Clone, Debug)]
pub struct SpirvBuilder {
    next_id: u32,
    capabilities: Vec<u32>,
    extensions: Vec<u32>,
    memory_model: Vec<u32>,
    entry_points: Vec<u32>,
    execution_modes: Vec<u32>,
    decorations: Vec<u32>,
    types_consts_globals: Vec<u32>,
    functions: Vec<u32>,
}

impl Default for SpirvBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SpirvBuilder {
    /// Creates an empty SPIR-V 1.6 builder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: 1,
            capabilities: Vec::new(),
            extensions: Vec::new(),
            memory_model: Vec::new(),
            entry_points: Vec::new(),
            execution_modes: Vec::new(),
            decorations: Vec::new(),
            types_consts_globals: Vec::new(),
            functions: Vec::new(),
        }
    }

    /// Allocates a fresh unique SPIR-V result ID.
    pub fn id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Encodes a NUL-terminated UTF-8 string into little-endian SPIR-V words.
    pub fn encode_str(s: &str) -> Vec<u32> {
        let bytes = s.as_bytes();
        let word_count = (bytes.len() + 1).div_ceil(4);
        let mut out = vec![0u32; word_count];
        for (i, &b) in bytes.iter().enumerate() {
            out[i / 4] |= u32::from(b) << ((i % 4) * 8);
        }
        out
    }

    fn push_op(target: &mut Vec<u32>, opcode: u16, operands: &[u32]) {
        let wc = (operands.len() + 1) as u32;
        target.push((wc << 16) | u32::from(opcode));
        target.extend_from_slice(operands);
    }

    /// Emits `OpCapability` (opcode 17).
    pub fn capability(&mut self, cap: u32) {
        Self::push_op(&mut self.capabilities, 17, &[cap]);
    }

    /// Emits `OpExtension` (opcode 10).
    pub fn extension(&mut self, name: &str) {
        let words = Self::encode_str(name);
        Self::push_op(&mut self.extensions, 10, &words);
    }

    /// Emits `OpMemoryModel` (opcode 14).
    pub fn memory_model(&mut self, addressing: u32, model: u32) {
        Self::push_op(&mut self.memory_model, 14, &[addressing, model]);
    }

    /// Emits `OpEntryPoint` (opcode 15).
    pub fn entry_point(&mut self, exec_model: u32, func_id: u32, name: &str, interface: &[u32]) {
        let mut ops = vec![exec_model, func_id];
        ops.extend_from_slice(&Self::encode_str(name));
        ops.extend_from_slice(interface);
        Self::push_op(&mut self.entry_points, 15, &ops);
    }

    /// Emits `OpExecutionMode` (opcode 16).
    pub fn execution_mode(&mut self, func_id: u32, mode: u32, literals: &[u32]) {
        let mut ops = vec![func_id, mode];
        ops.extend_from_slice(literals);
        Self::push_op(&mut self.execution_modes, 16, &ops);
    }

    /// Emits `OpDecorate` (opcode 71).
    pub fn decorate(&mut self, target: u32, decoration: u32, literals: &[u32]) {
        let mut ops = vec![target, decoration];
        ops.extend_from_slice(literals);
        Self::push_op(&mut self.decorations, 71, &ops);
    }

    /// Emits `OpMemberDecorate` (opcode 72).
    pub fn member_decorate(&mut self, target: u32, member: u32, decoration: u32, literals: &[u32]) {
        let mut ops = vec![target, member, decoration];
        ops.extend_from_slice(literals);
        Self::push_op(&mut self.decorations, 72, &ops);
    }

    /// Emits an instruction into the types/constants/globals section.
    pub fn type_op(&mut self, opcode: u16, operands: &[u32]) {
        Self::push_op(&mut self.types_consts_globals, opcode, operands);
    }

    /// Emits an instruction into the function body section.
    pub fn fn_op(&mut self, opcode: u16, operands: &[u32]) {
        Self::push_op(&mut self.functions, opcode, operands);
    }

    /// Finalizes the module into little-endian SPIR-V 1.6 words.
    #[must_use]
    pub fn finish(self) -> Vec<u32> {
        let mut words = Vec::with_capacity(
            5 + self.capabilities.len()
                + self.extensions.len()
                + self.memory_model.len()
                + self.entry_points.len()
                + self.execution_modes.len()
                + self.decorations.len()
                + self.types_consts_globals.len()
                + self.functions.len(),
        );
        words.push(SPIRV_MAGIC);
        words.push(SPIRV_VERSION_1_6);
        words.push(0); // generator magic
        words.push(self.next_id);
        words.push(0); // schema
        words.extend_from_slice(&self.capabilities);
        words.extend_from_slice(&self.extensions);
        words.extend_from_slice(&self.memory_model);
        words.extend_from_slice(&self.entry_points);
        words.extend_from_slice(&self.execution_modes);
        words.extend_from_slice(&self.decorations);
        words.extend_from_slice(&self.types_consts_globals);
        words.extend_from_slice(&self.functions);
        words
    }
}
