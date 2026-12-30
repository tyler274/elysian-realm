//! Synthesizable AXI4-Lite / Wishbone / Avalon-MM ILA/VIO debug IP models,
//! glitch-free clock-stepping/breakpoint controller, and clean-room RTL stub
//! emitter (`DAB-1451`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum supported ILA capture buffer depth (samples).
pub const MAX_ILA_DEPTH: usize = 65_536;

/// Minimum supported ILA capture buffer depth (samples).
pub const MIN_ILA_DEPTH: usize = 16;

/// Maximum supported ILA probe width (bits).
pub const MAX_ILA_WIDTH: u16 = 1024;

/// On-chip bus interface hosting ILA/VIO control and capture registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DebugBusKind {
    /// ARM AMBA AXI4-Lite slave interface.
    Axi4Lite = 0,
    /// Open-source Wishbone B4 pipelined slave interface.
    Wishbone = 1,
    /// Intel Avalon Memory-Mapped (Avalon-MM) slave interface.
    AvalonMm = 2,
}

/// Validated ILA core configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IlaConfig {
    /// Bus wrapper interface.
    pub bus: DebugBusKind,
    /// Capture depth (power of two in `MIN_ILA_DEPTH..=MAX_ILA_DEPTH`).
    pub depth: usize,
    /// Total probe signal width in bits (`1..=MAX_ILA_WIDTH`).
    pub probe_width: u16,
    /// Exact trigger match value (64-bit low slice).
    pub trigger_value: u64,
    /// Trigger comparison bitmask (`1` bits participate in comparison).
    pub trigger_mask: u64,
}

/// Validates an [`IlaConfig`] against depth, power-of-two, and width limits.
#[must_use]
pub const fn validate_ila_config(cfg: &IlaConfig) -> bool {
    cfg.depth >= MIN_ILA_DEPTH
        && cfg.depth <= MAX_ILA_DEPTH
        && cfg.depth.is_power_of_two()
        && cfg.probe_width >= 1
        && cfg.probe_width <= MAX_ILA_WIDTH
}

/// In-memory Integrated Logic Analyzer (ILA) trigger and capture ring buffer.
#[derive(Clone, Debug)]
pub struct IlaCore {
    cfg: IlaConfig,
    armed: bool,
    triggered: bool,
    samples: Vec<u64>,
    write_idx: usize,
    count: usize,
}

impl IlaCore {
    /// Creates a new disarmed [`IlaCore`] if `cfg` passes validation.
    #[must_use]
    pub fn new(cfg: IlaConfig) -> Option<Self> {
        if !validate_ila_config(&cfg) {
            return None;
        }
        Some(Self {
            cfg,
            armed: false,
            triggered: false,
            samples: alloc::vec![0u64; cfg.depth],
            write_idx: 0,
            count: 0,
        })
    }

    /// Arms the trigger comparator and resets prior capture state.
    pub fn arm(&mut self) {
        self.armed = true;
        self.triggered = false;
        self.write_idx = 0;
        self.count = 0;
    }

    /// Returns `true` when the trigger condition matched.
    #[must_use]
    pub const fn is_triggered(&self) -> bool {
        self.triggered
    }

    /// Records one probe sample; returns `true` on the cycle the trigger fires.
    pub fn sample(&mut self, value: u64) -> bool {
        let mask = self.cfg.depth - 1;
        self.samples[self.write_idx] = value;
        self.write_idx = (self.write_idx + 1) & mask;
        if self.count < self.cfg.depth {
            self.count += 1;
        }
        if self.armed && !self.triggered {
            let hit =
                (value & self.cfg.trigger_mask) == (self.cfg.trigger_value & self.cfg.trigger_mask);
            if hit {
                self.triggered = true;
                self.armed = false;
                return true;
            }
        }
        false
    }

    /// Returns the number of valid samples currently captured.
    #[must_use]
    pub const fn captured_len(&self) -> usize {
        self.count
    }

    /// Returns the captured samples in chronological order (oldest first).
    #[must_use]
    pub fn dump_chronological(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.count);
        let mask = self.cfg.depth - 1;
        let start = if self.count < self.cfg.depth {
            0
        } else {
            self.write_idx
        };
        for i in 0..self.count {
            out.push(self.samples[(start + i) & mask]);
        }
        out
    }
}

/// Virtual Input/Output (VIO) core for safe probe readback and control outputs.
#[derive(Clone, Debug)]
pub struct VioCore {
    inputs: Vec<u64>,
    outputs: Vec<u64>,
}

impl VioCore {
    /// Creates a VIO core with `num_inputs` read-only status words and `num_outputs` control words.
    #[must_use]
    pub fn new(num_inputs: usize, num_outputs: usize) -> Option<Self> {
        if num_inputs > 64 || num_outputs > 64 {
            return None;
        }
        Some(Self {
            inputs: alloc::vec![0u64; num_inputs],
            outputs: alloc::vec![0u64; num_outputs],
        })
    }

    /// Updates a read-only input probe sampled from fabric logic.
    pub fn set_input(&mut self, idx: usize, val: u64) -> bool {
        if let Some(slot) = self.inputs.get_mut(idx) {
            *slot = val;
            true
        } else {
            false
        }
    }

    /// Reads an input probe value.
    #[must_use]
    pub fn get_input(&self, idx: usize) -> Option<u64> {
        self.inputs.get(idx).copied()
    }

    /// Writes a host-controlled VIO output word.
    pub fn write_output(&mut self, idx: usize, val: u64) -> bool {
        if let Some(slot) = self.outputs.get_mut(idx) {
            *slot = val;
            true
        } else {
            false
        }
    }

    /// Reads a host-controlled VIO output word.
    #[must_use]
    pub fn read_output(&self, idx: usize) -> Option<u64> {
        self.outputs.get(idx).copied()
    }
}

/// Glitch-free hardware clock-gating, single-step, and breakpoint controller.
#[derive(Clone, Debug)]
pub struct ClockStepController {
    halted: bool,
    cycle_count: u64,
    breakpoint_cycle: Option<u64>,
}

impl Default for ClockStepController {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockStepController {
    /// Creates a halted controller at cycle `0` with no breakpoint set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            halted: true,
            cycle_count: 0,
            breakpoint_cycle: None,
        }
    }

    /// Returns `true` when the gated target clock is cleanly halted.
    #[must_use]
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// Returns the total completed clean clock cycles.
    #[must_use]
    pub const fn cycle_count(&self) -> u64 {
        self.cycle_count
    }

    /// Configures an optional cycle-count hardware breakpoint.
    pub fn set_breakpoint(&mut self, cycle: Option<u64>) {
        self.breakpoint_cycle = cycle;
    }

    /// Halts the clock cleanly on a full-cycle boundary.
    pub fn halt(&mut self) {
        self.halted = true;
    }

    /// Resumes free-running clock operation.
    pub fn resume(&mut self) {
        self.halted = false;
    }

    /// Advances exactly one glitch-free clock cycle strictly while halted.
    ///
    /// Returns `Some(new_cycle)` or `None` if the controller is not halted.
    pub fn single_step(&mut self) -> Option<u64> {
        if !self.halted {
            return None;
        }
        self.cycle_count = self.cycle_count.saturating_add(1);
        Some(self.cycle_count)
    }

    /// Advances one running cycle and halts cleanly if a hardware breakpoint hits.
    pub fn tick(&mut self) -> bool {
        if self.halted {
            return true;
        }
        self.cycle_count = self.cycle_count.saturating_add(1);
        if self.breakpoint_cycle == Some(self.cycle_count) {
            self.halted = true;
            return true;
        }
        false
    }
}

/// Returns `true` if `name` is a safe Verilog/SystemVerilog identifier
/// (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
#[must_use]
pub fn is_safe_rtl_ident(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Emits a clean-room `MIT OR Apache-2.0` synthesizable SystemVerilog ILA stub
/// wrapped for the selected bus interface.
#[must_use]
pub fn emit_ila_rtl_stub(module_name: &str, cfg: &IlaConfig) -> Option<String> {
    if !is_safe_rtl_ident(module_name) || !validate_ila_config(cfg) {
        return None;
    }
    let bus_name = match cfg.bus {
        DebugBusKind::Axi4Lite => "axi4_lite",
        DebugBusKind::Wishbone => "wishbone_b4",
        DebugBusKind::AvalonMm => "avalon_mm",
    };
    Some(format!(
        "// SPDX-License-Identifier: MIT OR Apache-2.0\n\
         // Clean-room ILA stub ({bus_name}) generated by elysian-hw-dbg\n\
         module {module_name} #(\n\
           parameter integer DEPTH = {depth},\n\
           parameter integer WIDTH = {width}\n\
         ) (\n\
           input  wire             clk,\n\
           input  wire             rst_n,\n\
           input  wire [WIDTH-1:0] probe_i,\n\
           input  wire             arm_i,\n\
           output reg              triggered_o\n\
         );\n\
           always @(posedge clk or negedge rst_n) begin\n\
             if (!rst_n) triggered_o <= 1'b0;\n\
             else if (arm_i && (probe_i[0] === 1'b1)) triggered_o <= 1'b1;\n\
           end\n\
         endmodule\n",
        depth = cfg.depth,
        width = cfg.probe_width
    ))
}
