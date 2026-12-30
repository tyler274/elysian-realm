//! Optional differential oracle contract for external simulators
//! (`verilator`, `iverilog`, `ghdl`). Zero GPL code is vendored in this crate.

/// Supported external differential simulator backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalOracle {
    /// Verilator compiled simulator oracle.
    Verilator,
    /// Icarus Verilog event-driven oracle.
    IcarusVerilog,
    /// GHDL VHDL oracle.
    Ghdl,
}

impl ExternalOracle {
    /// Executable name searched on `PATH`.
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Verilator => "verilator",
            Self::IcarusVerilog => "iverilog",
            Self::Ghdl => "ghdl",
        }
    }
}

/// Outcome of probing or invoking an optional external differential oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalOracleResult {
    /// External oracle binary is present on `PATH` (no comparison run yet).
    Available {
        /// Oracle backend probed.
        oracle: ExternalOracle,
    },
    /// External oracle matched `elysian-sim` output across all compared vectors.
    VerifiedMatch {
        /// Oracle backend invoked.
        oracle: ExternalOracle,
        /// Number of compared cycles.
        cycles: usize,
    },
    /// External oracle disagreed with `elysian-sim`.
    Mismatch {
        /// Oracle backend invoked.
        oracle: ExternalOracle,
        /// First cycle exhibiting divergence.
        cycle: usize,
    },
    /// External oracle binary is not installed in this environment.
    Unavailable {
        /// Oracle backend probed.
        oracle: ExternalOracle,
    },
}

/// Probes `PATH` for `oracle`'s executable without executing untrusted target code.
pub fn probe_oracle(oracle: ExternalOracle) -> ExternalOracleResult {
    let bin = oracle.binary_name();
    let found = std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()));
    if found {
        ExternalOracleResult::Available { oracle }
    } else {
        ExternalOracleResult::Unavailable { oracle }
    }
}
