//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` PipeWire CLI
//! subcommand dispatcher (`pw-cli`, `pw-top`, `pw-dump`, `pw-link`, `pw-cat`,
//! `pw-metadata`) and deterministic JSON/table formatters.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum argument byte length accepted by the CLI dispatcher.
pub const MAX_CLI_ARG_LEN: usize = 128;
/// Maximum argument count permitted per invocation.
pub const MAX_CLI_ARGS: usize = 16;
/// Maximum nodes formatted in a single `pw-top`/`pw-dump` output snapshot.
pub const MAX_SNAPSHOT_NODES: usize = 64;
/// Low-bit marker in [`AtomicCliLatch`] representing an absorbing fault.
pub const CLI_FAULT_BIT: u64 = 1;
/// Maximum monotonic epoch representable in 63 bits.
pub const MAX_CLI_EPOCH: u64 = 9_223_372_036_854_775_807;

/// Supported PipeWire CLI tool subcommands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwCommand {
    /// Interactive/scripted object inspection (`pw-cli`).
    Cli,
    /// Real-time quantum/CPU table (`pw-top`).
    Top,
    /// JSON graph object dump (`pw-dump`).
    Dump,
    /// Port link/unlink manager (`pw-link`).
    Link,
    /// Stream record/playback descriptor (`pw-cat`).
    Cat,
    /// Key/value metadata inspector (`pw-metadata`).
    Metadata,
}

/// Errors returned by the CLI dispatcher (fail-closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Unknown PipeWire CLI tool name.
    UnknownCommand,
    /// Argument count exceeds [`MAX_CLI_ARGS`].
    TooManyArgs,
    /// Argument empty, over-length, or contains unsafe characters/traversal.
    InvalidArg,
    /// Snapshot exceeds [`MAX_SNAPSHOT_NODES`].
    SnapshotTooLarge,
}

/// Minimal read-only graph node record for `pw-top` and `pw-dump` formatting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRow {
    /// PipeWire object ID.
    pub id: u32,
    /// Node name.
    pub name: String,
    /// Current sample rate (Hz).
    pub rate_hz: u32,
    /// Current quantum (frames).
    pub quantum: u32,
    /// Whether the node is actively running.
    pub running: bool,
}

/// Validates a single CLI argument against length, traversal, control bytes, and metacharacters.
#[must_use]
pub fn is_safe_cli_arg(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CLI_ARG_LEN || arg.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/' | b'='))
}

/// Parses a CLI tool name into its [`PwCommand`] variant.
pub fn parse_command(name: &str) -> Result<PwCommand, CliError> {
    match name {
        "pw-cli" => Ok(PwCommand::Cli),
        "pw-top" => Ok(PwCommand::Top),
        "pw-dump" => Ok(PwCommand::Dump),
        "pw-link" => Ok(PwCommand::Link),
        "pw-cat" => Ok(PwCommand::Cat),
        "pw-metadata" => Ok(PwCommand::Metadata),
        _ => Err(CliError::UnknownCommand),
    }
}

/// Escapes arbitrary text into a valid JSON string literal body.
#[must_use]
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Formats a bounded `pw-top` table snapshot.
pub fn format_pw_top(nodes: &[NodeRow]) -> Result<String, CliError> {
    if nodes.len() > MAX_SNAPSHOT_NODES {
        return Err(CliError::SnapshotTooLarge);
    }
    let mut out = String::from("ID    RATE   QUANTUM  STATE    NAME\n");
    for n in nodes {
        let state = if n.running { "R" } else { "S" };
        out.push_str(&format!(
            "{:<5} {:<6} {:<8} {:<8} {}\n",
            n.id, n.rate_hz, n.quantum, state, n.name
        ));
    }
    Ok(out)
}

/// Formats a bounded `pw-dump` JSON snapshot.
pub fn format_pw_dump_json(nodes: &[NodeRow]) -> Result<String, CliError> {
    if nodes.len() > MAX_SNAPSHOT_NODES {
        return Err(CliError::SnapshotTooLarge);
    }
    let mut out = String::from("[");
    for (idx, n) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":{},\"name\":\"{}\",\"rate_hz\":{},\"quantum\":{},\"running\":{}}}",
            n.id,
            escape_json(&n.name),
            n.rate_hz,
            n.quantum,
            n.running
        ));
    }
    out.push(']');
    Ok(out)
}

/// Dispatches a PipeWire CLI command against a read-only node snapshot.
pub fn dispatch_cli(cmd_name: &str, args: &[&str], nodes: &[NodeRow]) -> Result<String, CliError> {
    let cmd = parse_command(cmd_name)?;
    if args.len() > MAX_CLI_ARGS {
        return Err(CliError::TooManyArgs);
    }
    for &arg in args {
        if !is_safe_cli_arg(arg) {
            return Err(CliError::InvalidArg);
        }
    }
    match cmd {
        PwCommand::Top => format_pw_top(nodes),
        PwCommand::Dump => format_pw_dump_json(nodes),
        PwCommand::Cli => Ok(format!(
            "pw-cli ok (nodes={}, args={})",
            nodes.len(),
            args.len()
        )),
        PwCommand::Link => {
            if args.len() < 2 {
                return Err(CliError::InvalidArg);
            }
            Ok(format!("pw-link {} -> {}", args[0], args[1]))
        }
        PwCommand::Cat => Ok(format!("pw-cat ok (args={})", args.len())),
        PwCommand::Metadata => {
            let key = args.first().copied().unwrap_or("default");
            Ok(format!("{{\"metadata_key\":\"{}\"}}", escape_json(key)))
        }
    }
}

/// Packs `(faulted, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_cli_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_CLI_EPOCH {
        MAX_CLI_EPOCH
    } else {
        epoch
    };
    (ep << 1) | (faulted as u64)
}

/// Unpacks `(faulted, epoch)` from a single atomic word.
#[inline]
#[must_use]
pub const fn unpack_cli_word(word: u64) -> (bool, u64) {
    ((word & CLI_FAULT_BIT) != 0, word >> 1)
}

/// Lock-free single-word absorbing fault latch for CLI session tracking.
pub struct AtomicCliLatch {
    state: AtomicU64,
}

impl Default for AtomicCliLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCliLatch {
    /// Creates an unfaulted latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unfaulted latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_cli_word(self.state.load(Ordering::Acquire))
    }

    /// Advances epoch monotonically while preserving any latched fault.
    pub fn bump_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch) = unpack_cli_word(cur);
            let next_epoch = if epoch < MAX_CLI_EPOCH {
                epoch + 1
            } else {
                MAX_CLI_EPOCH
            };
            let next = pack_cli_word(faulted, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and bumps epoch monotonically.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_cli_word(cur);
            let next_epoch = if epoch < MAX_CLI_EPOCH {
                epoch + 1
            } else {
                MAX_CLI_EPOCH
            };
            let next = pack_cli_word(true, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

/// Validates and collects a slice of CLI arguments into owned safe strings.
pub fn collect_safe_args(args: &[&str]) -> Result<Vec<String>, CliError> {
    if args.len() > MAX_CLI_ARGS {
        return Err(CliError::TooManyArgs);
    }
    let mut out = Vec::with_capacity(args.len());
    for &a in args {
        if !is_safe_cli_arg(a) {
            return Err(CliError::InvalidArg);
        }
        out.push(String::from(a));
    }
    Ok(out)
}

#[cfg(kani)]
mod kani_proofs {
    use super::{MAX_CLI_EPOCH, pack_cli_word, unpack_cli_word};

    #[kani::proof]
    fn kani_cli_word_roundtrip() {
        let faulted: bool = kani::any();
        let epoch: u64 = kani::any();
        let clamped = if epoch > MAX_CLI_EPOCH {
            MAX_CLI_EPOCH
        } else {
            epoch
        };
        let word = pack_cli_word(faulted, epoch);
        let (f2, e2) = unpack_cli_word(word);
        assert_eq!(f2, faulted);
        assert_eq!(e2, clamped);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::AtomicCliLatch;

    #[test]
    fn loom_cli_fault_absorbing() {
        loom::model(|| {
            let latch = Arc::new(AtomicCliLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.latch_fault());
            let t2 = thread::spawn(move || l2.bump_epoch());
            t1.join().unwrap();
            t2.join().unwrap();
            let (faulted, epoch) = latch.snapshot();
            assert!(faulted);
            assert!(epoch >= 2);
        });
    }
}
