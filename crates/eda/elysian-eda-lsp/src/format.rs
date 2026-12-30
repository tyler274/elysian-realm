//! Identifier-validated port autofill emitter and bounded idempotent HDL formatter.

use alloc::string::String;
use core::fmt::Write;

/// Maximum input byte length accepted by [`format_hdl`].
pub const MAX_FORMAT_BYTES: usize = 65_536;
/// Maximum line count accepted by [`format_hdl`].
pub const MAX_FORMAT_LINES: usize = 4_096;

/// Direction of an HDL module port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortDirection {
    /// Input port.
    Input,
    /// Output port.
    Output,
    /// Bidirectional port.
    Inout,
}

/// Port descriptor used by [`generate_instantiation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortDecl {
    /// Port identifier.
    pub name: String,
    /// Port direction.
    pub direction: PortDirection,
    /// Bus width in bits (`>= 1`).
    pub width_bits: u16,
}

/// Errors emitted by formatter and port autofill helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// Input exceeds [`MAX_FORMAT_BYTES`].
    InputTooLarge,
    /// Line count exceeds [`MAX_FORMAT_LINES`].
    TooManyLines,
    /// Identifier contains disallowed characters or is empty/oversized.
    InvalidIdentifier,
}

fn is_safe_hdl_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Generates a clean-room SystemVerilog instantiation stub for port autofill.
pub fn generate_instantiation(
    module_name: &str,
    instance_name: &str,
    ports: &[PortDecl],
) -> Result<String, FormatError> {
    if !is_safe_hdl_ident(module_name) || !is_safe_hdl_ident(instance_name) {
        return Err(FormatError::InvalidIdentifier);
    }
    let mut out = String::new();
    let _ = writeln!(out, "{module_name} {instance_name} (");
    for (idx, p) in ports.iter().enumerate() {
        if !is_safe_hdl_ident(&p.name) {
            return Err(FormatError::InvalidIdentifier);
        }
        let comma = if idx + 1 < ports.len() { "," } else { "" };
        let _ = writeln!(out, "  .{}({}){comma}", p.name, p.name);
    }
    let _ = writeln!(out, ");");
    Ok(out)
}

/// Deterministically normalizes indentation (2 spaces per `begin`/`module` level)
/// and trims trailing whitespace. Strictly idempotent and bounded.
pub fn format_hdl(src: &str) -> Result<String, FormatError> {
    if src.len() > MAX_FORMAT_BYTES {
        return Err(FormatError::InputTooLarge);
    }
    let mut out = String::with_capacity(src.len());
    let mut indent: usize = 0;
    let mut lines: usize = 0;

    for raw in src.split('\n') {
        lines += 1;
        if lines > MAX_FORMAT_LINES {
            return Err(FormatError::TooManyLines);
        }
        let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if line.is_empty() {
            out.push('\n');
            continue;
        }
        if line.starts_with("end") || line.starts_with("endmodule") {
            indent = indent.saturating_sub(1);
        }
        for _ in 0..indent.min(16) {
            out.push_str("  ");
        }
        out.push_str(line);
        out.push('\n');
        if line.starts_with("module ") || line.ends_with(" begin") || line == "begin" {
            indent = indent.saturating_add(1).min(16);
        }
    }
    while out.ends_with('\n') {
        out.pop();
    }
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_autofill_and_formats_idempotently() {
        let stub = generate_instantiation(
            "alu_core",
            "u_alu",
            &[
                PortDecl {
                    name: String::from("clk"),
                    direction: PortDirection::Input,
                    width_bits: 1,
                },
                PortDecl {
                    name: String::from("out_q"),
                    direction: PortDirection::Output,
                    width_bits: 8,
                },
            ],
        )
        .expect("valid instantiation");
        assert!(stub.contains("  .clk(clk),\n  .out_q(out_q)\n);"));
        assert_eq!(
            generate_instantiation("bad;id", "u", &[]),
            Err(FormatError::InvalidIdentifier)
        );

        let raw = "module top;\n   always_ff @(posedge clk) begin\nq <= d;\n  end\nendmodule";
        let f1 = format_hdl(raw).expect("format 1");
        let f2 = format_hdl(&f1).expect("format 2");
        assert_eq!(f1, f2);
    }
}
