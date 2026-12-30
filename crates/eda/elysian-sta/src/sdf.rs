//! Deterministic, bounded `SDF` 3.0 delay exporter.
//!
//! Strictly validates identifiers before formatting so untrusted node, corner,
//! or design names cannot inject extra S-expressions into exported delay files.

use crate::graph::{Corner, StaError, TimingGraph, derated_delay_ps};
use alloc::string::String;
use core::fmt::Write;

/// Maximum emitted `SDF` byte length.
pub const MAX_SDF_OUTPUT_BYTES: usize = 1_048_576;

/// Errors emitted by the `SDF` 3.0 exporter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdfExportError {
    /// Design, corner, or node identifier contains disallowed characters.
    InvalidIdentifier,
    /// Output exceeds [`MAX_SDF_OUTPUT_BYTES`].
    OutputTooLarge,
    /// Underlying timing calculation error.
    Timing(StaError),
}

fn is_safe_sdf_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

/// Exports an `SDF` 3.0 `DELAYFILE` for the given graph and PVT corner.
pub fn export_sdf(
    design: &str,
    graph: &TimingGraph,
    corner: &Corner,
) -> Result<String, SdfExportError> {
    if !is_safe_sdf_ident(design) || !is_safe_sdf_ident(&corner.name) {
        return Err(SdfExportError::InvalidIdentifier);
    }
    for node in &graph.nodes {
        if !is_safe_sdf_ident(&node.name) {
            return Err(SdfExportError::InvalidIdentifier);
        }
    }

    let mut out = String::new();
    let v_whole = corner.voltage_mv / 1_000;
    let v_frac = corner.voltage_mv % 1_000;
    let _ = writeln!(out, "(DELAYFILE");
    let _ = writeln!(out, "  (SDFVERSION \"3.0\")");
    let _ = writeln!(out, "  (DESIGN \"{design}\")");
    let _ = writeln!(out, "  (VENDOR \"elysian-sta\")");
    let _ = writeln!(out, "  (PROCESS \"{}\")", corner.name);
    let _ = writeln!(out, "  (VOLTAGE {v_whole}.{v_frac:03})");
    let _ = writeln!(out, "  (TEMPERATURE {})", corner.temp_c);
    let _ = writeln!(out, "  (TIMESCALE 1ps)");

    for edge in &graph.edges {
        if edge.src as usize >= graph.nodes.len() || edge.dst as usize >= graph.nodes.len() {
            return Err(SdfExportError::Timing(StaError::InvalidNodeIndex));
        }
        let min_raw = edge
            .cell_delay_min_ps
            .checked_add(edge.net_delay_min_ps)
            .ok_or(SdfExportError::Timing(StaError::ArithmeticOverflow))?;
        let max_raw = edge
            .cell_delay_max_ps
            .checked_add(edge.net_delay_max_ps)
            .ok_or(SdfExportError::Timing(StaError::ArithmeticOverflow))?;
        let min_d = derated_delay_ps(min_raw, corner.early_derate_permille)
            .map_err(SdfExportError::Timing)?;
        let max_d = derated_delay_ps(max_raw, corner.late_derate_permille)
            .map_err(SdfExportError::Timing)?;
        let typ_d = min_d + (max_d - min_d) / 2;

        let src_name = &graph.nodes[edge.src as usize].name;
        let dst_name = &graph.nodes[edge.dst as usize].name;
        let _ = writeln!(out, "  (CELL");
        let _ = writeln!(out, "    (CELLTYPE \"TIMING_ARC\")");
        let _ = writeln!(out, "    (INSTANCE {dst_name})");
        let _ = writeln!(out, "    (DELAY");
        let _ = writeln!(out, "      (ABSOLUTE");
        let _ = writeln!(
            out,
            "        (IOPATH {src_name} {dst_name} ({min_d}:{typ_d}:{max_d}) ({min_d}:{typ_d}:{max_d}))"
        );
        let _ = writeln!(out, "      )");
        let _ = writeln!(out, "    )");
        let _ = writeln!(out, "  )");
        if out.len() > MAX_SDF_OUTPUT_BYTES {
            return Err(SdfExportError::OutputTooLarge);
        }
    }

    let _ = writeln!(out, ")");
    if out.len() > MAX_SDF_OUTPUT_BYTES {
        return Err(SdfExportError::OutputTooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{TimingEdge, TimingNode, TimingNodeKind};
    use alloc::vec;

    #[test]
    fn exports_deterministic_sdf_and_blocks_injection() {
        let g = TimingGraph {
            nodes: vec![
                TimingNode {
                    id: 0,
                    name: String::from("a"),
                    kind: TimingNodeKind::PrimaryInput,
                    cap_ff: 1,
                    leakage_nw: 1,
                    internal_aj: 1,
                    input_delay_max_ps: 0,
                    input_delay_min_ps: 0,
                    output_delay_max_ps: 0,
                    output_delay_min_ps: 0,
                },
                TimingNode {
                    id: 1,
                    name: String::from("b"),
                    kind: TimingNodeKind::PrimaryOutput,
                    cap_ff: 1,
                    leakage_nw: 1,
                    internal_aj: 1,
                    input_delay_max_ps: 0,
                    input_delay_min_ps: 0,
                    output_delay_max_ps: 0,
                    output_delay_min_ps: 0,
                },
            ],
            edges: vec![TimingEdge {
                src: 0,
                dst: 1,
                cell_delay_min_ps: 100,
                cell_delay_max_ps: 300,
                net_delay_min_ps: 20,
                net_delay_max_ps: 80,
                false_path: false,
                multicycle_setup: 1,
            }],
        };
        let corner = Corner {
            id: 0,
            name: String::from("tt_1p0v_25c"),
            voltage_mv: 1_000,
            temp_c: 25,
            early_derate_permille: 1_000,
            late_derate_permille: 1_000,
            leakage_derate_permille: 1_000,
        };
        let sdf = export_sdf("top", &g, &corner).expect("SDF export must succeed");
        assert!(sdf.contains("(SDFVERSION \"3.0\")"));
        assert!(sdf.contains("(IOPATH a b (120:250:380) (120:250:380))"));

        assert_eq!(
            export_sdf("top\")\n(EVIL", &g, &corner),
            Err(SdfExportError::InvalidIdentifier)
        );
    }
}
