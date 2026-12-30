//! Tree-sitter grammar specs and language detection for HDL/constraint/FASM files.

/// Supported FPGA/HDL languages registered by Elysian FPGA Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdlLanguage {
    /// SystemVerilog IEEE 1800-2023.
    Sv2023,
    /// Verilog IEEE 1364-2005.
    Verilog2005,
    /// VHDL IEEE 1076-2019.
    Vhdl2019,
    /// Synopsys Design Constraints (`SDC`).
    Sdc,
    /// Xilinx Design Constraints (`XDC`).
    Xdc,
    /// FPGA Assembly (`FASM`).
    Fasm,
}

/// Static Tree-sitter grammar specification entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrammarSpec {
    /// Logical language enum.
    pub language: HdlLanguage,
    /// Zed grammar identifier.
    pub grammar_id: &'static str,
    /// Upstream license identifier (must be permissive).
    pub license: &'static str,
    /// Canonical lowercase file extensions (without leading dot).
    pub extensions: &'static [&'static str],
}

/// Canonical permissive grammar specs registered by `elysian-zed-fpga`.
pub const GRAMMAR_SPECS: &[GrammarSpec] = &[
    GrammarSpec {
        language: HdlLanguage::Sv2023,
        grammar_id: "tree-sitter-systemverilog",
        license: "MIT",
        extensions: &["sv", "svh"],
    },
    GrammarSpec {
        language: HdlLanguage::Verilog2005,
        grammar_id: "tree-sitter-verilog",
        license: "MIT",
        extensions: &["v", "vh"],
    },
    GrammarSpec {
        language: HdlLanguage::Vhdl2019,
        grammar_id: "tree-sitter-vhdl",
        license: "MIT",
        extensions: &["vhd", "vhdl"],
    },
    GrammarSpec {
        language: HdlLanguage::Sdc,
        grammar_id: "tree-sitter-sdc",
        license: "MIT OR Apache-2.0",
        extensions: &["sdc"],
    },
    GrammarSpec {
        language: HdlLanguage::Xdc,
        grammar_id: "tree-sitter-xdc",
        license: "MIT OR Apache-2.0",
        extensions: &["xdc"],
    },
    GrammarSpec {
        language: HdlLanguage::Fasm,
        grammar_id: "tree-sitter-fasm",
        license: "MIT OR Apache-2.0",
        extensions: &["fasm"],
    },
];

/// Detects an [`HdlLanguage`] strictly from the final path extension.
#[must_use]
pub fn detect_language(path: &str) -> Option<HdlLanguage> {
    let (_, ext) = path.rsplit_once('.')?;
    for spec in GRAMMAR_SPECS {
        for &candidate in spec.extensions {
            if ext.eq_ignore_ascii_case(candidate) {
                return Some(spec.language);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_six_fpga_languages() {
        assert_eq!(detect_language("rtl/top.sv"), Some(HdlLanguage::Sv2023));
        assert_eq!(detect_language("rtl/alu.v"), Some(HdlLanguage::Verilog2005));
        assert_eq!(detect_language("rtl/cpu.vhd"), Some(HdlLanguage::Vhdl2019));
        assert_eq!(detect_language("con/base.sdc"), Some(HdlLanguage::Sdc));
        assert_eq!(detect_language("con/pins.xdc"), Some(HdlLanguage::Xdc));
        assert_eq!(detect_language("out/top.fasm"), Some(HdlLanguage::Fasm));
        assert_eq!(detect_language("README.md"), None);
    }
}
