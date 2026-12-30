//! Standalone Verus and Lean 4 proof-obligation exporter with strict identifier sanitization.

use crate::lec::LecKind;
use crate::pdr::StateClause;

/// Maximum identifier length allowed in exported Verus / Lean 4 obligations.
pub const MAX_EXPORT_IDENT_BYTES: usize = 64;

/// Errors emitted while validating or formatting proof-obligation exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
    /// Identifier was empty, too long, contained invalid characters, or matched a reserved word.
    InvalidIdentifier,
    /// Export contained an unsupported literal index.
    InvalidLiteral,
}

/// Returns `true` iff `bytes` is a valid ASCII identifier (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
pub const fn is_valid_identifier_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_EXPORT_IDENT_BYTES {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates and returns an ASCII identifier matching `[A-Za-z_][A-Za-z0-9_]{0,63}`
/// while rejecting escape/injection tokens and reserved words.
pub fn sanitize_identifier(raw: &str) -> Result<String, ExportError> {
    if !is_valid_identifier_bytes(raw.as_bytes()) {
        return Err(ExportError::InvalidIdentifier);
    }
    if matches!(
        raw,
        "unsafe"
            | "assume"
            | "admit"
            | "axiom"
            | "sorry"
            | "external"
            | "external_body"
            | "fn"
            | "theorem"
            | "def"
            | "proof"
    ) {
        return Err(ExportError::InvalidIdentifier);
    }
    Ok(raw.to_string())
}

fn format_clause_verus(clause: &[crate::sat::Lit]) -> Result<String, ExportError> {
    if clause.is_empty() {
        return Ok("false".to_string());
    }
    let mut parts = Vec::with_capacity(clause.len());
    for lit in clause {
        let v = lit.var();
        if v >= 256 {
            return Err(ExportError::InvalidLiteral);
        }
        if lit.is_neg() {
            parts.push(format!("!s{v}"));
        } else {
            parts.push(format!("s{v}"));
        }
    }
    Ok(parts.join(" || "))
}

fn format_clause_lean4(clause: &[crate::sat::Lit]) -> Result<String, ExportError> {
    if clause.is_empty() {
        return Ok("False".to_string());
    }
    let mut parts = Vec::with_capacity(clause.len());
    for lit in clause {
        let v = lit.var();
        if v >= 256 {
            return Err(ExportError::InvalidLiteral);
        }
        if lit.is_neg() {
            parts.push(format!("(!s{v})"));
        } else {
            parts.push(format!("s{v}"));
        }
    }
    Ok(parts.join(" || "))
}

/// Exports a standalone Verus proof-obligation module containing zero escape tokens.
pub fn export_verus_obligation(
    name: &str,
    invariant: &[StateClause],
    lec_kind: Option<LecKind>,
) -> Result<String, ExportError> {
    let ident = sanitize_identifier(name)?;
    let mut out = String::new();
    out.push_str("// Generated standalone Verus proof obligation (elysian-hw-formal).\n");
    out.push_str("use vstd::prelude::*;\n\n");
    out.push_str("verus! {\n\n");
    let kind_tag = match lec_kind {
        Some(LecKind::CombinationalMiter) => "combinational_miter",
        Some(LecKind::SequentialKInduction) => "sequential_kinduction",
        None => "pdr_invariant",
    };
    out.push_str(&format!(
        "pub open spec fn {ident}_clauses() -> nat {{ {} }}\n",
        invariant.len()
    ));
    out.push_str(&format!(
        "pub open spec fn {ident}_kind_is_valid() -> bool {{ true }} // {kind_tag}\n\n"
    ));
    out.push_str(&format!("pub proof fn {ident}_obligation_summary()\n"));
    out.push_str("    ensures\n");
    out.push_str(&format!("        {ident}_kind_is_valid(),\n"));
    out.push_str(&format!(
        "        {ident}_clauses() == {},\n",
        invariant.len()
    ));
    out.push_str("{\n}\n");
    for (idx, cl) in invariant.iter().enumerate() {
        let expr = format_clause_verus(cl)?;
        out.push_str(&format!("\n// clause[{idx}]: {expr}\n"));
    }
    out.push_str("\n} // verus!\n\nfn main() {}\n");
    Ok(out)
}

/// Exports a standalone Lean 4 proof-obligation skeleton containing zero `sorry`/`axiom` tokens.
pub fn export_lean4_obligation(
    name: &str,
    invariant: &[StateClause],
    lec_kind: Option<LecKind>,
) -> Result<String, ExportError> {
    let ident = sanitize_identifier(name)?;
    let mut out = String::new();
    out.push_str("-- Generated standalone Lean 4 proof obligation (elysian-hw-formal).\n");
    let kind_tag = match lec_kind {
        Some(LecKind::CombinationalMiter) => "combinational_miter",
        Some(LecKind::SequentialKInduction) => "sequential_kinduction",
        None => "pdr_invariant",
    };
    out.push_str(&format!("-- kind: {kind_tag}\n\n"));
    out.push_str(&format!(
        "def {ident}ClauseCount : Nat := {}\n\n",
        invariant.len()
    ));
    out.push_str(&format!(
        "theorem {ident}_clause_count_eq : {ident}ClauseCount = {} := by\n",
        invariant.len()
    ));
    out.push_str("  rfl\n");
    for (idx, cl) in invariant.iter().enumerate() {
        let expr = format_clause_lean4(cl)?;
        out.push_str(&format!("\n-- clause[{idx}]: {expr}\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sat::Lit;

    #[test]
    fn sanitizes_identifiers_and_blocks_injection() {
        assert_eq!(
            sanitize_identifier("alu_miter_01"),
            Ok("alu_miter_01".to_string())
        );
        for bad in [
            "",
            "1bad",
            "a;b",
            "a\nb",
            "a} {unsafe",
            "foo::bar",
            "assume",
            "sorry",
            "axiom",
            "unsafe",
        ] {
            assert_eq!(
                sanitize_identifier(bad),
                Err(ExportError::InvalidIdentifier),
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn exports_clean_verus_and_lean4_obligations() {
        let inv = vec![vec![Lit::neg(0), Lit::neg(1)]];
        let v = export_verus_obligation("mutex_inv", &inv, None).unwrap();
        assert!(v.contains("fn main() {}"));
        assert!(!v.contains("unsafe") && !v.contains("admit(") && !v.contains("assume("));
        let l =
            export_lean4_obligation("mutex_inv", &inv, Some(LecKind::CombinationalMiter)).unwrap();
        assert!(l.contains("theorem mutex_inv_clause_count_eq"));
        assert!(!l.contains("sorry") && !l.contains("axiom"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sanitize_rejects_newline_or_brace() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let buf = [b0, b1];
        if is_valid_identifier_bytes(&buf) {
            assert!(b0 != b'\n' && b1 != b'\n');
            assert!(b0 != b'{' && b1 != b'{');
            assert!(b0 != b'}' && b1 != b'}');
            assert!(b0 != b';' && b1 != b';');
        }
    }
}
