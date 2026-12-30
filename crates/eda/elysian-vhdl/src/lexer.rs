//! Clean-room VHDL (`1993-2019`) lexer with strict token, source-size, and
//! identifier-length DoS caps.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use elysian_eda_ir::diag::{Diagnostic, SourceLang, Span};
use elysian_eda_ir::ir::BitLiteral;
use elysian_eda_ir::limits::{MAX_IDENT_LEN, MAX_TOKENS, check_source_len};

/// Lexed VHDL token kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokKind {
    /// Identifier or case-insensitive keyword (stored lowercase for matching).
    Ident(String),
    /// Numeric or bitvector literal.
    Literal(BitLiteral),
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `,`
    Comma,
    /// `;`
    Semi,
    /// `:`
    Colon,
    /// `.`
    Dot,
    /// `=>`
    FatArrow,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `/=`
    NotEq,
    /// `:=`
    AssignVar,
    /// `=`
    Eq,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `&`
    Amp,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// End of input.
    Eof,
}

/// Token paired with its source [`Span`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Token kind.
    pub kind: TokKind,
    /// Source span.
    pub span: Span,
}

/// Parses a VHDL bit-string literal (`b"1010"`, `o"77"`, `x"FF"`) into a [`BitLiteral`].
#[must_use]
pub fn parse_bit_string(radix_ch: u8, digits: &str) -> Option<BitLiteral> {
    let (radix, bits_per_digit): (u32, u32) = match radix_ch.to_ascii_lowercase() {
        b'b' => (2, 1),
        b'o' => (8, 3),
        b'x' => (16, 4),
        _ => return None,
    };
    let mut val = 0u128;
    let mut unk = 0u128;
    let mut width = 0u32;
    for b in digits.bytes() {
        if b == b'_' {
            continue;
        }
        width = width.checked_add(bits_per_digit)?;
        if width > 128 {
            return None;
        }
        let mask = (1u128 << bits_per_digit) - 1;
        val = val.checked_shl(bits_per_digit).unwrap_or(0);
        unk = unk.checked_shl(bits_per_digit).unwrap_or(0);
        match b.to_ascii_lowercase() {
            b'x' | b'z' | b'u' | b'-' => {
                unk |= mask;
            }
            _ => {
                let d = (b as char).to_digit(radix)?;
                val |= d as u128;
            }
        }
    }
    if width == 0 {
        return None;
    }
    Some(BitLiteral {
        width,
        value: val,
        unknown_mask: unk,
    })
}

/// Tokenizes VHDL source text with strict DoS bounds.
pub fn lex_vhdl(src: &str) -> Result<Vec<Token>, Diagnostic> {
    if !check_source_len(src.len()) {
        return Err(Diagnostic::error(
            SourceLang::Vhdl,
            Span::new(0, 0, 1, 1),
            format!("source length {} exceeds limit", src.len()),
        ));
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        // VHDL line comment `--`.
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic::error(
                SourceLang::Vhdl,
                Span::new(i, i, line, col),
                format!("token count exceeds MAX_TOKENS ({MAX_TOKENS})"),
            ));
        }

        let start = i;
        let sl = line;
        let sc = col;

        // Character bit literal `'0'`, `'1'`, `'X'`, `'Z'`, `'U'`, `'-'`.
        if b == b'\'' && i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
            let lit = match bytes[i + 1].to_ascii_lowercase() {
                b'0' => BitLiteral::new_known(1, 0),
                b'1' => BitLiteral::new_known(1, 1),
                b'x' | b'z' | b'u' | b'-' => BitLiteral {
                    width: 1,
                    value: 0,
                    unknown_mask: 1,
                },
                _ => {
                    return Err(Diagnostic::error(
                        SourceLang::Vhdl,
                        Span::new(start, i + 3, sl, sc),
                        "unsupported VHDL character literal".to_string(),
                    ));
                }
            };
            i += 3;
            col += 3;
            tokens.push(Token {
                kind: TokKind::Literal(lit),
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        // Plain binary bit-string `"1010"`.
        if b == b'"' {
            i += 1;
            col += 1;
            let dstart = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
                col += 1;
            }
            if i >= bytes.len() {
                return Err(Diagnostic::error(
                    SourceLang::Vhdl,
                    Span::new(start, bytes.len(), sl, sc),
                    "unclosed VHDL string literal".to_string(),
                ));
            }
            let digits = &src[dstart..i];
            i += 1;
            col += 1;
            let lit = parse_bit_string(b'b', digits).ok_or_else(|| {
                Diagnostic::error(
                    SourceLang::Vhdl,
                    Span::new(start, i, sl, sc),
                    "invalid VHDL binary bit-string literal".to_string(),
                )
            })?;
            tokens.push(Token {
                kind: TokKind::Literal(lit),
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        // Based bit-string (`x"FF"`, `b"1010"`, `o"77"`) or identifier/keyword.
        if b.is_ascii_alphabetic() || b == b'_' {
            if matches!(b.to_ascii_lowercase(), b'b' | b'o' | b'x')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'"'
            {
                let radix = b;
                i += 2;
                col += 2;
                let dstart = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                    col += 1;
                }
                if i >= bytes.len() {
                    return Err(Diagnostic::error(
                        SourceLang::Vhdl,
                        Span::new(start, bytes.len(), sl, sc),
                        "unclosed VHDL based bit-string".to_string(),
                    ));
                }
                let digits = &src[dstart..i];
                i += 1;
                col += 1;
                let lit = parse_bit_string(radix, digits).ok_or_else(|| {
                    Diagnostic::error(
                        SourceLang::Vhdl,
                        Span::new(start, i, sl, sc),
                        "invalid VHDL based bit-string literal".to_string(),
                    )
                })?;
                tokens.push(Token {
                    kind: TokKind::Literal(lit),
                    span: Span::new(start, i, sl, sc),
                });
                continue;
            }
            i += 1;
            col += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
                if i - start > MAX_IDENT_LEN {
                    return Err(Diagnostic::error(
                        SourceLang::Vhdl,
                        Span::new(start, i, sl, sc),
                        format!("identifier exceeds MAX_IDENT_LEN ({MAX_IDENT_LEN})"),
                    ));
                }
            }
            tokens.push(Token {
                kind: TokKind::Ident(src[start..i].to_ascii_lowercase()),
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        // Decimal integer literal.
        if b.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let cleaned: String = src[start..i].chars().filter(|c| *c != '_').collect();
            let val: u128 = cleaned.parse().map_err(|_| {
                Diagnostic::error(
                    SourceLang::Vhdl,
                    Span::new(start, i, sl, sc),
                    "integer literal overflow".to_string(),
                )
            })?;
            tokens.push(Token {
                kind: TokKind::Literal(BitLiteral::new_known(32, val)),
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        // Two-character operators.
        let next = bytes.get(i + 1).copied();
        let two = match (b, next) {
            (b'=', Some(b'>')) => Some(TokKind::FatArrow),
            (b'<', Some(b'=')) => Some(TokKind::Le),
            (b'>', Some(b'=')) => Some(TokKind::Ge),
            (b'/', Some(b'=')) => Some(TokKind::NotEq),
            (b':', Some(b'=')) => Some(TokKind::AssignVar),
            _ => None,
        };
        if let Some(kind) = two {
            i += 2;
            col += 2;
            tokens.push(Token {
                kind,
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        let one = match b {
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b',' => TokKind::Comma,
            b';' => TokKind::Semi,
            b':' => TokKind::Colon,
            b'.' => TokKind::Dot,
            b'=' => TokKind::Eq,
            b'<' => TokKind::Lt,
            b'>' => TokKind::Gt,
            b'&' => TokKind::Amp,
            b'+' => TokKind::Plus,
            b'-' => TokKind::Minus,
            b'*' => TokKind::Star,
            _ => {
                return Err(Diagnostic::error(
                    SourceLang::Vhdl,
                    Span::new(start, start + 1, sl, sc),
                    format!("unexpected character 0x{b:02x}"),
                ));
            }
        };
        i += 1;
        col += 1;
        tokens.push(Token {
            kind: one,
            span: Span::new(start, i, sl, sc),
        });
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        span: Span::new(bytes.len(), bytes.len(), line, col),
    });
    Ok(tokens)
}
