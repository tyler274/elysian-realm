//! Clean-room SystemVerilog / Verilog (`2005-2023`) lexer with strict token,
//! source-size, and identifier-length DoS caps.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use elysian_eda_ir::diag::{Diagnostic, SourceLang, Span};
use elysian_eda_ir::ir::BitLiteral;
use elysian_eda_ir::limits::{MAX_IDENT_LEN, MAX_TOKENS, check_bitvector_width, check_source_len};

/// Lexed SystemVerilog token kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokKind {
    /// Identifier or keyword.
    Ident(String),
    /// Numeric 4-state literal.
    Literal(BitLiteral),
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `,`
    Comma,
    /// `;`
    Semi,
    /// `:`
    Colon,
    /// `#`
    Hash,
    /// `@`
    At,
    /// `?`
    Question,
    /// `.`
    Dot,
    /// `=`
    Eq,
    /// `==`
    EqEq,
    /// `!=`
    NotEq,
    /// `<=`
    Le,
    /// `<`
    Lt,
    /// `>=`
    Ge,
    /// `>`
    Gt,
    /// `<<`
    Shl,
    /// `>>`
    Shr,
    /// `&&`
    LogAnd,
    /// `||`
    LogOr,
    /// `&`
    Amp,
    /// `|`
    Pipe,
    /// `^`
    Caret,
    /// `~^`
    TildeCaret,
    /// `~`
    Tilde,
    /// `!`
    Bang,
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

/// Parses a Verilog sized literal (`width'radixDigits`) into a [`BitLiteral`].
#[must_use]
pub fn parse_sized_literal(width: u32, radix_ch: u8, digits: &str) -> Option<BitLiteral> {
    if !check_bitvector_width(width) || width > 128 {
        return None;
    }
    let radix: u32 = match radix_ch.to_ascii_lowercase() {
        b'b' => 2,
        b'o' => 8,
        b'd' => 10,
        b'h' => 16,
        _ => return None,
    };
    let bits_per_digit: u32 = match radix {
        2 => 1,
        8 => 3,
        16 => 4,
        _ => 0,
    };
    let mut val = 0u128;
    let mut unk = 0u128;
    let mut saw_digit = false;
    for b in digits.bytes() {
        if b == b'_' {
            continue;
        }
        saw_digit = true;
        if radix == 10 {
            let d = (b as char).to_digit(10)?;
            val = val.checked_mul(10)?.checked_add(d as u128)?;
        } else {
            let shift_mask = (1u128 << bits_per_digit) - 1;
            val = val.checked_shl(bits_per_digit).unwrap_or(0);
            unk = unk.checked_shl(bits_per_digit).unwrap_or(0);
            match b.to_ascii_lowercase() {
                b'x' | b'z' | b'?' => {
                    unk |= shift_mask;
                }
                _ => {
                    let d = (b as char).to_digit(radix)?;
                    val |= d as u128;
                }
            }
        }
    }
    if !saw_digit {
        return None;
    }
    let mask = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    Some(BitLiteral {
        width,
        value: val & mask,
        unknown_mask: unk & mask,
    })
}

/// Tokenizes SystemVerilog/Verilog source text with strict DoS bounds.
pub fn lex_sv(src: &str) -> Result<Vec<Token>, Diagnostic> {
    if !check_source_len(src.len()) {
        return Err(Diagnostic::error(
            SourceLang::SystemVerilog,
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
        // Line comment `//`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            let sl = line;
            let sc = col;
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                    i += 1;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            if !closed {
                return Err(Diagnostic::error(
                    SourceLang::SystemVerilog,
                    Span::new(start, bytes.len(), sl, sc),
                    "unclosed block comment".to_string(),
                ));
            }
            continue;
        }

        if tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic::error(
                SourceLang::SystemVerilog,
                Span::new(i, i, line, col),
                format!("token count exceeds MAX_TOKENS ({MAX_TOKENS})"),
            ));
        }

        let start = i;
        let sl = line;
        let sc = col;

        // Identifier or keyword (incl. `$system` prefix).
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            i += 1;
            col += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
                col += 1;
                if i - start > MAX_IDENT_LEN {
                    return Err(Diagnostic::error(
                        SourceLang::SystemVerilog,
                        Span::new(start, i, sl, sc),
                        format!("identifier exceeds MAX_IDENT_LEN ({MAX_IDENT_LEN})"),
                    ));
                }
            }
            let ident = src[start..i].to_string();
            tokens.push(Token {
                kind: TokKind::Ident(ident),
                span: Span::new(start, i, sl, sc),
            });
            continue;
        }

        // Numeric literal (plain decimal or sized `N'h...`/`N'b...`/`N'd...`/`N'o...`).
        if b.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let num_str = &src[start..i];
            let cleaned: String = num_str.chars().filter(|c| *c != '_').collect();
            if i < bytes.len() && bytes[i] == b'\'' {
                let width: u32 = cleaned.parse().map_err(|_| {
                    Diagnostic::error(
                        SourceLang::SystemVerilog,
                        Span::new(start, i, sl, sc),
                        "invalid literal bit width".to_string(),
                    )
                })?;
                i += 1;
                col += 1;
                if i < bytes.len() && (bytes[i] == b's' || bytes[i] == b'S') {
                    i += 1;
                    col += 1;
                }
                if i >= bytes.len() {
                    return Err(Diagnostic::error(
                        SourceLang::SystemVerilog,
                        Span::new(start, i, sl, sc),
                        "truncated sized literal".to_string(),
                    ));
                }
                let radix_ch = bytes[i];
                i += 1;
                col += 1;
                let dstart = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_hexdigit()
                        || matches!(bytes[i], b'_' | b'x' | b'X' | b'z' | b'Z' | b'?'))
                {
                    i += 1;
                    col += 1;
                }
                let lit =
                    parse_sized_literal(width, radix_ch, &src[dstart..i]).ok_or_else(|| {
                        Diagnostic::error(
                            SourceLang::SystemVerilog,
                            Span::new(start, i, sl, sc),
                            "invalid sized Verilog literal".to_string(),
                        )
                    })?;
                tokens.push(Token {
                    kind: TokKind::Literal(lit),
                    span: Span::new(start, i, sl, sc),
                });
            } else {
                let val: u128 = cleaned.parse().map_err(|_| {
                    Diagnostic::error(
                        SourceLang::SystemVerilog,
                        Span::new(start, i, sl, sc),
                        "integer literal overflow".to_string(),
                    )
                })?;
                tokens.push(Token {
                    kind: TokKind::Literal(BitLiteral::new_known(32, val)),
                    span: Span::new(start, i, sl, sc),
                });
            }
            continue;
        }

        // Two-character operators.
        let next = bytes.get(i + 1).copied();
        let two = match (b, next) {
            (b'=', Some(b'=')) => Some(TokKind::EqEq),
            (b'!', Some(b'=')) => Some(TokKind::NotEq),
            (b'<', Some(b'=')) => Some(TokKind::Le),
            (b'>', Some(b'=')) => Some(TokKind::Ge),
            (b'<', Some(b'<')) => Some(TokKind::Shl),
            (b'>', Some(b'>')) => Some(TokKind::Shr),
            (b'&', Some(b'&')) => Some(TokKind::LogAnd),
            (b'|', Some(b'|')) => Some(TokKind::LogOr),
            (b'~', Some(b'^')) => Some(TokKind::TildeCaret),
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

        // Single-character punctuation/operators.
        let one = match b {
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'[' => TokKind::LBracket,
            b']' => TokKind::RBracket,
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            b',' => TokKind::Comma,
            b';' => TokKind::Semi,
            b':' => TokKind::Colon,
            b'#' => TokKind::Hash,
            b'@' => TokKind::At,
            b'?' => TokKind::Question,
            b'.' => TokKind::Dot,
            b'=' => TokKind::Eq,
            b'<' => TokKind::Lt,
            b'>' => TokKind::Gt,
            b'&' => TokKind::Amp,
            b'|' => TokKind::Pipe,
            b'^' => TokKind::Caret,
            b'~' => TokKind::Tilde,
            b'!' => TokKind::Bang,
            b'+' => TokKind::Plus,
            b'-' => TokKind::Minus,
            b'*' => TokKind::Star,
            _ => {
                return Err(Diagnostic::error(
                    SourceLang::SystemVerilog,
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
