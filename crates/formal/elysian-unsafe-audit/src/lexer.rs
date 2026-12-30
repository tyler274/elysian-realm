//! Lexer-aware Rust tokenizer that ignores comments, string/raw-string/char literals,
//! and brace-balanced `#[cfg(test)]` items.

/// Token class emitted by [`tokenize_rust`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Identifier or keyword.
    Ident,
    /// Numeric literal.
    Number,
    /// Single-character punctuation or lifetime sigil.
    Punct,
}

/// A significant (non-whitespace, non-comment, non-literal) Rust token with source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<'a> {
    /// Token class.
    pub kind: TokenKind,
    /// Token slice in the original source.
    pub text: &'a str,
    /// 1-based starting line number.
    pub line: usize,
    /// Byte offset of token start.
    pub start: usize,
    /// Byte offset of token end (exclusive).
    pub end: usize,
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}

/// Tokenizes `src`, dropping whitespace, `//` line comments, nested `/* */` block comments,
/// normal/byte/C/raw string literals, and character literals.
pub fn tokenize_rust(src: &str) -> Vec<Token<'_>> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];

        // Whitespace
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            let mut j = i + 2;
            while j < n && bytes[j] != b'\n' {
                j += 1;
            }
            i = j;
            continue;
        }

        // Nested block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < n && depth > 0 {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if bytes[j] == b'/' && j + 1 < n && bytes[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if bytes[j] == b'*' && j + 1 < n && bytes[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            i = j;
            continue;
        }

        // Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        if b == b'r' || (matches!(b, b'b' | b'c') && i + 1 < n && bytes[i + 1] == b'r') {
            let mut k = i + if b == b'r' { 1 } else { 2 };
            let mut hashes = 0usize;
            while k < n && bytes[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && bytes[k] == b'"' {
                let mut j = k + 1;
                let mut found = false;
                while j < n {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    if bytes[j] == b'"' && j + hashes < n {
                        let mut ok = true;
                        let mut h = 0usize;
                        while h < hashes {
                            if bytes[j + 1 + h] != b'#' {
                                ok = false;
                                break;
                            }
                            h += 1;
                        }
                        if ok {
                            j += 1 + hashes;
                            found = true;
                            break;
                        }
                    }
                    j += 1;
                }
                i = if found { j } else { n };
                continue;
            }
        }

        // Normal, byte, or C string literal
        if b == b'"' || (matches!(b, b'b' | b'c') && i + 1 < n && bytes[i + 1] == b'"') {
            let mut j = i + if b == b'"' { 1 } else { 2 };
            while j < n {
                if bytes[j] == b'\\' {
                    if j + 1 < n && bytes[j + 1] == b'\n' {
                        line += 1;
                    }
                    j = (j + 2).min(n);
                    continue;
                }
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }

        // Character or byte literal vs lifetime
        if b == b'\'' || (b == b'b' && i + 1 < n && bytes[i + 1] == b'\'') {
            let k = i + if b == b'\'' { 1 } else { 2 };
            if k < n && bytes[k] == b'\\' {
                let mut j = k + 2;
                let limit = (k + 12).min(n);
                while j < limit && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if k < n {
                // Decode one UTF-8 scalar if present to check closing quote.
                let tail = &src[k..];
                if let Some(ch) = tail.chars().next() {
                    let after = k + ch.len_utf8();
                    if after < n && bytes[after] == b'\'' {
                        if ch == '\n' {
                            line += 1;
                        }
                        i = after + 1;
                        continue;
                    }
                }
            }
            // Otherwise treat as lifetime quote punctuation
            out.push(Token {
                kind: TokenKind::Punct,
                text: &src[i..k],
                line,
                start: i,
                end: k,
            });
            i = k;
            continue;
        }

        // Raw identifier r#ident is handled as ident if not raw string above.
        if b == b'r' && i + 1 < n && bytes[i + 1] == b'#' {
            let mut j = i + 2;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 2 {
                out.push(Token {
                    kind: TokenKind::Ident,
                    text: &src[i..j],
                    line,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }

        // Identifier or keyword (ASCII fast-path; skip non-ASCII UTF-8 bytes safely)
        if b.is_ascii_alphabetic() || b == b'_' {
            let mut j = i + 1;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            out.push(Token {
                kind: TokenKind::Ident,
                text: &src[i..j],
                line,
                start: i,
                end: j,
            });
            i = j;
            continue;
        }

        // Number literal
        if b.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            out.push(Token {
                kind: TokenKind::Number,
                text: &src[i..j],
                line,
                start: i,
                end: j,
            });
            i = j;
            continue;
        }

        // Punctuation (advance by full UTF-8 char to remain panic-free on Unicode)
        let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
        let end = i + ch_len;
        let seg = &src[i..end];
        line += count_newlines(seg);
        out.push(Token {
            kind: TokenKind::Punct,
            text: seg,
            line,
            start: i,
            end,
        });
        i = end;
    }

    out
}

/// Returns a boolean mask aligned with `tokens` marking tokens that lie strictly inside
/// brace-delimited `#[cfg(test)]` items (attributes + item body).
pub fn cfg_test_mask(tokens: &[Token<'_>]) -> Vec<bool> {
    let mut mask = vec![false; tokens.len()];
    let mut i = 0usize;
    while i < tokens.len() {
        if i + 5 < tokens.len()
            && tokens[i].text == "#"
            && tokens[i + 1].text == "["
            && tokens[i + 2].text == "cfg"
            && tokens[i + 3].text == "("
            && tokens[i + 4].text == "test"
            && tokens[i + 5].text == ")"
        {
            let mut j = i + 6;
            while j < tokens.len() && tokens[j].text != "]" {
                j += 1;
            }
            if j < tokens.len() {
                j += 1;
            }
            // Skip any stacked outer attributes attached to the same test item.
            while j < tokens.len() && tokens[j].text == "#" {
                let mut depth_b = 0usize;
                j += 1;
                while j < tokens.len() {
                    if tokens[j].text == "[" {
                        depth_b += 1;
                    } else if tokens[j].text == "]" {
                        depth_b = depth_b.saturating_sub(1);
                        if depth_b == 0 {
                            j += 1;
                            break;
                        }
                    }
                    j += 1;
                }
            }
            // Find opening `{` or terminating `;` (e.g. `#[cfg(test)] mod tests;`).
            let mut k = j;
            while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                k += 1;
            }
            if k < tokens.len() && tokens[k].text == "{" {
                let mut depth = 1usize;
                let mut m = k + 1;
                while m < tokens.len() && depth > 0 {
                    if tokens[m].text == "{" {
                        depth += 1;
                    } else if tokens[m].text == "}" {
                        depth -= 1;
                    }
                    mask[m] = true;
                    m += 1;
                }
                i = m;
                continue;
            } else if k < tokens.len() {
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    mask
}

/// Checks whether `tokens` contains a crate-level `#![forbid(unsafe_code)]` attribute
/// (outside `#[cfg(test)]`).
pub fn has_forbid_unsafe_code(tokens: &[Token<'_>]) -> bool {
    let mut i = 0usize;
    while i + 6 < tokens.len() {
        if tokens[i].text == "#"
            && tokens[i + 1].text == "!"
            && tokens[i + 2].text == "["
            && tokens[i + 3].text == "forbid"
            && tokens[i + 4].text == "("
            && tokens[i + 5].text == "unsafe_code"
            && tokens[i + 6].text == ")"
        {
            return true;
        }
        i += 1;
    }
    false
}
