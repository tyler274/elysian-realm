//! Clean-room Nix language lexer with interpolation nesting support.

use crate::{LangError, LangErrorKind, Span};

/// A single lexical token with its source span.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    /// Token kind and decoded payload.
    pub kind: TokenKind,
    /// Source byte range.
    pub span: Span,
}

/// Token kinds emitted by [`Lexer`].
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Literals
    /// Integer literal.
    Int(i64),
    /// Floating-point literal.
    Float(f64),
    /// Path literal (`./foo`, `../bar`, `/baz/qux`, `a/b`).
    Path(String),
    /// Search path literal (`<nixpkgs>`).
    SearchPath(String),
    /// URI literal (`https://example.com`).
    Uri(String),
    /// Identifier.
    Ident(String),

    // String delimiters and chunks
    /// Opening `"` delimiter.
    StrStart,
    /// Closing `"` delimiter.
    StrEnd,
    /// Opening `''` delimiter.
    IndStrStart,
    /// Closing `''` delimiter.
    IndStrEnd,
    /// Literal text fragment inside a string (for indented strings, raw until dedent).
    StrText(String),
    /// Opening `${` interpolation delimiter.
    InterpStart,
    /// Closing `}` of an interpolation.
    InterpEnd,

    // Keywords
    /// `let`
    KwLet,
    /// `in`
    KwIn,
    /// `with`
    KwWith,
    /// `inherit`
    KwInherit,
    /// `rec`
    KwRec,
    /// `if`
    KwIf,
    /// `then`
    KwThen,
    /// `else`
    KwElse,
    /// `assert`
    KwAssert,
    /// `or`
    KwOr,

    // Punctuation & operators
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
    /// `;`
    Semi,
    /// `:`
    Colon,
    /// `,`
    Comma,
    /// `.`
    Dot,
    /// `...`
    Ellipsis,
    /// `@`
    At,
    /// `=`
    Assign,
    /// `?`
    Question,
    /// `!`
    Bang,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `++`
    Concat,
    /// `//`
    Update,
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `&&`
    And,
    /// `||`
    Or,
    /// `->`
    Impl,

    /// End of input.
    Eof,
}

/// Returns `true` if `b` is a valid starting byte of a Nix identifier.
#[inline]
#[must_use]
pub const fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Returns `true` if `b` is a valid continuation byte of a Nix identifier.
#[inline]
#[must_use]
pub const fn is_ident_continue_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'\''
}

#[inline]
const fn is_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/')
}

#[inline]
const fn is_uri_scheme_start(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

#[inline]
const fn is_uri_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

#[inline]
const fn is_uri_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'%' | b'/'
                | b'?'
                | b':'
                | b'@'
                | b'&'
                | b'='
                | b'+'
                | b'$'
                | b','
                | b'-'
                | b'_'
                | b'.'
                | b'!'
                | b'~'
                | b'*'
                | b'\''
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexMode {
    Normal { brace_depth: usize },
    Str,
    IndStr,
}

/// Streaming Nix lexer that handles nested string interpolations.
pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    modes: Vec<LexMode>,
}

impl<'a> Lexer<'a> {
    /// Creates a new lexer over `src`.
    #[must_use]
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            modes: vec![LexMode::Normal { brace_depth: 0 }],
        }
    }

    /// Tokenizes the entire input into a vector ending with [`TokenKind::Eof`].
    ///
    /// # Errors
    /// Returns [`LangError`] on invalid characters, unterminated literals, or
    /// overflowing integer literals.
    pub fn tokenize(mut self) -> Result<Vec<Token>, LangError> {
        let mut out = Vec::new();
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            out.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(out)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), LangError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    self.pos += 1;
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                Some(b'/') if self.peek_at(1) == Some(b'*') => {
                    let start = self.pos;
                    self.pos += 2;
                    let mut closed = false;
                    while let Some(b) = self.bump() {
                        if b == b'*' && self.peek() == Some(b'/') {
                            self.pos += 1;
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(LangError::new(
                            LangErrorKind::Lex,
                            Span::new(start, self.pos),
                            "unterminated block comment",
                        ));
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn next_token(&mut self) -> Result<Token, LangError> {
        let mode = *self
            .modes
            .last()
            .unwrap_or(&LexMode::Normal { brace_depth: 0 });
        match mode {
            LexMode::Normal { .. } => self.next_normal_token(),
            LexMode::Str => self.next_string_token(),
            LexMode::IndStr => self.next_ind_string_token(),
        }
    }

    fn next_string_token(&mut self) -> Result<Token, LangError> {
        let start = self.pos;
        let Some(b) = self.peek() else {
            return Err(LangError::new(
                LangErrorKind::Lex,
                Span::new(start, self.pos),
                "unterminated string literal",
            ));
        };
        if b == b'"' {
            self.pos += 1;
            self.modes.pop();
            return Ok(Token {
                kind: TokenKind::StrEnd,
                span: Span::new(start, self.pos),
            });
        }
        if b == b'$' && self.peek_at(1) == Some(b'{') {
            self.pos += 2;
            self.modes.push(LexMode::Normal { brace_depth: 0 });
            return Ok(Token {
                kind: TokenKind::InterpStart,
                span: Span::new(start, self.pos),
            });
        }
        let mut buf = String::new();
        while let Some(ch) = self.peek() {
            if ch == b'"' || (ch == b'$' && self.peek_at(1) == Some(b'{')) {
                break;
            }
            if ch == b'\\' {
                self.pos += 1;
                let esc = self.bump().ok_or_else(|| {
                    LangError::new(
                        LangErrorKind::Lex,
                        Span::new(start, self.pos),
                        "unterminated escape sequence",
                    )
                })?;
                match esc {
                    b'n' => buf.push('\n'),
                    b'r' => buf.push('\r'),
                    b't' => buf.push('\t'),
                    b'\\' => buf.push('\\'),
                    b'"' => buf.push('"'),
                    b'$' => buf.push('$'),
                    other => {
                        if other.is_ascii() {
                            buf.push(other as char);
                        } else {
                            // Push the full UTF-8 character starting at self.pos - 1.
                            self.pos -= 1;
                            let s = self.read_utf8_char()?;
                            buf.push(s);
                        }
                    }
                }
            } else {
                buf.push(self.read_utf8_char()?);
            }
        }
        Ok(Token {
            kind: TokenKind::StrText(buf),
            span: Span::new(start, self.pos),
        })
    }

    fn next_ind_string_token(&mut self) -> Result<Token, LangError> {
        let start = self.pos;
        let Some(b) = self.peek() else {
            return Err(LangError::new(
                LangErrorKind::Lex,
                Span::new(start, self.pos),
                "unterminated indented string literal",
            ));
        };
        if b == b'$' && self.peek_at(1) == Some(b'{') {
            self.pos += 2;
            self.modes.push(LexMode::Normal { brace_depth: 0 });
            return Ok(Token {
                kind: TokenKind::InterpStart,
                span: Span::new(start, self.pos),
            });
        }
        if b == b'\'' && self.peek_at(1) == Some(b'\'') {
            // Check for escape sequences ''' , ''$ , ''\ .
            let third = self.peek_at(2);
            if !matches!(third, Some(b'\'' | b'$' | b'\\')) {
                self.pos += 2;
                self.modes.pop();
                return Ok(Token {
                    kind: TokenKind::IndStrEnd,
                    span: Span::new(start, self.pos),
                });
            }
        }
        // Keep raw indented text (including '' escapes) so parser can strip_indent
        // accurately before unescaping.
        let mut raw = String::new();
        while let Some(ch) = self.peek() {
            if ch == b'$' && self.peek_at(1) == Some(b'{') {
                break;
            }
            if ch == b'\'' && self.peek_at(1) == Some(b'\'') {
                match self.peek_at(2) {
                    Some(b'\'') => {
                        self.pos += 3;
                        raw.push_str("'''");
                        continue;
                    }
                    Some(b'$') => {
                        self.pos += 3;
                        raw.push_str("''$");
                        continue;
                    }
                    Some(b'\\') => {
                        self.pos += 3;
                        raw.push_str("''\\");
                        if self.peek().is_some() {
                            raw.push(self.read_utf8_char()?);
                        }
                        continue;
                    }
                    _ => break,
                }
            }
            raw.push(self.read_utf8_char()?);
        }
        Ok(Token {
            kind: TokenKind::StrText(raw),
            span: Span::new(start, self.pos),
        })
    }

    fn read_utf8_char(&mut self) -> Result<char, LangError> {
        let rest = &self.src[self.pos..];
        let ch = rest.chars().next().ok_or_else(|| {
            LangError::new(
                LangErrorKind::Lex,
                Span::new(self.pos, self.pos),
                "unexpected end of input",
            )
        })?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }

    fn next_normal_token(&mut self) -> Result<Token, LangError> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        let Some(b) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span::new(start, start),
            });
        };

        // Strings
        if b == b'"' {
            self.pos += 1;
            self.modes.push(LexMode::Str);
            return Ok(Token {
                kind: TokenKind::StrStart,
                span: Span::new(start, self.pos),
            });
        }
        if b == b'\'' && self.peek_at(1) == Some(b'\'') {
            self.pos += 2;
            self.modes.push(LexMode::IndStr);
            return Ok(Token {
                kind: TokenKind::IndStrStart,
                span: Span::new(start, self.pos),
            });
        }

        // Interpolation delimiter inside normal mode
        if b == b'$' && self.peek_at(1) == Some(b'{') {
            self.pos += 2;
            self.modes.push(LexMode::Normal { brace_depth: 0 });
            return Ok(Token {
                kind: TokenKind::InterpStart,
                span: Span::new(start, self.pos),
            });
        }

        // Braces with interpolation tracking
        if b == b'{' {
            self.pos += 1;
            if let Some(LexMode::Normal { brace_depth }) = self.modes.last_mut() {
                *brace_depth = brace_depth.saturating_add(1);
            }
            return Ok(Token {
                kind: TokenKind::LBrace,
                span: Span::new(start, self.pos),
            });
        }
        if b == b'}' {
            self.pos += 1;
            let mode_count = self.modes.len();
            if let Some(LexMode::Normal { brace_depth }) = self.modes.last_mut() {
                if *brace_depth == 0 && mode_count > 1 {
                    self.modes.pop();
                    return Ok(Token {
                        kind: TokenKind::InterpEnd,
                        span: Span::new(start, self.pos),
                    });
                }
                *brace_depth = brace_depth.saturating_sub(1);
            }
            return Ok(Token {
                kind: TokenKind::RBrace,
                span: Span::new(start, self.pos),
            });
        }

        // Numbers (int or float)
        if b.is_ascii_digit() {
            return self.lex_number();
        }
        // Leading-dot float like .5
        if b == b'.' && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            return self.lex_number();
        }

        // Search path <nixpkgs>
        if b == b'<'
            && let Some(tok) = self.try_lex_search_path()
        {
            return Ok(tok);
        }

        // URI literal before ident/path
        if is_uri_scheme_start(b)
            && let Some(tok) = self.try_lex_uri()
        {
            return Ok(tok);
        }

        // Path literals: /a, ./a, ../a, or ident/path
        if self.looks_like_path() {
            return self.lex_path();
        }

        // Identifiers and keywords
        if is_ident_start_byte(b) {
            return Ok(self.lex_ident_or_keyword());
        }

        // Multi-char and single-char punctuation/operators
        self.lex_punct()
    }

    fn lex_number(&mut self) -> Result<Token, LangError> {
        let start = self.pos;
        let mut is_float = false;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            self.pos += 1;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(LangError::new(
                    LangErrorKind::Lex,
                    Span::new(start, self.pos),
                    "invalid floating-point exponent",
                ));
            }
        }
        let text = &self.src[start..self.pos];
        if is_float {
            let val: f64 = text.parse().map_err(|_| {
                LangError::new(
                    LangErrorKind::Lex,
                    Span::new(start, self.pos),
                    format!("invalid float literal `{text}`"),
                )
            })?;
            Ok(Token {
                kind: TokenKind::Float(val),
                span: Span::new(start, self.pos),
            })
        } else {
            let val: i64 = text.parse().map_err(|_| {
                LangError::new(
                    LangErrorKind::Lex,
                    Span::new(start, self.pos),
                    format!("integer literal out of range: `{text}`"),
                )
            })?;
            Ok(Token {
                kind: TokenKind::Int(val),
                span: Span::new(start, self.pos),
            })
        }
    }

    fn try_lex_search_path(&mut self) -> Option<Token> {
        let start = self.pos;
        let mut i = start + 1;
        let mut has_any = false;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b == b'>' {
                if !has_any {
                    return None;
                }
                let inner = self.src[start + 1..i].to_string();
                self.pos = i + 1;
                return Some(Token {
                    kind: TokenKind::SearchPath(inner),
                    span: Span::new(start, self.pos),
                });
            }
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/') {
                has_any = true;
                i += 1;
            } else {
                return None;
            }
        }
        None
    }

    fn try_lex_uri(&mut self) -> Option<Token> {
        let start = self.pos;
        let mut i = start + 1;
        while i < self.bytes.len() && is_uri_scheme_byte(self.bytes[i]) {
            i += 1;
        }
        if self.bytes.get(i).copied() != Some(b':') {
            return None;
        }
        // Must have at least one valid URI character after `:`, and cannot be
        // `::` or followed by whitespace/comment (which is a lambda param `x: ...`).
        let after_colon = self.bytes.get(i + 1).copied()?;
        if !is_uri_path_byte(after_colon) {
            return None;
        }
        i += 1;
        while i < self.bytes.len() && is_uri_path_byte(self.bytes[i]) {
            i += 1;
        }
        let text = self.src[start..i].to_string();
        self.pos = i;
        Some(Token {
            kind: TokenKind::Uri(text),
            span: Span::new(start, self.pos),
        })
    }

    fn looks_like_path(&self) -> bool {
        let Some(b) = self.peek() else {
            return false;
        };
        if b == b'/' {
            // `/` followed by a valid path char (not `/` comment or `*` comment or whitespace).
            return self.peek_at(1).is_some_and(|n| {
                n.is_ascii_alphanumeric() || matches!(n, b'.' | b'_' | b'-' | b'+')
            });
        }
        // Scan path-like prefix: must contain `/` followed by a path character (not `//`, `/*`).
        let mut i = self.pos;
        let mut saw_seg = false;
        while i < self.bytes.len() {
            let c = self.bytes[i];
            if c == b'/' {
                if !saw_seg {
                    return false;
                }
                return self.bytes.get(i + 1).copied().is_some_and(|n| {
                    n.is_ascii_alphanumeric() || matches!(n, b'.' | b'_' | b'-' | b'+')
                });
            }
            if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+') {
                saw_seg = true;
                i += 1;
            } else {
                return false;
            }
        }
        false
    }

    fn lex_path(&mut self) -> Result<Token, LangError> {
        let start = self.pos;
        while self.peek().is_some_and(is_path_byte) {
            self.pos += 1;
        }
        let mut end = self.pos;
        // Nix paths cannot end with a trailing slash.
        while end > start + 1 && self.bytes[end - 1] == b'/' {
            end -= 1;
        }
        self.pos = end;
        let text = self.src[start..end].to_string();
        if text.is_empty() {
            return Err(LangError::new(
                LangErrorKind::Lex,
                Span::new(start, end),
                "empty path literal",
            ));
        }
        Ok(Token {
            kind: TokenKind::Path(text),
            span: Span::new(start, end),
        })
    }

    fn lex_ident_or_keyword(&mut self) -> Token {
        let start = self.pos;
        self.pos += 1;
        while self.peek().is_some_and(is_ident_continue_byte) {
            self.pos += 1;
        }
        let text = &self.src[start..self.pos];
        let kind = match text {
            "let" => TokenKind::KwLet,
            "in" => TokenKind::KwIn,
            "with" => TokenKind::KwWith,
            "inherit" => TokenKind::KwInherit,
            "rec" => TokenKind::KwRec,
            "if" => TokenKind::KwIf,
            "then" => TokenKind::KwThen,
            "else" => TokenKind::KwElse,
            "assert" => TokenKind::KwAssert,
            "or" => TokenKind::KwOr,
            _ => TokenKind::Ident(text.to_string()),
        };
        Token {
            kind,
            span: Span::new(start, self.pos),
        }
    }

    fn lex_punct(&mut self) -> Result<Token, LangError> {
        let start = self.pos;
        let b = self.bump().ok_or_else(|| {
            LangError::new(
                LangErrorKind::Lex,
                Span::new(start, start),
                "unexpected end of input",
            )
        })?;
        let next = self.peek();
        let kind = match (b, next) {
            (b'.', Some(b'.')) if self.peek_at(1) == Some(b'.') => {
                self.pos += 2;
                TokenKind::Ellipsis
            }
            (b'+', Some(b'+')) => {
                self.pos += 1;
                TokenKind::Concat
            }
            (b'/', Some(b'/')) => {
                self.pos += 1;
                TokenKind::Update
            }
            (b'=', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Eq
            }
            (b'!', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Ne
            }
            (b'<', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Le
            }
            (b'>', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Ge
            }
            (b'&', Some(b'&')) => {
                self.pos += 1;
                TokenKind::And
            }
            (b'|', Some(b'|')) => {
                self.pos += 1;
                TokenKind::Or
            }
            (b'-', Some(b'>')) => {
                self.pos += 1;
                TokenKind::Impl
            }
            (b'(', _) => TokenKind::LParen,
            (b')', _) => TokenKind::RParen,
            (b'[', _) => TokenKind::LBracket,
            (b']', _) => TokenKind::RBracket,
            (b';', _) => TokenKind::Semi,
            (b':', _) => TokenKind::Colon,
            (b',', _) => TokenKind::Comma,
            (b'.', _) => TokenKind::Dot,
            (b'@', _) => TokenKind::At,
            (b'=', _) => TokenKind::Assign,
            (b'?', _) => TokenKind::Question,
            (b'!', _) => TokenKind::Bang,
            (b'+', _) => TokenKind::Plus,
            (b'-', _) => TokenKind::Minus,
            (b'*', _) => TokenKind::Star,
            (b'/', _) => TokenKind::Slash,
            (b'<', _) => TokenKind::Lt,
            (b'>', _) => TokenKind::Gt,
            (other, _) => {
                return Err(LangError::new(
                    LangErrorKind::Lex,
                    Span::new(start, self.pos),
                    format!("unexpected character `{}`", other as char),
                ));
            }
        };
        Ok(Token {
            kind,
            span: Span::new(start, self.pos),
        })
    }
}
