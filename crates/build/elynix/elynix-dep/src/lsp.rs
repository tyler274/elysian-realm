//! Pure-Rust incremental LSP server for `elynix-dep` (ready for Zed) with
//! FNV-1a fingerprint memoization and zero external JSON/LSP dependencies.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use crate::checker::{CheckedModule, CompletionEntry, check_module};
use crate::latch::AtomicDepEpoch;
use crate::nbe::format_val;
use crate::qtt::{MAX_OPEN_DOCS, MAX_SOURCE_BYTES};
use crate::syntax::{Diagnostic, Severity, Span, parse_module};

/// Computes a deterministic 64-bit FNV-1a content fingerprint.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// LSP hover response payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoverResponse {
    /// Human-readable Markdown contents showing dependent type and QTT multiplicity.
    pub contents: String,
    /// Highlighted token span.
    pub span: Span,
}

/// LSP go-to-definition response payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinitionResponse {
    /// Target document URI.
    pub uri: String,
    /// Definition source span.
    pub span: Span,
}

struct CachedDoc {
    fingerprint: u64,
    text: String,
    checked: CheckedModule,
    diagnostics: Vec<Diagnostic>,
}

/// Incremental document workspace caching checked modules by content fingerprint.
pub struct IncrementalWorkspace {
    docs: BTreeMap<String, CachedDoc>,
    /// Lock-free revision & cache-hit epoch counter.
    pub epoch: AtomicDepEpoch,
    shutdown_requested: bool,
}

impl Default for IncrementalWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalWorkspace {
    /// Creates an empty incremental workspace.
    #[must_use]
    pub fn new() -> Self {
        Self {
            docs: BTreeMap::new(),
            epoch: AtomicDepEpoch::new(0, 0),
            shutdown_requested: false,
        }
    }

    /// Returns the number of currently open documents.
    #[must_use]
    pub fn open_count(&self) -> usize {
        self.docs.len()
    }

    /// Opens or updates a document, reusing the cached analysis when the
    /// content fingerprint is unchanged.
    pub fn upsert_document(&mut self, uri: &str, text: &str) -> Result<bool, String> {
        if text.len() > MAX_SOURCE_BYTES {
            self.epoch.latch_fault();
            return Err(format!("document exceeds {MAX_SOURCE_BYTES} bytes"));
        }
        if !self.docs.contains_key(uri) && self.docs.len() >= MAX_OPEN_DOCS {
            return Err(format!("open document limit ({MAX_OPEN_DOCS}) exceeded"));
        }
        let fp = fnv1a_64(text.as_bytes());
        if let Some(existing) = self.docs.get(uri)
            && existing.fingerprint == fp
        {
            self.epoch.record_cache_hit();
            return Ok(true);
        }
        let (checked, diagnostics) = analyze_text(text);
        self.docs.insert(
            uri.to_owned(),
            CachedDoc {
                fingerprint: fp,
                text: text.to_owned(),
                checked,
                diagnostics,
            },
        );
        self.epoch.advance_revision();
        Ok(false)
    }

    /// Closes an open document and releases its cached query state.
    pub fn close_document(&mut self, uri: &str) -> bool {
        self.docs.remove(uri).is_some()
    }

    /// Returns the cached diagnostics for `uri`.
    #[must_use]
    pub fn diagnostics(&self, uri: &str) -> Option<&[Diagnostic]> {
        self.docs.get(uri).map(|d| d.diagnostics.as_slice())
    }

    /// Returns hover information (dependent type and QTT multiplicity) at `(line, col)`.
    #[must_use]
    pub fn hover(&self, uri: &str, line: u32, col: u32) -> Option<HoverResponse> {
        let doc = self.docs.get(uri)?;
        let entry = doc
            .checked
            .hovers
            .iter()
            .rev()
            .find(|h| h.span.contains_pos(line, col))?;
        Some(HoverResponse {
            contents: format!("{} : {}  (qtt: {})", entry.name, entry.ty, entry.mult),
            span: entry.span,
        })
    }

    /// Returns the definition location of the identifier at `(line, col)`.
    #[must_use]
    pub fn definition(&self, uri: &str, line: u32, col: u32) -> Option<DefinitionResponse> {
        let doc = self.docs.get(uri)?;
        if let Some(link) = doc
            .checked
            .defs
            .iter()
            .rev()
            .find(|d| d.use_span.contains_pos(line, col))
        {
            return Some(DefinitionResponse {
                uri: uri.to_owned(),
                span: link.def_span,
            });
        }
        let hover = doc
            .checked
            .hovers
            .iter()
            .rev()
            .find(|h| h.span.contains_pos(line, col))?;
        let def_span = doc.checked.def_spans.get(&hover.name).copied()?;
        Some(DefinitionResponse {
            uri: uri.to_owned(),
            span: def_span,
        })
    }

    /// Returns row-field completions (when cursor follows `<ident>.`) or in-scope bindings.
    #[must_use]
    pub fn completion(&self, uri: &str, line: u32, col: u32) -> Vec<CompletionEntry> {
        let Some(doc) = self.docs.get(uri) else {
            return Vec::new();
        };
        if let Some(prefix_ident) = ident_before_dot(&doc.text, line, col) {
            if let Some(fields) = doc.checked.row_completions.get(&prefix_ident) {
                return fields.clone();
            }
            if let Some(val) = doc.checked.values.get(&prefix_ident)
                && let crate::nbe::Val::RecordVal { fields, .. } = val
            {
                return fields
                    .iter()
                    .map(|(k, v)| CompletionEntry {
                        label: k.clone(),
                        ty: format_val(v),
                        detail: "field",
                    })
                    .collect();
            }
        }
        doc.checked
            .types
            .iter()
            .map(|(name, ty)| CompletionEntry {
                label: name.clone(),
                ty: format_val(ty),
                detail: "binding",
            })
            .collect()
    }

    /// Formats a `textDocument/publishDiagnostics` JSON-RPC notification for `uri`.
    #[must_use]
    pub fn publish_diagnostics_json(&self, uri: &str) -> Option<String> {
        let diags = self.diagnostics(uri)?;
        let items: Vec<String> = diags
            .iter()
            .map(|d| {
                let sev = match d.severity {
                    Severity::Error => 1,
                    Severity::Warning => 2,
                };
                let end_col = d.span.col.saturating_add(
                    d.span.end.saturating_sub(d.span.start).max(1) as u32,
                );
                format!(
                    "{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":{},\"code\":\"{}\",\"source\":\"elynix-dep\",\"message\":\"{}\"}}",
                    d.span.line,
                    d.span.col,
                    d.span.line,
                    end_col,
                    sev,
                    json_escape(d.code),
                    json_escape(&d.message),
                )
            })
            .collect();
        Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
            json_escape(uri),
            items.join(","),
        ))
    }

    /// Processes a single JSON-RPC 2.0 request or notification body, returning
    /// any response or diagnostic notification JSON strings to transmit.
    pub fn handle_message(&mut self, body: &str) -> Vec<String> {
        let method = json_get_string(body, "method").unwrap_or_default();
        let id = json_get_raw_id(body);
        match method.as_str() {
            "initialize" => {
                let reply_id = id.unwrap_or_else(|| "null".to_owned());
                vec![format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"completionProvider\":{{\"triggerCharacters\":[\".\"]}}}},\"serverInfo\":{{\"name\":\"elynix-dep\",\"version\":\"{}\"}}}}}}",
                    env!("CARGO_PKG_VERSION")
                )]
            }
            "initialized" | "exit" => Vec::new(),
            "shutdown" => {
                self.shutdown_requested = true;
                let reply_id = id.unwrap_or_else(|| "null".to_owned());
                vec![format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":null}}"
                )]
            }
            "textDocument/didOpen" => {
                if let (Some(uri), Some(text)) =
                    (json_get_string(body, "uri"), json_get_string(body, "text"))
                    && self.upsert_document(&uri, &text).is_ok()
                {
                    return self.publish_diagnostics_json(&uri).into_iter().collect();
                }
                Vec::new()
            }
            "textDocument/didChange" => {
                if let (Some(uri), Some(text)) =
                    (json_get_string(body, "uri"), json_get_string(body, "text"))
                    && self.upsert_document(&uri, &text).is_ok()
                {
                    return self.publish_diagnostics_json(&uri).into_iter().collect();
                }
                Vec::new()
            }
            "textDocument/didClose" => {
                if let Some(uri) = json_get_string(body, "uri") {
                    self.close_document(&uri);
                }
                Vec::new()
            }
            "textDocument/hover" => {
                let reply_id = id.unwrap_or_else(|| "null".to_owned());
                let res = match (
                    json_get_string(body, "uri"),
                    json_get_u32(body, "line"),
                    json_get_u32(body, "character"),
                ) {
                    (Some(uri), Some(line), Some(col)) => self.hover(&uri, line, col),
                    _ => None,
                };
                if let Some(h) = res {
                    vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":{{\"contents\":{{\"kind\":\"plaintext\",\"value\":\"{}\"}}}}}}",
                        json_escape(&h.contents)
                    )]
                } else {
                    vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":null}}"
                    )]
                }
            }
            "textDocument/definition" => {
                let reply_id = id.unwrap_or_else(|| "null".to_owned());
                let res = match (
                    json_get_string(body, "uri"),
                    json_get_u32(body, "line"),
                    json_get_u32(body, "character"),
                ) {
                    (Some(uri), Some(line), Some(col)) => self.definition(&uri, line, col),
                    _ => None,
                };
                if let Some(def) = res {
                    let end_col = def
                        .span
                        .col
                        .saturating_add(def.span.end.saturating_sub(def.span.start).max(1) as u32);
                    vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":{{\"uri\":\"{}\",\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}}}}}",
                        json_escape(&def.uri),
                        def.span.line,
                        def.span.col,
                        def.span.line,
                        end_col,
                    )]
                } else {
                    vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":null}}"
                    )]
                }
            }
            "textDocument/completion" => {
                let reply_id = id.unwrap_or_else(|| "null".to_owned());
                let items = match (
                    json_get_string(body, "uri"),
                    json_get_u32(body, "line"),
                    json_get_u32(body, "character"),
                ) {
                    (Some(uri), Some(line), Some(col)) => self.completion(&uri, line, col),
                    _ => Vec::new(),
                };
                let encoded: Vec<String> = items
                    .iter()
                    .map(|it| {
                        let kind = if it.detail == "field" { 5 } else { 6 };
                        format!(
                            "{{\"label\":\"{}\",\"kind\":{},\"detail\":\"{}\"}}",
                            json_escape(&it.label),
                            kind,
                            json_escape(&it.ty),
                        )
                    })
                    .collect();
                vec![format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"result\":[{}]}}",
                    encoded.join(",")
                )]
            }
            _ => {
                if let Some(reply_id) = id {
                    vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{reply_id},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
                    )]
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// Runs a blocking stdio LSP loop compatible with Zed language-server extensions.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> std::io::Result<()> {
        while let Some(body) = read_lsp_frame(reader)? {
            for msg in self.handle_message(&body) {
                let framed = format_lsp_frame(&msg);
                writer.write_all(framed.as_bytes())?;
            }
            writer.flush()?;
            if self.shutdown_requested && body.contains("\"exit\"") {
                break;
            }
        }
        Ok(())
    }
}

/// Frames a JSON-RPC body with the LSP `Content-Length` header.
#[must_use]
pub fn format_lsp_frame(body: &str) -> String {
    format!("Content-Length: {}\r\n\r\n{body}", body.len())
}

/// Maximum number of header lines permitted in a single LSP frame.
pub const MAX_LSP_HEADERS: usize = 64;
/// Maximum byte length of a single LSP header line.
pub const MAX_LSP_HEADER_LINE_BYTES: usize = 4096;

/// Reads one `Content-Length`-framed LSP message body from `reader`.
pub fn read_lsp_frame<R: BufRead>(reader: &mut R) -> std::io::Result<Option<String>> {
    let mut content_len: Option<usize> = None;
    let mut header_count: usize = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let mut raw_line = Vec::new();
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            let pos = chunk.iter().position(|&b| b == b'\n');
            let take = pos.map_or(chunk.len(), |i| i + 1);
            if raw_line.len().saturating_add(take) > MAX_LSP_HEADER_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "LSP header line exceeds maximum allowed length",
                ));
            }
            raw_line.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            if pos.is_some() {
                break;
            }
        }
        let n = raw_line.len();
        if n == 0 {
            return Ok(None);
        }
        line = String::from_utf8(raw_line).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 LSP header")
        })?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_LSP_HEADERS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "LSP frame exceeds maximum header count",
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let parsed = rest.trim().parse::<usize>().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid Content-Length")
            })?;
            if parsed > MAX_SOURCE_BYTES * 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "LSP frame exceeds maximum allowed size",
                ));
            }
            content_len = Some(parsed);
        }
    }
    let Some(len) = content_len else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "missing Content-Length header",
        ));
    };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let body = String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 LSP body"))?;
    Ok(Some(body))
}

fn analyze_text(text: &str) -> (CheckedModule, Vec<Diagnostic>) {
    match parse_module(text) {
        Ok(module) => {
            let checked = check_module(&module);
            let diags = checked.diagnostics.clone();
            (checked, diags)
        }
        Err(diagnostics) => (
            CheckedModule {
                name: "main".to_owned(),
                diagnostics: diagnostics.clone(),
                values: BTreeMap::new(),
                types: BTreeMap::new(),
                def_spans: BTreeMap::new(),
                hovers: Vec::new(),
                defs: Vec::new(),
                row_completions: BTreeMap::new(),
            },
            diagnostics,
        ),
    }
}

fn ident_before_dot(text: &str, line: u32, col: u32) -> Option<String> {
    let target_line = text.lines().nth(line as usize)?;
    let chars: Vec<char> = target_line.chars().collect();
    let idx = (col as usize).min(chars.len());
    let mut pos = idx;
    while pos > 0 && (chars[pos - 1].is_ascii_alphanumeric() || chars[pos - 1] == '_') {
        pos -= 1;
    }
    if pos == 0 || chars[pos - 1] != '.' {
        return None;
    }
    let end = pos - 1;
    let mut start = end;
    while start > 0 && (chars[start - 1].is_ascii_alphanumeric() || chars[start - 1] == '_') {
        start -= 1;
    }
    if start == end {
        return None;
    }
    Some(chars[start..end].iter().collect())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn json_find_value_start(body: &str, key: &str) -> Option<usize> {
    let pat = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(rel) = body[search..].find(&pat) {
        let after_key = search + rel + pat.len();
        let rest = &body[after_key..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let ws = trimmed.len() - after_colon.len();
            let offset = rest.len() - trimmed.len() + ws;
            let start = after_key + offset;
            let after_ws = body[start..].len() - body[start..].trim_start().len();
            return Some(start + after_ws);
        }
        search = after_key;
    }
    None
}

fn json_get_string(body: &str, key: &str) -> Option<String> {
    let start = json_find_value_start(body, key)?;
    let bytes = body.as_bytes();
    if bytes.get(start)? != &b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = body[i..].chars().next()?;
        if ch == '\\' {
            i += 1;
            let esc = body[i..].chars().next()?;
            i += esc.len_utf8();
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn json_get_u32(body: &str, key: &str) -> Option<u32> {
    let start = json_find_value_start(body, key)?;
    let rest = &body[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u32>().ok()
}

fn json_get_raw_id(body: &str) -> Option<String> {
    let start = json_find_value_start(body, "id")?;
    let rest = &body[start..];
    if rest.starts_with('"') {
        let s = json_get_string(body, "id")?;
        return Some(format!("\"{}\"", json_escape(&s)));
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let raw = &rest[..end];
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(raw.to_owned())
}
