//! Multiplexed pure-safe LSP JSON-RPC 2.0 client (Content-Length framing)
//! sharing a deduplicated CoW `target/ra-cow` directory.

use elynix_cargo_cas::json::{self, Value};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Language server session managing `rust-analyzer` or a Nix LSP over stdio.
pub struct LspClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    workspace_root: PathBuf,
    initialized: bool,
}

impl LspClient {
    /// Spawns `lsp_bin` with `CARGO_TARGET_DIR=<ra_cow_target>` so `rust-analyzer`
    /// shares the CoW deduplicated target directory instead of duplicating builds.
    ///
    /// # Errors
    /// Returns an I/O error if the LSP binary cannot be spawned.
    pub fn spawn(
        lsp_bin: &str,
        lsp_args: &[String],
        workspace_root: &Path,
        ra_cow_target: &Path,
        cas_dir: &Path,
    ) -> io::Result<Self> {
        let mut child = Command::new(lsp_bin)
            .args(lsp_args)
            .current_dir(workspace_root)
            .env("CARGO_TARGET_DIR", ra_cow_target)
            .env("ELYX_CAS_DIR", cas_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("LSP stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("LSP stdout unavailable"))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
            workspace_root: workspace_root.to_path_buf(),
            initialized: false,
        })
    }

    /// Performs the LSP `initialize` / `initialized` handshake once.
    ///
    /// # Errors
    /// Returns an I/O error on framing or protocol failure.
    pub fn ensure_initialized(&mut self) -> io::Result<()> {
        if self.initialized {
            return Ok(());
        }
        let root_uri = path_to_file_uri(&self.workspace_root);
        let params = json::obj([
            ("processId", Value::Int(std::process::id() as i64)),
            ("rootUri", Value::Str(root_uri)),
            ("capabilities", json::obj([])),
        ]);
        let _ = self.request("initialize", params)?;
        self.notify("initialized", json::obj([]))?;
        self.initialized = true;
        Ok(())
    }

    /// Opens a file and collects any `textDocument/publishDiagnostics` notifications
    /// or `textDocument/diagnostic` pull response.
    ///
    /// # Errors
    /// Returns an I/O error if reading the file or communicating with the LSP fails.
    pub fn diagnostics(&mut self, file: &Path, language_id: &str) -> io::Result<Value> {
        self.ensure_initialized()?;
        let uri = path_to_file_uri(file);
        let text = std::fs::read_to_string(file)?;
        self.notify(
            "textDocument/didOpen",
            json::obj([(
                "textDocument",
                json::obj([
                    ("uri", Value::Str(uri.clone())),
                    ("languageId", Value::Str(language_id.to_string())),
                    ("version", Value::Int(1)),
                    ("text", Value::Str(text)),
                ]),
            )]),
        )?;
        // Support LSP 3.17 pull diagnostics first; collect publishDiagnostics emitted along the way.
        let id = self.next_id;
        self.next_id += 1;
        let msg = json::obj([
            ("jsonrpc", Value::Str("2.0".into())),
            ("id", Value::Int(id)),
            ("method", Value::Str("textDocument/diagnostic".into())),
            (
                "params",
                json::obj([(
                    "textDocument",
                    json::obj([("uri", Value::Str(uri.clone()))]),
                )]),
            ),
        ]);
        write_lsp_frame(&mut self.stdin, &msg)?;

        let mut published = Vec::new();
        for _ in 0..64 {
            let frame = read_lsp_frame(&mut self.stdout)?;
            if frame.get("method").and_then(Value::as_str)
                == Some("textDocument/publishDiagnostics")
            {
                if let Some(params) = frame.get("params") {
                    published.push(params.clone());
                }
                continue;
            }
            if frame.get("id").and_then(Value::as_i64) == Some(id) {
                if let Some(res) = frame.get("result") {
                    return Ok(json::obj([
                        ("uri", Value::Str(uri)),
                        ("result", res.clone()),
                        ("published", Value::Array(published)),
                    ]));
                }
                return Ok(json::obj([
                    ("uri", Value::Str(uri)),
                    ("published", Value::Array(published)),
                ]));
            }
        }
        Ok(json::obj([
            ("uri", Value::Str(uri)),
            ("published", Value::Array(published)),
        ]))
    }

    /// Sends a generic `textDocument/*` request after initializing the session.
    ///
    /// # Errors
    /// Returns an I/O error if the LSP handshake or framing fails.
    pub fn request_method(&mut self, method: &str, params: Value) -> io::Result<Value> {
        self.ensure_initialized()?;
        self.request(method, params)
    }

    /// Requests `textDocument/hover`.
    ///
    /// # Errors
    /// Returns an I/O error if the request fails.
    pub fn hover(&mut self, file: &Path, line: u64, character: u64) -> io::Result<Value> {
        self.request_position("textDocument/hover", file, line, character)
    }

    /// Requests `textDocument/definition`.
    ///
    /// # Errors
    /// Returns an I/O error if the request fails.
    pub fn definition(&mut self, file: &Path, line: u64, character: u64) -> io::Result<Value> {
        self.request_position("textDocument/definition", file, line, character)
    }

    /// Requests `textDocument/documentSymbol`.
    ///
    /// # Errors
    /// Returns an I/O error if the request fails.
    pub fn symbols(&mut self, file: &Path) -> io::Result<Value> {
        let params = json::obj([(
            "textDocument",
            json::obj([("uri", Value::Str(path_to_file_uri(file)))]),
        )]);
        self.request_method("textDocument/documentSymbol", params)
    }

    /// Requests `textDocument/references`.
    ///
    /// # Errors
    /// Returns an I/O error if the request fails.
    pub fn references(&mut self, file: &Path, line: u64, character: u64) -> io::Result<Value> {
        let params = json::obj([
            (
                "textDocument",
                json::obj([("uri", Value::Str(path_to_file_uri(file)))]),
            ),
            (
                "position",
                json::obj([
                    ("line", Value::Int(line as i64)),
                    ("character", Value::Int(character as i64)),
                ]),
            ),
            (
                "context",
                json::obj([("includeDeclaration", Value::Bool(true))]),
            ),
        ]);
        self.request_method("textDocument/references", params)
    }

    fn request_position(
        &mut self,
        method: &str,
        file: &Path,
        line: u64,
        character: u64,
    ) -> io::Result<Value> {
        let params = json::obj([
            (
                "textDocument",
                json::obj([("uri", Value::Str(path_to_file_uri(file)))]),
            ),
            (
                "position",
                json::obj([
                    ("line", Value::Int(line as i64)),
                    ("character", Value::Int(character as i64)),
                ]),
            ),
        ]);
        self.request_method(method, params)
    }

    fn request(&mut self, method: &str, params: Value) -> io::Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json::obj([
            ("jsonrpc", Value::Str("2.0".into())),
            ("id", Value::Int(id)),
            ("method", Value::Str(method.to_string())),
            ("params", params),
        ]);
        write_lsp_frame(&mut self.stdin, &msg)?;
        for _ in 0..128 {
            let frame = read_lsp_frame(&mut self.stdout)?;
            if frame.get("id").and_then(Value::as_i64) == Some(id) {
                if let Some(err) = frame.get("error") {
                    return Err(io::Error::other(format!("LSP error: {}", err.to_json())));
                }
                return Ok(frame.get("result").cloned().unwrap_or(Value::Null));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no LSP response for id {id}"),
        ))
    }

    fn notify(&mut self, method: &str, params: Value) -> io::Result<()> {
        let msg = json::obj([
            ("jsonrpc", Value::Str("2.0".into())),
            ("method", Value::Str(method.to_string())),
            ("params", params),
        ]);
        write_lsp_frame(&mut self.stdin, &msg)
    }

    /// Sends graceful `shutdown` + `exit` and reaps the child process.
    pub fn shutdown(mut self) {
        if self.initialized {
            let _ = self.request("shutdown", Value::Null);
            let _ = self.notify("exit", Value::Null);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Converts a filesystem path to a `file://` URI.
#[must_use]
pub fn path_to_file_uri(path: &Path) -> String {
    format!("file://{}", path.to_string_lossy())
}

/// Writes a single LSP `Content-Length`-framed JSON message.
///
/// # Errors
/// Returns an I/O error if writing or flushing fails.
pub fn write_lsp_frame(writer: &mut dyn Write, value: &Value) -> io::Result<()> {
    let body = value.to_json();
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()
}

/// Reads a single LSP `Content-Length`-framed JSON message.
///
/// # Errors
/// Returns an I/O error on missing/oversized `Content-Length`, EOF, or invalid JSON.
pub fn read_lsp_frame(reader: &mut dyn BufRead) -> io::Result<Value> {
    const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
    let mut content_length: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "LSP EOF"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            let parsed = val
                .trim()
                .parse::<usize>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length"))?;
            if parsed > MAX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LSP frame exceeds maximum size",
                ));
            }
            content_length = Some(parsed);
        }
    }
    let len = content_length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let text = std::str::from_utf8(&body)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 LSP payload"))?;
    json::parse(text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}
