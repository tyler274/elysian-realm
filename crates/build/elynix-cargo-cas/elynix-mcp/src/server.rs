//! Pure-safe JSON-RPC 2.0 stdio MCP server exposing CAS and LSP tools.

use crate::confinement::confine_path;
use crate::lsp::LspClient;
use elynix_cargo_cas::json::{self, Value};
use elynix_cargo_cas::storage::{CasStore, now_unix};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::Command;

/// Protocol version advertised during MCP `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// All 9 tool names exposed by `elynix-mcp`.
pub const TOOL_NAMES: &[&str] = &[
    "cas_stats",
    "worktree_seed_target",
    "worktree_gc",
    "cargo_check_cached",
    "lsp_diagnostics",
    "lsp_hover",
    "lsp_definition",
    "lsp_symbols",
    "lsp_references",
];

/// Runtime configuration for the MCP server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Confined workspace root directory.
    pub workspace_root: PathBuf,
    /// Shared CAS directory.
    pub cas_dir: PathBuf,
    /// Shared CoW `rust-analyzer` target directory (`<workspace>/target/ra-cow` by default).
    pub ra_cow_target: PathBuf,
    /// Path to `elynix-cargo-cas` binary used for `cargo_check_cached`.
    pub cas_wrapper_bin: String,
    /// Optional LSP server binary (`rust-analyzer` by default).
    pub lsp_bin: String,
    /// Extra arguments passed to the LSP server.
    pub lsp_args: Vec<String>,
    /// Read-only by default; disables mutating `seed-target` / `gc --apply` when false.
    pub allow_write: bool,
}

/// Stateful MCP server bridging `elynix-cargo-cas` and a shared LSP session.
pub struct McpServer {
    cfg: ServerConfig,
    lsp: Option<LspClient>,
}

impl McpServer {
    /// Constructs a new MCP server bound to `cfg`.
    #[must_use]
    pub fn new(cfg: ServerConfig) -> Self {
        Self { cfg, lsp: None }
    }

    /// Runs the JSON-RPC 2.0 line-delimited stdio loop until EOF.
    ///
    /// # Errors
    /// Returns an I/O error if reading stdin or writing stdout fails.
    pub fn run_stdio(
        &mut self,
        reader: &mut dyn BufRead,
        writer: &mut dyn Write,
    ) -> io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(trimmed) {
                writeln!(writer, "{}", resp.to_json())?;
                writer.flush()?;
            }
        }
        if let Some(lsp) = self.lsp.take() {
            lsp.shutdown();
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 message line, returning `None` for notifications.
    pub fn handle_line(&mut self, raw: &str) -> Option<Value> {
        let msg = match json::parse(raw) {
            Ok(v) => v,
            Err(e) => return Some(rpc_error(Value::Null, -32700, &e.to_string())),
        };
        let id = msg.get("id").cloned();
        let method = match msg.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return id.map(|req_id| rpc_error(req_id, -32600, "missing method"));
            }
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json::obj([]));

        // Notifications have no `id` and expect no reply.
        let req_id = id?;

        match method {
            "initialize" => Some(rpc_ok(
                req_id,
                json::obj([
                    ("protocolVersion", Value::Str(MCP_PROTOCOL_VERSION.into())),
                    ("capabilities", json::obj([("tools", json::obj([]))])),
                    (
                        "serverInfo",
                        json::obj([
                            ("name", Value::Str("elynix-mcp".into())),
                            ("version", Value::Str(env!("CARGO_PKG_VERSION").into())),
                        ]),
                    ),
                ]),
            )),
            "ping" => Some(rpc_ok(req_id, json::obj([]))),
            "tools/list" => Some(rpc_ok(req_id, tools_list_payload())),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json::obj([]));
                let result = self.dispatch_tool(name, &args);
                match result {
                    Ok(payload) => Some(rpc_ok(
                        req_id,
                        json::obj([
                            (
                                "content",
                                Value::Array(vec![json::obj([
                                    ("type", Value::Str("text".into())),
                                    ("text", Value::Str(payload.to_json())),
                                ])]),
                            ),
                            ("structuredContent", payload),
                            ("isError", Value::Bool(false)),
                        ]),
                    )),
                    Err(err_msg) => Some(rpc_ok(
                        req_id,
                        json::obj([
                            (
                                "content",
                                Value::Array(vec![json::obj([
                                    ("type", Value::Str("text".into())),
                                    ("text", Value::Str(err_msg)),
                                ])]),
                            ),
                            ("isError", Value::Bool(true)),
                        ]),
                    )),
                }
            }
            _ => Some(rpc_error(req_id, -32601, "method not found")),
        }
    }

    fn ensure_lsp(&mut self) -> Result<&mut LspClient, String> {
        if self.lsp.is_none() {
            let client = LspClient::spawn(
                &self.cfg.lsp_bin,
                &self.cfg.lsp_args,
                &self.cfg.workspace_root,
                &self.cfg.ra_cow_target,
                &self.cfg.cas_dir,
            )
            .map_err(|e| format!("failed to spawn LSP `{}`: {e}", self.cfg.lsp_bin))?;
            self.lsp = Some(client);
        }
        Ok(self.lsp.as_mut().expect("LSP client initialized"))
    }

    fn dispatch_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "cas_stats" => {
                let store = CasStore::new(self.cfg.cas_dir.clone());
                let s = store.stats().map_err(|e| e.to_string())?;
                Ok(json::obj([
                    ("hits", Value::Int(s.hits as i64)),
                    ("misses", Value::Int(s.misses as i64)),
                    ("poisoned_rejected", Value::Int(s.poisoned_rejected as i64)),
                    ("hit_bytes", Value::Int(s.hit_bytes as i64)),
                    ("unique_blob_count", Value::Int(s.unique_blob_count as i64)),
                    ("unique_blob_bytes", Value::Int(s.unique_blob_bytes as i64)),
                    ("saved_bytes", Value::Int(s.saved_bytes as i64)),
                    ("active_leases", Value::Int(s.active_leases as i64)),
                ]))
            }
            "worktree_seed_target" => {
                if !self.cfg.allow_write {
                    return Err("read-only mode: pass --allow-write to seed targets".into());
                }
                let src_raw = req_str(args, "source")?;
                let dst_raw = req_str(args, "dest")?;
                let wt = args
                    .get("worktree")
                    .and_then(Value::as_str)
                    .unwrap_or("mcp");
                let src = confine_path(&self.cfg.workspace_root, src_raw)
                    .map_err(|e| format!("source rejected: {e:?}"))?;
                let dst = confine_path(&self.cfg.workspace_root, dst_raw)
                    .map_err(|e| format!("dest rejected: {e:?}"))?;
                let pinned = args.get("pinned").and_then(Value::as_bool).unwrap_or(false);
                let store = CasStore::new(self.cfg.cas_dir.clone());
                let rep = store
                    .seed_target(&src, &dst, wt, pinned, 86_400)
                    .map_err(|e| e.to_string())?;
                Ok(json::obj([
                    ("backend", Value::Str(rep.backend.as_str().into())),
                    ("files_seeded", Value::Int(rep.files_seeded as i64)),
                    ("logical_bytes", Value::Int(rep.logical_bytes as i64)),
                    ("zero_copy_used", Value::Bool(rep.zero_copy_used)),
                ]))
            }
            "worktree_gc" => {
                let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);
                if apply && !self.cfg.allow_write {
                    return Err("read-only mode: worktree_gc apply requires --allow-write".into());
                }
                let store = CasStore::new(self.cfg.cas_dir.clone());
                let rep = store.gc(!apply, now_unix()).map_err(|e| e.to_string())?;
                Ok(json::obj([
                    ("dry_run", Value::Bool(rep.dry_run)),
                    ("leases_retained", Value::Int(rep.leases_retained as i64)),
                    ("leases_expired", Value::Int(rep.leases_expired as i64)),
                    ("blobs_retained", Value::Int(rep.blobs_retained as i64)),
                    ("blobs_evicted", Value::Int(rep.blobs_evicted as i64)),
                    ("bytes_reclaimed", Value::Int(rep.bytes_reclaimed as i64)),
                ]))
            }
            "cargo_check_cached" => {
                let rel_dir = args.get("dir").and_then(Value::as_str).unwrap_or(".");
                let dir = confine_path(&self.cfg.workspace_root, rel_dir)
                    .map_err(|e| format!("dir rejected: {e:?}"))?;
                let output = Command::new("cargo")
                    .arg("check")
                    .current_dir(dir)
                    .env("RUSTC_WRAPPER", &self.cfg.cas_wrapper_bin)
                    .env("ELYX_CAS_DIR", &self.cfg.cas_dir)
                    .output()
                    .map_err(|e| format!("failed to run cargo check: {e}"))?;
                Ok(json::obj([
                    ("ok", Value::Bool(output.status.success())),
                    (
                        "exit_code",
                        Value::Int(output.status.code().unwrap_or(-1) as i64),
                    ),
                    (
                        "stderr",
                        Value::Str(String::from_utf8_lossy(&output.stderr).into_owned()),
                    ),
                ]))
            }
            "lsp_diagnostics" => {
                let path_raw = req_str(args, "path")?;
                let file = confine_path(&self.cfg.workspace_root, path_raw)
                    .map_err(|e| format!("path rejected: {e:?}"))?;
                let lang = if file.extension().and_then(|e| e.to_str()) == Some("nix") {
                    "nix"
                } else {
                    "rust"
                };
                self.ensure_lsp()?
                    .diagnostics(&file, lang)
                    .map_err(|e| e.to_string())
            }
            "lsp_hover" => {
                let file = confine_path(&self.cfg.workspace_root, req_str(args, "path")?)
                    .map_err(|e| format!("path rejected: {e:?}"))?;
                let line = args.get("line").and_then(Value::as_u64).unwrap_or(0);
                let ch = args.get("character").and_then(Value::as_u64).unwrap_or(0);
                self.ensure_lsp()?
                    .hover(&file, line, ch)
                    .map_err(|e| e.to_string())
            }
            "lsp_definition" => {
                let file = confine_path(&self.cfg.workspace_root, req_str(args, "path")?)
                    .map_err(|e| format!("path rejected: {e:?}"))?;
                let line = args.get("line").and_then(Value::as_u64).unwrap_or(0);
                let ch = args.get("character").and_then(Value::as_u64).unwrap_or(0);
                self.ensure_lsp()?
                    .definition(&file, line, ch)
                    .map_err(|e| e.to_string())
            }
            "lsp_symbols" => {
                let file = confine_path(&self.cfg.workspace_root, req_str(args, "path")?)
                    .map_err(|e| format!("path rejected: {e:?}"))?;
                self.ensure_lsp()?.symbols(&file).map_err(|e| e.to_string())
            }
            "lsp_references" => {
                let file = confine_path(&self.cfg.workspace_root, req_str(args, "path")?)
                    .map_err(|e| format!("path rejected: {e:?}"))?;
                let line = args.get("line").and_then(Value::as_u64).unwrap_or(0);
                let ch = args.get("character").and_then(Value::as_u64).unwrap_or(0);
                self.ensure_lsp()?
                    .references(&file, line, ch)
                    .map_err(|e| e.to_string())
            }
            _ => Err(format!("unknown tool: {name}")),
        }
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json::obj([
        ("jsonrpc", Value::Str("2.0".into())),
        ("id", id),
        ("result", result),
    ])
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json::obj([
        ("jsonrpc", Value::Str("2.0".into())),
        ("id", id),
        (
            "error",
            json::obj([
                ("code", Value::Int(code)),
                ("message", Value::Str(message.to_string())),
            ]),
        ),
    ])
}

fn tools_list_payload() -> Value {
    let tools = vec![
        tool_def(
            "cas_stats",
            "Report CAS hits, misses, poisoned rejections, and dedup savings.",
        ),
        tool_def(
            "worktree_seed_target",
            "Seed a worktree target directory via best CoW backend (requires --allow-write).",
        ),
        tool_def(
            "worktree_gc",
            "Run lease-aware CAS garbage collection (dry-run by default).",
        ),
        tool_def(
            "cargo_check_cached",
            "Run cargo check with RUSTC_WRAPPER=elynix-cargo-cas.",
        ),
        tool_def(
            "lsp_diagnostics",
            "Collect LSP diagnostics for a workspace-confined file.",
        ),
        tool_def(
            "lsp_hover",
            "Request LSP hover info at a line/character position.",
        ),
        tool_def(
            "lsp_definition",
            "Resolve LSP symbol definition at a position.",
        ),
        tool_def(
            "lsp_symbols",
            "List LSP document symbols for a workspace-confined file.",
        ),
        tool_def("lsp_references", "Find LSP references at a position."),
    ];
    json::obj([("tools", Value::Array(tools))])
}

fn tool_def(name: &str, description: &str) -> Value {
    json::obj([
        ("name", Value::Str(name.into())),
        ("description", Value::Str(description.into())),
        (
            "inputSchema",
            json::obj([("type", Value::Str("object".into()))]),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn mcp_lifecycle_and_confinement_guards() {
        let base = std::env::temp_dir().join(format!("elynix-mcp-srv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let cas = base.join("cas");
        fs::create_dir_all(&ws).unwrap();
        let mut srv = McpServer::new(ServerConfig {
            workspace_root: ws.clone(),
            cas_dir: cas,
            ra_cow_target: ws.join("target/ra-cow"),
            cas_wrapper_bin: "elynix-cargo-cas".into(),
            lsp_bin: "rust-analyzer".into(),
            lsp_args: Vec::new(),
            allow_write: false,
        });

        let init = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .unwrap();
        assert_eq!(
            init.get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(Value::as_str),
            Some(MCP_PROTOCOL_VERSION)
        );
        assert!(
            srv.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .is_none()
        );

        let list = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .unwrap();
        let tools = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .unwrap();
        assert_eq!(tools.len(), TOOL_NAMES.len());

        // Read-only mode refuses write tool and traversal path.
        let ro_err = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"worktree_gc","arguments":{"apply":true}}}"#)
            .unwrap();
        assert_eq!(
            ro_err
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool),
            Some(true)
        );
        let trav = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lsp_diagnostics","arguments":{"path":"../../etc/passwd"}}}"#)
            .unwrap();
        assert_eq!(
            trav.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let stats = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cas_stats","arguments":{}}}"#)
            .unwrap();
        assert_eq!(
            stats
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool),
            Some(false)
        );

        let _ = fs::remove_dir_all(&base);
    }
}
