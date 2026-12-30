//! Bounded JSON-RPC 2.0 MCP frame parser, string-aware top-level key scanner,
//! canonical FPGA tool catalog, and fail-closed dispatcher.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::policy::{
    AtomicRevocationLatch, MAX_TOOL_ARGS_BYTES, McpError, ToolConsent, ToolRiskClass,
    authorize_tool, is_safe_identifier, is_safe_project_path,
};

/// Maximum accepted raw JSON-RPC frame size in bytes.
pub const MAX_RPC_FRAME_BYTES: usize = 16_384;
/// Maximum allowed JSON container nesting depth.
pub const MAX_JSON_DEPTH: usize = 8;

/// Static metadata entry describing an exported FPGA MCP tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolSpec {
    /// Canonical tool name (`fpga.*`).
    pub name: &'static str,
    /// Security risk classification enforced by Ungate.
    pub risk: ToolRiskClass,
    /// Human-readable one-line description.
    pub description: &'static str,
}

/// Canonical catalog of FPGA MCP tools exposed over JSON-RPC.
pub const FPGA_MCP_TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "fpga.query_device",
        risk: ToolRiskClass::ReadOnly,
        description: "Inspect target FPGA part metadata and pin/resource limits",
    },
    ToolSpec {
        name: "fpga.inspect_timing",
        risk: ToolRiskClass::ReadOnly,
        description: "Read worst-negative-slack and critical path summary",
    },
    ToolSpec {
        name: "fpga.run_synth",
        risk: ToolRiskClass::Compute,
        description: "Run bounded RTL synthesis into netlist IR",
    },
    ToolSpec {
        name: "fpga.run_pnr_sta",
        risk: ToolRiskClass::Compute,
        description: "Run bounded place-and-route and static timing analysis",
    },
    ToolSpec {
        name: "fpga.run_sim",
        risk: ToolRiskClass::Compute,
        description: "Run bounded cycle-accurate RTL simulation",
    },
    ToolSpec {
        name: "fpga.program_hil",
        risk: ToolRiskClass::HardwareMutating,
        description: "Program volatile SRAM bitstream on authorized HIL target",
    },
    ToolSpec {
        name: "fpga.flash_nvm",
        risk: ToolRiskClass::SiliconFlash,
        description: "Write persistent non-volatile configuration flash",
    },
];

/// Looks up a registered tool specification by canonical name.
#[must_use]
pub fn lookup_tool(name: &str) -> Option<ToolSpec> {
    FPGA_MCP_TOOLS.iter().copied().find(|t| t.name == name)
}

/// Escapes arbitrary text into a safe JSON string literal body.
#[must_use]
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Top-level JSON-RPC field slice extracted by the string-aware scanner.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TopLevelField<'a> {
    key: &'a str,
    raw_value: &'a str,
}

/// Parsed MCP JSON-RPC 2.0 request envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcRequest<'a> {
    /// Request identifier literal (string or unsigned integer).
    pub id_raw: &'a str,
    /// JSON-RPC method string (`initialize`, `tools/list`, `tools/call`).
    pub method: &'a str,
    /// Optional raw `params` object slice.
    pub params_raw: Option<&'a str>,
}

fn validate_frame_bytes_and_depth(raw: &str) -> Result<(), McpError> {
    if raw.len() > MAX_RPC_FRAME_BYTES {
        return Err(McpError::FrameTooLarge);
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7F {
            return Err(McpError::InvalidJson);
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => {
                    depth = depth.checked_add(1).ok_or(McpError::NestingTooDeep)?;
                    if depth > MAX_JSON_DEPTH {
                        return Err(McpError::NestingTooDeep);
                    }
                }
                b'}' | b']' => {
                    depth = depth.checked_sub(1).ok_or(McpError::InvalidJson)?;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_str || escaped || depth != 0 {
        return Err(McpError::InvalidJson);
    }
    Ok(())
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_string_end(bytes: &[u8], start_quote: usize) -> Result<usize, McpError> {
    if start_quote >= bytes.len() || bytes[start_quote] != b'"' {
        return Err(McpError::InvalidJson);
    }
    let mut i = start_quote + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(McpError::InvalidJson)
}

fn parse_value_end(bytes: &[u8], start: usize) -> Result<usize, McpError> {
    if start >= bytes.len() {
        return Err(McpError::InvalidJson);
    }
    match bytes[start] {
        b'"' => parse_string_end(bytes, start),
        b'{' | b'[' => {
            let mut i = start + 1;
            let mut depth = 1usize;
            let mut in_str = false;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Ok(i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            Err(McpError::InvalidJson)
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                i += 1;
            }
            if i == start {
                return Err(McpError::InvalidJson);
            }
            Ok(i)
        }
    }
}

fn scan_object_fields(raw: &str) -> Result<Vec<TopLevelField<'_>>, McpError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'{' || bytes[bytes.len() - 1] != b'}' {
        return Err(McpError::InvalidJson);
    }
    let inner_end = bytes.len() - 1;
    let mut i = skip_ws(bytes, 1);
    let mut fields: Vec<TopLevelField<'_>> = Vec::new();
    if i == inner_end {
        return Ok(fields);
    }
    loop {
        if i >= inner_end || bytes[i] != b'"' {
            return Err(McpError::InvalidJson);
        }
        let key_end = parse_string_end(bytes, i)?;
        let key = &trimmed[i + 1..key_end - 1];
        if fields.iter().any(|f| f.key == key) {
            return Err(McpError::DuplicateKey);
        }
        i = skip_ws(bytes, key_end);
        if i >= inner_end || bytes[i] != b':' {
            return Err(McpError::InvalidJson);
        }
        i = skip_ws(bytes, i + 1);
        let val_end = parse_value_end(bytes, i)?;
        if val_end > inner_end {
            return Err(McpError::InvalidJson);
        }
        fields.push(TopLevelField {
            key,
            raw_value: trimmed[i..val_end].trim(),
        });
        i = skip_ws(bytes, val_end);
        if i == inner_end {
            break;
        }
        if bytes[i] != b',' {
            return Err(McpError::InvalidJson);
        }
        i = skip_ws(bytes, i + 1);
    }
    Ok(fields)
}

fn strip_plain_json_str(raw: &str) -> Result<&str, McpError> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(McpError::InvalidJson);
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\\') || inner.contains('"') {
        return Err(McpError::InvalidJson);
    }
    Ok(inner)
}

/// Parses and validates a single MCP JSON-RPC 2.0 request frame.
pub fn parse_rpc_request(raw: &str) -> Result<RpcRequest<'_>, McpError> {
    validate_frame_bytes_and_depth(raw)?;
    let fields = scan_object_fields(raw)?;
    let mut jsonrpc = None;
    let mut id_raw = None;
    let mut method = None;
    let mut params_raw = None;

    for f in fields {
        match f.key {
            "jsonrpc" => jsonrpc = Some(strip_plain_json_str(f.raw_value)?),
            "id" => id_raw = Some(f.raw_value),
            "method" => method = Some(strip_plain_json_str(f.raw_value)?),
            "params" => {
                if f.raw_value.len() > MAX_TOOL_ARGS_BYTES {
                    return Err(McpError::ArgsTooLarge);
                }
                params_raw = Some(f.raw_value);
            }
            _ => {}
        }
    }

    if jsonrpc != Some("2.0") {
        return Err(McpError::InvalidVersion);
    }
    let id = id_raw.ok_or(McpError::InvalidJson)?;
    let id_ok = if id.starts_with('"') {
        strip_plain_json_str(id).is_ok()
    } else {
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
    };
    if !id_ok {
        return Err(McpError::InvalidJson);
    }
    let method_name = method.ok_or(McpError::UnknownMethod)?;
    Ok(RpcRequest {
        id_raw: id,
        method: method_name,
        params_raw,
    })
}

/// Structured outcome of dispatching a single MCP JSON-RPC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// Successful JSON-RPC response payload.
    Ok {
        /// Serialized JSON-RPC 2.0 response string.
        response_json: String,
    },
    /// Tool execution was authorized and targets live hardware (not attached).
    HardwareBlocked {
        /// Serialized JSON-RPC 2.0 error response string.
        response_json: String,
    },
}

fn format_error_json(id_raw: &str, code: i32, msg: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_raw},\"error\":{{\"code\":{code},\"message\":\"{}\"}}}}",
        escape_json_str(msg)
    )
}

/// Dispatches an MCP JSON-RPC 2.0 request under Ungate consent and revocation.
pub fn dispatch_rpc(
    raw: &str,
    consent: ToolConsent,
    now_ms: u64,
    hil_available: bool,
    latch: &AtomicRevocationLatch,
) -> Result<DispatchOutcome, McpError> {
    let req = parse_rpc_request(raw)?;
    match req.method {
        "initialize" => {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2025-03-26\",\"serverInfo\":{{\"name\":\"elysian-fpga-mcp\",\"version\":\"0.1.0-alpha.1\"}}}}}}",
                req.id_raw
            );
            Ok(DispatchOutcome::Ok {
                response_json: resp,
            })
        }
        "tools/list" => {
            let mut items = String::new();
            for (idx, t) in FPGA_MCP_TOOLS.iter().enumerate() {
                if idx > 0 {
                    items.push(',');
                }
                items.push_str(&format!(
                    "{{\"name\":\"{}\",\"description\":\"{}\"}}",
                    escape_json_str(t.name),
                    escape_json_str(t.description)
                ));
            }
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{items}]}}}}",
                req.id_raw
            );
            Ok(DispatchOutcome::Ok {
                response_json: resp,
            })
        }
        "tools/call" => {
            let params_str = req.params_raw.ok_or(McpError::InvalidJson)?;
            let fields = scan_object_fields(params_str)?;
            let name = fields
                .iter()
                .find(|f| f.key == "name")
                .map(|f| strip_plain_json_str(f.raw_value))
                .transpose()?
                .ok_or(McpError::UnknownTool)?;
            let spec = lookup_tool(name).ok_or(McpError::UnknownTool)?;
            authorize_tool(spec.risk, consent, now_ms, latch)?;

            if let Some(args_field) = fields.iter().find(|f| f.key == "arguments") {
                if args_field.raw_value.len() > MAX_TOOL_ARGS_BYTES {
                    return Err(McpError::ArgsTooLarge);
                }
                let args = scan_object_fields(args_field.raw_value)?;
                if let Some(pf) = args.iter().find(|f| f.key == "project_path") {
                    let p = strip_plain_json_str(pf.raw_value)?;
                    if !is_safe_project_path(p) {
                        return Err(McpError::InvalidPath);
                    }
                }
                if let Some(part_f) = args.iter().find(|f| f.key == "part") {
                    let part = strip_plain_json_str(part_f.raw_value)?;
                    if !is_safe_identifier(part) {
                        return Err(McpError::InvalidPath);
                    }
                }
            }

            if matches!(
                spec.risk,
                ToolRiskClass::HardwareMutating | ToolRiskClass::SiliconFlash
            ) && !hil_available
            {
                return Ok(DispatchOutcome::HardwareBlocked {
                    response_json: format_error_json(
                        req.id_raw,
                        -32010,
                        "[hardware-blocked] physical FPGA/HIL target unavailable",
                    ),
                });
            }

            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tool\":\"{}\",\"status\":\"ok\"}}}}",
                req.id_raw,
                escape_json_str(spec.name)
            );
            Ok(DispatchOutcome::Ok {
                response_json: resp,
            })
        }
        _ => Err(McpError::UnknownMethod),
    }
}
