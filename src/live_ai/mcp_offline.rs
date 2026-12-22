//! Pure-Rust offline NixOS / Elysian option indexer and MCP JSON-RPC dispatcher.
//!
//! Provides `elysian-mcp-nixos-offline` with zero network, Ollama, or C++ core
//! dependencies. Reuses [`crate::json`] for strict request parsing and output.

use crate::json::{self, Value};
use crate::profiles::PROFILES;

/// MCP protocol version advertised by `elysian-mcp-nixos-offline`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Server name advertised in MCP `initialize` responses.
pub const MCP_SERVER_NAME: &str = "elysian-mcp-nixos-offline";

/// Indexed NixOS / Elysian configuration option entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionEntry {
    /// Fully qualified attribute path (e.g. `elysian.boot.usePhiLia093`).
    pub name: String,
    /// NixOS option type description.
    pub option_type: String,
    /// Default value formatted as a string.
    pub default_value: String,
    /// Concise human-readable description.
    pub description: String,
    /// Source repository/module tag.
    pub source: String,
}

/// Offline in-memory option catalog supporting prefix, exact, and substring search.
#[derive(Debug, Clone, Default)]
pub struct OptionIndex {
    entries: Vec<OptionEntry>,
}

impl OptionIndex {
    /// Construct an empty option index.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Construct the built-in offline Elysia / `PhiLia093` / Cyrene option index.
    #[must_use]
    pub fn builtin_elysian() -> Self {
        let mut idx = Self::new();
        idx.insert(OptionEntry {
            name: "elysian.boot.usePhiLia093".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Opt-in PhiLia093 UEFI Boot-on-ZFS Stage-1 selector (derived from Edera Sprout, Apache-2.0; remains false by default; legacy alias cyrene.boot.useSprout).".into(),
            source: "elysian-realm/nixos".into(),
        });
        idx.insert(OptionEntry {
            name: "cyrene.boot.useSprout".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Legacy compatibility alias for elysian.boot.usePhiLia093 (remains false by default).".into(),
            source: "elysian-realm/nixos".into(),
        });
        idx.insert(OptionEntry {
            name: "hardware.elysian.scheduler.profile".into(),
            option_type: "enum [\"default\", \"balanced\", \"performance\", \"powersave\", \"rt-isolated\", \"gaming-x3d\"]".into(),
            default_value: "\"balanced\"".into(),
            description: "Selects firmware-assisted asymmetric scheduler profile; rt-isolated requires easEnable = false.".into(),
            source: "modules/nixos/elysian-scheduler.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "hardware.elysian.scheduler.easEnable".into(),
            option_type: "bool".into(),
            default_value: "true".into(),
            description:
                "Enables Energy-Aware Scheduling delta-E placement (must be false for rt-isolated)."
                    .into(),
            source: "modules/nixos/elysian-scheduler.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.enable".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Enables the zero-Ollama offline LiveUSB AI assistant and option indexer."
                .into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.offlineMcp.enable".into(),
            option_type: "bool".into(),
            default_value: "true".into(),
            description: "Enables pure-Rust elysian-mcp-nixos-offline option query server.".into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.accessibility.wcagAaa".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Activates WCAG AAA (>= 7:1) high-contrast console/TUI palette.".into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.accessibility.speech".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Enables screen-reader/speech cue announcements in the LiveUSB installer."
                .into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.accessibility.brltty".into(),
            option_type: "bool".into(),
            default_value: "false".into(),
            description: "Enables BRLTTY Braille display formatting and service support.".into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "services.elysianLiveIsoAi.installGuard.requireSerialAndWwn".into(),
            option_type: "bool".into(),
            default_value: "true".into(),
            description:
                "Requires exact target disk serial and WWN confirmation before destructive writes."
                    .into(),
            source: "modules/nixos/cyrene-live-iso-ai.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "cyrene.liveUsb.elysiaDemoEfi".into(),
            option_type: "nullOr path".into(),
            default_value: "null".into(),
            description: "Optional Elysia + PhiLia093 demo EFI binary staged at /EFI/elysia/."
                .into(),
            source: "modules/nixos/live-usb.nix".into(),
        });
        idx.insert(OptionEntry {
            name: "boot.zfs.requestEncryptionCredentials".into(),
            option_type: "bool".into(),
            default_value: "true".into(),
            description:
                "Prompts for native ZFS aes-256-gcm root dataset encryption credentials at boot."
                    .into(),
            source: "nixpkgs/nixos".into(),
        });
        idx
    }

    /// Insert an option entry into the index.
    pub fn insert(&mut self, entry: OptionEntry) {
        self.entries.push(entry);
    }

    /// Total number of indexed options.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no options are indexed.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exact lookup by fully qualified option name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&OptionEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Case-insensitive substring search over option name and description.
    #[must_use]
    pub fn search(&self, query: &str, limit: usize) -> Vec<&OptionEntry> {
        let q = query.trim().to_ascii_lowercase();
        let cap = limit.clamp(1, 50);
        self.entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.name.to_ascii_lowercase().contains(&q)
                    || e.description.to_ascii_lowercase().contains(&q)
            })
            .take(cap)
            .collect()
    }
}

fn json_error(id: Value, code: i64, message: &str) -> Value {
    Value::obj([
        ("jsonrpc", Value::str("2.0")),
        ("id", id),
        (
            "error",
            Value::obj([("code", Value::Int(code)), ("message", Value::str(message))]),
        ),
    ])
}

fn json_result(id: Value, result: Value) -> Value {
    Value::obj([
        ("jsonrpc", Value::str("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn entry_to_json(entry: &OptionEntry) -> Value {
    Value::obj([
        ("name", Value::str(&entry.name)),
        ("type", Value::str(&entry.option_type)),
        ("default", Value::str(&entry.default_value)),
        ("description", Value::str(&entry.description)),
        ("source", Value::str(&entry.source)),
    ])
}

/// Handle one offline JSON-RPC 2.0 MCP request line against `index`.
#[must_use]
pub fn handle_mcp_request(index: &OptionIndex, request_json: &str) -> Value {
    let Ok(parsed) = json::parse(request_json) else {
        return json_error(Value::Null, -32700, "parse error");
    };
    let Some(obj) = parsed.as_object() else {
        return json_error(Value::Null, -32600, "invalid request");
    };
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return json_error(id, -32600, "missing method");
    };

    match method {
        "initialize" => json_result(
            id,
            Value::obj([
                ("protocolVersion", Value::str(MCP_PROTOCOL_VERSION)),
                (
                    "serverInfo",
                    Value::obj([
                        ("name", Value::str(MCP_SERVER_NAME)),
                        ("version", Value::str(crate::VERSION)),
                    ]),
                ),
                ("capabilities", Value::obj([("tools", Value::obj([]))])),
            ]),
        ),
        "tools/list" => json_result(
            id,
            Value::obj([(
                "tools",
                Value::Array(vec![
                    Value::obj([
                        ("name", Value::str("search_options")),
                        (
                            "description",
                            Value::str("Offline search over indexed NixOS/Elysian options."),
                        ),
                    ]),
                    Value::obj([
                        ("name", Value::str("get_option")),
                        (
                            "description",
                            Value::str("Exact offline lookup for one NixOS/Elysian option."),
                        ),
                    ]),
                    Value::obj([
                        ("name", Value::str("list_profiles")),
                        (
                            "description",
                            Value::str("List declarative Elysian-Realm hardware profiles."),
                        ),
                    ]),
                ]),
            )]),
        ),
        "tools/call" => {
            let Some(params) = obj.get("params").and_then(Value::as_object) else {
                return json_error(id, -32602, "missing params");
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return json_error(id, -32602, "missing tool name");
            };
            let args = params.get("arguments").and_then(Value::as_object);
            match tool_name {
                "search_options" => {
                    let query = args
                        .and_then(|a| a.get("query"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let limit = args
                        .and_then(|a| a.get("limit"))
                        .and_then(Value::as_i64)
                        .unwrap_or(10)
                        .clamp(1, 50) as usize;
                    let hits = index
                        .search(query, limit)
                        .into_iter()
                        .map(entry_to_json)
                        .collect();
                    json_result(id, Value::obj([("options", Value::Array(hits))]))
                }
                "get_option" => {
                    let Some(name) = args.and_then(|a| a.get("name")).and_then(Value::as_str)
                    else {
                        return json_error(id, -32602, "missing option name");
                    };
                    match index.get(name) {
                        Some(entry) => json_result(id, entry_to_json(entry)),
                        None => json_error(id, -32004, "option not found"),
                    }
                }
                "list_profiles" => {
                    let profiles = PROFILES
                        .iter()
                        .map(|p| {
                            Value::obj([
                                ("name", Value::str(p.name)),
                                ("description", Value::str(p.description)),
                            ])
                        })
                        .collect();
                    json_result(id, Value::obj([("profiles", Value::Array(profiles))]))
                }
                _ => json_error(id, -32601, "unknown tool"),
            }
        }
        _ => json_error(id, -32601, "method not found"),
    }
}
