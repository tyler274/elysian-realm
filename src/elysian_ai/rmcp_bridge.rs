//! Offline `rmcp`-compatible JSON-RPC 2.0 bridge uniting `elysian-ai`
//! (Qwen4 chat + Qwen3-TTS + backend status) with [`crate::live_ai::mcp_offline`].

use crate::elysian_ai::backend::InferenceBackend;
use crate::elysian_ai::qwen3_tts::{Qwen3TtsConfig, encode_wav_pcm16_le, synthesize_speech};
use crate::elysian_ai::qwen4_chat::{ChatRole, ChatSession, Qwen4Config};
use crate::json::{self, Value};
use crate::live_ai::mcp_offline::{MCP_PROTOCOL_VERSION, OptionIndex, handle_mcp_request};

/// Server name advertised by the unified offline AI MCP endpoint.
pub const AI_MCP_SERVER_NAME: &str = "elysian-ai-rmcp-offline";

fn rpc_ok(id: Value, result: Value) -> Value {
    Value::obj([
        ("jsonrpc", Value::str("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    Value::obj([
        ("jsonrpc", Value::str("2.0")),
        ("id", id),
        (
            "error",
            Value::obj([("code", Value::Int(code)), ("message", Value::str(message))]),
        ),
    ])
}

fn tool_def(name: &'static str, description: &'static str) -> Value {
    Value::obj([
        ("name", Value::str(name)),
        ("description", Value::str(description)),
    ])
}

/// Handles one JSON-RPC 2.0 request for the offline LiveUSB `rmcp` server.
pub fn handle_ai_mcp_request<B: InferenceBackend>(
    backend: &mut B,
    index: &OptionIndex,
    raw_json: &str,
) -> Value {
    let Ok(parsed) = json::parse(raw_json) else {
        return rpc_err(Value::Null, -32700, "parse error");
    };
    let Some(obj) = parsed.as_object() else {
        return rpc_err(Value::Null, -32600, "invalid request");
    };
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return rpc_err(id, -32600, "missing method");
    };

    match method {
        "initialize" => rpc_ok(
            id,
            Value::obj([
                ("protocolVersion", Value::str(MCP_PROTOCOL_VERSION)),
                (
                    "serverInfo",
                    Value::obj([
                        ("name", Value::str(AI_MCP_SERVER_NAME)),
                        ("version", Value::str(crate::VERSION)),
                    ]),
                ),
            ]),
        ),
        "tools/list" => rpc_ok(
            id,
            Value::obj([(
                "tools",
                Value::Array(vec![
                    tool_def(
                        "ai_chat",
                        "Run offline Qwen4 chat grounded in NixOS option index",
                    ),
                    tool_def(
                        "ai_tts_cue",
                        "Synthesize offline Qwen3-TTS PCM-16LE WAV cue",
                    ),
                    tool_def(
                        "ai_backend_status",
                        "Inspect active inference backend capabilities",
                    ),
                    tool_def(
                        "search_options",
                        "Search offline NixOS/Elysian option catalog",
                    ),
                    tool_def(
                        "get_option",
                        "Get exact offline NixOS/Elysian option metadata",
                    ),
                ]),
            )]),
        ),
        "tools/call" => {
            let params = obj.get("params").and_then(Value::as_object);
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = params
                .and_then(|p| p.get("arguments"))
                .and_then(Value::as_object);
            match name {
                "ai_chat" => {
                    let prompt = args
                        .and_then(|a| a.get("prompt"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let mut sess = ChatSession::new(Qwen4Config::default());
                    if sess.push_message(ChatRole::User, prompt).is_err() {
                        return rpc_err(id, -32602, "prompt exceeds context budget");
                    }
                    match sess.respond(backend, index) {
                        Ok(resp) => rpc_ok(
                            id,
                            Value::obj([
                                ("text", Value::str(resp.text)),
                                ("backend", Value::str(format!("{:?}", resp.backend_used))),
                                ("tokensGenerated", Value::Int(resp.tokens_generated as i64)),
                                ("toolHits", Value::Int(resp.tool_hits as i64)),
                            ]),
                        ),
                        Err(e) => rpc_err(id, -32000, &format!("chat error: {e:?}")),
                    }
                }
                "ai_tts_cue" => {
                    let text = args
                        .and_then(|a| a.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    match synthesize_speech(backend, &Qwen3TtsConfig::default(), text) {
                        Ok(frame) => {
                            let wav = encode_wav_pcm16_le(&frame);
                            rpc_ok(
                                id,
                                Value::obj([
                                    ("sampleRateHz", Value::Int(frame.sample_rate_hz as i64)),
                                    ("channels", Value::Int(frame.channels as i64)),
                                    ("sampleCount", Value::Int(frame.samples.len() as i64)),
                                    ("wavBytes", Value::Int(wav.len() as i64)),
                                ]),
                            )
                        }
                        Err(e) => rpc_err(id, -32602, &format!("tts error: {e:?}")),
                    }
                }
                "ai_backend_status" => {
                    let caps = backend.caps();
                    rpc_ok(
                        id,
                        Value::obj([
                            ("kind", Value::str(format!("{:?}", backend.kind()))),
                            ("available", Value::Bool(backend.is_available())),
                            (
                                "maxVramBytes",
                                Value::Int(caps.max_vram_bytes.min(i64::MAX as u64) as i64),
                            ),
                            ("supportsInt4", Value::Bool(caps.supports_int4)),
                            ("supportsCoopMatrix", Value::Bool(caps.supports_coop_matrix)),
                        ]),
                    )
                }
                _ => handle_mcp_request(index, raw_json),
            }
        }
        _ => handle_mcp_request(index, raw_json),
    }
}
