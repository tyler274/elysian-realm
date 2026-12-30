//! Integration with `elysian-antt-bridge` for clean-cache `antt-core` rechecks
//! and bounded `antt-lsp` diagnostic JSON-RPC 2.0 framing.

use elysian_antt_bridge::{
    AnttProject, AtomicAnttLatch, AxiomPolicy, CacheConfig, ShowReport, decode_lsp_frame,
    encode_lsp_frame, is_valid_json_rpc_id, json_escape, parse_show_output, validate_cache_config,
    validate_project, verify_show_policy,
};

use crate::RattleError;

/// Runs an isolated clean-cache `antt-core --show` verification gate through
/// `elysian-antt-bridge`, absorbing any failure permanently into `latch`.
pub fn verify_rattle_with_antt(
    cache_cfg: &CacheConfig,
    project: &AnttProject,
    show_output: &str,
    policy: &AxiomPolicy,
    latch: &AtomicAnttLatch,
) -> Result<ShowReport, RattleError> {
    if !latch.try_enter() {
        return Err(RattleError::Faulted);
    }
    let res = (|| -> Result<ShowReport, RattleError> {
        validate_cache_config(cache_cfg)?;
        validate_project(project)?;
        let report = parse_show_output(show_output)?;
        verify_show_policy(&report, policy)?;
        Ok(report)
    })();
    if res.is_err() {
        latch.trip_fault();
    }
    latch.leave();
    res
}

/// Encodes a bounded `antt-lsp` JSON-RPC 2.0 diagnostic error frame for `err`.
pub fn build_antt_lsp_diagnostics(
    request_id: &str,
    uri: &str,
    err: &RattleError,
) -> Result<Vec<u8>, RattleError> {
    if !is_valid_json_rpc_id(request_id) {
        return Err(RattleError::Antt("invalid JSON-RPC request id".into()));
    }
    let escaped_uri = json_escape(uri);
    let escaped_msg = json_escape(&err.to_string());
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{request_id},\"result\":{{\"uri\":\"{escaped_uri}\",\"diagnostics\":[{{\"severity\":1,\"source\":\"elynix-rattle\",\"message\":\"{escaped_msg}\"}}]}}}}"
    );
    Ok(encode_lsp_frame(&body)?)
}

/// Decodes and bounds-checks an `antt-lsp` JSON-RPC 2.0 frame, returning its body.
pub fn parse_antt_lsp_frame(raw: &[u8]) -> Result<String, RattleError> {
    let (body, _consumed) = decode_lsp_frame(raw)?;
    Ok(body.to_string())
}
