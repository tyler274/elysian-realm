//! Pure-Rust Voicebox-style local TTS daemon codecs, DNS-rebinding/CSRF
//! protection, voice-cloning consent gates, and `24 kHz -> 48 kHz` resampling.

use crate::tts_registry::TtsEngineRegistry;

/// MCP voice tools exposed by the local daemon.
pub const MCP_VOICE_TOOLS: [&str; 4] = ["speak", "list_voices", "design_voice", "dictate"];

/// Errors returned by local voice daemon request parsing or security checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonError {
    /// Request `Host` header failed the strict loopback allowlist (DNS-rebinding defense).
    ForbiddenHost,
    /// Request `Origin` header failed the strict loopback allowlist (CSRF defense).
    ForbiddenOrigin,
    /// Zero-shot voice cloning lacked explicit signed consent or matching owner UID.
    CloneConsentRequired,
    /// Malformed or incomplete `/v1/audio/speech` JSON payload.
    InvalidRequest,
}

/// Parsed OpenAI-compatible `POST /v1/audio/speech` request.
#[derive(Debug, Clone, PartialEq)]
pub struct SpeechRequest {
    /// Requested model ID (`qwen3-tts`, `omnivoice`, or `kokoro-82m`).
    pub model: String,
    /// Input utterance text.
    pub input: String,
    /// Requested voice profile ID.
    pub voice: String,
    /// Requested audio format (`pcm`, `wav`, etc., defaults to `pcm`).
    pub response_format: String,
}

/// Return `true` if `host` (with optional `:PORT`) is strictly a loopback address:
/// `127.0.0.1`, `[::1]`, or `localhost`.
#[must_use]
pub fn is_allowed_loopback_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    for &b in host.as_bytes() {
        if !b.is_ascii()
            || b.is_ascii_control()
            || matches!(
                b,
                b'@' | b'/' | b'\\' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n'
            )
        {
            return false;
        }
    }

    let (addr, port_opt) = if let Some(rest) = host.strip_prefix("[::1]") {
        if rest.is_empty() {
            ("[::1]", None)
        } else if let Some(p) = rest.strip_prefix(':') {
            ("[::1]", Some(p))
        } else {
            return false;
        }
    } else if let Some((a, p)) = host.split_once(':') {
        (a, Some(p))
    } else {
        (host, None)
    };

    let addr_ok = addr == "127.0.0.1" || addr == "[::1]" || addr == "localhost";
    if !addr_ok {
        return false;
    }

    match port_opt {
        None => true,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            matches!(p.parse::<u16>(), Ok(1..=u16::MAX))
        }
    }
}

/// Return `true` if an optional HTTP `Origin` header is absent (non-browser
/// local client) or points strictly to a loopback HTTP/HTTPS origin.
#[must_use]
pub fn is_allowed_loopback_origin(origin: Option<&str>) -> bool {
    let Some(raw) = origin else {
        return true;
    };
    let host_part = if let Some(rest) = raw.strip_prefix("http://") {
        rest
    } else if let Some(rest) = raw.strip_prefix("https://") {
        rest
    } else {
        return false;
    };
    is_allowed_loopback_host(host_part)
}

/// Validate both `Host` and optional `Origin` headers against loopback allowlists.
pub fn validate_loopback_headers(host: &str, origin: Option<&str>) -> Result<(), DaemonError> {
    if !is_allowed_loopback_host(host) {
        return Err(DaemonError::ForbiddenHost);
    }
    if !is_allowed_loopback_origin(origin) {
        return Err(DaemonError::ForbiddenOrigin);
    }
    Ok(())
}

/// Authorization request for zero-shot voice cloning on a saved profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceCloneRequest {
    /// UID that owns the target voice profile.
    pub profile_owner_uid: u32,
    /// UID of the caller requesting cloning.
    pub caller_uid: u32,
    /// Whether explicit cloning consent was signed by the speaker/owner.
    pub explicit_consent_signed: bool,
    /// Length of the non-empty consent attestation token (bytes).
    pub consent_token_len: usize,
}

/// Enforce fail-closed profile ownership and explicit consent for voice cloning.
pub const fn authorize_voice_clone(req: VoiceCloneRequest) -> Result<(), DaemonError> {
    if !req.explicit_consent_signed
        || req.consent_token_len == 0
        || req.profile_owner_uid != req.caller_uid
    {
        return Err(DaemonError::CloneConsentRequired);
    }
    Ok(())
}

/// Extract a JSON string value for `"key"` from a flat OpenAI-compatible payload.
fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\"");
    let start = body.find(&pattern)?;
    let after_key = body[start + pattern.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;

    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            let esc = chars.next()?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    None
}

/// Parse an OpenAI-compatible `POST /v1/audio/speech` JSON payload.
pub fn parse_speech_request(body: &str) -> Result<SpeechRequest, DaemonError> {
    let model = extract_json_string(body, "model").ok_or(DaemonError::InvalidRequest)?;
    let input = extract_json_string(body, "input").ok_or(DaemonError::InvalidRequest)?;
    let voice = extract_json_string(body, "voice").ok_or(DaemonError::InvalidRequest)?;
    if model.is_empty() || input.is_empty() || voice.is_empty() {
        return Err(DaemonError::InvalidRequest);
    }
    let response_format =
        extract_json_string(body, "response_format").unwrap_or_else(|| "pcm".to_string());
    Ok(SpeechRequest {
        model,
        input,
        voice,
        response_format,
    })
}

/// Render an OpenAI-compatible `GET /v1/models` JSON response reflecting the
/// registry's current license opt-in state.
#[must_use]
pub fn format_models_response(registry: TtsEngineRegistry) -> String {
    let models = registry.permitted_models();
    let mut out = String::from("{\"object\":\"list\",\"data\":[");
    for (idx, meta) in models.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":\"");
        out.push_str(meta.model_id);
        out.push_str("\",\"object\":\"model\",\"owned_by\":\"elysian\"}");
    }
    out.push_str("]}");
    out
}

/// Upsample mono PCM-16LE audio from `24 kHz` to `48 kHz` (PipeWire native rate)
/// using overflow-free linear interpolation (`out.len() == input.len() * 2`).
#[must_use]
pub fn resample_24k_to_48k_linear(input: &[i16]) -> Vec<i16> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(2));
    for i in 0..input.len() {
        let cur = input[i];
        out.push(cur);
        let next = if i + 1 < input.len() {
            input[i + 1]
        } else {
            cur
        };
        let mid = ((cur as i32) + (next as i32)) / 2;
        out.push(mid as i16);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_origin_block_dns_rebinding_and_csrf() {
        assert!(validate_loopback_headers("127.0.0.1", None).is_ok());
        assert!(validate_loopback_headers("127.0.0.1:8787", Some("http://localhost:8787")).is_ok());
        assert!(validate_loopback_headers("[::1]:8080", Some("http://[::1]:8080")).is_ok());
        assert!(validate_loopback_headers("localhost", Some("https://127.0.0.1")).is_ok());

        for bad_host in [
            "evil.com",
            "127.0.0.1.evil.com",
            "localhost.attacker.io",
            "0.0.0.0:8787",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "user@127.0.0.1",
            "127.0.0.1/path",
        ] {
            assert_eq!(
                validate_loopback_headers(bad_host, None),
                Err(DaemonError::ForbiddenHost)
            );
        }
        assert_eq!(
            validate_loopback_headers("127.0.0.1:8787", Some("https://evil.com")),
            Err(DaemonError::ForbiddenOrigin)
        );
    }

    #[test]
    fn speech_codec_models_consent_and_resampler() {
        let body = r#"{"model":"qwen3-tts","input":"Hello\nworld","voice":"aria"}"#;
        let req = parse_speech_request(body).unwrap();
        assert_eq!(req.model, "qwen3-tts");
        assert_eq!(req.input, "Hello\nworld");
        assert_eq!(req.voice, "aria");
        assert_eq!(req.response_format, "pcm");
        assert_eq!(
            parse_speech_request(r#"{"model":"","input":"x","voice":"a"}"#),
            Err(DaemonError::InvalidRequest)
        );

        let non_comm_models = format_models_response(TtsEngineRegistry::default());
        assert!(non_comm_models.contains("\"qwen3-tts\""));
        assert!(non_comm_models.contains("\"omnivoice\""));
        assert!(non_comm_models.contains("\"kokoro-82m\""));

        let comm_models = format_models_response(TtsEngineRegistry {
            profile: crate::tts_registry::DistributionProfile::Commercial,
            ..TtsEngineRegistry::default()
        });
        assert!(comm_models.contains("\"qwen3-tts\""));
        assert!(comm_models.contains("\"kokoro-82m\""));
        assert!(!comm_models.contains("\"omnivoice\""));
        assert_eq!(MCP_VOICE_TOOLS.len(), 4);

        let ok_clone = VoiceCloneRequest {
            profile_owner_uid: 1000,
            caller_uid: 1000,
            explicit_consent_signed: true,
            consent_token_len: 32,
        };
        assert_eq!(authorize_voice_clone(ok_clone), Ok(()));
        assert_eq!(
            authorize_voice_clone(VoiceCloneRequest {
                explicit_consent_signed: false,
                ..ok_clone
            }),
            Err(DaemonError::CloneConsentRequired)
        );
        assert_eq!(
            authorize_voice_clone(VoiceCloneRequest {
                caller_uid: 1001,
                ..ok_clone
            }),
            Err(DaemonError::CloneConsentRequired)
        );

        let pcm = resample_24k_to_48k_linear(&[0, 1000, -1000, 1000]);
        assert_eq!(pcm, vec![0, 500, 1000, 0, -1000, 0, 1000, 1000]);
        assert_eq!(resample_24k_to_48k_linear(&[]), Vec::<i16>::new());
    }
}
