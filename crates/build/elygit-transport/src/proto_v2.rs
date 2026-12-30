// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Git Wire Protocol v2 capability negotiation, `ls-refs`, and `fetch` codecs.

use crate::TransportError;
use crate::pktline::{PktFrame, SidebandChannel, decode_sideband_payload, encode_pkt_stream};
use elygit_core::object::{HashAlgo, ObjectId};
use elygit_core::refs::validate_refname;

/// Negotiated Git Wire Protocol v2 server capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtoV2Caps {
    /// Optional server agent string (`agent=...`).
    pub agent: Option<String>,
    /// True if server advertised `ls-refs`.
    pub ls_refs: bool,
    /// True if server advertised `fetch`.
    pub fetch: bool,
    /// True if `fetch` includes `shallow`.
    pub fetch_shallow: bool,
    /// True if `fetch` includes `filter`.
    pub fetch_filter: bool,
    /// True if `fetch` includes `wait-for-done`.
    pub fetch_wait_for_done: bool,
    /// Negotiated object hash format (`sha1` default, or `sha256`).
    pub object_format: HashAlgo,
    /// True if server advertised `server-option`.
    pub server_option: bool,
}

impl Default for ProtoV2Caps {
    fn default() -> Self {
        Self {
            agent: None,
            ls_refs: false,
            fetch: false,
            fetch_shallow: false,
            fetch_filter: false,
            fetch_wait_for_done: false,
            object_format: HashAlgo::Sha1,
            server_option: false,
        }
    }
}

/// Parses a decoded Protocol v2 server capability advertisement.
pub fn parse_v2_server_greeting(frames: &[PktFrame]) -> Result<ProtoV2Caps, TransportError> {
    let mut saw_v2 = false;
    let mut caps = ProtoV2Caps::default();

    for frame in frames {
        match frame {
            PktFrame::Flush => break,
            PktFrame::Data(raw) => {
                let text = std::str::from_utf8(raw)
                    .map_err(|_| TransportError::Protocol("non-UTF8 v2 capability line".into()))?;
                let line = text.trim_end_matches('\n');
                if !saw_v2 {
                    if line == "version 2" {
                        saw_v2 = true;
                        continue;
                    }
                    // Allow leading comment lines starting with `# service=...`.
                    if line.starts_with("# ") {
                        continue;
                    }
                    return Err(TransportError::Protocol(format!(
                        "expected 'version 2', got '{line}'"
                    )));
                }
                if line == "ls-refs" || line.starts_with("ls-refs=") {
                    caps.ls_refs = true;
                } else if line == "fetch" {
                    caps.fetch = true;
                } else if let Some(opts) = line.strip_prefix("fetch=") {
                    caps.fetch = true;
                    for tok in opts.split_whitespace() {
                        match tok {
                            "shallow" => caps.fetch_shallow = true,
                            "filter" => caps.fetch_filter = true,
                            "wait-for-done" => caps.fetch_wait_for_done = true,
                            _ => {}
                        }
                    }
                } else if let Some(fmt) = line.strip_prefix("object-format=") {
                    caps.object_format = match fmt {
                        "sha1" => HashAlgo::Sha1,
                        "sha256" => HashAlgo::Sha256,
                        other => {
                            return Err(TransportError::Protocol(format!(
                                "unsupported object-format '{other}'"
                            )));
                        }
                    };
                } else if let Some(agent) = line.strip_prefix("agent=") {
                    caps.agent = Some(agent.to_owned());
                } else if line == "server-option" {
                    caps.server_option = true;
                }
            }
            PktFrame::Delim | PktFrame::ResponseEnd => {
                return Err(TransportError::Protocol(
                    "unexpected delimiter inside v2 capability greeting".into(),
                ));
            }
        }
    }

    if !saw_v2 {
        return Err(TransportError::Protocol(
            "server did not advertise Git Protocol v2".into(),
        ));
    }
    Ok(caps)
}

/// Returns `true` if `s` contains NUL, CR, LF, or any ASCII control byte.
#[must_use]
pub fn has_protocol_control_byte(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Formats a canonical Protocol v2 server capability advertisement.
pub fn format_v2_server_greeting(caps: &ProtoV2Caps) -> Result<Vec<u8>, TransportError> {
    let mut frames = vec![PktFrame::Data(b"version 2\n".to_vec())];
    if let Some(agent) = &caps.agent {
        if has_protocol_control_byte(agent) {
            return Err(TransportError::Protocol(
                "agent string contains control character".into(),
            ));
        }
        frames.push(PktFrame::Data(format!("agent={agent}\n").into_bytes()));
    }
    if caps.ls_refs {
        frames.push(PktFrame::Data(b"ls-refs\n".to_vec()));
    }
    if caps.fetch {
        let mut opts = Vec::new();
        if caps.fetch_shallow {
            opts.push("shallow");
        }
        if caps.fetch_wait_for_done {
            opts.push("wait-for-done");
        }
        if caps.fetch_filter {
            opts.push("filter");
        }
        if opts.is_empty() {
            frames.push(PktFrame::Data(b"fetch\n".to_vec()));
        } else {
            frames.push(PktFrame::Data(
                format!("fetch={}\n", opts.join(" ")).into_bytes(),
            ));
        }
    }
    let fmt = match caps.object_format {
        HashAlgo::Sha1 => "sha1",
        HashAlgo::Sha256 => "sha256",
    };
    frames.push(PktFrame::Data(
        format!("object-format={fmt}\n").into_bytes(),
    ));
    if caps.server_option {
        frames.push(PktFrame::Data(b"server-option\n".to_vec()));
    }
    frames.push(PktFrame::Flush);
    encode_pkt_stream(&frames)
}

/// One advertised ref returned by Protocol v2 `ls-refs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2RefEntry {
    /// Target object ID (`None` for unborn symbolic refs).
    pub oid: Option<ObjectId>,
    /// Validated reference name (`HEAD` or `refs/...`).
    pub name: String,
    /// Optional symbolic ref target (`symref-target:...`).
    pub symref_target: Option<String>,
    /// Optional peeled object ID for annotated tags (`peeled:...`).
    pub peeled: Option<ObjectId>,
}

/// Encodes a Protocol v2 `ls-refs` command request.
pub fn encode_ls_refs_request(
    object_format: HashAlgo,
    peel: bool,
    symrefs: bool,
    unborn: bool,
    ref_prefixes: &[&str],
) -> Result<Vec<u8>, TransportError> {
    let fmt = match object_format {
        HashAlgo::Sha1 => "sha1",
        HashAlgo::Sha256 => "sha256",
    };
    let mut frames = vec![
        PktFrame::Data(b"command=ls-refs\n".to_vec()),
        PktFrame::Data(format!("object-format={fmt}\n").into_bytes()),
        PktFrame::Delim,
    ];
    if peel {
        frames.push(PktFrame::Data(b"peel\n".to_vec()));
    }
    if symrefs {
        frames.push(PktFrame::Data(b"symrefs\n".to_vec()));
    }
    if unborn {
        frames.push(PktFrame::Data(b"unborn\n".to_vec()));
    }
    for prefix in ref_prefixes {
        if has_protocol_control_byte(prefix) {
            return Err(TransportError::Protocol(
                "ref-prefix contains control character".into(),
            ));
        }
        frames.push(PktFrame::Data(
            format!("ref-prefix {prefix}\n").into_bytes(),
        ));
    }
    frames.push(PktFrame::Flush);
    encode_pkt_stream(&frames)
}

/// Parses and validates a Protocol v2 `ls-refs` response.
pub fn parse_ls_refs_response(frames: &[PktFrame]) -> Result<Vec<V2RefEntry>, TransportError> {
    let mut out = Vec::new();
    for frame in frames {
        match frame {
            PktFrame::Flush => break,
            PktFrame::Data(raw) => {
                let text = std::str::from_utf8(raw)
                    .map_err(|_| TransportError::Protocol("non-UTF8 ls-refs line".into()))?;
                let line = text.trim_end_matches('\n');
                let mut parts = line.split(' ');
                let first = parts
                    .next()
                    .ok_or_else(|| TransportError::Protocol("empty ls-refs line".into()))?;
                let name = parts.next().ok_or_else(|| {
                    TransportError::Protocol("ls-refs line missing refname".into())
                })?;
                if name != "HEAD" {
                    validate_refname(name)?;
                }
                let oid = if first == "unborn" {
                    None
                } else {
                    Some(ObjectId::from_hex(first.as_bytes())?)
                };
                let mut symref_target = None;
                let mut peeled = None;
                for attr in parts {
                    if let Some(t) = attr.strip_prefix("symref-target:") {
                        validate_refname(t)?;
                        symref_target = Some(t.to_owned());
                    } else if let Some(p) = attr.strip_prefix("peeled:") {
                        peeled = Some(ObjectId::from_hex(p.as_bytes())?);
                    }
                }
                out.push(V2RefEntry {
                    oid,
                    name: name.to_owned(),
                    symref_target,
                    peeled,
                });
            }
            PktFrame::Delim | PktFrame::ResponseEnd => {
                return Err(TransportError::Protocol(
                    "unexpected delimiter in ls-refs response".into(),
                ));
            }
        }
    }
    Ok(out)
}

/// Encodes a Protocol v2 `fetch` command request.
pub fn encode_fetch_request(
    object_format: HashAlgo,
    wants: &[ObjectId],
    haves: &[ObjectId],
    ofs_delta: bool,
    done: bool,
) -> Result<Vec<u8>, TransportError> {
    if wants.is_empty() {
        return Err(TransportError::Protocol(
            "fetch request requires at least one want OID".into(),
        ));
    }
    let fmt = match object_format {
        HashAlgo::Sha1 => "sha1",
        HashAlgo::Sha256 => "sha256",
    };
    let mut frames = vec![
        PktFrame::Data(b"command=fetch\n".to_vec()),
        PktFrame::Data(format!("object-format={fmt}\n").into_bytes()),
        PktFrame::Delim,
    ];
    if ofs_delta {
        frames.push(PktFrame::Data(b"ofs-delta\n".to_vec()));
    }
    for want in wants {
        frames.push(PktFrame::Data(
            format!("want {}\n", want.to_hex_string()).into_bytes(),
        ));
    }
    for have in haves {
        frames.push(PktFrame::Data(
            format!("have {}\n", have.to_hex_string()).into_bytes(),
        ));
    }
    if done {
        frames.push(PktFrame::Data(b"done\n".to_vec()));
    }
    frames.push(PktFrame::Flush);
    encode_pkt_stream(&frames)
}

/// Demuxed Protocol v2 `fetch` response packfile and progress messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchPackResponse {
    /// Reassembled raw packfile bytes from sideband channel `1`.
    pub pack_bytes: Vec<u8>,
    /// Server progress lines from sideband channel `2`.
    pub progress_messages: Vec<String>,
}

/// Parses a Protocol v2 `fetch` response `packfile` section with sideband-64k
/// demultiplexing, failing closed on sideband channel `3` (server error).
pub fn parse_fetch_packfile_response(
    frames: &[PktFrame],
) -> Result<FetchPackResponse, TransportError> {
    let mut in_packfile = false;
    let mut out = FetchPackResponse::default();

    for frame in frames {
        match frame {
            PktFrame::Flush => break,
            PktFrame::Delim => {}
            PktFrame::ResponseEnd => break,
            PktFrame::Data(raw) => {
                if !in_packfile {
                    if raw == b"packfile\n" {
                        in_packfile = true;
                    }
                    continue;
                }
                let (ch, payload) = decode_sideband_payload(raw)?;
                match ch {
                    SidebandChannel::PackData => out.pack_bytes.extend_from_slice(payload),
                    SidebandChannel::Progress => {
                        out.progress_messages
                            .push(String::from_utf8_lossy(payload).into_owned());
                    }
                    SidebandChannel::Error => {
                        return Err(TransportError::Protocol(format!(
                            "remote error: {}",
                            String::from_utf8_lossy(payload).trim()
                        )));
                    }
                }
            }
        }
    }
    if !in_packfile {
        return Err(TransportError::Protocol(
            "fetch response missing packfile section".into(),
        ));
    }
    Ok(out)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::pktline::{decode_pkt_stream, encode_sideband_frame};

    #[test]
    fn v2_greeting_ls_refs_and_fetch_roundtrip() {
        let caps = ProtoV2Caps {
            agent: Some("elygit/0.1".into()),
            ls_refs: true,
            fetch: true,
            fetch_shallow: true,
            fetch_filter: true,
            fetch_wait_for_done: true,
            object_format: HashAlgo::Sha256,
            server_option: true,
        };
        let wire = format_v2_server_greeting(&caps).unwrap();
        let parsed = parse_v2_server_greeting(&decode_pkt_stream(&wire).unwrap()).unwrap();
        assert_eq!(parsed, caps);

        let oid = ObjectId::Sha256([0x11; 32]);
        let ls_req =
            encode_ls_refs_request(HashAlgo::Sha256, true, true, true, &["refs/heads/"]).unwrap();
        assert!(
            decode_pkt_stream(&ls_req)
                .unwrap()
                .contains(&PktFrame::Delim)
        );

        let ls_resp = encode_pkt_stream(&[
            PktFrame::Data(
                format!(
                    "{} HEAD symref-target:refs/heads/main\n",
                    oid.to_hex_string()
                )
                .into_bytes(),
            ),
            PktFrame::Data(format!("{} refs/heads/main\n", oid.to_hex_string()).into_bytes()),
            PktFrame::Flush,
        ])
        .unwrap();
        let refs = parse_ls_refs_response(&decode_pkt_stream(&ls_resp).unwrap()).unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].symref_target.as_deref(), Some("refs/heads/main"));

        let mut fetch_resp = encode_pkt_stream(&[PktFrame::Data(b"packfile\n".to_vec())]).unwrap();
        fetch_resp.extend_from_slice(
            &encode_sideband_frame(SidebandChannel::Progress, b"counting\n").unwrap(),
        );
        fetch_resp.extend_from_slice(
            &encode_sideband_frame(SidebandChannel::PackData, b"PACKDATA").unwrap(),
        );
        fetch_resp.extend_from_slice(b"0000");
        let pack = parse_fetch_packfile_response(&decode_pkt_stream(&fetch_resp).unwrap()).unwrap();
        assert_eq!(pack.pack_bytes, b"PACKDATA");
        assert_eq!(pack.progress_messages, vec!["counting\n"]);
    }

    #[test]
    fn v2_rejects_control_injection_in_ref_prefixes_and_agent() {
        for bad in [
            "refs/heads/\nwant deadbeef",
            "refs/heads/main\r\n",
            "refs/heads/main\0extra",
            "refs/heads/\x1bmain",
        ] {
            assert!(
                encode_ls_refs_request(HashAlgo::Sha1, false, false, false, &[bad]).is_err(),
                "expected reject for ref-prefix {bad:?}"
            );
        }
        let bad_caps = ProtoV2Caps {
            agent: Some("elygit/0.1\nfetch".into()),
            ..ProtoV2Caps::default()
        };
        assert!(format_v2_server_greeting(&bad_caps).is_err());
    }
}
