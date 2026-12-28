//! Clean-room bounded Varlink service endpoint dispatcher.

use elysian_sysdaemons::{is_valid_account_name, is_valid_hostname};

use crate::cli::{SystemState, json_escape};

/// Maximum accepted Varlink JSON message frame size in bytes.
pub const MAX_VARLINK_MSG_BYTES: usize = 16_384;

/// Varlink interface for login/session inspection.
pub const VARLINK_LOGIN_IFACE: &str = "io.systemd.Login";
/// Varlink interface for hostname inspection.
pub const VARLINK_HOSTNAME_IFACE: &str = "io.systemd.Hostname";
/// Varlink interface for DNS resolution.
pub const VARLINK_RESOLVE_IFACE: &str = "io.systemd.Resolve";
/// Varlink interface for user/group database lookup.
pub const VARLINK_USERDB_IFACE: &str = "io.systemd.UserDatabase";

/// Standard Varlink error: interface not found.
pub const VARLINK_ERR_INTERFACE_NOT_FOUND: &str = "org.varlink.service.InterfaceNotFound";
/// Standard Varlink error: method not found.
pub const VARLINK_ERR_METHOD_NOT_FOUND: &str = "org.varlink.service.MethodNotFound";
/// Standard Varlink error: invalid parameter.
pub const VARLINK_ERR_INVALID_PARAMETER: &str = "org.varlink.service.InvalidParameter";

/// Pure-safe validation predicate for a single Varlink ASCII frame byte.
#[must_use]
pub const fn is_valid_varlink_byte(b: u8) -> bool {
    b >= 0x20 && b != 0x7f
}

/// One decoded Varlink method call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarlinkCall<'a> {
    /// Interface name (e.g. `"io.systemd.Hostname"`).
    pub interface: &'a str,
    /// Method name (e.g. `"Describe"`).
    pub method: &'a str,
    /// Optional single string parameter value.
    pub param: Option<&'a str>,
    /// Whether caller requested fire-and-forget semantics.
    pub oneway: bool,
    /// Whether caller accepts streaming `continues` replies.
    pub more: bool,
}

/// Encoded Varlink JSON reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarlinkReply {
    /// Optional error identifier (`None` on success).
    pub error: Option<&'static str>,
    /// JSON object payload representing parameters or error details.
    pub json: String,
    /// Whether more replies follow.
    pub continues: bool,
}

/// Pure-safe Varlink endpoint dispatcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct VarlinkDispatcher;

impl VarlinkDispatcher {
    /// Construct a new dispatcher.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Dispatch one [`VarlinkCall`] against `state`.
    pub fn call(&self, req: &VarlinkCall<'_>, state: &SystemState) -> Option<VarlinkReply> {
        let total = req
            .interface
            .len()
            .saturating_add(req.method.len())
            .saturating_add(req.param.map_or(0, str::len));
        if total > MAX_VARLINK_MSG_BYTES
            || !req.interface.bytes().all(is_valid_varlink_byte)
            || !req.method.bytes().all(is_valid_varlink_byte)
            || req
                .param
                .is_some_and(|p| !p.bytes().all(is_valid_varlink_byte))
        {
            return if req.oneway {
                None
            } else {
                Some(error_reply(VARLINK_ERR_INVALID_PARAMETER, "frame"))
            };
        }
        if req.oneway {
            return None;
        }
        let reply = match req.interface {
            VARLINK_HOSTNAME_IFACE => match req.method {
                "Describe" => ok_reply(format!(
                    "{{\"StaticHostname\":\"{}\"}}",
                    json_escape(&state.hostname.static_name)
                )),
                _ => error_reply(VARLINK_ERR_METHOD_NOT_FOUND, req.method),
            },
            VARLINK_LOGIN_IFACE => match req.method {
                "ListSeats" => ok_reply("{\"seat\":\"seat0\"}".to_string()),
                _ => error_reply(VARLINK_ERR_METHOD_NOT_FOUND, req.method),
            },
            VARLINK_RESOLVE_IFACE => match req.method {
                "ResolveHostname" => {
                    let Some(name) = req.param else {
                        return Some(error_reply(VARLINK_ERR_INVALID_PARAMETER, "name"));
                    };
                    if !is_valid_hostname(name) {
                        return Some(error_reply(VARLINK_ERR_INVALID_PARAMETER, "name"));
                    }
                    match state.dns_cache.get(name, state.now_ms) {
                        Some(ip) => ok_reply(format!(
                            "{{\"name\":\"{}\",\"address\":\"{}\"}}",
                            json_escape(name),
                            json_escape(ip)
                        )),
                        None => error_reply(VARLINK_ERR_INVALID_PARAMETER, "not_found"),
                    }
                }
                _ => error_reply(VARLINK_ERR_METHOD_NOT_FOUND, req.method),
            },
            VARLINK_USERDB_IFACE => match req.method {
                "GetUserRecord" => {
                    let Some(user) = req.param else {
                        return Some(error_reply(VARLINK_ERR_INVALID_PARAMETER, "userName"));
                    };
                    if !is_valid_account_name(user) {
                        return Some(error_reply(VARLINK_ERR_INVALID_PARAMETER, "userName"));
                    }
                    match state.sysusers.uid(user) {
                        Some(uid) => ok_reply(format!(
                            "{{\"userName\":\"{}\",\"uid\":{uid}}}",
                            json_escape(user)
                        )),
                        None => error_reply(VARLINK_ERR_INVALID_PARAMETER, "not_found"),
                    }
                }
                _ => error_reply(VARLINK_ERR_METHOD_NOT_FOUND, req.method),
            },
            _ => error_reply(VARLINK_ERR_INTERFACE_NOT_FOUND, req.interface),
        };
        Some(reply)
    }
}

fn ok_reply(params: String) -> VarlinkReply {
    VarlinkReply {
        error: None,
        json: format!("{{\"parameters\":{params}}}"),
        continues: false,
    }
}

fn error_reply(err: &'static str, detail: &str) -> VarlinkReply {
    VarlinkReply {
        error: Some(err),
        json: format!(
            "{{\"error\":\"{err}\",\"parameters\":{{\"parameter\":\"{}\"}}}}",
            json_escape(detail)
        ),
        continues: false,
    }
}
