//! URI-scoped HTTP FD capability policy.
//!
//! Inspired by `edera-dev/capcurl` (0BSD license). Clean-room pure-safe Rust
//! implementation for Elysian-Realm (`DAB-655`, `M8.8a`).

/// Maximum byte length allowed for a URI evaluated by [`parse_uri`].
pub const MAX_URI_BYTES: usize = 2048;

/// HTTP methods permitted by a [`CapcurlPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `HEAD`.
    Head,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
}

/// Errors returned by URI parsing or HTTP capability policy validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapcurlError {
    /// URI is empty, too long, malformed, or contains control characters.
    InvalidUri,
    /// URI carries embedded userinfo (`user:pass@host`).
    EmbeddedCredentialsRefused,
    /// Scheme is not permitted (`http://` blocked unless explicitly enabled).
    SchemeDenied,
    /// Host is not in the policy allowlist.
    HostDenied,
    /// Host resolves to a blocked loopback/private/link-local/metadata IP literal.
    PrivateAddressDenied,
    /// Port is not in the policy allowlist.
    PortDenied,
    /// Path does not match any allowed prefix or contains `..` traversal.
    PathDenied,
    /// HTTP method is not permitted by policy.
    MethodDenied,
    /// Redirect attempted to cross origins or exceed `max_redirects`.
    RedirectDenied,
}

/// Parsed, normalized HTTP(S) URI components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUri {
    /// Lowercase scheme (`"https"` or `"http"`).
    pub scheme: String,
    /// Lowercase host (IPv6 bracket stripped).
    pub host: String,
    /// Explicit or scheme-default TCP port.
    pub port: u16,
    /// Normalized path starting with `'/'`.
    pub path: String,
}

/// Parse a strict HTTP(S) URI, rejecting embedded credentials, traversal, and control chars.
pub fn parse_uri(raw: &str) -> Result<ParsedUri, CapcurlError> {
    if raw.is_empty() || raw.len() > MAX_URI_BYTES || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(CapcurlError::InvalidUri);
    }
    let (scheme_raw, rest) = raw.split_once("://").ok_or(CapcurlError::InvalidUri)?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port: u16 = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return Err(CapcurlError::SchemeDenied),
    };
    let (authority, path_and_query) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(CapcurlError::InvalidUri);
    }
    if authority.contains('@') {
        return Err(CapcurlError::EmbeddedCredentialsRefused);
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ip6, tail) = after_open.split_once(']').ok_or(CapcurlError::InvalidUri)?;
        if ip6.is_empty() {
            return Err(CapcurlError::InvalidUri);
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str.parse::<u16>().map_err(|_| CapcurlError::InvalidUri)?;
            if p == 0 {
                return Err(CapcurlError::InvalidUri);
            }
            p
        } else {
            return Err(CapcurlError::InvalidUri);
        };
        (ip6.to_ascii_lowercase(), port)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if h.is_empty() || p_str.contains(':') {
            return Err(CapcurlError::InvalidUri);
        }
        let p = p_str.parse::<u16>().map_err(|_| CapcurlError::InvalidUri)?;
        if p == 0 {
            return Err(CapcurlError::InvalidUri);
        }
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .to_string();
    if !path.starts_with('/') || path.contains("..") {
        return Err(CapcurlError::PathDenied);
    }
    Ok(ParsedUri {
        scheme,
        host,
        port,
        path,
    })
}

/// Pure check over IPv4 first two octets for loopback/private/link-local/unspecified ranges.
#[inline]
#[must_use]
pub const fn is_blocked_ipv4_octets(a: u8, b: u8) -> bool {
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
}

/// Returns `true` if `host` is a blocked loopback, private, link-local, or unspecified IP literal.
#[must_use]
pub fn is_blocked_ip_literal(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<core::net::IpAddr>() {
        return match ip {
            core::net::IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                is_blocked_ipv4_octets(a, b)
            }
            core::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let [a, b, _, _] = mapped.octets();
                    return is_blocked_ipv4_octets(a, b);
                }
                let seg0 = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                    || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
            }
        };
    }
    false
}

/// Pure helper checking whether `port` is non-zero and present in `allowed_ports`.
#[inline]
#[must_use]
pub fn is_port_allowed(port: u16, allowed_ports: &[u16]) -> bool {
    port != 0 && allowed_ports.contains(&port)
}

/// Pure helper checking whether `path` is clean and matches an allowed prefix.
#[must_use]
pub fn is_path_prefix_allowed(path: &str, allowed_prefixes: &[&str]) -> bool {
    path.starts_with('/')
        && !path.contains("..")
        && allowed_prefixes.iter().any(|p| path.starts_with(p))
}

/// URI-scoped HTTP FD capability policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapcurlPolicy {
    /// Permit plaintext `http://` (defaults to `false`; HTTPS only).
    pub allow_http_insecure: bool,
    /// Permit loopback/private/link-local/metadata IP literals (defaults to `false`).
    pub allow_private_ips: bool,
    /// Exact lowercase allowed hostnames.
    pub allowed_hosts: Vec<String>,
    /// Allowed TCP ports (defaults to `[443]`).
    pub allowed_ports: Vec<u16>,
    /// Allowed path prefixes (e.g. `["/api/v1/"]`).
    pub allowed_path_prefixes: Vec<String>,
    /// Allowed HTTP methods.
    pub allowed_methods: Vec<HttpMethod>,
    /// Maximum response body size in bytes.
    pub max_response_bytes: usize,
    /// Maximum same-origin redirects (`0` forbids redirects).
    pub max_redirects: u8,
}

impl CapcurlPolicy {
    /// Construct a restrictive HTTPS-only `GET`/`HEAD` policy for `host` and `path_prefix`.
    #[must_use]
    pub fn https_read_only(host: impl Into<String>, path_prefix: impl Into<String>) -> Self {
        Self {
            allow_http_insecure: false,
            allow_private_ips: false,
            allowed_hosts: vec![host.into().to_ascii_lowercase()],
            allowed_ports: vec![443],
            allowed_path_prefixes: vec![path_prefix.into()],
            allowed_methods: vec![HttpMethod::Get, HttpMethod::Head],
            max_response_bytes: 16 * 1024 * 1024,
            max_redirects: 0,
        }
    }

    /// Validate `(method, raw_url)` strictly against this policy.
    pub fn check_request(
        &self,
        method: HttpMethod,
        raw_url: &str,
    ) -> Result<ParsedUri, CapcurlError> {
        if !self.allowed_methods.contains(&method) {
            return Err(CapcurlError::MethodDenied);
        }
        let parsed = parse_uri(raw_url)?;
        if parsed.scheme == "http" && !self.allow_http_insecure {
            return Err(CapcurlError::SchemeDenied);
        }
        if !self.allow_private_ips && is_blocked_ip_literal(&parsed.host) {
            return Err(CapcurlError::PrivateAddressDenied);
        }
        if !self.allowed_hosts.contains(&parsed.host) {
            return Err(CapcurlError::HostDenied);
        }
        if !is_port_allowed(parsed.port, &self.allowed_ports) {
            return Err(CapcurlError::PortDenied);
        }
        let prefixes: Vec<&str> = self
            .allowed_path_prefixes
            .iter()
            .map(String::as_str)
            .collect();
        if !is_path_prefix_allowed(&parsed.path, &prefixes) {
            return Err(CapcurlError::PathDenied);
        }
        Ok(parsed)
    }

    /// Validate a redirect target, strictly forbidding cross-origin hops.
    pub fn check_redirect(
        &self,
        method: HttpMethod,
        origin: &ParsedUri,
        location_url: &str,
        redirect_depth: u8,
    ) -> Result<ParsedUri, CapcurlError> {
        if redirect_depth >= self.max_redirects {
            return Err(CapcurlError::RedirectDenied);
        }
        let next = self.check_request(method, location_url)?;
        if next.scheme != origin.scheme || next.host != origin.host || next.port != origin.port {
            return Err(CapcurlError::RedirectDenied);
        }
        Ok(next)
    }
}
