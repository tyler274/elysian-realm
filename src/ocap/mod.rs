//! Object-capability socket elevation (`capsudo`) and URI-scoped HTTP FD policy (`capcurl`).
//!
//! Inspired by `edera-dev/capsudo-rs` (ISC) and `edera-dev/capcurl` (0BSD).
//! Provides pure-safe (`#![forbid(unsafe_code)]`) zero-SUID capability grants,
//! argv/env allowlists, wire framing, and strict HTTPS URI scoping for
//! Elysian-Realm (`DAB-655`, `M8.8a`).

pub mod capcurl;
pub mod capsudo;
pub mod transport;

#[cfg(kani)]
mod kani_proofs;

pub use capcurl::{
    CapcurlError, CapcurlPolicy, HttpMethod, MAX_URI_BYTES, ParsedUri, is_blocked_ip_literal,
    is_path_prefix_allowed, is_port_allowed, parse_uri,
};
pub use capsudo::{
    CAPSUDO_MAGIC, CAPSUDO_VERSION, CapsudoCapability, CapsudoError, CapsudoRequest,
    MAX_CAPSUDO_ARGS, MAX_CAPSUDO_STR_BYTES, check_arg_count, is_arg_allowed, is_clean_abs_path,
    is_env_key_allowed, is_forbidden_secret_arg, is_forbidden_shell, validate_capsudo_request,
};
pub use transport::{
    MAX_OCAP_FRAME_BYTES, OcapSocketResponse, bind_ocap_listener, send_ocap_request,
    serve_one_ocap_request,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privilege::{Action, Backend, CommandRequest, ElevationBroker, EnvProbe};
    use std::collections::BTreeMap;

    #[test]
    fn capsudo_allowlist_env_scrubbing_and_frame_roundtrip() {
        let cap = CapsudoCapability {
            socket_path: "/run/elysian/capsudo.sock".into(),
            executable: "/run/current-system/sw/bin/zpool".into(),
            allowed_args: vec!["status".into(), "--pool=".into()],
            allowed_env_keys: vec!["LC_ALL".into()],
            pinned_cwd: Some("/run/elysian".into()),
            max_args: 8,
        };
        let mut env = BTreeMap::new();
        env.insert("LC_ALL".into(), "C".into());
        let req = CapsudoRequest {
            executable: cap.executable.clone(),
            args: vec!["status".into(), "--pool=rpool".into()],
            env,
            cwd: Some("/run/elysian".into()),
        };
        validate_capsudo_request(&cap, &req).unwrap();

        let encoded = req.encode().unwrap();
        let decoded = CapsudoRequest::decode(&encoded).unwrap();
        assert_eq!(decoded.executable, req.executable);
        assert_eq!(decoded.args, req.args);
        assert_eq!(decoded.cwd, req.cwd);
        assert_eq!(decoded.env, req.env);

        // Trailing slashes on forbidden shells must still be blocked.
        assert!(is_forbidden_shell("/bin/sh/"));
        assert!(is_forbidden_shell("/usr/bin/bash///"));
        // IPv4-mapped IPv6 and full fe80::/10 + fc00::/7 ranges must be blocked.
        assert!(is_blocked_ip_literal("::ffff:127.0.0.1"));
        assert!(is_blocked_ip_literal("::ffff:169.254.169.254"));
        assert!(is_blocked_ip_literal("fe81::1"));
        assert!(is_blocked_ip_literal("febf::1"));
        assert!(is_blocked_ip_literal("fc00::1"));
        assert!(is_blocked_ip_literal("fd12::34"));
        assert!(!is_blocked_ip_literal("2606:4700:4700::1111"));

        // Forbidden LD_PRELOAD, shells, secret flags, and wrong cwd fail closed.
        let mut bad_env = req.clone();
        bad_env
            .env
            .insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
        assert_eq!(
            validate_capsudo_request(&cap, &bad_env),
            Err(CapsudoError::EnvNotAllowlisted)
        );
        let mut bad_arg = req.clone();
        bad_arg.args.push("--password=x".into());
        assert_eq!(
            validate_capsudo_request(&cap, &bad_arg),
            Err(CapsudoError::ForbiddenArg)
        );
        let mut bad_cwd = req;
        bad_cwd.cwd = Some("/tmp".into());
        assert_eq!(
            validate_capsudo_request(&cap, &bad_cwd),
            Err(CapsudoError::CwdDenied)
        );
        let bad_cap = CapsudoCapability {
            executable: "/bin/sh".into(),
            ..cap
        };
        assert_eq!(bad_cap.validate(), Err(CapsudoError::ForbiddenExecutable));
    }

    #[test]
    fn capcurl_enforces_https_hosts_paths_private_ips_and_same_origin_redirects() {
        let policy = CapcurlPolicy::https_read_only("cache.nixos.org", "/narinfo/");
        let parsed = policy
            .check_request(HttpMethod::Get, "https://cache.nixos.org/narinfo/abc")
            .unwrap();
        assert_eq!(parsed.port, 443);

        assert_eq!(
            policy.check_request(HttpMethod::Get, "http://cache.nixos.org/narinfo/abc"),
            Err(CapcurlError::SchemeDenied)
        );
        assert_eq!(
            policy.check_request(
                HttpMethod::Get,
                "https://user:pass@cache.nixos.org/narinfo/a"
            ),
            Err(CapcurlError::EmbeddedCredentialsRefused)
        );
        assert_eq!(
            policy.check_request(HttpMethod::Get, "https://169.254.169.254/latest/meta-data/"),
            Err(CapcurlError::PrivateAddressDenied)
        );
        assert_eq!(
            policy.check_request(HttpMethod::Get, "https://cache.nixos.org/other/path"),
            Err(CapcurlError::PathDenied)
        );
        assert_eq!(
            policy.check_request(HttpMethod::Post, "https://cache.nixos.org/narinfo/abc"),
            Err(CapcurlError::MethodDenied)
        );

        let mut redir_policy = policy;
        redir_policy.max_redirects = 2;
        assert!(
            redir_policy
                .check_redirect(
                    HttpMethod::Get,
                    &parsed,
                    "https://cache.nixos.org/narinfo/def",
                    0,
                )
                .is_ok()
        );
        assert_eq!(
            redir_policy.check_redirect(
                HttpMethod::Get,
                &parsed,
                "https://evil.example/narinfo/def",
                0,
            ),
            Err(CapcurlError::HostDenied)
        );
        // Even if both hosts are allowlisted, cross-origin redirects fail closed.
        redir_policy.allowed_hosts.push("mirror.nixos.org".into());
        assert_eq!(
            redir_policy.check_redirect(
                HttpMethod::Get,
                &parsed,
                "https://mirror.nixos.org/narinfo/def",
                0,
            ),
            Err(CapcurlError::RedirectDenied)
        );
    }

    #[test]
    fn elevation_broker_plans_zero_suid_ocap_socket_backend() {
        let broker = ElevationBroker::new(
            EnvProbe {
                is_root: false,
                graphical: false,
                interactive: false,
                has_pkexec: false,
                has_run0: false,
                has_sudo: false,
            },
            false,
        );
        let cap = CapsudoCapability {
            socket_path: "/run/elysian/capsudo.sock".into(),
            executable: "/run/current-system/sw/bin/zpool".into(),
            allowed_args: vec!["status".into()],
            allowed_env_keys: vec![],
            pinned_cwd: None,
            max_args: 4,
        };
        let req = CommandRequest {
            action: Action::ZfsProvision,
            executable: cap.executable.clone(),
            args: vec!["status".into()],
            targets: vec![],
            extra_env: BTreeMap::new(),
        };
        let cmd = broker.plan_ocap(&req, &cap).unwrap();
        assert_eq!(cmd.backend, Backend::OcapSocket);
        assert!(cmd.env_clear);
        assert_eq!(cmd.argv[0], cap.socket_path);
        assert_eq!(cmd.argv[1], cap.executable);
    }

    #[cfg(all(unix, not(miri)))]
    #[test]
    fn live_unix_socket_roundtrip_accepts_valid_and_rejects_invalid() {
        let dir = std::env::temp_dir().join(format!("elysian-ocap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("capsudo.sock");
        let cap = CapsudoCapability {
            socket_path: sock.to_str().unwrap().to_string(),
            executable: "/run/current-system/sw/bin/zpool".into(),
            allowed_args: vec!["status".into()],
            allowed_env_keys: vec!["LC_ALL".into()],
            pinned_cwd: Some("/run/elysian".into()),
            max_args: 4,
        };
        let listener = bind_ocap_listener(&cap).unwrap();
        let server_cap = cap.clone();
        let handle = std::thread::spawn(move || serve_one_ocap_request(&listener, &server_cap));

        let mut env = BTreeMap::new();
        env.insert("LC_ALL".into(), "C".into());
        let req = CapsudoRequest {
            executable: cap.executable.clone(),
            args: vec!["status".into()],
            env,
            cwd: Some("/run/elysian".into()),
        };
        let resp = send_ocap_request(&cap, &req).unwrap();
        assert!(matches!(
            resp,
            OcapSocketResponse::Accepted { status_code: 0, .. }
        ));
        let server_resp = handle.join().unwrap().unwrap();
        assert_eq!(resp, server_resp);

        // Unauthorized request rejected client-side before touching the socket.
        let bad = CapsudoRequest {
            args: vec!["destroy".into()],
            ..req
        };
        assert!(send_ocap_request(&cap, &bad).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
