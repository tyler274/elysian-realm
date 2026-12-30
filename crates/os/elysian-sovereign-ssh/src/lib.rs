//! Pure-Rust `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` sovereign
//! SSH-2.0 protocol engine implementing RFC 4253 (transport), RFC 4252
//! (userauth), and RFC 4254 (channels) with mandatory Ed25519 key-only
//! authentication and zero C dependencies (`DAB-522`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod policy;
pub mod session;
pub mod wire;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use policy::{
    ALLOWED_CIPHERS, ALLOWED_HOST_KEYS, ALLOWED_KEX, ALLOWED_MACS, ED25519_KEY_LEN,
    ED25519_SIG_LEN, Ed25519Verifier, MockEd25519Verifier, ct_eq_bytes, encode_ed25519_pubkey_wire,
    is_allowed_cipher, is_allowed_host_key, is_allowed_kex, is_allowed_mac, negotiate_first_match,
    validate_ed25519_auth_method, validate_ed25519_pubkey_blob, validate_ed25519_signature_blob,
    validate_username,
};
pub use session::{
    AUTHENTICATED_BIT, AtomicSshSessionLatch, Channel, ChannelState, MAX_AUTH_ATTEMPTS,
    MSG_CHANNEL_CLOSE, MSG_CHANNEL_DATA, MSG_CHANNEL_EOF, MSG_CHANNEL_OPEN,
    MSG_CHANNEL_OPEN_CONFIRMATION, MSG_CHANNEL_REQUEST, MSG_CHANNEL_WINDOW_ADJUST, MSG_KEXINIT,
    MSG_NEWKEYS, MSG_SERVICE_ACCEPT, MSG_SERVICE_REQUEST, MSG_USERAUTH_FAILURE, MSG_USERAUTH_PK_OK,
    MSG_USERAUTH_REQUEST, MSG_USERAUTH_SUCCESS, REVOKED_BIT, SessionState, SshSession,
    build_userauth_signed_data,
};
pub use wire::{
    SSH_BLOCK_SIZE_DEFAULT, SSH_MAX_CHANNELS, SSH_MAX_IDENT_LEN, SSH_MAX_NAME_LIST_LEN,
    SSH_MAX_PACKET_LEN, SSH_MAX_PAYLOAD_LEN, SSH_MAX_STRING_LEN, SSH_MAX_USERNAME_LEN,
    SSH_MAX_WINDOW_SIZE, SSH_MIN_PADDING_LEN, SshError, WireReader, WireWriter,
    decode_binary_packet, encode_binary_packet, is_valid_packet_bounds, parse_ident_banner,
};
