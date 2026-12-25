// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered client transport state machine enforcing pin verification before
//! Protocol v2 negotiation and pack streaming, plus lock-free [`TransportFence`].

use crate::TransportError;
use crate::proto_v2::ProtoV2Caps;
use crate::url::ParsedRemoteUrl;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

/// Lock-free single-owner fence guarding active transport channel state.
pub struct TransportFence {
    active: AtomicBool,
}

impl TransportFence {
    /// Creates an idle fence.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
        }
    }

    /// Creates an idle fence under Loom execution.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
        }
    }

    /// Attempts exclusive acquisition of the transport fence.
    pub fn try_acquire(&self) -> Result<(), TransportError> {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| TransportError::Busy)
    }

    /// Releases the transport fence.
    pub fn release(&self) {
        self.active.store(false, Ordering::Release);
    }

    /// True if currently held.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

impl Default for TransportFence {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict lifecycle phase of a [`TransportSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportPhase {
    /// Ready to initiate TLS/SSH handshake.
    Idle,
    /// Encrypted peer identity verified; awaiting Protocol v2 greeting.
    PeerVerified,
    /// Protocol v2 capabilities negotiated; ready for `ls-refs`/`fetch`.
    Negotiated,
    /// Actively streaming sideband-64k packfile data.
    StreamingPack,
    /// Transfer finished cleanly.
    Completed,
    /// Permanently closed (`Closed` is absorbing).
    Closed,
}

/// Fail-closed ordered client transport session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportSession {
    /// Validated remote endpoint.
    pub remote: ParsedRemoteUrl,
    /// Current lifecycle phase.
    pub phase: TransportPhase,
    /// Negotiated Wire Protocol v2 capabilities once past handshake.
    pub caps: Option<ProtoV2Caps>,
}

impl TransportSession {
    /// Creates a new transport session in [`TransportPhase::Idle`].
    #[must_use]
    pub const fn new(remote: ParsedRemoteUrl) -> Self {
        Self {
            remote,
            phase: TransportPhase::Idle,
            caps: None,
        }
    }

    /// Advances `Idle -> PeerVerified` after TLS or SSH host-key verification succeeds.
    pub fn mark_peer_verified(&mut self) -> Result<(), TransportError> {
        if self.phase != TransportPhase::Idle {
            return Err(TransportError::InvalidState);
        }
        self.phase = TransportPhase::PeerVerified;
        Ok(())
    }

    /// Advances `PeerVerified -> Negotiated` after receiving valid v2 capabilities.
    pub fn record_capabilities(&mut self, caps: ProtoV2Caps) -> Result<(), TransportError> {
        if self.phase != TransportPhase::PeerVerified {
            return Err(TransportError::InvalidState);
        }
        self.caps = Some(caps);
        self.phase = TransportPhase::Negotiated;
        Ok(())
    }

    /// Advances `Negotiated -> StreamingPack` (requires server `fetch` capability).
    pub fn begin_pack_stream(&mut self) -> Result<(), TransportError> {
        if self.phase != TransportPhase::Negotiated {
            return Err(TransportError::InvalidState);
        }
        if !self.caps.as_ref().is_some_and(|c| c.fetch) {
            return Err(TransportError::Protocol(
                "server did not advertise fetch capability".into(),
            ));
        }
        self.phase = TransportPhase::StreamingPack;
        Ok(())
    }

    /// Advances `StreamingPack -> Completed`.
    pub fn complete(&mut self) -> Result<(), TransportError> {
        if self.phase != TransportPhase::StreamingPack {
            return Err(TransportError::InvalidState);
        }
        self.phase = TransportPhase::Completed;
        Ok(())
    }

    /// Transitions any state into absorbing [`TransportPhase::Closed`].
    pub fn close(&mut self) {
        self.phase = TransportPhase::Closed;
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::url::TransportScheme;

    #[kani::proof]
    fn kani_session_cannot_skip_peer_verification() {
        let mut s = TransportSession::new(ParsedRemoteUrl {
            scheme: TransportScheme::Https,
            host: String::new(),
            port: 443,
            repo_path: String::new(),
        });
        assert!(s.begin_pack_stream().is_err());
        assert!(s.record_capabilities(ProtoV2Caps::default()).is_err());
        assert!(s.complete().is_err());
        s.close();
        assert!(s.mark_peer_verified().is_err());
        assert_eq!(s.phase, TransportPhase::Closed);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::sync::atomic::AtomicUsize;
    use loom::thread;

    #[test]
    fn loom_transport_fence_mutual_exclusion() {
        loom::model(|| {
            let fence = Arc::new(TransportFence::new());
            let cs = Arc::new(AtomicUsize::new(0));
            let f1 = Arc::clone(&fence);
            let f2 = Arc::clone(&fence);
            let c1 = Arc::clone(&cs);
            let c2 = Arc::clone(&cs);

            let t1 = thread::spawn(move || {
                if f1.try_acquire().is_ok() {
                    assert_eq!(c1.fetch_add(1, Ordering::AcqRel), 0);
                    c1.fetch_sub(1, Ordering::AcqRel);
                    f1.release();
                }
            });
            let t2 = thread::spawn(move || {
                if f2.try_acquire().is_ok() {
                    assert_eq!(c2.fetch_add(1, Ordering::AcqRel), 0);
                    c2.fetch_sub(1, Ordering::AcqRel);
                    f2.release();
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!fence.is_active());
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::url::parse_remote_url;

    #[test]
    fn session_enforces_ordered_transitions_and_absorbing_close() {
        let remote = parse_remote_url("https://forge.example.org/owner/repo.git").unwrap();
        let mut s = TransportSession::new(remote);
        assert!(s.begin_pack_stream().is_err());
        s.mark_peer_verified().unwrap();
        s.record_capabilities(ProtoV2Caps {
            ls_refs: true,
            fetch: true,
            ..ProtoV2Caps::default()
        })
        .unwrap();
        s.begin_pack_stream().unwrap();
        s.complete().unwrap();
        s.close();
        assert!(s.mark_peer_verified().is_err());
    }
}
