//! IGT-style atomic KMS and HDCP 1.4/2.2/2.3 state-transition conformance vectors.

/// DRM/KMS `Content Protection` state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpProp {
    /// Protection not requested.
    Undesired,
    /// Requested; pending authentication or torn down.
    Desired,
    /// Authenticated and encrypted.
    Enabled,
}

/// DRM/KMS `HDCP Content Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// Type 0 (HDCP 1.4 or 2.2/2.3).
    Type0,
    /// Type 1 (HDCP 2.2/2.3 strictly required).
    Type1,
}

/// Single IGT conformance vector asserting HDCP enablement policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdcpVector {
    /// Protocol version major/minor encoded as `14`, `22`, or `23`.
    pub version: u8,
    /// Requested content type.
    pub content_type: ContentType,
    /// Whether the receiver ID is revoked by SRM.
    pub srm_revoked: bool,
    /// Whether a `CP_IRQ` teardown fired during auth.
    pub cp_irq: bool,
    /// Expected resulting `Content Protection` state.
    pub expected: HdcpProp,
}

/// Evaluates whether an HDCP vector resolves fail-closed to `Enabled` or `Desired`.
#[must_use]
pub const fn eval_hdcp_vector(v: &HdcpVector) -> HdcpProp {
    if v.srm_revoked || v.cp_irq {
        return HdcpProp::Desired;
    }
    match (v.version, v.content_type) {
        (22 | 23, _) | (14, ContentType::Type0) => HdcpProp::Enabled,
        _ => HdcpProp::Desired,
    }
}

/// Evaluates an atomic KMS CRTC-to-connector assignment vector.
#[must_use]
pub const fn check_kms_atomic_exclusivity(crtc_a_conn: i8, crtc_b_conn: i8) -> bool {
    if crtc_a_conn < 0 || crtc_b_conn < 0 {
        true
    } else {
        crtc_a_conn != crtc_b_conn
    }
}

/// Validates plane rectangle coordinates against CRTC dimensions without overflow.
#[must_use]
pub const fn validate_kms_plane_bounds(
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    crtc_w: u32,
    crtc_h: u32,
) -> bool {
    if w == 0 || h == 0 || crtc_w == 0 || crtc_h == 0 {
        return false;
    }
    let Some(x_end) = x.checked_add(w) else {
        return false;
    };
    let Some(y_end) = y.checked_add(h) else {
        return false;
    };
    x_end <= crtc_w && y_end <= crtc_h
}

/// Canonical IGT HDCP conformance vector table.
pub const HDCP_VECTORS: &[HdcpVector] = &[
    HdcpVector {
        version: 14,
        content_type: ContentType::Type0,
        srm_revoked: false,
        cp_irq: false,
        expected: HdcpProp::Enabled,
    },
    HdcpVector {
        version: 14,
        content_type: ContentType::Type1,
        srm_revoked: false,
        cp_irq: false,
        expected: HdcpProp::Desired,
    },
    HdcpVector {
        version: 23,
        content_type: ContentType::Type1,
        srm_revoked: false,
        cp_irq: false,
        expected: HdcpProp::Enabled,
    },
    HdcpVector {
        version: 23,
        content_type: ContentType::Type1,
        srm_revoked: true,
        cp_irq: false,
        expected: HdcpProp::Desired,
    },
    HdcpVector {
        version: 22,
        content_type: ContentType::Type1,
        srm_revoked: false,
        cp_irq: true,
        expected: HdcpProp::Desired,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn igt_hdcp_and_kms_vectors_pass() {
        for v in HDCP_VECTORS {
            assert_eq!(eval_hdcp_vector(v), v.expected);
        }
        assert!(check_kms_atomic_exclusivity(0, 1));
        assert!(check_kms_atomic_exclusivity(-1, -1));
        assert!(!check_kms_atomic_exclusivity(2, 2));
        assert!(validate_kms_plane_bounds(0, 0, 1920, 1080, 3840, 2160));
        assert!(!validate_kms_plane_bounds(u32::MAX, 0, 2, 1080, 3840, 2160));
        assert!(!validate_kms_plane_bounds(0, 0, 0, 1080, 3840, 2160));
    }
}
