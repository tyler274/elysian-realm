//! Pure-Rust RFC 8032 Ed25519 signature verifier (`#![forbid(unsafe_code)]`).
//!
//! Uses radix-2^51 field arithmetic over `GF(2^255 - 19)` and enforces canonical
//! scalar (`S < L`) and canonical compressed point (`y < p`) encodings.

use crate::sha512::Sha512;

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element modulo `p = 2^255 - 19` in 5-limb radix-2^51 form.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Twisted Edwards constant `d = -121665 / 121666 mod p`.
    const D: Self = Self([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);

    /// `sqrt(-1) mod p = 2^((p - 1) / 4) mod p`.
    const SQRT_M1: Self = Self([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    /// Canonical reduction modulo `p = 2^255 - 19`.
    fn reduce(mut self) -> Self {
        for _ in 0..2 {
            let mut c = self.0[0] >> 51;
            self.0[0] &= MASK51;
            self.0[1] += c;
            c = self.0[1] >> 51;
            self.0[1] &= MASK51;
            self.0[2] += c;
            c = self.0[2] >> 51;
            self.0[2] &= MASK51;
            self.0[3] += c;
            c = self.0[3] >> 51;
            self.0[3] &= MASK51;
            self.0[4] += c;
            c = self.0[4] >> 51;
            self.0[4] &= MASK51;
            self.0[0] += c * 19;
        }
        // Conditional subtract p if self >= p.
        let mut q = (self.0[0] + 19) >> 51;
        q = (self.0[1] + q) >> 51;
        q = (self.0[2] + q) >> 51;
        q = (self.0[3] + q) >> 51;
        q = (self.0[4] + q) >> 51;
        self.0[0] += 19 * q;
        let mut c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c;
        self.0[4] &= MASK51;
        self
    }

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let mut b = *bytes;
        b[31] &= 0x7f;
        let l0 = u64::from_le_bytes(b[0..8].try_into().ok()?) & MASK51;
        let l1 = (u64::from_le_bytes(b[6..14].try_into().ok()?) >> 3) & MASK51;
        let l2 = (u64::from_le_bytes(b[12..20].try_into().ok()?) >> 6) & MASK51;
        let l3 = (u64::from_le_bytes(b[19..27].try_into().ok()?) >> 1) & MASK51;
        let l4 = (u64::from_le_bytes(b[24..32].try_into().ok()?) >> 12) & MASK51;
        // Reject non-canonical encoding y >= 2^255 - 19.
        let mut q = (l0 + 19) >> 51;
        q = (l1 + q) >> 51;
        q = (l2 + q) >> 51;
        q = (l3 + q) >> 51;
        q = (l4 + q) >> 51;
        if q != 0 {
            return None;
        }
        Some(Self([l0, l1, l2, l3, l4]))
    }

    fn to_bytes(self) -> [u8; 32] {
        let r = self.reduce();
        let mut out = [0u8; 32];
        let mut acc = 0u128;
        let mut bits = 0u32;
        let mut idx = 0usize;
        for limb in r.0 {
            acc |= u128::from(limb) << bits;
            bits += 51;
            while bits >= 8 && idx < 32 {
                out[idx] = (acc & 0xff) as u8;
                acc >>= 8;
                bits -= 8;
                idx += 1;
            }
        }
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn sub(self, rhs: Self) -> Self {
        let r = rhs.reduce();
        // Add 2*p to avoid underflow before reducing.
        const P2: [u64; 5] = [
            0x000f_ffff_ffff_ffda,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
        ];
        Self([
            self.0[0] + P2[0] - r.0[0],
            self.0[1] + P2[1] - r.0[1],
            self.0[2] + P2[2] - r.0[2],
            self.0[3] + P2[3] - r.0[3],
            self.0[4] + P2[4] - r.0[4],
        ])
        .reduce()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = u128::from(b[1]) * 19;
        let b2_19 = u128::from(b[2]) * 19;
        let b3_19 = u128::from(b[3]) * 19;
        let b4_19 = u128::from(b[4]) * 19;

        let mut c0 = u128::from(a[0]) * u128::from(b[0])
            + u128::from(a[1]) * b4_19
            + u128::from(a[2]) * b3_19
            + u128::from(a[3]) * b2_19
            + u128::from(a[4]) * b1_19;
        let mut c1 = u128::from(a[0]) * u128::from(b[1])
            + u128::from(a[1]) * u128::from(b[0])
            + u128::from(a[2]) * b4_19
            + u128::from(a[3]) * b3_19
            + u128::from(a[4]) * b2_19;
        let mut c2 = u128::from(a[0]) * u128::from(b[2])
            + u128::from(a[1]) * u128::from(b[1])
            + u128::from(a[2]) * u128::from(b[0])
            + u128::from(a[3]) * b4_19
            + u128::from(a[4]) * b3_19;
        let mut c3 = u128::from(a[0]) * u128::from(b[3])
            + u128::from(a[1]) * u128::from(b[2])
            + u128::from(a[2]) * u128::from(b[1])
            + u128::from(a[3]) * u128::from(b[0])
            + u128::from(a[4]) * b4_19;
        let mut c4 = u128::from(a[0]) * u128::from(b[4])
            + u128::from(a[1]) * u128::from(b[3])
            + u128::from(a[2]) * u128::from(b[2])
            + u128::from(a[3]) * u128::from(b[1])
            + u128::from(a[4]) * u128::from(b[0]);

        let mut carry = c0 >> 51;
        c0 &= u128::from(MASK51);
        c1 += carry;
        carry = c1 >> 51;
        c1 &= u128::from(MASK51);
        c2 += carry;
        carry = c2 >> 51;
        c2 &= u128::from(MASK51);
        c3 += carry;
        carry = c3 >> 51;
        c3 &= u128::from(MASK51);
        c4 += carry;
        carry = c4 >> 51;
        c4 &= u128::from(MASK51);
        c0 += carry * 19;
        carry = c0 >> 51;
        c0 &= u128::from(MASK51);
        c1 += carry;

        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64]).reduce()
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow_u256(self, exp: &[u8; 32]) -> Self {
        let mut acc = Self::ONE;
        for byte in exp.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.sq();
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.mul(self);
                }
            }
        }
        acc
    }

    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21
        let mut exp = [0xffu8; 32];
        exp[0] = 0xeb;
        exp[31] = 0x7f;
        self.pow_u256(&exp)
    }

    fn pow_p58(self) -> Self {
        // (p - 5) / 8 = 2^252 - 3
        let mut exp = [0xffu8; 32];
        exp[0] = 0xfd;
        exp[31] = 0x0f;
        self.pow_u256(&exp)
    }
}

/// Extended twisted Edwards point `(X, Y, Z, T)`.
#[derive(Clone, Copy, Debug)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let y = Fe::from_bytes(bytes)?;
        let sign = bytes[31] >> 7;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);
        let uv3 = u.mul(v.sq().mul(v));
        let uv7 = uv3.mul(v.sq().sq());
        let mut x = u.mul(v.sq().mul(v)).mul(uv7.pow_p58());
        let vx2 = v.mul(x.sq());
        let x_bytes_check = vx2.to_bytes();
        if x_bytes_check == u.to_bytes() {
            // x is valid
        } else if x_bytes_check == u.neg().to_bytes() {
            x = x.mul(Fe::SQRT_M1);
        } else {
            return None;
        }
        let xb = x.to_bytes();
        if xb == [0u8; 32] && sign == 1 {
            return None;
        }
        if (xb[0] & 1) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    fn add(self, q: Self) -> Self {
        let a = self.y.sub(self.x).mul(q.y.sub(q.x));
        let b = self.y.add(self.x).mul(q.y.add(q.x));
        let c = self.t.mul(Fe::D.add(Fe::D)).mul(q.t);
        let d = self.z.add(self.z).mul(q.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn double(self) -> Self {
        self.add(self)
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for byte in scalar.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    fn basepoint() -> Self {
        // RFC 8032 §5.1 basepoint y = 4/5 mod p, positive x.
        let mut by = [0u8; 32];
        by[0] = 0x58;
        by[1] = 0x66;
        by[2] = 0x66;
        by[3] = 0x66;
        by[4] = 0x66;
        by[5] = 0x66;
        by[6] = 0x66;
        by[7] = 0x66;
        by[8] = 0x66;
        by[9] = 0x66;
        by[10] = 0x66;
        by[11] = 0x66;
        by[12] = 0x66;
        by[13] = 0x66;
        by[14] = 0x66;
        by[15] = 0x66;
        by[16] = 0x66;
        by[17] = 0x66;
        by[18] = 0x66;
        by[19] = 0x66;
        by[20] = 0x66;
        by[21] = 0x66;
        by[22] = 0x66;
        by[23] = 0x66;
        by[24] = 0x66;
        by[25] = 0x66;
        by[26] = 0x66;
        by[27] = 0x66;
        by[28] = 0x66;
        by[29] = 0x66;
        by[30] = 0x66;
        by[31] = 0x66;
        Self::from_bytes(&by).unwrap_or(Self::IDENTITY)
    }
}

/// Group order `L` in little-endian bytes.
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Return `true` if little-endian 32-byte scalar `s` is strictly less than `L`.
#[must_use]
pub fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < L_BYTES[i] {
            return true;
        }
        if s[i] > L_BYTES[i] {
            return false;
        }
    }
    false
}

/// Reduce a 64-byte little-endian integer modulo `L` into 32 little-endian bytes.
fn reduce_mod_l(input: &[u8; 64]) -> [u8; 32] {
    // Simple shift-and-subtract Barrett-free reduction (257 iterations, zero overflow).
    let mut rem = [0u8; 65];
    rem[..64].copy_from_slice(input);
    let mut l_shifted = [0u8; 65];
    l_shifted[..32].copy_from_slice(&L_BYTES);
    // Align L to bit 511.
    for bit_shift in (0..=259).rev() {
        let mut sub = [0u8; 65];
        let byte_shift = bit_shift / 8;
        let intra = bit_shift % 8;
        let mut carry = 0u16;
        for (i, &lb) in L_BYTES.iter().enumerate() {
            let v = (u16::from(lb) << intra) | carry;
            let dst = i + byte_shift;
            if dst < 65 {
                sub[dst] = (v & 0xff) as u8;
            }
            carry = v >> 8;
        }
        if carry != 0 && 32 + byte_shift < 65 {
            sub[32 + byte_shift] = carry as u8;
        }
        let mut ge = true;
        for i in (0..65).rev() {
            if rem[i] > sub[i] {
                break;
            }
            if rem[i] < sub[i] {
                ge = false;
                break;
            }
        }
        if ge {
            let mut borrow = 0i16;
            for i in 0..65 {
                let d = i16::from(rem[i]) - i16::from(sub[i]) - borrow;
                if d < 0 {
                    rem[i] = (d + 256) as u8;
                    borrow = 1;
                } else {
                    rem[i] = d as u8;
                    borrow = 0;
                }
            }
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&rem[..32]);
    out
}

/// Verify an RFC 8032 Ed25519 signature (`[S]B == R + [k]A`), failing closed on any malformation.
#[must_use]
pub fn verify_ed25519(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..64]);

    if !is_canonical_scalar(&s_bytes) {
        return false;
    }
    let Some(a_point) = Point::from_bytes(pubkey) else {
        return false;
    };
    let Some(r_point) = Point::from_bytes(&r_bytes) else {
        return false;
    };

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(pubkey);
    h.update(message);
    let k = reduce_mod_l(&h.finalize());

    let lhs = Point::basepoint().scalar_mul(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul(&k));
    lhs.to_bytes() == rhs.to_bytes()
}
