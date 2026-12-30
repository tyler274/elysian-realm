//! Clean-room `libcurand` deterministic Philox-4x32-10 and XORWOW generators.

use core::f64::consts::PI;

const PHILOX_M0: u64 = 0xD251_1F53;
const PHILOX_M1: u64 = 0xCD9E_8D57;
const PHILOX_W0: u32 = 0x9E37_79B9;
const PHILOX_W1: u32 = 0xBB67_AE85;

/// Counter-based Philox-4x32-10 deterministic PRNG (clean-room from Salmon et al. 2011).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Philox4x32 {
    key: [u32; 2],
}

impl Philox4x32 {
    /// Creates a generator keyed by a 64-bit seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            key: [seed as u32, (seed >> 32) as u32],
        }
    }

    #[inline]
    const fn single_round(ctr: [u32; 4], key: [u32; 2]) -> [u32; 4] {
        let p0 = (PHILOX_M0).wrapping_mul(ctr[0] as u64);
        let p1 = (PHILOX_M1).wrapping_mul(ctr[2] as u64);
        let hi0 = (p0 >> 32) as u32;
        let lo0 = p0 as u32;
        let hi1 = (p1 >> 32) as u32;
        let lo1 = p1 as u32;
        [hi1 ^ ctr[1] ^ key[0], lo1, hi0 ^ ctr[3] ^ key[1], lo0]
    }

    /// Evaluates 10 rounds of Philox-4x32 for the given 128-bit counter.
    #[must_use]
    pub const fn generate(&self, counter: [u32; 4]) -> [u32; 4] {
        let mut ctr = counter;
        let mut key = self.key;
        let mut round = 0usize;
        while round < 10 {
            ctr = Self::single_round(ctr, key);
            key = [
                key[0].wrapping_add(PHILOX_W0),
                key[1].wrapping_add(PHILOX_W1),
            ];
            round += 1;
        }
        ctr
    }

    /// Maps a 4-word output into uniform `(0, 1]` doubles.
    #[must_use]
    pub fn uniform_f64(&self, counter: [u32; 4]) -> [f64; 4] {
        let out = self.generate(counter);
        let inv = 1.0 / (u32::MAX as f64 + 1.0);
        out.map(|w| ((w as f64) + 0.5) * inv)
    }

    /// Produces two standard-normal samples via Box-Muller transform.
    #[must_use]
    pub fn normal_pair(&self, counter: [u32; 4]) -> [f64; 2] {
        let u = self.uniform_f64(counter);
        let r = (-2.0 * u[0].ln()).sqrt();
        let theta = 2.0 * PI * u[1];
        [r * theta.cos(), r * theta.sin()]
    }
}

/// Marsaglia XORWOW PRNG state (5-word LFSR + Weyl sequence counter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XorwowState {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    e: u32,
    counter: u32,
}

impl XorwowState {
    /// Initializes a deterministic XORWOW state from a 64-bit seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        let lo = seed as u32;
        let hi = (seed >> 32) as u32;
        // Ensure non-zero LFSR state even when seed == 0.
        let a = if lo == 0 { 0x1234_5678 } else { lo };
        let b = if hi == 0 { 0x9E37_79B9 } else { hi };
        Self {
            a,
            b,
            c: a ^ 0xA5A5_A5A5,
            d: b ^ 0x5A5A_5A5A,
            e: a.wrapping_add(b) | 1,
            counter: 0,
        }
    }

    /// Advances the generator and returns the next 32-bit sample.
    pub fn next_u32(&mut self) -> u32 {
        let mut t = self.e;
        let s = self.a;
        self.e = self.d;
        self.d = self.c;
        self.c = self.b;
        self.b = s;

        t ^= t >> 2;
        t ^= t << 1;
        t ^= s ^ (s << 4);
        self.a = t;
        self.counter = self.counter.wrapping_add(362_437);
        t.wrapping_add(self.counter)
    }

    /// Returns a uniform `(0, 1]` sample.
    pub fn next_uniform_f64(&mut self) -> f64 {
        let inv = 1.0 / (u32::MAX as f64 + 1.0);
        ((self.next_u32() as f64) + 0.5) * inv
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn philox_deterministic_and_bounded() {
        let rng = Philox4x32::new(42);
        let a = rng.generate([0, 0, 0, 1]);
        let b = rng.generate([0, 0, 0, 1]);
        let c = rng.generate([0, 0, 0, 2]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        for u in rng.uniform_f64([0, 1, 2, 3]) {
            assert!(u > 0.0 && u <= 1.0);
        }
        for n in rng.normal_pair([1, 2, 3, 4]) {
            assert!(n.is_finite());
        }
    }

    #[test]
    fn xorwow_deterministic_even_for_zero_seed() {
        let mut r1 = XorwowState::new(0);
        let mut r2 = XorwowState::new(0);
        let seq1: Vec<u32> = (0..16).map(|_| r1.next_u32()).collect();
        let seq2: Vec<u32> = (0..16).map(|_| r2.next_u32()).collect();
        assert_eq!(seq1, seq2);
        assert_ne!(seq1[0], seq1[1]);
    }
}
