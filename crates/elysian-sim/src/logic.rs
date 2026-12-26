//! IEEE 1364 / SystemVerilog 4-state logic values (`0`, `1`, `X`, `Z`).

/// IEEE 4-state scalar logic value.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Logic4 {
    /// Logic low (`0`).
    Zero = 0,
    /// Logic high (`1`).
    One = 1,
    /// Unknown / contention (`X`).
    #[default]
    X = 2,
    /// High impedance (`Z`).
    Z = 3,
}

impl Logic4 {
    /// Returns the canonical ASCII symbol (`'0'`, `'1'`, `'x'`, `'z'`).
    #[inline]
    pub const fn to_ascii(self) -> char {
        match self {
            Self::Zero => '0',
            Self::One => '1',
            Self::X => 'x',
            Self::Z => 'z',
        }
    }

    /// Parses an ASCII 4-state symbol (case-insensitive for `X`/`Z`).
    #[inline]
    pub const fn from_ascii(b: u8) -> Option<Self> {
        match b {
            b'0' => Some(Self::Zero),
            b'1' => Some(Self::One),
            b'x' | b'X' => Some(Self::X),
            b'z' | b'Z' => Some(Self::Z),
            _ => None,
        }
    }

    /// Decodes a 2-bit wire tag (`0..=3`), failing closed on invalid values.
    #[inline]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Zero),
            1 => Some(Self::One),
            2 => Some(Self::X),
            3 => Some(Self::Z),
            _ => None,
        }
    }

    /// Encodes as a 2-bit wire tag (`0..=3`).
    #[inline]
    pub const fn to_tag(self) -> u8 {
        self as u8
    }

    /// Returns `true` for definite binary values (`0` or `1`).
    #[inline]
    pub const fn is_known(self) -> bool {
        matches!(self, Self::Zero | Self::One)
    }
}

/// IEEE 4-state inverter (`!a`); both `X` and `Z` propagate to `X`.
#[inline]
pub const fn not4(a: Logic4) -> Logic4 {
    match a {
        Logic4::Zero => Logic4::One,
        Logic4::One => Logic4::Zero,
        Logic4::X | Logic4::Z => Logic4::X,
    }
}

/// IEEE 4-state buffer (normalizes `Z` to `X`).
#[inline]
pub const fn buf4(a: Logic4) -> Logic4 {
    match a {
        Logic4::Zero => Logic4::Zero,
        Logic4::One => Logic4::One,
        Logic4::X | Logic4::Z => Logic4::X,
    }
}

/// IEEE 4-state 2-input AND (`0` dominates `X`/`Z`).
#[inline]
pub const fn and4(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::Zero, _) | (_, Logic4::Zero) => Logic4::Zero,
        (Logic4::One, Logic4::One) => Logic4::One,
        _ => Logic4::X,
    }
}

/// IEEE 4-state 2-input OR (`1` dominates `X`/`Z`).
#[inline]
pub const fn or4(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::One, _) | (_, Logic4::One) => Logic4::One,
        (Logic4::Zero, Logic4::Zero) => Logic4::Zero,
        _ => Logic4::X,
    }
}

/// IEEE 4-state 2-input XOR (any `X`/`Z` propagates to `X`).
#[inline]
pub const fn xor4(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::Zero, Logic4::Zero) | (Logic4::One, Logic4::One) => Logic4::Zero,
        (Logic4::Zero, Logic4::One) | (Logic4::One, Logic4::Zero) => Logic4::One,
        _ => Logic4::X,
    }
}

/// IEEE 4-state 2-input NAND.
#[inline]
pub const fn nand4(a: Logic4, b: Logic4) -> Logic4 {
    not4(and4(a, b))
}

/// IEEE 4-state 2-input NOR.
#[inline]
pub const fn nor4(a: Logic4, b: Logic4) -> Logic4 {
    not4(or4(a, b))
}

/// IEEE 4-state 2-input XNOR.
#[inline]
pub const fn xnor4(a: Logic4, b: Logic4) -> Logic4 {
    not4(xor4(a, b))
}

/// IEEE 4-state 2-to-1 multiplexer (`sel=0 -> a`, `sel=1 -> b`, unknown `sel`
/// preserves equal known inputs and yields `X` otherwise).
#[inline]
pub const fn mux2_4(sel: Logic4, a: Logic4, b: Logic4) -> Logic4 {
    match sel {
        Logic4::Zero => buf4(a),
        Logic4::One => buf4(b),
        Logic4::X | Logic4::Z => match (a, b) {
            (Logic4::Zero, Logic4::Zero) => Logic4::Zero,
            (Logic4::One, Logic4::One) => Logic4::One,
            _ => Logic4::X,
        },
    }
}

/// Tri-state driver resolution function (`resolve4`).
///
/// Forms a commutative, associative, idempotent semilattice with identity `Z`
/// and absorbing element `X`, where conflicting `0` and `1` resolve to `X`.
#[inline]
pub const fn resolve4(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::Z, other) | (other, Logic4::Z) => other,
        (Logic4::Zero, Logic4::Zero) => Logic4::Zero,
        (Logic4::One, Logic4::One) => Logic4::One,
        _ => Logic4::X,
    }
}

/// All four IEEE logic values in canonical tag order.
pub const ALL_LOGIC4: [Logic4; 4] = [Logic4::Zero, Logic4::One, Logic4::X, Logic4::Z];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truth_tables_and_demorgan() {
        for a in ALL_LOGIC4 {
            assert_eq!(Logic4::from_tag(a.to_tag()), Some(a));
            assert_eq!(Logic4::from_ascii(a.to_ascii() as u8), Some(a));
            assert_eq!(resolve4(a, Logic4::Z), a);
            assert_eq!(resolve4(Logic4::Z, a), a);
            assert_eq!(resolve4(a, a), a);
            assert_eq!(resolve4(a, Logic4::X), Logic4::X);
            assert_eq!(and4(a, Logic4::Zero), Logic4::Zero);
            assert_eq!(or4(a, Logic4::One), Logic4::One);
            for b in ALL_LOGIC4 {
                assert_eq!(nand4(a, b), or4(not4(a), not4(b)));
                assert_eq!(nor4(a, b), and4(not4(a), not4(b)));
                assert_eq!(and4(a, b), and4(b, a));
                assert_eq!(or4(a, b), or4(b, a));
                assert_eq!(xor4(a, b), xor4(b, a));
                assert_eq!(resolve4(a, b), resolve4(b, a));
                for c in ALL_LOGIC4 {
                    assert_eq!(resolve4(resolve4(a, b), c), resolve4(a, resolve4(b, c)));
                }
            }
        }
        assert_eq!(resolve4(Logic4::Zero, Logic4::One), Logic4::X);
        assert_eq!(mux2_4(Logic4::X, Logic4::One, Logic4::One), Logic4::One);
        assert_eq!(mux2_4(Logic4::X, Logic4::Zero, Logic4::One), Logic4::X);
        assert_eq!(Logic4::from_tag(4), None);
    }
}
