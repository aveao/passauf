//! The Brainpool curves no crate provides (RFC 5639)
//!
//! RustCrypto publishes `bp256` and `bp384`. The other sizes are defined here in the
//! same way: only the constants are ours, and the field, scalar and point arithmetic is
//! that of the `primefield` and `primeorder` crates those two are built on.

/// Define a curve in a module of its own.
///
/// The field and the group order both take the smallest quadratic non-residue as their
/// `multiplicative_generator`. It only goes into the roots of unity that square roots are
/// taken with, and those need no more than a non-residue.
macro_rules! brainpool_curve {
    (
        $(#[$doc:meta])*
        $module:ident, $curve:ident,
        uint: $uint:ident,
        field_size: $field_size:ident,
        p: $p:literal, non_residue: $p_non_residue:literal,
        q: $q:literal, non_residue: $q_non_residue:literal,
        a: $a:literal,
        b: $b:literal,
        x: $x:literal,
        y: $y:literal,
    ) => {
        $(#[$doc])*
        pub use $module::$curve;

        // primefield 0.14.0's macros call a crypto-bigint method since renamed.
        #[allow(deprecated)]
        mod $module {
            use elliptic_curve::array::typenum::consts;
            use elliptic_curve::bigint::{Odd, $uint as Uint};
            use elliptic_curve::ff::PrimeField;
            use elliptic_curve::hazmat::FieldArithmetic;
            use elliptic_curve::ops::{BatchInvert, Reduce};
            use elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
            use elliptic_curve::subtle::{
                Choice, ConstantTimeEq, ConstantTimeGreater, CtOption,
            };
            use elliptic_curve::{Curve, CurveArithmetic, FieldBytes, PrimeCurveArithmetic};
            use primeorder::{mul_backend, point_arithmetic, wnaf, PrimeCurveParams};

            #[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
            pub struct $curve;

            impl Curve for $curve {
                type FieldBytesSize = consts::$field_size;
                type Uint = Uint;
                const ORDER: Odd<Uint> = Odd::<Uint>::from_be_hex($q);
            }

            impl elliptic_curve::PrimeCurve for $curve {}

            impl elliptic_curve::point::PointCompression for $curve {
                const COMPRESS_POINTS: bool = false;
            }

            mod field {
                use super::*;

                primefield::monty_field_params! {
                    name: FieldParams,
                    modulus: $p,
                    uint: Uint,
                    byte_order: primefield::ByteOrder::BigEndian,
                    multiplicative_generator: $p_non_residue,
                    doc: "Montgomery parameters for the field modulus."
                }

                primefield::monty_field_element! {
                    name: FieldElement,
                    params: FieldParams,
                    uint: Uint,
                    doc: "Element of the curve's field."
                }

                primefield::monty_field_arithmetic! {
                    name: FieldElement,
                    params: FieldParams,
                    uint: Uint
                }

                impl BatchInvert for FieldElement {}

                #[cfg(test)]
                mod tests {
                    use super::{FieldElement, Uint};
                    primefield::test_primefield!(FieldElement, Uint);
                }
            }

            mod scalar {
                use super::*;

                primefield::monty_field_params! {
                    name: ScalarParams,
                    modulus: $q,
                    uint: Uint,
                    byte_order: primefield::ByteOrder::BigEndian,
                    multiplicative_generator: $q_non_residue,
                    doc: "Montgomery parameters for the group order."
                }

                primefield::monty_field_element! {
                    name: Scalar,
                    params: ScalarParams,
                    uint: Uint,
                    doc: "Element of the curve's scalar field."
                }

                primefield::monty_field_arithmetic! {
                    name: Scalar,
                    params: ScalarParams,
                    uint: Uint
                }

                // primefield has a macro for these two, which needs the integer to be
                // exactly as wide as the field.
                impl Reduce<Uint> for Scalar {
                    fn reduce(value: &Uint) -> Self {
                        return Self::from_uint_unchecked(value.rem($curve::ORDER.as_nz_ref()));
                    }
                }

                impl Reduce<FieldBytes<$curve>> for Scalar {
                    fn reduce(bytes: &FieldBytes<$curve>) -> Self {
                        let mut padded = [0u8; Uint::BYTES];
                        padded[Uint::BYTES - bytes.len()..].copy_from_slice(bytes);
                        return Self::reduce(&Uint::from_be_slice(&padded));
                    }
                }

                elliptic_curve::scalar_impls!($curve, Scalar);
                wnaf::impl_wnaf_size_for_scalar!(Scalar);

                impl AsRef<Scalar> for Scalar {
                    fn as_ref(&self) -> &Scalar {
                        return self;
                    }
                }

                impl FromUintUnchecked for Scalar {
                    type Uint = Uint;

                    fn from_uint_unchecked(uint: Uint) -> Self {
                        return Self::from_uint_unchecked(uint);
                    }
                }

                impl IsHigh for Scalar {
                    fn is_high(&self) -> Choice {
                        const HALF_ORDER: Uint = $curve::ORDER.as_ref().shr_vartime(1);
                        return self.to_canonical().ct_gt(&HALF_ORDER);
                    }
                }

                #[cfg(test)]
                mod tests {
                    use super::{Scalar, Uint};
                    primefield::test_primefield!(Scalar, Uint);
                }
            }

            use field::FieldElement;
            use scalar::Scalar;

            impl CurveArithmetic for $curve {
                type AffinePoint = primeorder::AffinePoint<$curve>;
                type ProjectivePoint = primeorder::ProjectivePoint<$curve>;
                type Scalar = Scalar;
            }

            impl FieldArithmetic for $curve {
                type FieldElement = FieldElement;
            }

            impl PrimeCurveArithmetic for $curve {
                type CurveGroup = primeorder::ProjectivePoint<$curve>;
            }

            impl PrimeCurveParams for $curve {
                type PointArithmetic = point_arithmetic::EquationAIsGeneric;
                type Backend = mul_backend::VariableOnly;

                const EQUATION_A: FieldElement = FieldElement::from_hex_vartime($a);
                const EQUATION_B: FieldElement = FieldElement::from_hex_vartime($b);
                const GENERATOR: (FieldElement, FieldElement) = (
                    FieldElement::from_hex_vartime($x),
                    FieldElement::from_hex_vartime($y),
                );
            }

            impl ecdsa::EcdsaCurve for $curve {
                const NORMALIZE_S: bool = false;
            }
        }
    };
}

brainpool_curve! {
    /// brainpoolP192r1 (RFC 5639 section 3.2).
    p192, BrainpoolP192r1,
    uint: U192,
    field_size: U24,
    p: "C302F41D932A36CDA7A3463093D18DB78FCE476DE1A86297", non_residue: 3,
    q: "C302F41D932A36CDA7A3462F9E9E916B5BE8F1029AC4ACC1", non_residue: 7,
    a: "6A91174076B1E0E19C39C031FE8685C1CAE040E5C69A28EF",
    b: "469A28EF7C28CCA3DC721D044F4496BCCA7EF4146FBF25C9",
    x: "C0A0647EAAB6A48753B033C56CB0F0900A2F5C4853375FD6",
    y: "14B690866ABD5BB88B5F4828C1490002E6773FA2FA299B8F",
}

brainpool_curve! {
    /// brainpoolP224r1 (RFC 5639 section 3.3).
    /// Held in 256 bits, since 224 is not a whole number of 64-bit limbs.
    p224, BrainpoolP224r1,
    uint: U256,
    field_size: U28,
    p: "00000000D7C134AA264366862A18302575D1D787B09F075797DA89F57EC8C0FF", non_residue: 3,
    q: "00000000D7C134AA264366862A18302575D0FB98D116BC4B6DDEBCA3A5A7939F", non_residue: 3,
    a: "68A5E62CA9CE6C1C299803A6C1530B514E182AD8B0042A59CAD29F43",
    b: "2580F63CCFE44138870713B1A92369E33E2135D266DBB372386C400B",
    x: "0D9029AD2C7E5CF4340823B2A87DC68C9E4CE3174C1E6EFDEE12C07D",
    y: "58AA56F772C0726F24C6B89E4ECDAC24354B9E99CAA3F6D3761402CD",
}

brainpool_curve! {
    /// brainpoolP320r1 (RFC 5639 section 3.5).
    /// Held in 384 bits, since `crypto-bigint` cannot turn 320 into a byte array.
    p320, BrainpoolP320r1,
    uint: U384,
    field_size: U40,
    p: "0000000000000000D35E472036BC4FB7E13C785ED201E065F98FCFA6F6F40DEF4F92B9EC7893EC28FCD412B1F1B32E27", non_residue: 5,
    q: "0000000000000000D35E472036BC4FB7E13C785ED201E065F98FCFA5B68F12A32D482EC7EE8658E98691555B44C59311", non_residue: 3,
    a: "3EE30B568FBAB0F883CCEBD46D3F3BB8A2A73513F5EB79DA66190EB085FFA9F492F375A97D860EB4",
    b: "520883949DFDBC42D3AD198640688A6FE13F41349554B49ACC31DCCD884539816F5EB4AC8FB1F1A6",
    x: "43BD7E9AFB53D8B85289BCC48EE5BFE6F20137D10A087EB6E7871E2A10A599C710AF8D0D39E20611",
    y: "14FDD05545EC1CC8AB4093247F77275E0743FFED117182EAA9C77877AAAC6AC7D35245D1692E8EE1",
}

brainpool_curve! {
    /// brainpoolP512r1 (RFC 5639 section 3.7).
    p512, BrainpoolP512r1,
    uint: U512,
    field_size: U64,
    p: "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3", non_residue: 2,
    q: "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069", non_residue: 7,
    a: "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
    b: "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
    x: "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
    y: "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
}
