//! ECDSA P-256 verification with an injectable point multiplier.
//!
//! [`verify_prehash`] is the textbook verification (SEC 1 §4.1.4, FIPS 186-5
//! §6.4.2) on RustCrypto `p256`, except that the two point multiplications
//! `u1·G` and `u2·Q` are handed to a [`PublicPointMul`]. On the ESP32-C6 that
//! is the ECC accelerator (`crate::ecc`); on the host the tests plug in the
//! software multiplier [`SoftPublicMul`] and multipliers that fail or return
//! garbage, so the arithmetic around the hardware is tested against
//! `SoftCrypto` without the hardware.
//!
//! # Why the hardware may see these scalars
//!
//! `u1 = e·s⁻¹ mod n` and `u2 = r·s⁻¹ mod n` are computed from the digest and
//! the signature, both public, and `Q` is the public key. Nothing secret
//! reaches the multiplier, so a multiplier without constant-time behaviour
//! (the ESP32-C6 ECC block has no constant-time mode) leaks nothing. The
//! scalar inversion, the mod-`n` arithmetic, the point addition and every
//! check stay in software.
//!
//! # What is rejected
//!
//! Exactly what `SoftCrypto`'s verifier (the `ecdsa` crate, no low-S rule
//! on P-256) rejects:
//!
//! - `r` or `s` equal to 0 or not below `n` ([`VerifyError::Signature`]);
//! - a public key with a coordinate `>= p` or not on the curve (the identity
//!   has no `X || Y` encoding) ([`VerifyError::PublicKey`]);
//! - `R = u1·G + u2·Q` at infinity, or `x(R) mod n != r`
//!   ([`VerifyError::Mismatch`]).
//!
//! A multiplier result is used only if it decodes as a valid curve point;
//! otherwise (and whenever the multiplier returns `None`) the product is
//! computed in software, so a missing or faulty multiplier can cost time but
//! cannot turn a bad signature into a good one through an invalid point.

use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};

/// Length of one coordinate or scalar (big-endian).
pub const COORD_LEN: usize = 32;
/// Length of an affine point `X || Y` (big-endian coordinates, no SEC1
/// prefix), the format of [`PublicPointMul`] and of an ECDSA public key.
pub const RAW_POINT_LEN: usize = 64;

/// `k·P` for public operands.
///
/// Implementations may be variable time: the verifier only passes public
/// values. They must never be used for secret scalars.
pub trait PublicPointMul {
    /// `k·P` as affine `X || Y` (big-endian), for a point `P` on the curve
    /// (not the identity) and `0 < k < n` (big-endian).
    ///
    /// `None` if the multiplier cannot compute it now (not available, busy,
    /// operand refused); the verifier then computes the product in software.
    /// A returned point that is not on the curve is ignored the same way.
    fn mul_public(
        &self,
        point: &[u8; RAW_POINT_LEN],
        k: &[u8; COORD_LEN],
    ) -> Option<[u8; RAW_POINT_LEN]>;
}

impl<T: PublicPointMul + ?Sized> PublicPointMul for &T {
    fn mul_public(
        &self,
        point: &[u8; RAW_POINT_LEN],
        k: &[u8; COORD_LEN],
    ) -> Option<[u8; RAW_POINT_LEN]> {
        (**self).mul_public(point, k)
    }
}

/// Software [`PublicPointMul`] on RustCrypto `p256`: the reference the
/// hardware multiplier is compared with.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftPublicMul;

impl PublicPointMul for SoftPublicMul {
    fn mul_public(
        &self,
        point: &[u8; RAW_POINT_LEN],
        k: &[u8; COORD_LEN],
    ) -> Option<[u8; RAW_POINT_LEN]> {
        let p = decode_point(point)?;
        let k = Scalar::from_repr(FieldBytes::from(*k)).into_option()?;
        if bool::from(k.is_zero()) {
            return None;
        }
        encode_point(&(ProjectivePoint::from(p) * k).to_affine())
    }
}

/// Why a signature was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// `r` or `s` is 0 or not below the group order.
    Signature,
    /// The public key is not a point of the curve.
    PublicKey,
    /// The signature does not match the key and digest.
    Mismatch,
}

/// Decode an affine `X || Y` point: `None` unless both coordinates are below
/// `p` and the point is on the curve (P-256 has cofactor 1, so this is the
/// full public-key validation of SEC 1 §3.2.2.1).
pub fn decode_point(raw: &[u8; RAW_POINT_LEN]) -> Option<AffinePoint> {
    let mut x = FieldBytes::default();
    let mut y = FieldBytes::default();
    x.copy_from_slice(&raw[..COORD_LEN]);
    y.copy_from_slice(&raw[COORD_LEN..]);
    AffinePoint::from_coordinates(&x, &y).into_option()
}

/// Encode a point as `X || Y`; `None` for the identity.
pub fn encode_point(p: &AffinePoint) -> Option<[u8; RAW_POINT_LEN]> {
    if bool::from(p.is_identity()) {
        return None;
    }
    let mut out = [0u8; RAW_POINT_LEN];
    out[..COORD_LEN].copy_from_slice(&p.x());
    out[COORD_LEN..].copy_from_slice(&p.y());
    Some(out)
}

/// A scalar in `[1, n-1]`, or `None`.
fn nonzero_scalar(bytes: &[u8]) -> Option<Scalar> {
    let mut b = FieldBytes::default();
    b.copy_from_slice(bytes);
    let s = Scalar::from_repr(b).into_option()?;
    (!bool::from(s.is_zero())).then_some(s)
}

/// `k·P` (`k != 0`) through `m`, in software if `m` declines or returns
/// something that is not a curve point.
fn mul<M: PublicPointMul + ?Sized>(m: &M, p: &AffinePoint, k: &Scalar) -> ProjectivePoint {
    if let Some(raw) = encode_point(p) {
        let kb: [u8; COORD_LEN] = k.to_repr().into();
        if let Some(out) = m.mul_public(&raw, &kb)
            && let Some(pt) = decode_point(&out)
        {
            return pt.into();
        }
    }
    ProjectivePoint::from(*p) * k
}

/// Verify the ECDSA P-256 `signature` (`r || s`) over the SHA-256 `digest`
/// with `public_key` (`X || Y`), multiplying through `m`.
pub fn verify_prehash<M: PublicPointMul + ?Sized>(
    m: &M,
    public_key: &[u8; RAW_POINT_LEN],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), VerifyError> {
    let q = decode_point(public_key).ok_or(VerifyError::PublicKey)?;
    let r = nonzero_scalar(&signature[..COORD_LEN]).ok_or(VerifyError::Signature)?;
    let s = nonzero_scalar(&signature[COORD_LEN..]).ok_or(VerifyError::Signature)?;
    // The digest is as long as `n`: bits2int is the plain integer, reduced.
    let e = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*digest));
    // Public values: variable-time inversion is fine. `s != 0`, so it exists.
    let w = s
        .invert_vartime()
        .into_option()
        .ok_or(VerifyError::Signature)?;
    let u1 = e * w;
    // `r, w != 0` and `n` is prime, so `u2 != 0`.
    let u2 = r * w;

    // `u1 = 0` when the digest is 0 mod n: `u1·G` is the identity, which the
    // multiplier cannot return in affine form.
    let p1 = if bool::from(u1.is_zero()) {
        ProjectivePoint::IDENTITY
    } else {
        mul(m, &AffinePoint::GENERATOR, &u1)
    };
    let p2 = mul(m, &q, &u2);
    let big_r = (p1 + p2).to_affine();
    if bool::from(big_r.is_identity()) {
        return Err(VerifyError::Mismatch);
    }
    let x = <Scalar as Reduce<FieldBytes>>::reduce(&big_r.x());
    if x == r {
        Ok(())
    } else {
        Err(VerifyError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::Cell;
    use rs_thread_core::crypto::CryptoBackend;
    use rs_thread_core::crypto::conformance::{self, Report};
    use rs_thread_core::crypto::ecdsa::{EcdsaP256, PUBLIC_KEY_LEN, SIGNATURE_LEN, SecretKey};
    use rs_thread_core::crypto::soft::SoftCrypto;

    /// Group order `n` (big-endian).
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    /// Field prime `p` (big-endian).
    const P: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];

    fn n_minus(k: u8) -> [u8; 32] {
        let mut v = N;
        v[31] -= k;
        v
    }

    fn hex<const L: usize>(s: &str) -> [u8; L] {
        let s: std::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(s.len(), 2 * L);
        let mut out = [0u8; L];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(core::str::from_utf8(&s[2 * i..2 * i + 2]).unwrap(), 16)
                .unwrap();
        }
        out
    }

    /// Deterministic xorshift for test inputs.
    struct Prng(u64);
    impl Prng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes<const L: usize>(&mut self) -> [u8; L] {
            let mut out = [0u8; L];
            for c in out.chunks_mut(8) {
                let w = self.next().to_be_bytes();
                c.copy_from_slice(&w[..c.len()]);
            }
            out
        }
    }

    /// Never multiplies: every product falls back to software.
    struct NoMul;
    impl PublicPointMul for NoMul {
        fn mul_public(&self, _: &[u8; 64], _: &[u8; 32]) -> Option<[u8; 64]> {
            None
        }
    }

    /// Returns an off-curve "point": must be ignored.
    struct GarbageMul;
    impl PublicPointMul for GarbageMul {
        fn mul_public(&self, p: &[u8; 64], _: &[u8; 32]) -> Option<[u8; 64]> {
            let mut out = *p;
            out[63] ^= 1;
            Some(out)
        }
    }

    /// Software multiplier that checks its operands are in the documented
    /// range and counts calls.
    struct CheckingMul(Cell<u32>);
    impl PublicPointMul for CheckingMul {
        fn mul_public(&self, p: &[u8; 64], k: &[u8; 32]) -> Option<[u8; 64]> {
            assert!(decode_point(p).is_some(), "multiplier got an invalid point");
            assert!(
                *k != [0; 32] && *k < N,
                "multiplier got a scalar out of range"
            );
            self.0.set(self.0.get() + 1);
            SoftPublicMul.mul_public(p, k)
        }
    }

    /// `SoftCrypto` with verification through [`verify_prehash`] and `M`.
    struct Backend<M>(M);
    impl<M> CryptoBackend for Backend<M> {
        type Aes128 = <SoftCrypto as CryptoBackend>::Aes128;
        type Sha256 = <SoftCrypto as CryptoBackend>::Sha256;
        type HmacSha256 = <SoftCrypto as CryptoBackend>::HmacSha256;
        type AesCmac = <SoftCrypto as CryptoBackend>::AesCmac;
        fn aes128(&self, key: &[u8; 16]) -> Self::Aes128 {
            SoftCrypto.aes128(key)
        }
        fn sha256(&self) -> Self::Sha256 {
            SoftCrypto.sha256()
        }
        fn hmac_sha256(&self, key: &[u8]) -> Self::HmacSha256 {
            SoftCrypto.hmac_sha256(key)
        }
        fn aes_cmac(&self, key: &[u8; 16]) -> Self::AesCmac {
            SoftCrypto.aes_cmac(key)
        }
    }
    impl<M: PublicPointMul> EcdsaP256 for Backend<M> {
        fn public_key(&self, key: &SecretKey) -> rs_thread_core::Result<[u8; PUBLIC_KEY_LEN]> {
            SoftCrypto.public_key(key)
        }
        fn sign_digest(
            &self,
            key: &SecretKey,
            digest: &[u8; 32],
        ) -> rs_thread_core::Result<[u8; SIGNATURE_LEN]> {
            SoftCrypto.sign_digest(key, digest)
        }
        fn verify_digest(
            &self,
            pk: &[u8; PUBLIC_KEY_LEN],
            digest: &[u8; 32],
            sig: &[u8; SIGNATURE_LEN],
        ) -> rs_thread_core::Result<()> {
            verify_prehash(&self.0, pk, digest, sig).map_err(|_| rs_thread_core::Error::Security)
        }
    }

    /// `verify_prehash` through every multiplier agrees with `SoftCrypto`.
    fn agree(pk: &[u8; 64], digest: &[u8; 32], sig: &[u8; 64]) -> bool {
        let soft = SoftCrypto.verify_digest(pk, digest, sig).is_ok();
        let checking = CheckingMul(Cell::new(0));
        for got in [
            verify_prehash(&SoftPublicMul, pk, digest, sig),
            verify_prehash(&checking, pk, digest, sig),
            verify_prehash(&NoMul, pk, digest, sig),
            verify_prehash(&GarbageMul, pk, digest, sig),
        ] {
            assert_eq!(got.is_ok(), soft, "disagrees with SoftCrypto: {got:?}");
        }
        soft
    }

    #[test]
    fn conformance_section_ecdsa() {
        fn run<M: PublicPointMul>(m: M) {
            let mut r = Report::new();
            conformance::section_ecdsa(&Backend(m), &mut r);
            assert!(r.is_ok(), "failures: {:?}", r.failures());
            assert!(r.passed > 0);
        }
        run(SoftPublicMul);
        run(NoMul);
        run(GarbageMul);
        run(CheckingMul(Cell::new(0)));
    }

    #[test]
    fn rfc6979_vectors() {
        // RFC 6979 A.2.5, P-256 with SHA-256.
        let pk: [u8; 64] = hex(
            "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        );
        let cases: [(&[u8], [u8; 64]); 2] = [
            (
                b"sample",
                hex(
                    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
                     f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
                ),
            ),
            (
                b"test",
                hex(
                    "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367
                     019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
                ),
            ),
        ];
        for (msg, sig) in cases {
            let mut h = SoftCrypto.sha256();
            rs_thread_core::crypto::Sha256::update(&mut h, msg);
            let d = rs_thread_core::crypto::Sha256::finalize(h);
            assert!(agree(&pk, &d, &sig));
            assert_eq!(verify_prehash(&SoftPublicMul, &pk, &d, &sig), Ok(()));
        }
    }

    #[test]
    fn random_signatures_and_corruptions() {
        let mut rng = Prng(0x1234_5678_9abc_def1);
        for i in 0..24 {
            let key = SecretKey(rng.bytes());
            let Ok(pk) = SoftCrypto.public_key(&key) else {
                continue;
            };
            let digest: [u8; 32] = rng.bytes();
            let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
            assert!(agree(&pk, &digest, &sig), "valid signature {i}");

            // The other s (n - s) is just as valid (no low-S rule on P-256).
            let s = Scalar::from_repr(FieldBytes::from(<[u8; 32]>::try_from(&sig[32..]).unwrap()))
                .unwrap();
            let mut alt = sig;
            alt[32..].copy_from_slice(&<[u8; 32]>::from((-s).to_repr()));
            assert!(agree(&pk, &digest, &alt), "negated s {i}");

            let mut d2 = digest;
            d2[(i * 5) % 32] ^= 1 << (i % 8);
            assert!(!agree(&pk, &d2, &sig), "wrong digest {i}");
            let mut s2 = sig;
            s2[(i * 7) % 64] ^= 0x80 >> (i % 8);
            assert!(!agree(&pk, &digest, &s2), "corrupted signature {i}");
            let mut k2 = pk;
            k2[(i * 3) % 64] ^= 1;
            assert!(!agree(&k2, &digest, &sig), "corrupted key {i}");
            let other = SoftCrypto.public_key(&SecretKey(rng.bytes())).unwrap();
            assert!(!agree(&other, &digest, &sig), "wrong key {i}");
        }
    }

    #[test]
    fn edge_case_scalars() {
        let key = SecretKey([0x42; 32]);
        let pk = SoftCrypto.public_key(&key).unwrap();
        let digest = [0x17u8; 32];
        let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
        let (r, s): ([u8; 32], [u8; 32]) =
            (sig[..32].try_into().unwrap(), sig[32..].try_into().unwrap());
        let with = |r: [u8; 32], s: [u8; 32]| {
            let mut out = [0u8; 64];
            out[..32].copy_from_slice(&r);
            out[32..].copy_from_slice(&s);
            out
        };
        let zero = [0u8; 32];
        let ff = [0xffu8; 32];
        for (r2, s2, what) in [
            (zero, s, "r = 0"),
            (r, zero, "s = 0"),
            (N, s, "r = n"),
            (r, N, "s = n"),
            (ff, s, "r > n"),
            (r, ff, "s > n"),
            (n_minus(1), s, "r = n - 1"),
            (r, n_minus(1), "s = n - 1"),
        ] {
            let bad = with(r2, s2);
            assert!(!agree(&pk, &digest, &bad), "{what}");
        }
        assert_eq!(
            verify_prehash(&SoftPublicMul, &pk, &digest, &with(N, s)),
            Err(VerifyError::Signature)
        );
        assert_eq!(
            verify_prehash(&SoftPublicMul, &pk, &digest, &with(r, zero)),
            Err(VerifyError::Signature)
        );
        assert_eq!(
            verify_prehash(&SoftPublicMul, &pk, &digest, &with(n_minus(1), s)),
            Err(VerifyError::Mismatch)
        );
    }

    #[test]
    fn digest_zero_mod_n() {
        // e = 0 (and e = n, which reduces to 0): u1 = 0, u1·G is the
        // identity and must not go to the multiplier.
        let key = SecretKey([0x5a; 32]);
        let pk = SoftCrypto.public_key(&key).unwrap();
        for digest in [[0u8; 32], N] {
            let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
            assert!(agree(&pk, &digest, &sig));
            let mut other = digest;
            other[31] ^= 1;
            assert!(!agree(&pk, &other, &sig));
        }
        // A digest above n (reduced by one n) still verifies.
        let digest = [0xffu8; 32];
        let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
        assert!(agree(&pk, &digest, &sig));
    }

    #[test]
    fn invalid_public_keys() {
        let key = SecretKey([0x42; 32]);
        let pk = SoftCrypto.public_key(&key).unwrap();
        let digest = [0x17u8; 32];
        let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
        // Off the curve.
        let mut off = pk;
        off[63] ^= 1;
        // x >= p (y kept).
        let mut big_x = pk;
        big_x[..32].copy_from_slice(&P);
        // All zero (would be the identity in some encodings).
        let zero = [0u8; 64];
        for bad in [off, big_x, zero] {
            assert!(!agree(&bad, &digest, &sig));
            assert_eq!(
                verify_prehash(&SoftPublicMul, &bad, &digest, &sig),
                Err(VerifyError::PublicKey)
            );
        }
    }

    #[test]
    fn result_at_infinity_is_rejected() {
        // Pick r, s, e and the key Q = -(e / r)·G, so that
        // u1·G + u2·Q = (e/s)·G - (r/s)(e/r)·G = O.
        let r = Scalar::from(7u64);
        let s = Scalar::from(11u64);
        let e = Scalar::from(13u64);
        let q = (ProjectivePoint::GENERATOR * -(e * r.invert().unwrap())).to_affine();
        let pk = encode_point(&q).unwrap();
        let digest: [u8; 32] = e.to_repr().into();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&<[u8; 32]>::from(r.to_repr()));
        sig[32..].copy_from_slice(&<[u8; 32]>::from(s.to_repr()));
        assert!(!agree(&pk, &digest, &sig));
        assert_eq!(
            verify_prehash(&SoftPublicMul, &pk, &digest, &sig),
            Err(VerifyError::Mismatch)
        );
    }

    #[test]
    fn multiplier_sees_only_public_values_in_range() {
        let key = SecretKey([0x33; 32]);
        let pk = SoftCrypto.public_key(&key).unwrap();
        let digest = [0x44u8; 32];
        let sig = SoftCrypto.sign_digest(&key, &digest).unwrap();
        let m = CheckingMul(Cell::new(0));
        assert_eq!(verify_prehash(&m, &pk, &digest, &sig), Ok(()));
        assert_eq!(m.0.get(), 2, "u1·G and u2·Q on the multiplier");
        // Digest 0: only u2·Q.
        let m = CheckingMul(Cell::new(0));
        let sig0 = SoftCrypto.sign_digest(&key, &[0; 32]).unwrap();
        assert_eq!(verify_prehash(&m, &pk, &[0; 32], &sig0), Ok(()));
        assert_eq!(m.0.get(), 1);
    }

    #[test]
    fn soft_mul_matches_p256() {
        let mut rng = Prng(99);
        for _ in 0..8 {
            let k = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(rng.bytes::<32>()));
            let g = encode_point(&AffinePoint::GENERATOR).unwrap();
            let got = SoftPublicMul.mul_public(&g, &k.to_repr().into()).unwrap();
            let want = encode_point(&(ProjectivePoint::GENERATOR * k).to_affine()).unwrap();
            assert_eq!(got, want);
        }
        let g = encode_point(&AffinePoint::GENERATOR).unwrap();
        assert!(SoftPublicMul.mul_public(&g, &[0; 32]).is_none());
        assert!(SoftPublicMul.mul_public(&g, &N).is_none());
        assert!(SoftPublicMul.mul_public(&[0; 64], &[1; 32]).is_none());
    }
}
