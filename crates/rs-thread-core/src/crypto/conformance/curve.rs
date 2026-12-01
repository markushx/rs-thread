//! Conformance checks for [`P256`] implementations and the EC-JPAKE
//! self-test.

use super::jpake_vectors::{
    CLI_ONE, CLI_TWO, Lgc, ORDER, PASSWORD, PMS, SHARED_KEY, SRV_ONE, SRV_TWO, X1, X2, X3, X4,
};
use super::{Report, hex};
use crate::crypto::backend::CryptoBackend;
use crate::crypto::ecjpake::{
    EcJpake, P256, POINT_LEN, ROUND_ONE_MAX_LEN, ROUND_TWO_MAX_LEN, Role,
};
use crate::error::Error;

/// The field prime `p`.
const FIELD_P: [u8; 32] = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
/// Affine coordinates of the base point `G` (SEC 2 secp256r1).
const GX: [u8; 32] = hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
const GY: [u8; 32] = hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
/// Affine coordinates of `2 * G`.
const G2X: [u8; 32] = hex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978");
const G2Y: [u8; 32] = hex("07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1");

fn point(x: &[u8; 32], y: &[u8; 32]) -> [u8; POINT_LEN] {
    let mut out = [0u8; POINT_LEN];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    out
}

/// `n - 1`, the largest valid scalar.
fn order_minus_one() -> [u8; 32] {
    let mut v = ORDER;
    v[31] -= 1;
    v
}

fn small(v: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[28..].copy_from_slice(&v.to_be_bytes());
    out
}

/// Check a [`P256`] curve implementation: scalar and point arithmetic
/// against known values, point validation, and the EC-JPAKE self-test
/// (mbedTLS vectors) driven through `p`. `crypto` provides the SHA-256 the
/// EC-JPAKE hashes use.
pub fn run_curve<P: P256, B: CryptoBackend>(p: &P, crypto: &B, r: &mut Report) {
    scalars(p, r);
    points(p, r);
    arithmetic(p, r);
    jpake(p, crypto, r);
}

fn scalars<P: P256>(p: &P, r: &mut Report) {
    // `scalar_from_be` accepts [0, n) only.
    r.check(
        "p256-scalar-zero",
        p.scalar_from_be(&[0; 32])
            .is_some_and(|s| p.scalar_is_zero(&s)),
    );
    r.check(
        "p256-scalar-max-valid",
        p.scalar_from_be(&order_minus_one()).is_some(),
    );
    r.check("p256-scalar-rejects-n", p.scalar_from_be(&ORDER).is_none());
    let mut above = ORDER;
    above[31] += 1;
    r.check(
        "p256-scalar-rejects-n-plus-1",
        p.scalar_from_be(&above).is_none(),
    );
    r.check(
        "p256-scalar-rejects-ff",
        p.scalar_from_be(&[0xff; 32]).is_none(),
    );

    // Reduction modulo n.
    r.check(
        "p256-scalar-reduce-n",
        p.scalar_is_zero(&p.scalar_reduce(&ORDER)),
    );
    r.check(
        "p256-scalar-reduce-n-plus-1",
        p.scalar_to_be(&p.scalar_reduce(&above)) == small(1),
    );
    r.check(
        "p256-scalar-reduce-small",
        p.scalar_to_be(&p.scalar_reduce(&small(1234))) == small(1234),
    );

    // Encoding and arithmetic.
    let a = p.scalar_from_be(&small(0x0102_0304));
    r.check(
        "p256-scalar-roundtrip",
        a.is_some_and(|a| p.scalar_to_be(&a) == small(0x0102_0304)),
    );
    let nm1 = p.scalar_from_be(&order_minus_one());
    let (one, zero) = (p.scalar_reduce(&small(1)), p.scalar_reduce(&[0; 32]));
    // (n-1)^2 = 1, 0 - 1 = n-1, a - a = 0, 6 * 7 = 42.
    r.check(
        "p256-scalar-mul",
        nm1.is_some_and(|m| p.scalar_to_be(&p.scalar_mul(&m, &m)) == small(1))
            && p.scalar_to_be(
                &p.scalar_mul(&p.scalar_reduce(&small(6)), &p.scalar_reduce(&small(7))),
            ) == small(42),
    );
    r.check(
        "p256-scalar-sub",
        p.scalar_to_be(&p.scalar_sub(&zero, &one)) == order_minus_one()
            && p.scalar_is_zero(&p.scalar_sub(&one, &one))
            && p.scalar_to_be(
                &p.scalar_sub(&p.scalar_reduce(&small(10)), &p.scalar_reduce(&small(3))),
            ) == small(7),
    );
}

fn points<P: P256>(p: &P, r: &mut Report) {
    let g_enc = point(&GX, &GY);
    let g = p.generator();
    r.check("p256-generator-encode", p.encode(&g) == Some(g_enc));
    r.check(
        "p256-decode-roundtrip",
        p.decode(&g_enc).is_some_and(|d| p.point_eq(&d, &g)),
    );
    let two = p.scalar_reduce(&small(2));
    let g2_enc = point(&G2X, &G2Y);
    r.check(
        "p256-mul-base-kat",
        p.encode(&p.mul_base(&two)) == Some(g2_enc),
    );
    r.check(
        "p256-decode-2g",
        p.decode(&g2_enc)
            .is_some_and(|d| p.point_eq(&d, &p.mul_base(&two))),
    );

    // (n-1) * G = -G.
    let nm1 = p.scalar_from_be(&order_minus_one());
    r.check(
        "p256-mul-base-order-minus-one",
        nm1.is_some_and(|k| p.point_eq(&p.mul_base(&k), &p.neg(&g))),
    );

    // The identity has no uncompressed encoding.
    let id = p.sub(&g, &g);
    r.check("p256-identity", p.is_identity(&id));
    r.check("p256-identity-not-encodable", p.encode(&id).is_none());
    r.check("p256-generator-not-identity", !p.is_identity(&g));
    let zero = p.scalar_reduce(&[0; 32]);
    r.check("p256-mul-base-zero", p.is_identity(&p.mul_base(&zero)));
    r.check("p256-mul-zero", p.is_identity(&p.mul(&g, &zero)));

    // Invalid encodings.
    r.check("p256-decode-rejects-empty", p.decode(&[]).is_none());
    r.check(
        "p256-decode-rejects-short",
        p.decode(&g_enc[..64]).is_none(),
    );
    let mut long = [0u8; POINT_LEN + 1];
    long[..POINT_LEN].copy_from_slice(&g_enc);
    r.check("p256-decode-rejects-long", p.decode(&long).is_none());
    for (name, prefix) in [
        ("p256-decode-rejects-prefix-00", 0x00),
        ("p256-decode-rejects-prefix-02", 0x02),
        ("p256-decode-rejects-prefix-03", 0x03),
        ("p256-decode-rejects-prefix-06", 0x06),
    ] {
        let mut bad = g_enc;
        bad[0] = prefix;
        r.check(name, p.decode(&bad).is_none());
    }
    let mut off_curve = g_enc;
    off_curve[POINT_LEN - 1] ^= 1;
    r.check(
        "p256-decode-rejects-off-curve",
        p.decode(&off_curve).is_none(),
    );
    let mut off_x = g_enc;
    off_x[1] ^= 0x80;
    r.check(
        "p256-decode-rejects-off-curve-x",
        p.decode(&off_x).is_none(),
    );
    r.check(
        "p256-decode-rejects-zero-point",
        p.decode(&point(&[0; 32], &[0; 32])).is_none(),
    );
    // Coordinates not reduced modulo p: (Gx + p, Gy) and (Gx, p) / all ones.
    r.check(
        "p256-decode-rejects-x-ge-p",
        p.decode(&point(&FIELD_P, &GY)).is_none(),
    );
    r.check(
        "p256-decode-rejects-y-ge-p",
        p.decode(&point(&GX, &FIELD_P)).is_none(),
    );
    r.check(
        "p256-decode-rejects-ff",
        p.decode(&point(&[0xff; 32], &[0xff; 32])).is_none(),
    );
}

fn arithmetic<P: P256>(p: &P, r: &mut Report) {
    let k = |v: u32| p.scalar_reduce(&small(v));
    let g = p.generator();
    let (p3, q11) = (p.mul_base(&k(3)), p.mul_base(&k(11)));

    r.check(
        "p256-add",
        p.point_eq(&p.add(&p3, &q11), &p.mul_base(&k(14))),
    );
    r.check(
        "p256-add-double",
        p.point_eq(&p.add(&p3, &p3), &p.mul_base(&k(6))),
    );
    r.check(
        "p256-sub",
        p.point_eq(&p.sub(&q11, &p3), &p.mul_base(&k(8))),
    );
    r.check("p256-neg", p.is_identity(&p.add(&p3, &p.neg(&p3))));
    r.check("p256-neg-twice", p.point_eq(&p.neg(&p.neg(&p3)), &p3));
    r.check("p256-add-identity", {
        let id = p.sub(&g, &g);
        p.point_eq(&p.add(&p3, &id), &p3) && p.point_eq(&p.add(&id, &p3), &p3)
    });
    r.check(
        "p256-mul",
        p.point_eq(&p.mul(&p3, &k(5)), &p.mul_base(&k(15))),
    );
    r.check(
        "p256-mul-matches-mul-base",
        p.point_eq(&p.mul(&g, &k(1000)), &p.mul_base(&k(1000))),
    );
    // 5 * 3G + 7 * 11G = 92 G.
    r.check(
        "p256-mul-add",
        p.point_eq(&p.mul_add(&k(5), &p3, &k(7), &q11), &p.mul_base(&k(92))),
    );
    // Encode / decode of a computed point.
    let enc = p.encode(&q11);
    r.check(
        "p256-encode-decode-computed",
        enc.and_then(|e| p.decode(&e))
            .is_some_and(|d| p.point_eq(&d, &q11)),
    );
    r.check(
        "p256-point-eq-distinguishes",
        !p.point_eq(&p3, &q11) && !p.point_eq(&p3, &g),
    );
}

/// The `(X, V, r, end)` byte ranges of one `ECJPAKEKeyKP` at `off`.
fn kkp_x(m: &[u8], off: usize) -> Option<(core::ops::Range<usize>, usize)> {
    if *m.get(off)? != 65 || *m.get(off + 66)? != 65 {
        return None;
    }
    let rlen = *m.get(off + 132)? as usize;
    Some((off + 1..off + 66, off + 133 + rlen))
}

fn jpake<P: P256, B: CryptoBackend>(p: &P, c: &B, r: &mut Report) {
    type Jpake<'a, P> = EcJpake<&'a P>;
    fn new<'a, P: P256>(p: &'a P, role: Role, pw: &[u8]) -> Option<Jpake<'a, P>> {
        Jpake::new(p, role, pw).ok()
    }

    // The public keys in the reference round-one messages are x_i * G.
    for (msg, k1, k2) in [(&CLI_ONE[..], &X1, &X2), (&SRV_ONE[..], &X3, &X4)] {
        let keys = kkp_x(msg, 0).and_then(|(x1, end)| Some((x1, kkp_x(msg, end)?)));
        let ok = match (keys, p.scalar_from_be(k1), p.scalar_from_be(k2)) {
            (Some((x1, (x2, end2))), Some(s1), Some(s2)) => {
                end2 == msg.len()
                    && p.encode(&p.mul_base(&s1)).is_some_and(|e| msg[x1] == e[..])
                    && p.encode(&p.mul_base(&s2)).is_some_and(|e| msg[x2] == e[..])
            }
            _ => false,
        };
        r.check("ecjpake-reference-public-keys", ok);
    }

    // mbedTLS self-test #2: both sides read the reference messages and
    // derive the reference premaster secret and shared key.
    let pair = new(p, Role::Client, &PASSWORD).zip(new(p, Role::Server, &PASSWORD));
    let ok = pair.is_some_and(|(mut cli, mut srv)| {
        cli.load_keys(&X1, &X2);
        srv.load_keys(&X3, &X4);
        srv.read_round_one(c, &CLI_ONE).is_ok()
            && cli.read_round_one(c, &SRV_ONE).is_ok()
            && cli.read_round_two(c, &SRV_TWO).is_ok()
            && srv.read_round_two(c, &CLI_TWO).is_ok()
            && srv.derive_secret(c) == Ok(PMS)
            && srv.shared_key() == Ok(SHARED_KEY)
            && cli.derive_secret(c) == Ok(PMS)
            && cli.shared_key() == Ok(SHARED_KEY)
    });
    r.check("ecjpake-reference-handshake", ok);

    // Round two written with the reference keys carries the reference
    // public key (only the ZKP is random) and verifies on the peer.
    let pair = new(p, Role::Client, &PASSWORD).zip(new(p, Role::Server, &PASSWORD));
    let ok = pair.is_some_and(|(mut cli, mut srv)| {
        cli.load_keys(&X1, &X2);
        srv.load_keys(&X3, &X4);
        let mut rng = Lgc::new();
        let mut buf = [0u8; ROUND_TWO_MAX_LEN];
        if srv.read_round_one(c, &CLI_ONE).is_err() || cli.read_round_one(c, &SRV_ONE).is_err() {
            return false;
        }
        let Ok(n) = srv.write_round_two(c, &mut rng, &mut buf) else {
            return false;
        };
        if buf[..3 + 66] != SRV_TWO[..3 + 66] || cli.read_round_two(c, &buf[..n]).is_err() {
            return false;
        }
        let Ok(n) = cli.write_round_two(c, &mut rng, &mut buf) else {
            return false;
        };
        buf[..66] == CLI_TWO[..66]
            && srv.read_round_two(c, &buf[..n]).is_ok()
            && srv.derive_secret(c) == Ok(PMS)
            && cli.derive_secret(c) == Ok(PMS)
    });
    r.check("ecjpake-reference-round-two-written", ok);

    // mbedTLS self-test #1: random handshake with `ecjpake_lgc`.
    let ok = exchange(p, c, b"threadjpaketest", b"threadjpaketest").is_some_and(|(a, b)| a == b);
    r.check("ecjpake-random-handshake", ok);
    // A different password leaves the secrets different.
    let ok = exchange(p, c, b"J01NME", b"J01NMF").is_some_and(|(a, b)| a != b);
    r.check("ecjpake-wrong-password", ok);

    // Corrupt round-one messages are rejected.
    let reject = |msg: &[u8]| {
        new(p, Role::Server, &PASSWORD).is_some_and(|mut s| s.read_round_one(c, msg).is_err())
    };
    let mut bad = CLI_ONE;
    bad[2] ^= 1; // X1 off the curve
    r.check("ecjpake-rejects-bad-point", reject(&bad));
    let mut bad = CLI_ONE;
    bad[329] ^= 1; // ZKP of X2
    r.check("ecjpake-rejects-bad-zkp", reject(&bad));
    r.check("ecjpake-rejects-truncated", reject(&CLI_ONE[..200]));
    let mut bad = [0u8; ROUND_ONE_MAX_LEN + 1];
    bad[..CLI_ONE.len()].copy_from_slice(&CLI_ONE);
    r.check(
        "ecjpake-rejects-trailing",
        reject(&bad[..CLI_ONE.len() + 1]),
    );
    // The group order is not a usable password.
    r.check(
        "ecjpake-rejects-order-password",
        matches!(
            EcJpake::new(p, Role::Client, &ORDER),
            Err(Error::InvalidArgs)
        ),
    );
}

/// A complete exchange between two fresh instances; both premaster secrets.
fn exchange<P: P256, B: CryptoBackend>(
    p: &P,
    c: &B,
    pw_cli: &[u8],
    pw_srv: &[u8],
) -> Option<([u8; 32], [u8; 32])> {
    let mut cli = EcJpake::new(p, Role::Client, pw_cli).ok()?;
    let mut srv = EcJpake::new(p, Role::Server, pw_srv).ok()?;
    let mut rng = Lgc::new();
    let mut buf = [0u8; ROUND_ONE_MAX_LEN];
    let n = cli.write_round_one(c, &mut rng, &mut buf).ok()?;
    srv.read_round_one(c, &buf[..n]).ok()?;
    let n = srv.write_round_one(c, &mut rng, &mut buf).ok()?;
    cli.read_round_one(c, &buf[..n]).ok()?;
    let n = srv.write_round_two(c, &mut rng, &mut buf).ok()?;
    cli.read_round_two(c, &buf[..n]).ok()?;
    let n = cli.write_round_two(c, &mut rng, &mut buf).ok()?;
    srv.read_round_two(c, &buf[..n]).ok()?;
    Some((cli.derive_secret(c).ok()?, srv.derive_secret(c).ok()?))
}
