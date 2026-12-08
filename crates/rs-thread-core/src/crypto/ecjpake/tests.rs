//! EC-JPAKE known-answer and negative tests.
//!
//! The vectors are mbedTLS 3.6.0 `library/ecjpake.c` self-test data
//! (`mbedtls_ecjpake_self_test`: password `"threadjpaketest"`, fixed private
//! keys `x1..x4`, the round messages an mbedTLS client/server produced with
//! them, the shared point `K` and the premaster secret), ported verbatim.
//! The test RNGs are mbedTLS's `self_test_rng` and `ecjpake_lgc`.

extern crate std;

use super::*;
use crate::crypto::conformance::jpake_vectors::*;
use crate::crypto::soft::SoftCrypto;

/// mbedTLS `self_test_rng`: same LCG, low byte of each step.
struct SelfTestRng(u32);

impl rand_core::TryRng for SelfTestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> core::result::Result<(), Self::Error> {
        for b in out {
            self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = self.0 as u8;
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SelfTestRng {}

type Jpake = EcJpake<SoftP256>;

const C: SoftCrypto = SoftCrypto;

fn setup() -> (Jpake, Jpake) {
    let cli = Jpake::new(SoftP256, Role::Client, &PASSWORD).unwrap();
    let srv = Jpake::new(SoftP256, Role::Server, &PASSWORD).unwrap();
    (cli, srv)
}

/// mbedTLS `ecjpake_test_load` for both sides.
fn loaded() -> (Jpake, Jpake) {
    let (mut cli, mut srv) = setup();
    cli.load_keys(&X1, &X2);
    srv.load_keys(&X3, &X4);
    (cli, srv)
}

type Range = core::ops::Range<usize>;

/// Byte ranges of the fields of one `ECJPAKEKeyKP` starting at `off`:
/// (X, V, r, end).
fn kkp_fields(m: &[u8], off: usize) -> (Range, Range, Range, usize) {
    assert_eq!(m[off], 65);
    let x = off + 1..off + 66;
    assert_eq!(m[off + 66], 65);
    let v = off + 67..off + 132;
    let rlen = m[off + 132] as usize;
    let r = off + 133..off + 133 + rlen;
    let end = r.end;
    (x, v, r, end)
}

/// mbedTLS self-test #2 ("reference handshake"): both sides read the
/// reference messages and derive the reference PMS and shared key.
#[test]
fn mbedtls_reference_handshake() {
    let (mut cli, mut srv) = loaded();
    srv.read_round_one(&C, &CLI_ONE).unwrap();
    cli.read_round_one(&C, &SRV_ONE).unwrap();
    cli.read_round_two(&C, &SRV_TWO).unwrap();
    srv.read_round_two(&C, &CLI_TWO).unwrap();

    assert_eq!(srv.derive_secret(&C).unwrap(), PMS);
    assert_eq!(srv.shared_key().unwrap(), SHARED_KEY);
    assert_eq!(cli.derive_secret(&C).unwrap(), PMS);
    assert_eq!(cli.shared_key().unwrap(), SHARED_KEY);
}

/// The public keys in the reference round-one messages are `x_i * G` for
/// the reference private keys (scalar multiplication and point encoding
/// against mbedTLS).
#[test]
fn mbedtls_reference_public_keys() {
    let c = SoftP256;
    for (msg, k1, k2) in [(&CLI_ONE[..], &X1, &X2), (&SRV_ONE[..], &X3, &X4)] {
        let (x, _, _, end) = kkp_fields(msg, 0);
        let (x2, _, _, end2) = kkp_fields(msg, end);
        assert_eq!(end2, msg.len());
        let p1 = c
            .encode(&c.mul_base(&c.scalar_from_be(k1).unwrap()))
            .unwrap();
        let p2 = c
            .encode(&c.mul_base(&c.scalar_from_be(k2).unwrap()))
            .unwrap();
        assert_eq!(&msg[x], &p1[..]);
        assert_eq!(&msg[x2], &p2[..]);
    }
}

/// Round two written with the reference keys carries the reference public
/// key `Xm` (only the ZKP is random); the server message starts with the
/// curve parameters; both verify on the reference peer and yield the
/// reference PMS.
#[test]
fn mbedtls_reference_round_two_written() {
    let (mut cli, mut srv) = loaded();
    srv.read_round_one(&C, &CLI_ONE).unwrap();
    cli.read_round_one(&C, &SRV_ONE).unwrap();
    let mut rng = Lgc::new();

    let mut buf = [0u8; ROUND_TWO_MAX_LEN];
    let n = srv.write_round_two(&C, &mut rng, &mut buf).unwrap();
    assert_eq!(&buf[..3 + 66], &SRV_TWO[..3 + 66]);
    cli.read_round_two(&C, &buf[..n]).unwrap();

    let n = cli.write_round_two(&C, &mut rng, &mut buf).unwrap();
    assert_eq!(&buf[..66], &CLI_TWO[..66]);
    srv.read_round_two(&C, &buf[..n]).unwrap();
    assert_eq!(srv.derive_secret(&C).unwrap(), PMS);
    assert_eq!(cli.derive_secret(&C).unwrap(), PMS);
}

/// mbedTLS self-test #1 ("random handshake") with `ecjpake_lgc`, in
/// mbedTLS's call order.
#[test]
fn mbedtls_random_handshake() {
    let (mut cli, mut srv) = setup();
    let mut rng = Lgc::new();
    let mut buf = [0u8; 512];

    let n = cli.write_round_one(&C, &mut rng, &mut buf).unwrap();
    srv.read_round_one(&C, &buf[..n]).unwrap();
    let n = srv.write_round_one(&C, &mut rng, &mut buf).unwrap();
    cli.read_round_one(&C, &buf[..n]).unwrap();
    let n = srv.write_round_two(&C, &mut rng, &mut buf).unwrap();
    cli.read_round_two(&C, &buf[..n]).unwrap();
    let pms = cli.derive_secret(&C).unwrap();
    let n = cli.write_round_two(&C, &mut rng, &mut buf).unwrap();
    srv.read_round_two(&C, &buf[..n]).unwrap();
    assert_eq!(srv.derive_secret(&C).unwrap(), pms);
    assert_eq!(srv.shared_key().unwrap(), cli.shared_key().unwrap());
}

/// Wire format of written messages: uncompressed TLS ECPoints, minimal r.
#[test]
fn written_format() {
    let (mut cli, mut srv) = setup();
    let mut rng = SelfTestRng(42);
    let mut one = [0u8; ROUND_ONE_MAX_LEN];
    let n = cli.write_round_one(&C, &mut rng, &mut one).unwrap();
    let (x, v, r, end) = kkp_fields(&one, 0);
    assert_eq!(one[x.start], 0x04);
    assert_eq!(one[v.start], 0x04);
    assert!(!r.is_empty() && r.len() <= 32 && one[r.start] != 0);
    let (_, _, r2, end2) = kkp_fields(&one, end);
    assert!(one[r2.start] != 0);
    assert_eq!(end2, n);
    // Only once per exchange.
    assert_eq!(
        cli.write_round_one(&C, &mut rng, &mut one),
        Err(Error::InvalidState)
    );
    srv.read_round_one(&C, &one[..n]).unwrap();

    // Output buffer too small.
    let mut small = [0u8; 100];
    let mut s2 = Jpake::new(SoftP256, Role::Server, &PASSWORD).unwrap();
    assert_eq!(
        s2.write_round_one(&C, &mut rng, &mut small),
        Err(Error::NoBufs)
    );
}

/// A complete exchange between two fresh instances; returns both PMSs.
fn exchange(pw_cli: &[u8], pw_srv: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    let mut cli = Jpake::new(SoftP256, Role::Client, pw_cli)?;
    let mut srv = Jpake::new(SoftP256, Role::Server, pw_srv)?;
    let mut rng = Lgc::new();
    let mut buf = [0u8; 512];
    let n = cli.write_round_one(&C, &mut rng, &mut buf)?;
    srv.read_round_one(&C, &buf[..n])?;
    let n = srv.write_round_one(&C, &mut rng, &mut buf)?;
    cli.read_round_one(&C, &buf[..n])?;
    let n = srv.write_round_two(&C, &mut rng, &mut buf)?;
    cli.read_round_two(&C, &buf[..n])?;
    let n = cli.write_round_two(&C, &mut rng, &mut buf)?;
    srv.read_round_two(&C, &buf[..n])?;
    Ok((cli.derive_secret(&C)?, srv.derive_secret(&C)?))
}

#[test]
fn wrong_password_gives_different_secrets() {
    let (a, b) = exchange(b"J01NME", b"J01NME").unwrap();
    assert_eq!(a, b);
    // All ZKPs verify (they do not involve the password)...
    let (a, b) = exchange(b"J01NME", b"J01NMF").unwrap();
    // ...but the secrets differ (DTLS then fails at Finished).
    assert_ne!(a, b);
}

#[test]
fn password_limits() {
    let new = |pw: &[u8]| Jpake::new(SoftP256, Role::Client, pw).err();
    assert_eq!(new(b""), Some(Error::InvalidArgs));
    assert_eq!(new(&[0u8; 33]), Some(Error::InvalidArgs));
    assert_eq!(new(&[0u8; 5]), Some(Error::InvalidArgs));
    // n itself reduces to zero.
    assert_eq!(new(&ORDER), Some(Error::InvalidArgs));
    // 32-byte passwords (> n) are reduced, as by mbedTLS.
    let (a, b) = exchange(&[0xff; 32], &[0xff; 32]).unwrap();
    assert_eq!(a, b);
}

/// Reads `msg` as round one into a fresh reference server.
fn srv_read_one(msg: &[u8]) -> Result<()> {
    let (_, mut srv) = loaded();
    srv.read_round_one(&C, msg)
}

#[test]
fn round_one_rejects_bad_zkp() {
    let (x, v, r, _) = kkp_fields(&CLI_ONE, 0);
    // Corrupted r.
    let mut m = CLI_ONE.to_vec();
    m[r.end - 1] ^= 1;
    assert_eq!(srv_read_one(&m), Err(Error::Security));
    // V replaced by another valid point (X itself).
    let mut m = CLI_ONE.to_vec();
    m.copy_within(x, v.start);
    assert_eq!(srv_read_one(&m), Err(Error::Security));
    // Corrupted r of the second KKP.
    let mut m = CLI_ONE.to_vec();
    let last = m.len() - 1;
    m[last] ^= 0x80;
    assert_eq!(srv_read_one(&m), Err(Error::Security));
}

#[test]
fn round_one_rejects_wrong_identity() {
    // A server message (prover id "server") reflected back to a server.
    let (_, mut srv) = loaded();
    assert_eq!(srv.read_round_one(&C, &SRV_ONE), Err(Error::Security));
}

#[test]
fn round_one_rejects_bad_points() {
    // X not on the curve.
    let mut m = CLI_ONE.to_vec();
    m[65] ^= 1;
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // V not on the curve.
    let (_, v, _, _) = kkp_fields(&CLI_ONE, 0);
    let mut m = CLI_ONE.to_vec();
    m[v.end - 1] ^= 1;
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // Compressed tag (unsupported) with uncompressed length.
    let mut m = CLI_ONE.to_vec();
    m[1] = 0x02;
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // The identity (TLS ECPoint `01 00`) as X.
    let mut m = std::vec![0x01, 0x00];
    m.extend_from_slice(&CLI_ONE[66..]);
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // x coordinate >= p.
    let mut m = CLI_ONE.to_vec();
    m[2..34].copy_from_slice(&[0xff; 32]);
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
}

#[test]
fn round_one_rejects_framing_errors() {
    // Truncated anywhere.
    for len in [0, 1, 65, 66, 132, 133, 160, CLI_ONE.len() - 1] {
        assert_eq!(
            srv_read_one(&CLI_ONE[..len]),
            Err(Error::Parse),
            "len {len}"
        );
    }
    // Trailing byte.
    let mut m = CLI_ONE.to_vec();
    m.push(0);
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // Zero-length r.
    let (_, _, r, _) = kkp_fields(&CLI_ONE, 0);
    let mut m = CLI_ONE[..r.start - 1].to_vec();
    m.push(0);
    m.extend_from_slice(&CLI_ONE[r.end..]);
    assert_eq!(srv_read_one(&m), Err(Error::Parse));
    // Read twice.
    let (_, mut srv) = loaded();
    srv.read_round_one(&C, &CLI_ONE).unwrap();
    assert_eq!(srv.read_round_one(&C, &CLI_ONE), Err(Error::InvalidState));
}

#[test]
fn zkp_r_encoding() {
    let (_, _, r, _) = kkp_fields(&CLI_ONE, 0);
    // Leading zero bytes in r are accepted (mbedTLS reads r as an integer).
    let mut m = CLI_ONE[..r.start - 1].to_vec();
    m.push(r.len() as u8 + 2);
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&CLI_ONE[r.start..]);
    srv_read_one(&m).unwrap();
    // r + n (same residue, but >= n) is rejected, as by mbedTLS.
    let mut rv = [0u8; 33];
    rv[33 - r.len()..].copy_from_slice(&CLI_ONE[r.clone()]);
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = rv[i + 1] as u16 + ORDER[i] as u16 + carry;
        rv[i + 1] = s as u8;
        carry = s >> 8;
    }
    rv[0] = carry as u8;
    let skip = rv.iter().take_while(|&&b| b == 0).count();
    let mut m = CLI_ONE[..r.start - 1].to_vec();
    m.push((33 - skip) as u8);
    m.extend_from_slice(&rv[skip..]);
    m.extend_from_slice(&CLI_ONE[r.end..]);
    assert_eq!(srv_read_one(&m), Err(Error::Security));
}

#[test]
fn round_two_rejects() {
    let ready = || {
        let (mut cli, mut srv) = loaded();
        srv.read_round_one(&C, &CLI_ONE).unwrap();
        cli.read_round_one(&C, &SRV_ONE).unwrap();
        (cli, srv)
    };
    // Client: curve parameters must be named curve secp256r1.
    for bad in [[0x03, 0x00, 0x18], [0x01, 0x00, 0x17]] {
        let (mut cli, _) = ready();
        let mut m = SRV_TWO.to_vec();
        m[..3].copy_from_slice(&bad);
        assert_eq!(cli.read_round_two(&C, &m), Err(Error::Parse));
    }
    // Client: the client message (no curve parameters) is rejected.
    let (mut cli, _) = ready();
    assert!(cli.read_round_two(&C, &CLI_TWO).is_err());
    // Server: a server message (with curve parameters) is rejected.
    let (_, mut srv) = ready();
    assert!(srv.read_round_two(&C, &SRV_TWO).is_err());
    // Bad ZKP.
    let (_, mut srv) = ready();
    let mut m = CLI_TWO.to_vec();
    let last = m.len() - 1;
    m[last] ^= 1;
    assert_eq!(srv.read_round_two(&C, &m), Err(Error::Security));
    // Trailing data.
    let (mut cli, _) = ready();
    let mut m = SRV_TWO.to_vec();
    m.push(0);
    assert_eq!(cli.read_round_two(&C, &m), Err(Error::Parse));
    // A round-one KKP (ZKP over the base point) is not a round-two proof.
    let (_, mut srv) = ready();
    let (_, _, _, end) = kkp_fields(&CLI_ONE, 0);
    assert_eq!(
        srv.read_round_two(&C, &CLI_ONE[..end]),
        Err(Error::Security)
    );
    // Read twice.
    let (_, mut srv) = ready();
    srv.read_round_two(&C, &CLI_TWO).unwrap();
    assert_eq!(srv.read_round_two(&C, &CLI_TWO), Err(Error::InvalidState));
}

#[test]
fn state_machine() {
    let (mut cli, mut srv) = setup();
    let mut rng = Lgc::new();
    let mut buf = [0u8; 512];
    assert_eq!(
        cli.write_round_two(&C, &mut rng, &mut buf),
        Err(Error::InvalidState)
    );
    assert_eq!(cli.read_round_two(&C, &SRV_TWO), Err(Error::InvalidState));
    assert_eq!(cli.derive_secret(&C), Err(Error::InvalidState));
    let n = srv.write_round_one(&C, &mut rng, &mut buf).unwrap();
    cli.read_round_one(&C, &buf[..n]).unwrap();
    // Own round one missing.
    assert_eq!(
        cli.write_round_two(&C, &mut rng, &mut buf),
        Err(Error::InvalidState)
    );
    assert_eq!(cli.read_round_two(&C, &SRV_TWO), Err(Error::InvalidState));
    assert_eq!(cli.derive_secret(&C), Err(Error::InvalidState));
}

#[test]
fn debug_does_not_leak() {
    let (cli, _) = loaded();
    let s = std::format!("{cli:?}");
    assert!(s.contains("Client"));
    assert!(!s.contains("s:"));
}
