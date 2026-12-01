//! Backend tests. The known-answer vectors that run against any backend
//! live in [`super::conformance`] (called from the end of this file); what
//! remains here needs `std` (long messages, differential tests against the
//! RustCrypto `ccm` crate). Sources:
//!
//! - Thread 1.4.1 spec §7.1.4 (key derivation), §8.4.1.2.2 (PSKc)
//! - OpenThread `tests/unit/test_aes.cpp` (IEEE 802.15.4-2006 Annex C),
//!   `test_hmac_sha256.cpp` (FIPS 180-2 / RFC 4231), `test_hkdf_sha256.cpp`
//!   (RFC 5869), `test_pskc.cpp`
//! - RFC 3610, RFC 4493, RFC 4615, FIPS-197, the TLS 1.2 PRF test vector
//!   published on the IETF TLS WG list (also used by Go/NSS/mbedTLS tests)
//! - "Reference": values computed with an independent Python/OpenSSL
//!   implementation for constructions that have no published vector (TREL
//!   key, KEK, MLE message); these guard against regressions.

extern crate std;

use std::vec::Vec;

use super::backend::*;
use super::ccm::{self, Ccm, SecurityLevel};
use super::conformance::*;
use super::generic::{GenericCmac, GenericHmac};
use super::soft::{SoftAes128, SoftCrypto, SoftSha256};
use crate::error::Error;

fn h(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(s.len().is_multiple_of(2));
    s.chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn h16(s: &str) -> [u8; 16] {
    h(s).try_into().unwrap()
}

fn h13(s: &str) -> [u8; 13] {
    h(s).try_into().unwrap()
}

/// Backend using only AES and SHA-256 from [`SoftCrypto`], with the generic
/// HMAC/CMAC combinators; all vectors run against both backends.
#[derive(Debug)]
struct GenericBackend;

impl CryptoBackend for GenericBackend {
    type Aes128 = SoftAes128;
    type Sha256 = SoftSha256;
    type HmacSha256 = GenericHmac<SoftSha256>;
    type AesCmac = GenericCmac<SoftAes128>;

    fn aes128(&self, key: &[u8; 16]) -> SoftAes128 {
        SoftCrypto.aes128(key)
    }
    fn sha256(&self) -> SoftSha256 {
        SoftCrypto.sha256()
    }
    fn hmac_sha256(&self, key: &[u8]) -> Self::HmacSha256 {
        GenericHmac::new(SoftCrypto.sha256(), key)
    }
    fn aes_cmac(&self, key: &[u8; 16]) -> Self::AesCmac {
        GenericCmac::new(SoftCrypto.aes128(key))
    }
}

// ---------------------------------------------------------------- primitives

// ---------------------------------------------------------------- CCM*

#[test]
fn ccm_in_place_openthread() {
    // OpenThread test_aes.cpp TestInPlaceAesCcmProcessing: round trip of
    // 30/400/800-byte messages, 19-byte header, 4-byte tag; plus chunked
    // processing equals one-shot.
    let c = SoftCrypto.aes128(&h16("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    let nonce = h13("acde480000000001 00000005 06");
    for len in [30usize, 400, 800] {
        let msg: Vec<u8> = (0..len).map(|i| ((len - i) & 0xff) as u8).collect();
        let (hdr, body) = msg.split_at(19);
        let mut ct = body.to_vec();
        let mut tag = [0u8; 4];
        ccm::encrypt(&c, &nonce, hdr, &mut ct, &mut tag).unwrap();
        assert_ne!(ct, body);

        // Chunked encryption gives the same result.
        let mut ct2 = body.to_vec();
        let mut tag2 = [0u8; 4];
        let mut s = Ccm::new(&c, &nonce, hdr.len(), ct2.len(), 4).unwrap();
        s.aad(&hdr[..5]).unwrap();
        s.aad(&hdr[5..]).unwrap();
        for chunk in ct2.chunks_mut(17) {
            s.encrypt(chunk).unwrap();
        }
        s.finish(&mut tag2).unwrap();
        assert_eq!((ct2, tag2), (ct.clone(), tag));

        ccm::decrypt(&c, &nonce, hdr, &mut ct, &tag).unwrap();
        assert_eq!(ct, body);
    }
}

#[test]
fn ccm_argument_checks() {
    let c = SoftCrypto.aes128(&[0; 16]);
    let n = [0u8; 13];
    for bad in [1, 2, 3, 5, 18] {
        assert!(Ccm::new(&c, &n, 0, 0, bad).is_err());
    }
    for ok in [0, 4, 6, 8, 10, 12, 14, 16] {
        assert!(Ccm::new(&c, &n, 0, 0, ok).is_ok());
    }
    assert!(Ccm::new(&c, &n, 0, 0x10000, 4).is_err());
    // Payload before AAD is complete.
    let mut s = Ccm::new(&c, &n, 4, 4, 4).unwrap();
    assert_eq!(s.encrypt(&mut [0; 4]), Err(Error::InvalidState));
    assert_eq!(s.aad(&[0; 5]), Err(Error::InvalidArgs));
    s.aad(&[0; 4]).unwrap();
    assert_eq!(s.encrypt(&mut [0; 5]), Err(Error::InvalidArgs));
    // Finishing early.
    assert_eq!(s.finish(&mut [0; 4]), Err(Error::InvalidState));
    // Wrong MIC length for the security level, and level 0.
    assert!(ccm::seal_frame(&c, &n, SecurityLevel::EncMic32, &[], &mut [], &mut [0; 8]).is_err());
    assert!(ccm::seal_frame(&c, &n, SecurityLevel::None, &[], &mut [], &mut []).is_err());
}

#[test]
fn ccm_differential_vs_rustcrypto_ccm() {
    // Cross-check M = 4/8/16 against the RustCrypto `ccm` crate for many
    // AAD/payload lengths, including the 0xff00 long-AAD boundary.
    use ::ccm::aead::{AeadInOut, KeyInit as _};
    use ::ccm::consts::{U4, U8, U13, U16};

    let key = h16("404142434445464748494a4b4c4d4e4f");
    let c = SoftCrypto.aes128(&key);
    let nonce = h13("101112131415161718191a1b1c");
    let big: Vec<u8> = (0..0xff10u32)
        .map(|i| (i.wrapping_mul(31) >> 3) as u8)
        .collect();

    macro_rules! check {
        ($m:ty, $mlen:expr, $alen:expr, $plen:expr) => {{
            let rc = ::ccm::Ccm::<aes::Aes128, $m, U13>::new(&key.into());
            let aad = &big[..$alen];
            let mut expect = big[100..100 + $plen].to_vec();
            let etag = rc
                .encrypt_inout_detached(&nonce.into(), aad, expect.as_mut_slice().into())
                .unwrap();
            let mut ours = big[100..100 + $plen].to_vec();
            let mut tag = [0u8; $mlen];
            ccm::encrypt(&c, &nonce, aad, &mut ours, &mut tag).unwrap();
            assert_eq!(ours, expect, "ct M={} a={} p={}", $mlen, $alen, $plen);
            assert_eq!(
                &tag[..],
                &etag[..],
                "tag M={} a={} p={}",
                $mlen,
                $alen,
                $plen
            );
        }};
    }
    for alen in [0usize, 1, 13, 14, 15, 16, 17, 31, 32, 33, 42, 127] {
        for plen in [0usize, 1, 15, 16, 17, 100, 127] {
            check!(U4, 4, alen, plen);
            check!(U8, 8, alen, plen);
            check!(U16, 16, alen, plen);
        }
    }
    for alen in [0xfeff, 0xff00, 0xff01] {
        check!(U8, 8, alen, 20);
    }
}

#[test]
fn ccm_12_byte_nonce_sp800_38c_example3() {
    // NIST SP 800-38C Appendix C, Example 3 (Nlen = 12, Tlen = 64: the
    // RFC 6655 AES_128_CCM_8 shape).
    let key = h16("404142434445464748494a4b4c4d4e4f");
    let c = SoftCrypto.aes128(&key);
    let nonce = h("101112131415161718191a1b");
    let aad = h("000102030405060708090a0b0c0d0e0f10111213");
    let mut data = h("202122232425262728292a2b2c2d2e2f3031323334353637");
    let mut ccm = Ccm::with_nonce(&c, &nonce, aad.len(), data.len(), 8).unwrap();
    ccm.aad(&aad).unwrap();
    ccm.encrypt(&mut data).unwrap();
    let mut tag = [0u8; 8];
    ccm.finish(&mut tag).unwrap();
    assert_eq!(data, h("e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5"));
    assert_eq!(tag[..], h("484392fbc1b09951")[..]);

    let mut ccm = Ccm::with_nonce(&c, &nonce, aad.len(), data.len(), 8).unwrap();
    ccm.aad(&aad).unwrap();
    ccm.decrypt(&mut data).unwrap();
    ccm.verify(&tag).unwrap();
    assert_eq!(data, h("202122232425262728292a2b2c2d2e2f3031323334353637"));

    // Nonce length limits.
    assert!(Ccm::with_nonce(&c, &[0; 6], 0, 0, 8).is_err());
    assert!(Ccm::with_nonce(&c, &[0; 14], 0, 0, 8).is_err());
}

#[test]
fn ccm_12_byte_nonce_differential_vs_rustcrypto_ccm() {
    use ::ccm::aead::{AeadInOut, KeyInit as _};
    use ::ccm::consts::{U8, U12};

    let key = h16("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    let c = SoftCrypto.aes128(&key);
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xa0 + i as u8);
    let rc = ::ccm::Ccm::<aes::Aes128, U8, U12>::new(&key.into());
    let src: Vec<u8> = (0..2000u32).map(|i| (i * 7 + 3) as u8).collect();
    for alen in [0usize, 13, 14, 15, 16, 17] {
        for plen in [0usize, 1, 15, 16, 17, 768, 1500] {
            let aad = &src[..alen];
            let mut expect = src[200..200 + plen].to_vec();
            let etag = rc
                .encrypt_inout_detached(&nonce.into(), aad, expect.as_mut_slice().into())
                .unwrap();
            let mut ours = src[200..200 + plen].to_vec();
            let mut ccm = Ccm::with_nonce(&c, &nonce, alen, plen, 8).unwrap();
            ccm.aad(aad).unwrap();
            ccm.encrypt(&mut ours).unwrap();
            let mut tag = [0u8; 8];
            ccm.finish(&mut tag).unwrap();
            assert_eq!(ours, expect, "a={alen} p={plen}");
            assert_eq!(&tag[..], &etag[..], "a={alen} p={plen}");
        }
    }
}

// ---------------------------------------------------------------- nonces / MLE

// ---------------------------------------------------------------- KDF

// ---------------------------------------------------------------- PSKc

// ------------------------------------------------- shared conformance suite

fn check(f: impl FnOnce(&mut Report)) {
    let mut r = Report::new();
    f(&mut r);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn conformance_soft_crypto() {
    check(|r| {
        section_primitives(&SoftCrypto, r);
        section_ccm(&SoftCrypto, r);
        section_kdf(&SoftCrypto, r);
        section_pskc(&SoftCrypto, r);
    });
}

/// The same vectors on HMAC / CMAC built from AES and SHA-256 only.
#[test]
fn conformance_generic_backend() {
    check(|r| {
        section_primitives(&GenericBackend, r);
        section_ccm(&GenericBackend, r);
        section_kdf(&GenericBackend, r);
        section_pskc(&GenericBackend, r);
    });
}

#[cfg(feature = "ecdsa")]
#[test]
fn conformance_run_backend() {
    check(|r| run_backend(&SoftCrypto, r));
}

#[cfg(feature = "ecjpake")]
#[test]
fn conformance_run_curve() {
    check(|r| run_curve(&crate::crypto::ecjpake::SoftP256, &SoftCrypto, r));
}

#[test]
fn report_counts_failures() {
    let mut r = Report::new();
    assert!(!r.is_ok());
    r.check("a", true);
    assert!(r.is_ok());
    for name in ["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10"] {
        r.check(name, false);
    }
    assert_eq!((r.passed, r.failed), (1, 10));
    assert_eq!(
        r.failures(),
        &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"]
    );
    assert!(!r.is_ok());
}
