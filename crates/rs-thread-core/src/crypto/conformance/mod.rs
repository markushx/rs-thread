//! Conformance suite for crypto backends (feature `conformance`).
//!
//! Runs the crate's known-answer vectors (Thread 1.4.1 spec, OpenThread
//! `tests/unit`, RFC 3610 / 4493 / 4615 / 4231 / 5869 / 6979, FIPS 180-2 /
//! 197, mbedTLS EC-JPAKE self-test) against any implementation of the
//! backend traits, so a hardware backend can be checked on the target:
//!
//! - [`run_backend`]: a [`CryptoBackend`] that is also an [`EcdsaP256`]
//!   (AES block, SHA-256, HMAC, AES-CMAC, CCM*, key derivation, PSKc,
//!   ECDSA).
//! - `run_curve` (feature `ecjpake`): a `P256` (`ecjpake::P256`) curve implementation
//!   (point and scalar arithmetic, point validation, the EC-JPAKE
//!   self-test).
//!
//! The suite is `no_std`, needs no allocator and never panics on a
//! failure: every check is recorded in a [`Report`].
//!
//! ```
//! # #[cfg(all(feature = "soft-crypto", feature = "ecdsa"))] {
//! use rs_thread_core::crypto::conformance::{Report, run_backend};
//! use rs_thread_core::crypto::SoftCrypto;
//!
//! let mut report = Report::new();
//! run_backend(&SoftCrypto, &mut report);
//! assert!(report.is_ok(), "{report:?}");
//! # }
//! ```
//!
//! The traits do not require `Clone` of the hash / MAC states, so state
//! cloning is not part of the suite; `finalize_reset` reuse is.
//!
//! The vectors are also used by this crate's own unit tests (the
//! `section_*` functions are called per backend there).

use super::backend::Sha256 as _;
use super::backend::{AES_BLOCK_LEN, Aes128 as _, AesCmac as _, CryptoBackend, HmacSha256 as _};
use super::ccm::{self, Ccm, SecurityLevel};
use super::ecdsa::{EcdsaP256, SecretKey};
use super::{kdf, nonce, pskc};
use crate::error::Error;
use crate::types::{ExtAddress, ExtPanId, Iid, NetworkKey, NetworkName};

#[cfg(feature = "ecjpake")]
mod curve;
#[cfg(feature = "ecjpake")]
pub(crate) mod jpake_vectors;

#[cfg(feature = "ecjpake")]
pub use curve::run_curve;

/// Number of failed check names a [`Report`] remembers.
pub const MAX_FAILURES: usize = 8;

/// Outcome of a conformance run: counters and the names of the first
/// failed checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Report {
    /// Checks that passed.
    pub passed: u32,
    /// Checks that failed.
    pub failed: u32,
    /// Names of the first [`MAX_FAILURES`] failed checks (the rest are only
    /// counted).
    pub failures: [&'static str; MAX_FAILURES],
}

impl Default for Report {
    fn default() -> Self {
        Self::new()
    }
}

impl Report {
    /// An empty report.
    pub const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
            failures: [""; MAX_FAILURES],
        }
    }

    /// Record the result of one check.
    pub fn check(&mut self, name: &'static str, ok: bool) {
        if ok {
            self.passed = self.passed.saturating_add(1);
        } else {
            if let Some(slot) = self.failures.get_mut(self.failed as usize) {
                *slot = name;
            }
            self.failed = self.failed.saturating_add(1);
        }
    }

    /// No check failed (and at least one ran).
    pub fn is_ok(&self) -> bool {
        self.failed == 0 && self.passed > 0
    }

    /// The remembered failure names.
    pub fn failures(&self) -> &[&'static str] {
        &self.failures[..(self.failed as usize).min(MAX_FAILURES)]
    }

    /// Add the counters and failures of `other`.
    pub fn merge(&mut self, other: &Report) {
        for name in other.failures() {
            self.check(name, false);
        }
        self.failed = self
            .failed
            .saturating_add(other.failed.saturating_sub(other.failures().len() as u32));
        self.passed = self.passed.saturating_add(other.passed);
    }
}

/// Decode a hex string (whitespace is ignored) into `N` bytes. A malformed
/// or wrongly sized string yields a compile error in a `const` and an
/// all-zero array at run time.
pub(crate) const fn hex<const N: usize>(s: &str) -> [u8; N] {
    let s = s.as_bytes();
    let mut out = [0u8; N];
    let mut n = 0;
    let mut hi: i8 = -1;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        i += 1;
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => continue,
        };
        if hi < 0 {
            hi = v as i8;
        } else {
            if n >= N {
                return [0; N];
            }
            out[n] = ((hi as u8) << 4) | v;
            n += 1;
            hi = -1;
        }
    }
    if n != N || hi >= 0 {
        return [0; N];
    }
    out
}

const KEY_C0: [u8; 16] = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");

fn ext_pan(s: &str) -> ExtPanId {
    ExtPanId(hex(s))
}

/// Run every backend section: AES, SHA-256, HMAC, CMAC, CCM*, key
/// derivation, PSKc and ECDSA.
pub fn run_backend<C: CryptoBackend + EcdsaP256>(c: &C, report: &mut Report) {
    section_primitives(c, report);
    section_ccm(c, report);
    section_kdf(c, report);
    section_pskc(c, report);
    section_ecdsa(c, report);
}

/// AES block, SHA-256, HMAC-SHA256 and AES-CMAC known answers, including
/// `finalize_reset` reuse and incremental updates.
pub fn section_primitives<B: CryptoBackend>(b: &B, r: &mut Report) {
    // FIPS-197 Appendix C.1.
    let aes = b.aes128(&hex("000102030405060708090a0b0c0d0e0f"));
    let mut blk: [u8; AES_BLOCK_LEN] = hex("00112233445566778899aabbccddeeff");
    aes.encrypt_block(&mut blk);
    r.check(
        "aes128-fips197",
        blk == hex::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"),
    );

    // OpenThread test_hmac_sha256.cpp TestSha256 (FIPS 180-2).
    let cases: [(&[u8], [u8; 32]); 4] = [
        (
            b"abc",
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ),
        (
            b"",
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            hex("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
        ),
    ];
    for (data, exp) in &cases {
        let mut s = b.sha256();
        let (x, y) = data.split_at(data.len() / 2);
        s.update(x);
        s.update(y);
        r.check("sha256-kat", s.finalize_reset() == *exp);
        // After the reset the state is empty again.
        s.update(data);
        r.check("sha256-reuse", s.finalize() == *exp);
    }

    // OpenThread TestHmacSha256 (RFC 4231 test cases 1, 2, 3, 4, 6).
    let k4: [u8; 25] = core::array::from_fn(|i| i as u8 + 1);
    let long_data: &[u8] = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let hmac_cases: [(&[u8], &[u8], [u8; 32]); 5] = [
        (
            &[0x0b; 20],
            b"Hi There",
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        ),
        (
            &k4,
            &[0xcd; 50],
            hex("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
        ),
        (
            &[0xaa; 131],
            long_data,
            hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ),
    ];
    for (key, data, exp) in &hmac_cases {
        let mut m = b.hmac_sha256(key);
        for chunk in data.chunks(7) {
            m.update(chunk);
        }
        r.check("hmac-sha256-kat", m.finalize_reset() == *exp);
        m.update(data);
        r.check("hmac-sha256-reuse", m.finalize() == *exp);
    }

    // RFC 4493 §4.
    let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let msg: [u8; 64] = hex(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
         30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    let cmac_cases: [(usize, [u8; 16]); 4] = [
        (0, hex("bb1d6929e95937287fa37d129b756746")),
        (16, hex("070a16b46b4d4144f79bdd9dd04a287c")),
        (40, hex("dfa66747de9ae63030ca32611497c827")),
        (64, hex("51f0bebf7e3b9d92fc49741779363cfe")),
    ];
    for (len, exp) in &cmac_cases {
        let mut c = b.aes_cmac(&key);
        for chunk in msg[..*len].chunks(5) {
            c.update(chunk);
        }
        r.check("aes-cmac-rfc4493", c.finalize_reset() == *exp);
        c.update(&msg[..*len]);
        r.check("aes-cmac-reuse", c.finalize() == *exp);
    }

    // RFC 4615 §4 (AES-CMAC-PRF-128, keys of 18, 16 and 10 bytes).
    let prf_key: [u8; 18] = hex("000102030405060708090a0b0c0d0e0fedcb");
    let prf_msg: [u8; 20] = hex("000102030405060708090a0b0c0d0e0f10111213");
    let prf_cases: [(usize, [u8; 16]); 3] = [
        (18, hex("84a348a4a45d235babfffc0d2b4da09a")),
        (16, hex("980ae87b5f4c9c5214f5b6a8455e4c2d")),
        (10, hex("290d9e112edb09ee141fcf64c0b72f3d")),
    ];
    for (klen, exp) in &prf_cases {
        r.check(
            "aes-cmac-prf-rfc4615",
            pskc::aes_cmac_prf_128(b, &prf_key[..*klen], &prf_msg) == *exp,
        );
    }
}

/// CCM* with M = 0, 4, 8 and 16, in IEEE 802.15.4 / MLE / RFC 3610 layouts,
/// and rejection of tampered messages.
pub fn section_ccm<B: CryptoBackend>(b: &B, r: &mut Report) {
    let c = b.aes128(&KEY_C0);

    // CCM* nonces (Thread §7.3, IEEE 802.15.4 §7.3.2).
    let ext = ExtAddress(hex("acde480000000001"));
    r.check(
        "nonce-mac",
        nonce::mac_nonce(&ext, 5, SecurityLevel::Mic64)
            == hex::<13>("acde480000000001 00000005 02"),
    );
    r.check(
        "nonce-mle",
        nonce::mle_nonce(&ext, 0x0102_0304) == hex::<13>("acde480000000001 01020304 05"),
    );
    r.check(
        "nonce-mac-mode2",
        nonce::mac_mode2_nonce(7, SecurityLevel::EncMic32)
            == hex::<13>("3506feb823d48712 00000007 05"),
    );

    // IEEE 802.15.4-2006 Annex C.2.1 / OpenThread TestMacBeaconFrame
    // (level 2, MIC-64, authentication only).
    let nonce: [u8; 13] = hex("acde480000000001 00000005 02");
    let frame: [u8; 34] =
        hex("08d0842143010000000048deac020500000055cf000051525354 223bc1ec841ab553");
    let (hdr, mic) = frame.split_at(frame.len() - 8);
    let mut tag = [0u8; 8];
    let ok = ccm::seal_frame(&c, &nonce, SecurityLevel::Mic64, hdr, &mut [], &mut tag).is_ok();
    r.check("ccm-802154-beacon-seal", ok && tag[..] == *mic);
    r.check(
        "ccm-802154-beacon-open",
        ccm::open_frame(&c, &nonce, SecurityLevel::Mic64, hdr, &mut [], mic).is_ok(),
    );

    // Annex C.2.2 (level 4, ENC, M = 0).
    let nonce: [u8; 13] = hex("acde480000000001 00000005 04");
    let hdr: [u8; 26] = hex("69dc84214302000000004 8deac010000000048deac0405000000");
    let mut payload = *b"abcd";
    let ok = ccm::seal_frame(&c, &nonce, SecurityLevel::Enc, &hdr, &mut payload, &mut []).is_ok();
    r.check(
        "ccm-802154-enc-m0-seal",
        ok && payload == hex::<4>("d43e022b"),
    );
    let ok = ccm::open_frame(&c, &nonce, SecurityLevel::Enc, &hdr, &mut payload, &[]).is_ok();
    r.check("ccm-802154-enc-m0-open", ok && payload == *b"abcd");

    // Annex C.2.3 / OpenThread TestMacCommandFrame (level 6, ENC-MIC-64).
    let nonce: [u8; 13] = hex("acde480000000001 00000005 06");
    let hdr: [u8; 29] = hex("2bdc842143020000000048deacffff010000000048deac0605000000 01");
    let mut payload = [0xceu8];
    let mut tag = [0u8; 8];
    let ok = ccm::seal_frame(
        &c,
        &nonce,
        SecurityLevel::EncMic64,
        &hdr,
        &mut payload,
        &mut tag,
    )
    .is_ok();
    r.check(
        "ccm-802154-command-seal",
        ok && payload == [0xd8] && tag == hex::<8>("4fde529061f9c6f1"),
    );
    let ok = ccm::open_frame(
        &c,
        &nonce,
        SecurityLevel::EncMic64,
        &hdr,
        &mut payload,
        &tag,
    )
    .is_ok();
    r.check("ccm-802154-command-open", ok && payload == [0xce]);

    // RFC 3610 §8 packet vector #1 (M = 8, 8 bytes AAD, 23 bytes data).
    let nonce: [u8; 13] = hex("00000003020100a0a1a2a3a4a5");
    let pkt: [u8; 31] = core::array::from_fn(|i| i as u8);
    let mut data: [u8; 23] = pkt[8..].try_into().unwrap_or([0; 23]);
    let mut tag = [0u8; 8];
    let ok = ccm::encrypt(&c, &nonce, &pkt[..8], &mut data, &mut tag).is_ok();
    r.check(
        "ccm-rfc3610-1-encrypt",
        ok && data == hex::<23>("588c979a61c663d2f066d0c2c0f989806d5f6b61dac384")
            && tag == hex::<8>("17e8d12cfdf926e0"),
    );
    let ok = ccm::decrypt(&c, &nonce, &pkt[..8], &mut data, &tag).is_ok();
    r.check("ccm-rfc3610-1-decrypt", ok && data[..] == pkt[8..]);

    // M = 4: MLE message security (Thread §7.3, OpenThread
    // Mle::ProcessMessageSecurity); key = MLE key for sequence 0, AAD = src
    // || dst || aux security header. Reference value (Python/OpenSSL).
    let keys = kdf::thread_keys(b, &NetworkKey(hex("00112233445566778899aabbccddeeff")), 0);
    let src: [u8; 16] = hex("fe800000000000001322334455667788");
    let dst: [u8; 16] = hex("ff020000000000000000000000000001");
    let aux: [u8; 10] = hex("15 01000000 00000000 01");
    let sender = Iid(src[8..].try_into().unwrap_or([0; 8])).to_ext_address();
    r.check(
        "mle-sender-address",
        sender == ExtAddress(hex("1122334455667788")),
    );
    let n = nonce::mle_nonce(&sender, 1);
    let mle = b.aes128(&keys.mle_key.0);
    let mut payload: [u8; 4] = hex("0b000102");
    let mut tag = [0u8; 4];
    let ok = match Ccm::new(&mle, &n, 42, 4, 4) {
        Ok(mut s) => {
            s.aad(&src).is_ok()
                && s.aad(&dst).is_ok()
                && s.aad(&aux).is_ok()
                && s.encrypt(&mut payload).is_ok()
                && s.finish(&mut tag).is_ok()
        }
        Err(_) => false,
    };
    r.check(
        "ccm-mle-m4",
        ok && payload == hex::<4>("b40046bd") && tag == hex::<4>("b337bac7"),
    );

    // M = 16: regression value from this crate's CCM, which the unit tests
    // check against the RustCrypto `ccm` crate for M = 4 / 8 / 16.
    let nonce: [u8; 13] = hex("acde480000000001 00000005 07");
    let mut data = *b"some secret payload";
    let mut tag = [0u8; 16];
    let ok = ccm::encrypt(&c, &nonce, b"header", &mut data, &mut tag).is_ok();
    r.check(
        "ccm-m16-encrypt",
        ok && data == hex::<19>(CCM_M16_CT) && tag == hex::<16>(CCM_M16_TAG),
    );
    let ok = ccm::decrypt(&c, &nonce, b"header", &mut data, &tag).is_ok();
    r.check("ccm-m16-decrypt", ok && data == *b"some secret payload");

    // Tampering with ciphertext, header, tag or nonce is rejected, and the
    // plaintext is wiped.
    for m in [4usize, 8, 16] {
        let nonce: [u8; 13] = hex("acde480000000001 00000005 05");
        let hdr = b"header";
        let plain = *b"some secret payload";
        let mut ct = plain;
        let mut tag = [0u8; 16];
        let tag = &mut tag[..m];
        let ok = ccm::encrypt(&c, &nonce, hdr, &mut ct, tag).is_ok();
        r.check("ccm-tamper-setup", ok);

        let mut bad = ct;
        bad[3] ^= 1;
        let rej = ccm::decrypt(&c, &nonce, hdr, &mut bad, tag) == Err(Error::Security);
        r.check("ccm-reject-ciphertext", rej);
        r.check("ccm-wipe-on-failure", bad == [0u8; 19]);

        let mut d = ct;
        r.check(
            "ccm-reject-header",
            ccm::decrypt(&c, &nonce, b"headex", &mut d, tag) == Err(Error::Security),
        );
        let mut d = ct;
        let mut t = [0u8; 16];
        t[..m].copy_from_slice(tag);
        t[0] ^= 0x80;
        r.check(
            "ccm-reject-tag",
            ccm::decrypt(&c, &nonce, hdr, &mut d, &t[..m]) == Err(Error::Security),
        );
        let mut d = ct;
        let mut n = nonce;
        n[11] ^= 1;
        r.check(
            "ccm-reject-nonce",
            ccm::decrypt(&c, &n, hdr, &mut d, tag) == Err(Error::Security),
        );
        let mut d = ct;
        let ok = ccm::decrypt(&c, &nonce, hdr, &mut d, tag).is_ok();
        r.check("ccm-roundtrip", ok && d == plain);
    }
}

/// Reference ciphertext / tag for [`section_ccm`]'s M = 16 case.
const CCM_M16_CT: &str = "5c866edb758d0033d6f436bde8eac1ca63d575";
const CCM_M16_TAG: &str = "c838be5ca3de6a58f29b94b5f0d1228a";

/// Thread key derivation (MAC / MLE keys, TREL key), HKDF, TLS 1.2 PRF and
/// KEK.
pub fn section_kdf<B: CryptoBackend>(b: &B, r: &mut Report) {
    // Thread 1.4.1 §7.1.4.1 - §7.1.4.3: first 16 bytes = MLE key, last 16 =
    // MAC key.
    let nk = NetworkKey(hex("00112233445566778899aabbccddeeff"));
    let cases: [(u32, [u8; 16], [u8; 16], u8); 3] = [
        (
            0,
            hex("5445f4158fd75912175809f8b57a66a4"),
            hex("de89c53af382b421e0fde5a9bae3bef0"),
            1,
        ),
        (
            1,
            hex("8f4cd1a27d95c07d12db8974bd615c13"),
            hex("9be0d1af7bd87350deabcdd07febb9d5"),
            2,
        ),
        (
            2,
            hex("016e2ab8ec88879687a72e0a357ecf2a"),
            hex("564109e9d2aad7f723ec3b96110eefa3"),
            3,
        ),
    ];
    for (seq, mle, mac, idx) in &cases {
        let k = kdf::thread_keys(b, &nk, *seq);
        r.check("thread-key-mle", k.mle_key.0 == *mle);
        r.check("thread-key-mac", k.mac_key.0 == *mac);
        r.check("thread-key-index", kdf::key_index(*seq) == *idx);
    }
    r.check(
        "key-index-wraps",
        kdf::key_index(127) == 128 && kdf::key_index(128) == 1 && kdf::key_index(u32::MAX) == 128,
    );

    // OpenThread test_hkdf_sha256.cpp (RFC 5869 A.1 - A.3 and a short one).
    hkdf_case(
        b,
        r,
        &[0x0b; 22],
        &core::array::from_fn::<u8, 13, _>(|i| i as u8),
        &core::array::from_fn::<u8, 10, _>(|i| 0xf0 + i as u8),
        &hex::<42>(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
    );
    hkdf_case(
        b,
        r,
        &core::array::from_fn::<u8, 80, _>(|i| i as u8),
        &core::array::from_fn::<u8, 80, _>(|i| 0x60 + i as u8),
        &core::array::from_fn::<u8, 80, _>(|i| 0xb0u8.wrapping_add(i as u8)),
        &hex::<82>(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        ),
    );
    hkdf_case(
        b,
        r,
        &[0x0b; 22],
        &[],
        &[],
        &hex::<42>(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    );
    hkdf_case(
        b,
        r,
        b"hello",
        &hex::<10>("8e94ef805b93e683ff18"),
        &[],
        &hex::<16>("13485067e21af17c0900f70d885f0259"),
    );
    let mut too_long = [0u8; 255 * 32 + 1];
    r.check(
        "hkdf-rejects-too-long",
        kdf::hkdf_sha256(b, &[], &[], &[], &mut too_long).is_err(),
    );

    // Reference values (Python hmac/hashlib HKDF) for OpenThread
    // KeyManager::ComputeTrelKey.
    r.check(
        "trel-key-0",
        kdf::trel_key(b, &nk, 0).0 == hex::<16>("4a39fa2e5806104a9bd6075e5b3341e7"),
    );
    r.check(
        "trel-key-1",
        kdf::trel_key(b, &nk, 1).0 == hex::<16>("2057fd999bfb0b93bb1b2adb4323dad6"),
    );

    // TLS 1.2 PRF (P_SHA256) vector from the IETF TLS WG list.
    let mut out = [0u8; 100];
    let seed: [u8; 16] = hex("a0ba9f936cda311827a6f796ffd5198c");
    kdf::tls12_prf_sha256(
        b,
        &hex::<16>("9bbe436ba940f017b17652849a71db35"),
        b"test label",
        &[&seed[..4], &seed[4..]],
        &mut out,
    );
    r.check(
        "tls12-prf-sha256",
        out == hex::<100>(
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a
             6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab
             4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701
             87347b66",
        ),
    );

    // Thread §7.4.7.8 KEK; reference value (Python hmac/hashlib).
    let ms: [u8; 48] = core::array::from_fn(|i| i as u8);
    let cr: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let sr: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    r.check(
        "kek-from-master-secret",
        kdf::kek_from_master_secret(b, &ms, &cr, &sr).0
            == hex::<16>("a8acbcc8bcc117e48f67ca127286f7a9"),
    );
}

fn hkdf_case<B: CryptoBackend>(
    b: &B,
    r: &mut Report,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    expected: &[u8],
) {
    // Like the OpenThread test: nothing beyond the output is written.
    let mut out = [0x77u8; 128];
    let n = expected.len();
    let ok = kdf::hkdf_sha256(b, salt, ikm, info, &mut out[..n]).is_ok();
    r.check("hkdf-sha256-rfc5869", ok && out[..n] == *expected);
    r.check("hkdf-no-overrun", out[n..].iter().all(|&x| x == 0x77));
}

/// PSKc (Thread §8.4.1.2.2, OpenThread `test_pskc.cpp`) and PBKDF2.
pub fn section_pskc<B: CryptoBackend>(b: &B, r: &mut Report) {
    let name = NetworkName::new("Test Network");
    let p = name.and_then(|name| {
        pskc::pskc(
            b,
            b"12SECRETPASSWORD34",
            &name,
            &ext_pan("0001020304050607"),
        )
    });
    r.check(
        "pskc-spec-8-4-1-2-2",
        matches!(p, Ok(p) if p.0 == hex::<16>("c3f59368445a1b6106be420a706d4cc9")),
    );

    // OpenThread TestMinimumPassphrase / TestMaximumPassphrase.
    let name = NetworkName::new("OpenThread");
    let xpan = ext_pan("0102030405060708");
    let max: [u8; 255] = core::array::from_fn(|i| b"12345678"[i % 8]);
    let cases: [(&[u8], [u8; 16]); 2] = [
        (b"123456", hex("44988e22cf652eeeccd1e4c01d0154f8")),
        (&max, hex("9e81bd35a253762f80ee04ff2fa285e9")),
    ];
    for (pass, exp) in &cases {
        let p = name
            .as_ref()
            .map_err(|e| *e)
            .and_then(|n| pskc::pskc(b, pass, n, &xpan));
        r.check("pskc-openthread", matches!(p, Ok(p) if p.0 == *exp));
    }

    if let Ok(name) = &name {
        r.check(
            "pskc-rejects-short",
            pskc::pskc(b, b"12345", name, &xpan) == Err(Error::InvalidArgs),
        );
        r.check(
            "pskc-rejects-long",
            pskc::pskc(b, &[b'1'; 256], name, &xpan) == Err(Error::InvalidArgs),
        );
        r.check(
            "pskc-rejects-non-utf8",
            pskc::pskc(b, &[0xff; 8], name, &xpan) == Err(Error::InvalidArgs),
        );
    } else {
        r.check("pskc-network-name", false);
    }
    let mut out = [0u8; 16];
    r.check(
        "pbkdf2-rejects-zero-iterations",
        pskc::pbkdf2_aes_cmac_prf_128(b, b"p", b"s", 0, &mut out).is_err(),
    );

    // dkLen > 16 uses block index 2: block 1 equals the 16-byte result.
    let mut a = [0u8; 16];
    let mut l = [0u8; 40];
    let ok = pskc::pbkdf2_aes_cmac_prf_128(b, b"password", b"salt", 3, &mut a).is_ok()
        && pskc::pbkdf2_aes_cmac_prf_128(b, b"password", b"salt", 3, &mut l).is_ok();
    r.check(
        "pbkdf2-multi-block",
        ok && a == l[..16] && l[16..32] != l[..16],
    );
}

/// ECDSA P-256 / SHA-256 through the backend: OpenThread `test_ecdsa.cpp`
/// (RFC 6979 A.2.5, message "sample") plus sign / verify round trips and
/// rejection of wrong digests, keys and signatures.
pub fn section_ecdsa<B: CryptoBackend + EcdsaP256>(b: &B, r: &mut Report) {
    let key = SecretKey(hex(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    ));
    let expected_pk: [u8; 64] = hex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    );
    let expected_sig: [u8; 64] = hex(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    );
    r.check(
        "ecdsa-public-key-kat",
        b.public_key(&key) == Ok(expected_pk),
    );

    let mut sha = b.sha256();
    sha.update(b"sample");
    let digest = sha.finalize();
    let sig = b.sign_digest(&key, &digest);
    r.check("ecdsa-sign-kat", sig == Ok(expected_sig));
    r.check(
        "ecdsa-verify-kat",
        b.verify_digest(&expected_pk, &digest, &expected_sig) == Ok(()),
    );

    let mut bad = digest;
    bad[0] ^= 1;
    r.check(
        "ecdsa-reject-digest",
        b.verify_digest(&expected_pk, &bad, &expected_sig).is_err(),
    );
    let mut bad_key = expected_pk;
    bad_key[0] ^= 1;
    r.check(
        "ecdsa-reject-key",
        b.verify_digest(&bad_key, &digest, &expected_sig).is_err(),
    );
    let mut bad_sig = expected_sig;
    bad_sig[40] ^= 0x10;
    r.check(
        "ecdsa-reject-signature",
        b.verify_digest(&expected_pk, &digest, &bad_sig).is_err(),
    );
    r.check(
        "ecdsa-reject-zero-signature",
        b.verify_digest(&expected_pk, &digest, &[0; 64]).is_err(),
    );
    r.check(
        "ecdsa-reject-zero-key",
        b.public_key(&SecretKey([0; 32])).is_err(),
    );

    // OpenThread TestEcdsaKeyGenerationSignAndVerify: a signature must not
    // verify against a different hash.
    let key = SecretKey([0x42; 32]);
    let (d1, d2) = ([1u8; 32], [2u8; 32]);
    match (b.public_key(&key), b.sign_digest(&key, &d1)) {
        (Ok(pk), Ok(sig)) => {
            r.check("ecdsa-roundtrip", b.verify_digest(&pk, &d1, &sig) == Ok(()));
            r.check("ecdsa-wrong-hash", b.verify_digest(&pk, &d2, &sig).is_err());
        }
        _ => r.check("ecdsa-roundtrip", false),
    }
}
