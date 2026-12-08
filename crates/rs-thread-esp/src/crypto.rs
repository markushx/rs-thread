//! ESP32-C6 crypto backend for rs-thread.
//!
//! # `EspCrypto`
//!
//! A [`rs_thread_core::crypto::CryptoBackend`] that uses the ESP32-C6 AES,
//! SHA and ECC accelerators:
//!
//! | Operation         | Backend  |
//! |-------------------|----------|
//! | AES-128           | HW (`esp-hal::aes::Aes`), software if not initialised |
//! | AES-CMAC          | HW AES block + generic CMAC driver                    |
//! | SHA-256           | HW (`esp-hal::sha::Sha`), shared, see [`EspSha256`]   |
//! | HMAC-SHA256       | generic HMAC over [`EspSha256`]                       |
//! | ECDSA verify      | `u1·G`, `u2·Q` on the ECC block, rest software (see [`crate::ecdsa_verify`]) |
//! | ECDSA sign, keys  | software (secret scalars, see below)                  |
//!
//! Call [`EspCrypto::init`] once at boot to hand the AES, SHA and ECC
//! peripherals to the global driver, before the `Instance` or rs-matter
//! creates any cipher or hasher (earlier handles stay software).  After that,
//! `EspCrypto` is a zero-size copyable token.  The CPU should run at 160 MHz.
//! The overview (what runs where, sharing, the ECC k = 1 workaround, numbers)
//! is the "Hardware crypto" section of the crate documentation.
//!
//! # `EspP256`
//!
//! A [`rs_thread_core::crypto::ecjpake::P256`] implementation for
//! EC-JPAKE.  The group arithmetic is `SoftP256` (RustCrypto `p256`); only
//! [`P256::decode`] of received points adds the ECC block's on-curve check.
//!
//! # Why secret scalars stay in software
//!
//! The ESP32-C6 ECC block has no constant-time mode (esp-hal:
//! `ecc.supports_enhanced_security = false`), so a multiplication may leak its
//! scalar through timing or power. It is used only with public operands: the
//! scalars of an ECDSA verification and the curve check of received points
//! ([`crate::ecc`]). Signing, public-key derivation, EC-JPAKE (whose
//! multiplications all involve the password or ephemeral secrets) and
//! rs-matter's PASE / CASE / ECDH keys stay on constant-time software.

use core::cell::RefCell;

use crate::sha_shared::{BLOCK_LEN, ShaEngine, SharedSha256};
use critical_section::Mutex;
use esp_hal::{
    aes::Aes,
    sha::{self, Sha, ShaDigest},
};
use rs_thread_core::crypto::{
    backend::{AES_BLOCK_LEN, AES128_KEY_LEN, CryptoBackend},
    ecjpake::{P256, POINT_LEN, SCALAR_LEN, SoftP256},
    generic::{GenericCmac, GenericHmac},
    soft::{SoftAes128, SoftCrypto, SoftSha256},
};
use zeroize::Zeroize;

// --- AES hardware peripheral storage ---

static AES_HW: Mutex<RefCell<Option<Aes<'static>>>> = Mutex::new(RefCell::new(None));
static SHA_HW: Mutex<RefCell<Option<Sha<'static>>>> = Mutex::new(RefCell::new(None));

use esp_hal::{Blocking, ecc::Ecc};

// --- EspAes128 ---

/// AES-128 block cipher handle of [`EspCrypto`].
///
/// With the AES peripheral handed over ([`EspCrypto::init`] ran before the
/// handle was created) every block runs on the hardware; otherwise the handle
/// is a software AES-128 (the `aes` crate, as `SoftCrypto`). It never returns
/// the block unchanged: a handle is either backed by working hardware or by
/// the software cipher, so forgetting `EspCrypto::init` costs speed, not
/// confidentiality.
///
/// # Why the key is written for every block
///
/// esp-hal 1.2 offers `Aes::encrypt(block, key)` (key registers written, and
/// wiped again on chips with `clear_crypto_secrets`, around every call) and
/// the DMA / work-queue modes (a DMA channel and descriptors per call: the
/// right tool for kilobytes, slower than the software cipher for the one to
/// eight blocks of an 802.15.4 frame or a CMAC step). The register block that
/// would allow keeping a key loaded is not public, so the peripheral is driven
/// through `Aes::encrypt` and only the critical section is kept as short as
/// possible: exactly one block per section, so radio and timer interrupts are
/// delayed by at most one AES operation.
pub struct EspAes128(Inner);

// The software variant is the large one (key schedule); the hardware variant
// is the normal case and boxing is not available without a heap.
#[allow(clippy::large_enum_variant)]
enum Inner {
    Hw([u8; AES128_KEY_LEN]),
    Soft(SoftAes128),
}

impl Clone for EspAes128 {
    fn clone(&self) -> Self {
        match &self.0 {
            Inner::Hw(k) => Self(Inner::Hw(*k)),
            Inner::Soft(s) => Self(Inner::Soft(s.clone())),
        }
    }
}

impl Drop for EspAes128 {
    fn drop(&mut self) {
        // The software cipher zeroizes its own key schedule.
        if let Inner::Hw(k) = &mut self.0 {
            k.zeroize();
        }
    }
}

impl core::fmt::Debug for EspAes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspAes128(<redacted>)")
    }
}

impl EspAes128 {
    fn new(key: &[u8; AES128_KEY_LEN]) -> Self {
        if aes_ready() {
            Self(Inner::Hw(*key))
        } else {
            Self(Inner::Soft(SoftCrypto.aes128(key)))
        }
    }

    /// `true` if blocks run on the AES peripheral.
    pub fn is_hardware(&self) -> bool {
        matches!(self.0, Inner::Hw(_))
    }
}

/// `true` once [`EspCrypto::init`] handed over the AES peripheral.
fn aes_ready() -> bool {
    critical_section::with(|cs| AES_HW.borrow(cs).borrow().is_some())
}

impl rs_thread_core::crypto::Aes128 for EspAes128 {
    fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        match &self.0 {
            Inner::Soft(s) => s.encrypt_block(block),
            Inner::Hw(key) => critical_section::with(|cs| {
                // The peripheral is never taken out again once stored, so a
                // `Hw` handle always finds it; a miss would be a bug and must
                // not turn into an unencrypted block.
                let mut hw = AES_HW.borrow(cs).borrow_mut();
                let Some(hw) = hw.as_mut() else {
                    panic!("EspAes128: AES peripheral missing");
                };
                hw.encrypt(block, *key);
            }),
        }
    }
}

// --- EspSha256 ---

/// Saved state of one hash: the peripheral's digest context, or a software
/// hasher when the SHA peripheral was not handed over when the hash started.
// The hardware context (digest, message buffer) is the large variant and the
// normal case; boxing is not available without a heap.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum EspShaContext {
    /// Digest state saved from the SHA accelerator.
    Hw(HwShaContext),
    /// Software fallback.
    Soft(SoftSha256),
}

/// Digest state of a hash saved from the SHA accelerator.
///
/// esp-hal's `Context<Sha256>` is not `Clone` (its derive wants the algorithm
/// marker to be), and restoring needs `&mut`; so the clone goes through the
/// peripheral: restore the original, save into a fresh context, in one
/// critical section.
pub struct HwShaContext(RefCell<sha::Context<sha::Sha256>>);

impl core::fmt::Debug for HwShaContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HwShaContext(<redacted>)")
    }
}

impl core::fmt::Debug for EspShaContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspShaContext(<redacted>)")
    }
}

impl Clone for HwShaContext {
    fn clone(&self) -> Self {
        critical_section::with(|cs| {
            let mut sha = SHA_HW.borrow(cs).borrow_mut();
            let Some(sha) = sha.as_mut() else {
                panic!("EspSha256: SHA peripheral missing");
            };
            let mut src = self.0.borrow_mut();
            let mut dst = sha::Context::new();
            let mut digest = ShaDigest::restore(sha, &mut *src);
            while digest.save(&mut dst).is_err() {}
            Self(RefCell::new(dst))
        })
    }
}

/// The SHA accelerator behind a critical section.
///
/// Every call restores the context of its hash into the peripheral, processes
/// at most [`crate::sha_shared::MAX_ABSORB_LEN`] bytes and saves the context
/// again before the critical section ends (esp-hal's `ShaDigest::restore` /
/// `save`, the supported way of interleaving hashes on the C6). The
/// peripheral therefore holds no state between calls and any number of hashes
/// (Thread task, rs-matter task) can be in flight.
#[derive(Debug)]
pub struct HwShaEngine;

impl ShaEngine for HwShaEngine {
    type Context = EspShaContext;

    fn new_context() -> EspShaContext {
        if critical_section::with(|cs| SHA_HW.borrow(cs).borrow().is_some()) {
            EspShaContext::Hw(HwShaContext(RefCell::new(sha::Context::new())))
        } else {
            EspShaContext::Soft(SoftSha256::default())
        }
    }

    fn absorb_blocks(ctx: &mut EspShaContext, blocks: &[u8]) {
        match ctx {
            EspShaContext::Soft(s) => rs_thread_core::crypto::Sha256::update(s, blocks),
            EspShaContext::Hw(hw_ctx) => critical_section::with(|cs| {
                let hw_ctx = hw_ctx.0.get_mut();
                let mut sha = SHA_HW.borrow(cs).borrow_mut();
                let Some(sha) = sha.as_mut() else {
                    panic!("EspSha256: SHA peripheral missing");
                };
                let mut digest = ShaDigest::restore(sha, hw_ctx);
                let mut rest = blocks;
                while !rest.is_empty() {
                    // `WouldBlock`: the block buffer is full while the
                    // accelerator still works on the previous block.
                    if let Ok(r) = digest.update(rest) {
                        rest = r;
                    }
                }
                // `save` refuses while the accelerator is busy.
                while digest.save(hw_ctx).is_err() {}
            }),
        }
    }

    fn finish(ctx: &mut EspShaContext, tail: &[u8]) -> [u8; 32] {
        match ctx {
            EspShaContext::Soft(s) => {
                rs_thread_core::crypto::Sha256::update(s, tail);
                rs_thread_core::crypto::Sha256::finalize_reset(s)
            }
            EspShaContext::Hw(hw_ctx) => critical_section::with(|cs| {
                debug_assert!(tail.len() < BLOCK_LEN);
                let hw_ctx = hw_ctx.0.get_mut();
                let mut sha = SHA_HW.borrow(cs).borrow_mut();
                let Some(sha) = sha.as_mut() else {
                    panic!("EspSha256: SHA peripheral missing");
                };
                let mut digest = ShaDigest::restore(sha, hw_ctx);
                let mut rest = tail;
                while !rest.is_empty() {
                    if let Ok(r) = digest.update(rest) {
                        rest = r;
                    }
                }
                let mut out = [0u8; 32];
                while digest.finish(&mut out).is_err() {}
                out
            }),
        }
    }
}

/// SHA-256 on the ESP32-C6 SHA accelerator.
///
/// Input is buffered into 64-byte blocks in the hasher; the accelerator is
/// borrowed for short critical sections only and its digest state is saved in
/// the hasher in between, so hashes of different tasks can interleave freely
/// and `Clone` forks a hash. A hasher created before [`EspCrypto::init`] uses
/// the software SHA-256 (same result). See [`SharedSha256`].
pub type EspSha256 = SharedSha256<HwShaEngine>;

/// HMAC-SHA256 (RFC 2104) over [`EspSha256`].
pub type EspHmacSha256 = GenericHmac<EspSha256>;

// --- EspCrypto ---

/// ESP32-C6 [`CryptoBackend`]: hardware AES-128 and SHA-256 (HMAC on top),
/// ECDSA verification with the point multiplications on the ECC block.
///
/// Zero-size; call [`EspCrypto::init`] once before creating any AES handle
/// (without it the handles fall back to software AES, and ECDSA verification
/// runs in software).
///
/// [`EcdsaP256`](rs_thread_core::crypto::ecdsa::EcdsaP256): only
/// `verify_digest` uses the ECC block (its scalars are public, see
/// [`crate::ecdsa_verify`]); `sign_digest` and `public_key` work with the
/// secret key and stay on `SoftCrypto`, because the C6 ECC block is not
/// constant time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EspCrypto;

impl EspCrypto {
    /// Store the AES, SHA and ECC peripherals in the global driver.
    ///
    /// Call once at board init, before the `Instance` (or rs-matter) creates
    /// any hasher or cipher; handles created earlier use software. The ECC
    /// driver (`Ecc::new(p.ECC, Default::default())`) is used for public
    /// operands only, see [`crate::ecc`].
    pub fn init(aes: Aes<'static>, sha: Sha<'static>, ecc: Ecc<'static, Blocking>) {
        critical_section::with(|cs| {
            *AES_HW.borrow(cs).borrow_mut() = Some(aes);
            *SHA_HW.borrow(cs).borrow_mut() = Some(sha);
        });
        crate::ecc::init(ecc);
    }
}

impl CryptoBackend for EspCrypto {
    type Aes128 = EspAes128;
    type Sha256 = EspSha256;
    type HmacSha256 = EspHmacSha256;
    // CMAC is built from the hardware AES block cipher.
    type AesCmac = GenericCmac<EspAes128>;

    fn aes128(&self, key: &[u8; AES128_KEY_LEN]) -> EspAes128 {
        EspAes128::new(key)
    }

    fn sha256(&self) -> EspSha256 {
        EspSha256::new()
    }

    fn hmac_sha256(&self, key: &[u8]) -> EspHmacSha256 {
        GenericHmac::new(EspSha256::new(), key)
    }

    fn aes_cmac(&self, key: &[u8; AES128_KEY_LEN]) -> GenericCmac<EspAes128> {
        GenericCmac::new(self.aes128(key))
    }
}

// --- EcdsaP256 for EspCrypto ---

#[cfg(feature = "ecdsa")]
use rs_thread_core::crypto::ecdsa::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

#[cfg(feature = "ecdsa")]
impl rs_thread_core::crypto::ecdsa::EcdsaP256 for EspCrypto {
    fn public_key(
        &self,
        key: &rs_thread_core::crypto::ecdsa::SecretKey,
    ) -> rs_thread_core::error::Result<[u8; PUBLIC_KEY_LEN]> {
        SoftCrypto.public_key(key)
    }

    fn sign_digest(
        &self,
        key: &rs_thread_core::crypto::ecdsa::SecretKey,
        digest: &[u8; 32],
    ) -> rs_thread_core::error::Result<[u8; SIGNATURE_LEN]> {
        SoftCrypto.sign_digest(key, digest)
    }

    /// On the ECC block: `u1·G` and `u2·Q` (public scalars) as two hardware
    /// multiplications, everything else in software; rejects exactly what
    /// `SoftCrypto` rejects ([`crate::ecdsa_verify`]). Without the
    /// accelerator (or while another task uses it) the products are computed
    /// in software.
    fn verify_digest(
        &self,
        public_key: &[u8; PUBLIC_KEY_LEN],
        digest: &[u8; 32],
        signature: &[u8; SIGNATURE_LEN],
    ) -> rs_thread_core::error::Result<()> {
        crate::ecdsa_verify::verify_prehash(
            &crate::ecc::EccPublicMul,
            public_key,
            digest,
            signature,
        )
        .map_err(|_| rs_thread_core::Error::Security)
    }
}

// --- InstanceCrypto for EspCrypto ---

/// The Thread stack on the hardware backend: AES, SHA-256 and HMAC on the
/// accelerators, ECDSA verification partly on the ECC block, P-256 /
/// EC-JPAKE on [`EspP256`] (software arithmetic).
#[cfg(feature = "instance")]
impl rs_thread_instance::InstanceCrypto for EspCrypto {
    type Curve = EspP256;

    fn curve(&self) -> EspP256 {
        EspP256::default()
    }
}

// --- EspP256 ---

/// P-256 for EC-JPAKE on the ESP32-C6.
///
/// All group and scalar arithmetic is [`SoftP256`] (RustCrypto `p256`,
/// constant time). `mul`, `mul_base` and `mul_add` are deliberately *not* on
/// the ECC block: EC-JPAKE calls them with the password-derived scalar and
/// its ephemeral secrets, and the C6 block has no constant-time mode. (The
/// RSA / big-number accelerator could speed up the field arithmetic in
/// constant time; not done.)
///
/// [`P256::decode`] (points received from the peer, public) runs the
/// software validation, which decides, and then the ECC block's on-curve
/// check as an extra layer: a point the software accepts and the block
/// rejects is refused (and counted in [`crate::ecc::EccStats::faults`]).
#[cfg(feature = "ecdsa")]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct EspP256(SoftP256);

#[cfg(feature = "ecdsa")]
impl core::fmt::Debug for EspP256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspP256")
    }
}

#[cfg(feature = "ecdsa")]
impl P256 for EspP256 {
    type Scalar = <SoftP256 as P256>::Scalar;
    type Point = <SoftP256 as P256>::Point;

    fn scalar_from_be(&self, bytes: &[u8; SCALAR_LEN]) -> Option<Self::Scalar> {
        self.0.scalar_from_be(bytes)
    }
    fn scalar_reduce(&self, bytes: &[u8; SCALAR_LEN]) -> Self::Scalar {
        self.0.scalar_reduce(bytes)
    }
    fn scalar_to_be(&self, s: &Self::Scalar) -> [u8; SCALAR_LEN] {
        self.0.scalar_to_be(s)
    }
    fn scalar_is_zero(&self, s: &Self::Scalar) -> bool {
        self.0.scalar_is_zero(s)
    }
    fn scalar_mul(&self, a: &Self::Scalar, b: &Self::Scalar) -> Self::Scalar {
        self.0.scalar_mul(a, b)
    }
    fn scalar_sub(&self, a: &Self::Scalar, b: &Self::Scalar) -> Self::Scalar {
        self.0.scalar_sub(a, b)
    }
    fn generator(&self) -> Self::Point {
        self.0.generator()
    }
    fn mul_base(&self, k: &Self::Scalar) -> Self::Point {
        self.0.mul_base(k)
    }
    fn mul(&self, p: &Self::Point, k: &Self::Scalar) -> Self::Point {
        self.0.mul(p, k)
    }
    fn add(&self, p: &Self::Point, q: &Self::Point) -> Self::Point {
        self.0.add(p, q)
    }
    fn sub(&self, p: &Self::Point, q: &Self::Point) -> Self::Point {
        self.0.sub(p, q)
    }
    fn neg(&self, p: &Self::Point) -> Self::Point {
        self.0.neg(p)
    }
    fn is_identity(&self, p: &Self::Point) -> bool {
        self.0.is_identity(p)
    }
    fn point_eq(&self, p: &Self::Point, q: &Self::Point) -> bool {
        self.0.point_eq(p, q)
    }
    fn encode(&self, p: &Self::Point) -> Option<[u8; POINT_LEN]> {
        self.0.encode(p)
    }
    fn decode(&self, bytes: &[u8]) -> Option<Self::Point> {
        // Software validation first: exact length and prefix, coordinates
        // below p, on the curve. It is the authority.
        let point = self.0.decode(bytes)?;
        let raw: &[u8; crate::ecdsa_verify::RAW_POINT_LEN] = bytes.get(1..)?.try_into().ok()?;
        // A public point: the block's curve check is a second opinion.
        if crate::ecc::point_on_curve(raw) == Some(false) {
            crate::ecc::count_fault();
            return None;
        }
        Some(point)
    }
}
