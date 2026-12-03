//! nRF52840 crypto backend: AES-128 on the ECB peripheral, the rest in
//! software.
//!
//! | Operation   | Implementation                                      |
//! |-------------|-----------------------------------------------------|
//! | AES-128     | ECB peripheral (see below)                          |
//! | AES-CMAC    | hardware AES block + software CMAC driver          |
//! | SHA-256     | software (`SoftCrypto`)                             |
//! | HMAC-SHA256 | software (`SoftCrypto`)                             |
//! | ECDSA P-256 | software (`SoftCrypto`)                             |
//! | EC-JPAKE    | software ([`SoftP256`])                             |
//!
//! # How the ECB peripheral is reached
//!
//! The ECB peripheral has one set of registers and is shared with other
//! users; the access path therefore depends on the radio backend (see the
//! crate documentation, "ECB sharing"):
//!
//! - `radio-nrf802154`: through MPSL's `mpsl_ecb_block_encrypt_extended`, the
//!   function Nordic's 802.15.4 driver itself uses for transmit security
//!   (that driver is built with `CONFIG_MPSL`) and the API Nordic prescribes
//!   for application code while the SoftDevice Controller is enabled. It
//!   returns once the ciphertext is ready and needs no MPSL handle, but MPSL
//!   must be initialised (`init_mpsl`) before the first block.
//! - `radio-embassy`: nothing else uses ECB, so the registers are driven
//!   directly (through the PAC) inside a critical section.
//!
//! # Fail-safe behaviour
//!
//! Encryption is never skipped: both paths either produce the ciphertext or
//! do not return. The direct path retries a block after `ERRORECB` (a block
//! aborted by another user of the peripheral, as in Nordic's own driver) a
//! bounded number of times and then panics. The MPSL path has no error
//! return; MPSL handles the same condition internally.

use rs_thread_core::crypto::{
    backend::{AES_BLOCK_LEN, AES128_KEY_LEN, CryptoBackend},
    ecdsa::{EcdsaP256, PUBLIC_KEY_LEN, SIGNATURE_LEN, SecretKey},
    ecjpake::SoftP256,
    generic::GenericCmac,
    soft::{SoftCrypto, SoftHmacSha256, SoftSha256},
};
use zeroize::Zeroize;

#[cfg(feature = "radio-nrf802154")]
use nrf_mpsl::raw as mpsl_raw;

/// Encrypt one block with `key` on the ECB peripheral (MPSL path).
#[cfg(feature = "radio-nrf802154")]
fn ecb_encrypt(key: &[u8; AES128_KEY_LEN], block: &mut [u8; AES_BLOCK_LEN]) {
    let mut out = [0u8; AES_BLOCK_LEN];
    // SAFETY: all three pointers are valid for 16 bytes, live in RAM (the ECB
    // peripheral cannot read flash) and do not alias; flags 0 selects the
    // big-endian byte order of FIPS 197. The function blocks until done.
    #[allow(unsafe_code)]
    unsafe {
        mpsl_raw::mpsl_ecb_block_encrypt_extended(
            key.as_ptr(),
            block.as_ptr(),
            out.as_mut_ptr(),
            0,
        );
    }
    *block = out;
    out.zeroize();
}

/// Encrypt one block with `key` on the ECB peripheral (direct register path).
#[cfg(not(feature = "radio-nrf802154"))]
fn ecb_encrypt(key: &[u8; AES128_KEY_LEN], block: &mut [u8; AES_BLOCK_LEN]) {
    /// The job structure the peripheral reads (`ECBDATAPTR`): key, cleartext,
    /// ciphertext.
    #[repr(C, align(4))]
    struct EcbData {
        key: [u8; AES128_KEY_LEN],
        cleartext: [u8; AES_BLOCK_LEN],
        ciphertext: [u8; AES_BLOCK_LEN],
    }
    /// Restarts after `ERRORECB` before giving up.
    const MAX_RETRIES: u32 = 8;

    let ecb = embassy_nrf::pac::ECB;
    let mut data = EcbData {
        key: *key,
        cleartext: *block,
        ciphertext: [0; AES_BLOCK_LEN],
    };
    let data_ptr = core::ptr::addr_of_mut!(data);
    critical_section::with(|_| {
        for _ in 0..=MAX_RETRIES {
            ecb.events_endecb().write_value(0);
            ecb.events_errorecb().write_value(0);
            ecb.ecbdataptr().write_value(data_ptr as u32);
            ecb.tasks_startecb().write_value(1);
            while ecb.events_endecb().read() == 0 && ecb.events_errorecb().read() == 0 {
                core::hint::spin_loop();
            }
            if ecb.events_errorecb().read() == 0 {
                ecb.events_endecb().write_value(0);
                return;
            }
            ecb.tasks_stopecb().write_value(1);
        }
        panic!("nRF ECB: block failed after {} retries", MAX_RETRIES);
    });
    // SAFETY: `data` is alive and the peripheral has finished; the ciphertext
    // was written behind the compiler's back, so read it volatile.
    #[allow(unsafe_code)]
    let out = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*data_ptr).ciphertext)) };
    *block = out;
    data.key.zeroize();
    data.cleartext.zeroize();
    data.ciphertext.zeroize();
}

/// AES-128 key holder over the ECB peripheral. The key is zeroized on drop.
///
/// The peripheral is loaded with the key for every block (the key register is
/// shared with the other ECB users), so the handle itself only stores the key.
pub struct NrfAes128([u8; AES128_KEY_LEN]);

impl Clone for NrfAes128 {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl Drop for NrfAes128 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for NrfAes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NrfAes128(<redacted>)")
    }
}

impl rs_thread_core::crypto::Aes128 for NrfAes128 {
    fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        // The key is copied to the stack: the ECB peripheral reads RAM only
        // and the handle may live anywhere.
        let mut key = self.0;
        ecb_encrypt(&key, block);
        key.zeroize();
    }
}

/// nRF52840 [`CryptoBackend`] and `rs_thread_instance::InstanceCrypto`:
/// hardware AES-128, software SHA-256 / HMAC / ECDSA / P-256.
///
/// Zero-size and `Copy`; nothing to initialise (with `radio-nrf802154`, call
/// `init_mpsl` before the first AES operation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NrfCrypto;

impl CryptoBackend for NrfCrypto {
    type Aes128 = NrfAes128;
    type Sha256 = SoftSha256;
    type HmacSha256 = SoftHmacSha256;
    type AesCmac = GenericCmac<NrfAes128>;

    fn aes128(&self, key: &[u8; AES128_KEY_LEN]) -> NrfAes128 {
        NrfAes128(*key)
    }

    fn sha256(&self) -> SoftSha256 {
        SoftCrypto.sha256()
    }

    fn hmac_sha256(&self, key: &[u8]) -> SoftHmacSha256 {
        SoftCrypto.hmac_sha256(key)
    }

    fn aes_cmac(&self, key: &[u8; AES128_KEY_LEN]) -> GenericCmac<NrfAes128> {
        GenericCmac::new(self.aes128(key))
    }
}

impl EcdsaP256 for NrfCrypto {
    fn public_key(&self, key: &SecretKey) -> rs_thread_core::error::Result<[u8; PUBLIC_KEY_LEN]> {
        SoftCrypto.public_key(key)
    }

    fn sign_digest(
        &self,
        key: &SecretKey,
        digest: &[u8; 32],
    ) -> rs_thread_core::error::Result<[u8; SIGNATURE_LEN]> {
        SoftCrypto.sign_digest(key, digest)
    }

    fn verify_digest(
        &self,
        public_key: &[u8; PUBLIC_KEY_LEN],
        digest: &[u8; 32],
        signature: &[u8; SIGNATURE_LEN],
    ) -> rs_thread_core::error::Result<()> {
        SoftCrypto.verify_digest(public_key, digest, signature)
    }
}

impl rs_thread_instance::InstanceCrypto for NrfCrypto {
    type Curve = SoftP256;

    fn curve(&self) -> SoftP256 {
        SoftP256
    }
}
