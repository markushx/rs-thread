//! rs-matter crypto backend on the ESP32-C6 accelerators.
//!
//! [`EspMatterCrypto`] decorates rs-matter's `rustcrypto` backend
//! (`rs_matter_crypto::backend::rustcrypto::RustCrypto`, which documents this
//! as the intended way to add hardware acceleration) and replaces
//!
//! | `Crypto` item | Implementation                                          |
//! |---------------|---------------------------------------------------------|
//! | `Hash`        | [`EspSha256`] (SHA accelerator, shared with Thread)     |
//! | `Hmac`        | HMAC-SHA256 over [`EspSha256`]                          |
//! | `Aead`        | AES-CCM (16-byte tag, 13-byte nonce) on [`EspAes128`](crate::EspAes128)   |
//!
//! Everything else (random numbers, SHA-1, HKDF, PBKDF2, P-256 key, point and
//! scalar arithmetic, ECDSA) is the software backend. There is no heap use.
//! The hash and HMAC use the same shared SHA driver as the Thread stack, so
//! the Thread task and the rs-matter task can hash concurrently (see
//! [`SharedSha256`](crate::sha_shared::SharedSha256)).
//!
//! # Extension points
//!
//! `PublicKey` (ECDSA verification) is the software type today: replace
//! `EspMatterCrypto::PublicKey` and `Crypto::pub_key` to verify on the ECC
//! accelerator. `Kdf` and `PbKdf` call the software SHA-256 / HMAC inside the
//! `rustcrypto` backend; their types are opaque, so a hardware HKDF /
//! PBKDF2 would be written as new `Kdf` / `PbKdf` types over [`EspMatterHmac`].
//!
//! Call [`EspCrypto::init`](crate::EspCrypto::init) before creating the
//! backend: hashers and ciphers created earlier use software.

use rs_matter::crypto::{
    AEAD_CANON_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN, Aead, CanonEcPointRef, CanonEcScalarRef,
    CanonPkcPublicKeyRef, CanonPkcSecretKeyRef, CanonUint320Ref, Crypto, CryptoRng,
    CryptoSensitive, CryptoSensitiveRef, Digest, HASH_LEN, HMAC_HASH_LEN,
    backend::rustcrypto::RustCrypto,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::utils::sync::MaybeSend;
use rs_thread_core::crypto::{Sha256, backend::SHA256_LEN, ccm};
use zeroize::Zeroize;

use crate::crypto::{EspCrypto, EspSha256};
use rs_thread_core::crypto::CryptoBackend;

const BLOCK_LEN: usize = 64;

/// SHA-256 for rs-matter: [`EspSha256`] behind rs-matter's `Digest` trait.
#[derive(Clone, Debug, Default)]
pub struct EspMatterHash(EspSha256);

impl Digest<HASH_LEN> for EspMatterHash {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        Sha256::update(&mut self.0, data);
        Ok(())
    }

    fn finish_current(&mut self, hash: &mut CryptoSensitive<HASH_LEN>) -> Result<(), Error> {
        // Finish a copy: the hash keeps absorbing afterwards.
        let mut copy = self.0.clone();
        hash.access_mut().copy_from_slice(&copy.finalize_reset());
        Ok(())
    }

    fn finish(mut self, hash: &mut CryptoSensitive<HASH_LEN>) -> Result<(), Error> {
        hash.access_mut().copy_from_slice(&self.0.finalize_reset());
        Ok(())
    }
}

/// HMAC-SHA256 for rs-matter over [`EspSha256`] (RFC 2104).
///
/// Unlike `GenericHmac` it supports rs-matter's `finish_current`.
pub struct EspMatterHmac {
    /// Inner hash, started with `K0 ^ ipad`.
    inner: EspSha256,
    /// `K0`, the key padded to the block length.
    key: [u8; BLOCK_LEN],
}

impl core::fmt::Debug for EspMatterHmac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspMatterHmac(<redacted>)")
    }
}

impl Drop for EspMatterHmac {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl EspMatterHmac {
    /// Key a new HMAC-SHA256 (any key length).
    pub fn new(key: &[u8]) -> Self {
        let mut k0 = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let mut h = EspSha256::new();
            h.update(key);
            k0[..SHA256_LEN].copy_from_slice(&h.finalize_reset());
        } else {
            k0[..key.len()].copy_from_slice(key);
        }
        let mut inner = EspSha256::new();
        let mut pad = k0;
        for b in &mut pad {
            *b ^= 0x36;
        }
        inner.update(&pad);
        pad.zeroize();
        Self { inner, key: k0 }
    }

    fn outer(&self, inner_digest: &[u8; SHA256_LEN]) -> [u8; SHA256_LEN] {
        let mut pad = self.key;
        for b in &mut pad {
            *b ^= 0x5c;
        }
        let mut outer = EspSha256::new();
        outer.update(&pad);
        pad.zeroize();
        outer.update(inner_digest);
        outer.finalize_reset()
    }
}

impl Digest<HMAC_HASH_LEN> for EspMatterHmac {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        Sha256::update(&mut self.inner, data);
        Ok(())
    }

    fn finish_current(&mut self, hash: &mut CryptoSensitive<HMAC_HASH_LEN>) -> Result<(), Error> {
        let mut copy = self.inner.clone();
        let mut d = copy.finalize_reset();
        hash.access_mut().copy_from_slice(&self.outer(&d));
        d.zeroize();
        Ok(())
    }

    fn finish(mut self, hash: &mut CryptoSensitive<HMAC_HASH_LEN>) -> Result<(), Error> {
        let mut d = self.inner.finalize_reset();
        hash.access_mut().copy_from_slice(&self.outer(&d));
        d.zeroize();
        Ok(())
    }
}

/// AES-CCM for rs-matter (16-byte tag, 13-byte nonce) on [`EspAes128`](crate::EspAes128).
#[derive(Debug, Default)]
pub struct EspMatterAead;

impl Aead<AEAD_CANON_KEY_LEN, AEAD_NONCE_LEN> for EspMatterAead {
    fn encrypt_in_place<'a>(
        &mut self,
        key: CryptoSensitiveRef<'_, AEAD_CANON_KEY_LEN>,
        nonce: CryptoSensitiveRef<'_, AEAD_NONCE_LEN>,
        aad: &[u8],
        data: &'a mut [u8],
        data_len: usize,
    ) -> Result<&'a [u8], Error> {
        let total = data_len + AEAD_TAG_LEN;
        if data.len() < total {
            Err(ErrorCode::BufferTooSmall)?;
        }
        let cipher = EspCrypto.aes128(key.access());
        let (msg, tag) = data[..total].split_at_mut(data_len);
        ccm::encrypt(&cipher, nonce.access(), aad, msg, tag).map_err(|_| ErrorCode::InvalidData)?;
        Ok(&data[..total])
    }

    fn decrypt_in_place<'a>(
        &mut self,
        key: CryptoSensitiveRef<'_, AEAD_CANON_KEY_LEN>,
        nonce: CryptoSensitiveRef<'_, AEAD_NONCE_LEN>,
        aad: &[u8],
        data: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        if data.len() < AEAD_TAG_LEN {
            Err(ErrorCode::InvalidData)?;
        }
        let cipher = EspCrypto.aes128(key.access());
        let msg_len = data.len() - AEAD_TAG_LEN;
        let (msg, tag) = data.split_at_mut(msg_len);
        // On a bad tag `ccm::decrypt` wipes the message.
        ccm::decrypt(&cipher, nonce.access(), aad, msg, tag).map_err(|_| ErrorCode::InvalidData)?;
        Ok(&data[..msg_len])
    }
}

/// rs-matter [`Crypto`] with hardware SHA-256, HMAC-SHA256 and AES-CCM; see
/// the [module documentation](self).
pub struct EspMatterCrypto<'s, T>(RustCrypto<'s, T>);

impl<T> core::fmt::Debug for EspMatterCrypto<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspMatterCrypto")
    }
}

impl<'s, T> EspMatterCrypto<'s, T> {
    /// Create the backend.
    ///
    /// - `rng`: a cryptographic random number generator
    /// - `singleton_secret_key`: the device attestation (DAC) private key,
    ///   returned by `Crypto::singleton_singing_secret_key`
    pub const fn new(rng: T, singleton_secret_key: CanonPkcSecretKeyRef<'s>) -> Self {
        Self(RustCrypto::new(rng, singleton_secret_key))
    }
}

impl<T> Crypto for EspMatterCrypto<'_, T>
where
    T: CryptoRng + MaybeSend,
{
    type Rand<'a>
        = <RustCrypto<'a, T> as Crypto>::Rand<'a>
    where
        Self: 'a;
    type WeakRand<'a>
        = <RustCrypto<'a, T> as Crypto>::WeakRand<'a>
    where
        Self: 'a;
    type Hash<'a>
        = EspMatterHash
    where
        Self: 'a;
    type Hash1<'a>
        = <RustCrypto<'a, T> as Crypto>::Hash1<'a>
    where
        Self: 'a;
    type Hmac<'a>
        = EspMatterHmac
    where
        Self: 'a;
    type Kdf<'a>
        = <RustCrypto<'a, T> as Crypto>::Kdf<'a>
    where
        Self: 'a;
    type PbKdf<'a>
        = <RustCrypto<'a, T> as Crypto>::PbKdf<'a>
    where
        Self: 'a;
    type Aead<'a>
        = EspMatterAead
    where
        Self: 'a;
    type PublicKey<'a>
        = <RustCrypto<'a, T> as Crypto>::PublicKey<'a>
    where
        Self: 'a;
    type SecretKey<'a>
        = <RustCrypto<'a, T> as Crypto>::SecretKey<'a>
    where
        Self: 'a;
    type SigningSecretKey<'a>
        = <RustCrypto<'a, T> as Crypto>::SigningSecretKey<'a>
    where
        Self: 'a;
    type EcScalar<'a>
        = <RustCrypto<'a, T> as Crypto>::EcScalar<'a>
    where
        Self: 'a;
    type EcPoint<'a>
        = <RustCrypto<'a, T> as Crypto>::EcPoint<'a>
    where
        Self: 'a;

    fn rand(&self) -> Result<Self::Rand<'_>, Error> {
        self.0.rand()
    }

    fn weak_rand(&self) -> Result<Self::WeakRand<'_>, Error> {
        self.0.weak_rand()
    }

    fn hash(&self) -> Result<Self::Hash<'_>, Error> {
        Ok(EspMatterHash::default())
    }

    fn hash1(&self) -> Result<Self::Hash1<'_>, Error> {
        self.0.hash1()
    }

    fn hmac<const KEY_LEN: usize>(
        &self,
        key: CryptoSensitiveRef<'_, KEY_LEN>,
    ) -> Result<Self::Hmac<'_>, Error> {
        Ok(EspMatterHmac::new(key.access()))
    }

    fn kdf(&self) -> Result<Self::Kdf<'_>, Error> {
        self.0.kdf()
    }

    fn pbkdf(&self) -> Result<Self::PbKdf<'_>, Error> {
        self.0.pbkdf()
    }

    fn aead(&self) -> Result<Self::Aead<'_>, Error> {
        Ok(EspMatterAead)
    }

    fn pub_key(&self, key: CanonPkcPublicKeyRef<'_>) -> Result<Self::PublicKey<'_>, Error> {
        self.0.pub_key(key)
    }

    fn secret_key(&self, key: CanonPkcSecretKeyRef<'_>) -> Result<Self::SecretKey<'_>, Error> {
        self.0.secret_key(key)
    }

    fn generate_secret_key(&self) -> Result<Self::SecretKey<'_>, Error> {
        self.0.generate_secret_key()
    }

    fn singleton_singing_secret_key(&self) -> Result<Self::SigningSecretKey<'_>, Error> {
        self.0.singleton_singing_secret_key()
    }

    fn ec_scalar(&self, scalar: CanonEcScalarRef<'_>) -> Result<Self::EcScalar<'_>, Error> {
        self.0.ec_scalar(scalar)
    }

    fn ec_scalar_mod_p(&self, uint: CanonUint320Ref<'_>) -> Result<Self::EcScalar<'_>, Error> {
        self.0.ec_scalar_mod_p(uint)
    }

    fn generate_ec_scalar(&self) -> Result<Self::EcScalar<'_>, Error> {
        self.0.generate_ec_scalar()
    }

    fn ec_point(&self, point: CanonEcPointRef<'_>) -> Result<Self::EcPoint<'_>, Error> {
        self.0.ec_point(point)
    }

    fn ec_generator_point(&self) -> Result<Self::EcPoint<'_>, Error> {
        self.0.ec_generator_point()
    }
}
