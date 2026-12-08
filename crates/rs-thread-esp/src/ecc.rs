//! The ESP32-C6 ECC accelerator for **public** operands only.
//!
//! The C6 ECC block multiplies P-256 points and checks that a point is on the
//! curve, but it has no constant-time ("enhanced security") mode
//! (`ecc.supports_enhanced_security` is false in esp-hal's chip metadata):
//! how long a multiplication takes, and how much power it draws, may depend on
//! the scalar. This module therefore only offers what is safe with public
//! data, and its callers only pass public data:
//!
//! - [`affine_mul_public`]: `k·P` for ECDSA **verification**
//!   (`u1·G`, `u2·Q`; see [`crate::ecdsa_verify`]);
//! - [`point_on_curve`]: the curve equation for a received public point
//!   (an extra check behind the software validation).
//!
//! No secret scalar (signing keys, ECDSA nonces, EC-JPAKE / PASE / CASE
//! ephemeral keys, ECDH) is ever given to the block: those stay on the
//! constant-time software arithmetic (RustCrypto `p256`).
//!
//! # Byte order
//!
//! The esp-hal driver writes the operand memories as little-endian words
//! ("this driver operates on little-endian data"); the functions here take and
//! return big-endian SEC1 coordinates and reverse each 32-byte value.
//!
//! # Sharing and interrupts
//!
//! One operation takes milliseconds (a P-256 multiplication), far too long to
//! keep interrupts off: the 802.15.4 and BLE drivers must keep running. So the
//! driver is not used inside a critical section. A short critical section
//! *takes* it out of its slot (a lease), the operation and its busy-wait on
//! the done flag run with interrupts enabled, and the lease puts the driver
//! back when it is dropped. A caller that finds the slot empty (the
//! accelerator was never handed over, or another task holds the lease)
//! gets `None` and computes in software. Nothing ever reports "valid" or a
//! product without the hardware (or the software) having computed it.
//!
//! # Defensive checks
//!
//! Operands are checked before they reach the block (point on the curve with
//! coordinates below `p`, `0 < k < n`); the product is checked to be a curve
//! point before it is returned (otherwise `None`, counted in
//! [`EccStats::faults`]); the multiplication uses the block's
//! verify-and-multiply mode, so the block checks the input point as well.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};

use critical_section::Mutex;
use esp_hal::Blocking;
use esp_hal::ecc::{Ecc, EllipticCurve};
use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::{FieldBytes, Scalar};

use crate::ecdsa_verify::{COORD_LEN, PublicPointMul, RAW_POINT_LEN, decode_point};

static ECC_HW: Mutex<RefCell<Option<Ecc<'static, Blocking>>>> = Mutex::new(RefCell::new(None));

static HW_OPS: AtomicU32 = AtomicU32::new(0);
static SOFT_FALLBACKS: AtomicU32 = AtomicU32::new(0);
static FAULTS: AtomicU32 = AtomicU32::new(0);

/// Counters of the ECC accelerator use since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EccStats {
    /// Operations the accelerator completed with a plausible result.
    pub hw_ops: u32,
    /// Calls that found the accelerator missing or leased (software used).
    pub soft_fallbacks: u32,
    /// Results the accelerator got wrong as far as can be checked (product
    /// not on the curve; verify-and-multiply refusing a point the software
    /// accepts; point check disagreeing with the software). Must stay 0.
    pub faults: u32,
}

/// The counters since boot.
pub fn stats() -> EccStats {
    EccStats {
        hw_ops: HW_OPS.load(Ordering::Relaxed),
        soft_fallbacks: SOFT_FALLBACKS.load(Ordering::Relaxed),
        faults: FAULTS.load(Ordering::Relaxed),
    }
}

/// Count a result that disagreed with the software check (used by
/// [`EspP256::decode`](crate::EspP256)).
pub(crate) fn count_fault() {
    FAULTS.fetch_add(1, Ordering::Relaxed);
}

/// Hand the ECC driver over (from [`EspCrypto::init`](crate::EspCrypto::init)).
pub(crate) fn init(ecc: Ecc<'static, Blocking>) {
    critical_section::with(|cs| *ECC_HW.borrow(cs).borrow_mut() = Some(ecc));
}

/// `true` if the accelerator was handed over and is not leased right now.
pub fn available() -> bool {
    critical_section::with(|cs| ECC_HW.borrow(cs).borrow().is_some())
}

/// The driver, taken out of its slot until dropped.
struct Lease(Option<Ecc<'static, Blocking>>);

impl Lease {
    fn take() -> Option<Self> {
        let ecc = critical_section::with(|cs| ECC_HW.borrow(cs).borrow_mut().take());
        if ecc.is_none() {
            SOFT_FALLBACKS.fetch_add(1, Ordering::Relaxed);
        }
        ecc.map(|e| Self(Some(e)))
    }

    fn ecc(&mut self) -> &mut Ecc<'static, Blocking> {
        // Only `drop` empties the lease.
        self.0.as_mut().unwrap_or_else(|| unreachable!())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(ecc) = self.0.take() {
            critical_section::with(|cs| {
                let mut slot = ECC_HW.borrow(cs).borrow_mut();
                if slot.is_none() {
                    *slot = Some(ecc);
                }
            });
        }
    }
}

/// Reverse a big-endian 32-byte value into the driver's little-endian order
/// (and back).
fn reversed(be: &[u8]) -> [u8; COORD_LEN] {
    let mut le = [0u8; COORD_LEN];
    le.copy_from_slice(be);
    le.reverse();
    le
}

/// `0 < k < n`.
fn scalar_in_range(k: &[u8; COORD_LEN]) -> bool {
    Scalar::from_repr(FieldBytes::from(*k))
        .into_option()
        .is_some_and(|s| !bool::from(s.is_zero()))
}

/// `k·P` on the accelerator, for **public** `P` (`X || Y`, big-endian, on the
/// curve) and **public** `k` (big-endian, `0 < k < n`).
///
/// `None` (compute in software) if an operand is out of range, the
/// accelerator is missing or leased, or its result is not a curve point.
///
/// Never call this with a secret scalar: the C6 block is not constant time.
pub fn affine_mul_public(
    point: &[u8; RAW_POINT_LEN],
    k: &[u8; COORD_LEN],
) -> Option<[u8; RAW_POINT_LEN]> {
    if !scalar_in_range(k) || decode_point(point).is_none() {
        return None;
    }
    // The ESP32-C6 block returns 2·P for k = 1 (measured on hardware; every
    // other scalar tested agrees with software). 1·P is the validated input
    // point itself; both are public, so answering here leaks nothing.
    if k[..COORD_LEN - 1].iter().all(|&b| b == 0) && k[COORD_LEN - 1] == 1 {
        return Some(*point);
    }
    let mut lease = Lease::take()?;
    let k_le = reversed(k);
    let px = reversed(&point[..COORD_LEN]);
    let py = reversed(&point[COORD_LEN..]);
    let mut qx = [0u8; COORD_LEN];
    let mut qy = [0u8; COORD_LEN];
    // Verify-and-multiply: the block also checks the input point. The
    // operation (and its busy-wait) runs with interrupts enabled.
    let ok = lease
        .ecc()
        .affine_point_verification_multiplication(EllipticCurve::P256, &k_le, &px, &py)
        .ok()
        .and_then(|h| h.read_affine_point_result(&mut qx, &mut qy).ok())
        .is_some();
    drop(lease);
    if !ok {
        // The software accepted the point (checked above), the block did not.
        count_fault();
        return None;
    }
    let mut out = [0u8; RAW_POINT_LEN];
    out[..COORD_LEN].copy_from_slice(&reversed(&qx));
    out[COORD_LEN..].copy_from_slice(&reversed(&qy));
    if decode_point(&out).is_none() {
        count_fault();
        return None;
    }
    HW_OPS.fetch_add(1, Ordering::Relaxed);
    Some(out)
}

/// The accelerator's on-curve check of a **public** point `X || Y`
/// (big-endian). `None` if the accelerator is missing or leased.
///
/// Only a check of the curve equation: a caller must still reject
/// coordinates `>= p` and must not rely on this alone (see
/// [`EspP256::decode`](crate::EspP256), where the software decode decides
/// and this is an extra layer).
pub fn point_on_curve(point: &[u8; RAW_POINT_LEN]) -> Option<bool> {
    let mut lease = Lease::take()?;
    let px = reversed(&point[..COORD_LEN]);
    let py = reversed(&point[COORD_LEN..]);
    let on_curve = lease
        .ecc()
        .affine_point_verification(EllipticCurve::P256, &px, &py)
        .ok()
        .map(|h| h.success());
    drop(lease);
    if on_curve.is_some() {
        HW_OPS.fetch_add(1, Ordering::Relaxed);
    }
    on_curve
}

/// [`PublicPointMul`] on the accelerator ([`affine_mul_public`]): the
/// multiplier of [`EspCrypto`](crate::EspCrypto)'s ECDSA verification.
#[derive(Debug, Clone, Copy, Default)]
pub struct EccPublicMul;

impl PublicPointMul for EccPublicMul {
    fn mul_public(
        &self,
        point: &[u8; RAW_POINT_LEN],
        k: &[u8; COORD_LEN],
    ) -> Option<[u8; RAW_POINT_LEN]> {
        affine_mul_public(point, k)
    }
}
