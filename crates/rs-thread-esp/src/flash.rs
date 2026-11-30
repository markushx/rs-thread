//! Flash access for the settings store.
//!
//! [`EspFlash`] wraps `esp-storage`'s synchronous `FlashStorage` in the
//! `embedded-storage-async` async `NorFlash` interface that `rs-thread-flash`
//! expects. The operations are blocking: the CPU stalls during a write or
//! erase, which is acceptable for the firmware (there is no radio timeslot
//! scheduler like MPSL to work around on ESP32).
//!
//! `FlashStorage` owns the `FLASH` peripheral and can be created only once, so
//! the firmware hands the peripheral over with [`EspFlash::init`] at boot; every
//! [`EspFlash`] is then a window onto one region of that shared flash (the
//! Matter light keeps the Thread settings and the Matter KV store in two).
//!
//! The firmware must partition flash so that the Thread settings region does
//! not overlap any other use (application image, NVS, SPIFFS, …). Pass the
//! region's offset to [`EspFlash::new`]. A typical layout reserves the last
//! 48 KiB of the 4 MiB flash for Thread settings (offset `0x003F4000`).

use core::cell::RefCell;

use critical_section::Mutex;
use embedded_storage::nor_flash::{ErrorType, NorFlash, ReadNorFlash};
use esp_storage::{FlashStorage, FlashStorageError};

/// The flash driver, shared by all [`EspFlash`] regions.
static STORAGE: Mutex<RefCell<Option<FlashStorage<'static>>>> = Mutex::new(RefCell::new(None));

/// Run `f` on the shared flash driver.
///
/// # Panics
///
/// If [`EspFlash::init`] has not been called.
fn with_storage<T>(f: impl FnOnce(&mut FlashStorage<'static>) -> T) -> T {
    critical_section::with(|cs| {
        let mut s = STORAGE.borrow(cs).borrow_mut();
        f(s.as_mut().expect("EspFlash::init not called"))
    })
}

/// Async window onto one region of the ESP32 flash.
///
/// All operations translate directly to the underlying blocking implementation;
/// the `async` qualifier simply satisfies the `embedded-storage-async` trait
/// bound that `rs-thread-flash` requires.
#[derive(Debug)]
pub struct EspFlash {
    offset: u32,
}

impl EspFlash {
    /// Hand the `FLASH` peripheral to the shared flash driver.
    ///
    /// Call once at boot, before using any [`EspFlash`].
    pub fn init(flash: esp_hal::peripherals::FLASH<'static>) {
        let storage = FlashStorage::new(flash);
        critical_section::with(|cs| {
            STORAGE.borrow(cs).replace(Some(storage));
        });
    }

    /// A flash accessor for the region starting at `offset` (absolute byte
    /// address in flash). The firmware is responsible for ensuring the region
    /// is free of other data.
    pub const fn new(offset: u32) -> Self {
        Self { offset }
    }
}

impl ErrorType for EspFlash {
    type Error = FlashStorageError;
}

impl embedded_storage_async::nor_flash::ReadNorFlash for EspFlash {
    const READ_SIZE: usize = <FlashStorage<'static> as ReadNorFlash>::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        with_storage(|s| s.read(self.offset + offset, bytes))
    }

    fn capacity(&self) -> usize {
        with_storage(|s| s.capacity())
    }
}

impl embedded_storage_async::nor_flash::NorFlash for EspFlash {
    const WRITE_SIZE: usize = <FlashStorage<'static> as NorFlash>::WRITE_SIZE;
    const ERASE_SIZE: usize = <FlashStorage<'static> as NorFlash>::ERASE_SIZE;

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        with_storage(|s| s.erase(self.offset + from, self.offset + to))
    }

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        with_storage(|s| s.write(self.offset + offset, bytes))
    }
}

/// The flash driver type for use with `rs-thread-flash`.
pub type Flash = EspFlash;
