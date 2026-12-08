//! Board bring-up for ESP32-C6-DevKitC-1 and M5Stack NanoC6.
//!
//! Both boards carry the same ESP32-C6 SoC; they differ only in the GPIO
//! assignment of the WS2812 LED.  Select the board via the `board-devkitc1`
//! (default) or `board-nanoc6` Cargo feature.

#![no_std]

use embassy_executor::Spawner;
use esp_hal::{
    clock::CpuClock,
    gpio::{Input, InputConfig, Pull},
    rng::Rng,
    timer::timg::TimerGroup,
    uart::Uart,
};
use rs_thread_esp::{EspFlash, EspRadio, EspRng};

/// The crypto backend of the Thread stack: the hardware accelerators with the
/// `hw-crypto` feature (default), `SoftCrypto` without it.
#[cfg(feature = "hw-crypto")]
pub type Crypto = rs_thread_esp::EspCrypto;
/// The crypto backend of the Thread stack: the hardware accelerators with the
/// `hw-crypto` feature (default), `SoftCrypto` without it.
#[cfg(not(feature = "hw-crypto"))]
pub type Crypto = rs_thread_core::crypto::soft::SoftCrypto;

/// The [`Crypto`] value to pass to `Instance::init`. With `hw-crypto`, [`init`]
/// has handed the AES and SHA peripherals to it before the instance exists.
#[cfg(feature = "hw-crypto")]
pub const CRYPTO: Crypto = rs_thread_esp::EspCrypto;
/// The [`Crypto`] value to pass to `Instance::init`.
#[cfg(not(feature = "hw-crypto"))]
pub const CRYPTO: Crypto = rs_thread_core::crypto::soft::SoftCrypto;

/// GPIO pin for the boot / factory-reset button (active low, pulled up).
/// GPIO9 is the standard BOOT button on both DevKitC-1 and NanoC6.
pub const BOOT_BUTTON_GPIO: u8 = 9;

/// GPIO pin for the addressable WS2812 LED data line.
#[cfg(feature = "board-devkitc1")]
pub const LED_GPIO: u8 = 8;
#[cfg(feature = "board-nanoc6")]
pub const LED_GPIO: u8 = 7;

/// Flash layout for the Thread settings store.
/// The ESP32-C6-DevKitC-1 and NanoC6 ship with 4 MiB (0x40_0000 bytes) of
/// flash.  The last 48 KiB is reserved for the Thread settings log.
pub mod flash {
    use embedded_storage_async::nor_flash::NorFlash;

    /// Start offset in flash for the Thread settings region.
    /// Must not overlap the application image.  Adjust if you change the
    /// partition table.
    pub const THREAD_START: u32 = 0x003F_4000;

    /// Size of the Thread settings region in bytes (48 KiB).
    pub const THREAD_LEN: u32 = 0xC000;

    /// End of the Thread settings region.
    pub const THREAD_END: u32 = THREAD_START + THREAD_LEN;

    /// Whether the BOOT button is held at startup (factory reset requested).
    ///
    /// Call after a short debounce delay, before mounting the settings store.
    pub async fn factory_reset_requested(boot: &esp_hal::gpio::Input<'_>) -> bool {
        embassy_time::Timer::after_millis(20).await;
        cfg!(feature = "test-factory-reset") || boot.is_low()
    }

    /// Erase the Thread settings region.
    pub async fn erase_all(
        flash: &mut rs_thread_esp::EspFlash,
    ) -> Result<(), <rs_thread_esp::EspFlash as embedded_storage::nor_flash::ErrorType>::Error>
    {
        flash.erase(0, THREAD_LEN).await
    }
}

/// Peripherals ready for use by the firmware binaries.
pub struct Board {
    /// IEEE 802.15.4 radio driver (rs-thread soft-MAC backend).
    pub radio: EspRadio<'static>,
    /// Random number generator (implements `rand_core 0.10` `CryptoRng`).
    pub rng: EspRng,
    /// Flash accessor for the Thread settings region.
    pub flash: EspFlash,
    /// BOOT button (GPIO9, active low, internal pull-up).
    pub boot_button: Input<'static>,
    /// UART0 for a serial console (optional; also used by the CLI binary).
    pub uart: Uart<'static, esp_hal::Blocking>,
}

/// Initialise clocks, the scheduler (and with it the embassy-time driver),
/// radio, RNG, flash and peripherals.
///
/// Must be called once at the start of the `#[esp_rtos::main]` function.
pub fn init(_spawner: &Spawner) -> Board {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    // Hardware AES and SHA for the Thread stack, before any hasher or cipher
    // (the `Instance`) is created; earlier handles would run in software.
    // The ECC block only verifies ECDSA signatures (public operands).
    #[cfg(feature = "hw-crypto")]
    rs_thread_esp::EspCrypto::init(
        esp_hal::aes::Aes::new(p.AES),
        esp_hal::sha::Sha::new(p.SHA),
        esp_hal::ecc::Ecc::new(p.ECC, Default::default()),
    );
    // esp-radio allocates its driver state on the heap.
    esp_alloc::heap_allocator!(size: 32 * 1024);

    // esp-rtos: scheduler tick on TIMG0, embassy-time driver on top of it.
    let timg0 = TimerGroup::new(p.TIMG0);
    esp_rtos::start(timg0.timer0, p.FROM_CPU_INTR0);

    // 802.15.4 radio (esp-radio enables the PHY and modem clocks itself).
    let ieee = p.IEEE802154;
    let radio = EspRadio::new(ieee);

    // Flash accessor: points at the reserved settings region at the end of flash.
    EspFlash::init(p.FLASH);
    let flash = EspFlash::new(flash::THREAD_START);

    // UART0 on the standard pins (TX=GPIO16, RX=GPIO17 on DevKitC-1 and NanoC6).
    let uart = Uart::new(p.UART0, esp_hal::uart::Config::default())
        .expect("UART0 config failed")
        .with_tx(p.GPIO16)
        .with_rx(p.GPIO17);

    // Boot / factory-reset button (GPIO9, pulled up, low-active).
    let boot_button = Input::new(p.GPIO9, InputConfig::default().with_pull(Pull::Up));

    Board {
        radio,
        rng: EspRng::new(Rng::new()),
        flash,
        boot_button,
        uart,
    }
}

/// EUI-64 derived from the ESP32-C6 eFuse MAC address.
///
/// Converts the 6-byte MAC to a locally administered, unicast EUI-64 by
/// inserting 0xFF 0xFE in the middle (the standard expansion) and setting
/// the LA bit.
pub fn ext_address() -> rs_thread_instance::ExtAddress {
    let mac = esp_hal::efuse::base_mac_address();
    let mac = mac.as_bytes();
    let mut a = [0u8; 8];
    a[0] = (mac[0] | 0x02) & !0x01; // LA bit set, multicast bit cleared
    a[1] = mac[1];
    a[2] = mac[2];
    a[3] = 0xFF;
    a[4] = 0xFE;
    a[5] = mac[3];
    a[6] = mac[4];
    a[7] = mac[5];
    rs_thread_instance::ExtAddress(a)
}

/// Active Dataset (TLV encoded) shared by all hardware interop tests.
///
/// Channel 24, PAN ID 0x5b69, network name "5b69",
/// extended PAN ID 5b69dead5b69beef, mesh-local prefix fdd7:3492:7a6a:011c::/64,
/// network key 00112233445566778899aabbccddeeff,
/// PSKc 721ef943643a788134d0aa78cd53b1d0.
///
/// Matches the dataset in `~/src/otbr_start.sh` so the same binary works
/// against both rsthread-br-posix (T1) and ot-br-posix (T2).
pub const DATASET_TLVS: [u8; 95] = [
    0x00, 0x03, 0x00, 0x00, 0x18, // channel 24
    0x35, 0x06, 0x00, 0x04, 0x00, 0x1f, 0xff, 0xe0, // channel mask (11..=26)
    0x02, 0x08, 0x5b, 0x69, 0xde, 0xad, 0x5b, 0x69, 0xbe, 0xef, // ext PAN ID
    0x03, 0x04, b'5', b'b', b'6', b'9', // name "5b69"
    0x04, 0x10, 0x72, 0x1e, 0xf9, 0x43, 0x64, 0x3a, 0x78, 0x81, 0x34, 0xd0, 0xaa, 0x78, 0xcd, 0x53,
    0xb1, 0xd0, // PSKc
    0x05, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, // network key
    0x07, 0x08, 0xfd, 0xd7, 0x34, 0x92, 0x7a, 0x6a, 0x01,
    0x1c, // mesh-local prefix fdd7:3492:7a6a:011c::
    0x0c, 0x04, 0x02, 0xa0, 0xf7, 0xf8, // security policy
    0x0e, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // active timestamp
    0x01, 0x02, 0x5b, 0x69, // PAN ID 0x5b69
];

/// [`DATASET_TLVS`] as the hex string for `dataset set active` in the OT CLI.
pub const DATASET_HEX: &str = "000300001835060004001fffe002085b69dead5b69beef030435623639\
0410721ef943643a788134d0aa78cd53b1d0\
051000112233445566778899aabbccddeeff\
0708fdd734927a6a011c0c0402a0f7f80e08000000000001000001025b69";
