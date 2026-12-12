//! OpenThread-compatible radio co-processor (RCP) on the ESP32-C6.
//!
//! The ESP32-C6's 802.15.4 radio (`rs_thread_esp::EspRadio`) behind HDLC-lite
//! framed Spinel, served by `rs_thread_ncp::rcp::Rcp`. An OpenThread posix host
//! (`ot-br-posix`, `ot-cli`) uses it as
//!
//! ```text
//! spinel+hdlc+uart:///dev/cu.usbserial-…?uart-baudrate=460800
//! ```
//!
//! # Transport
//!
//! The DevKitC-1 / NanoC6 expose two serial channels: the native
//! USB-Serial-JTAG (the USB-C port, also used by defmt-rtt / `esp-println`) and
//! UART0 via the onboard USB-to-UART bridge. The Spinel link carries raw binary
//! HDLC and must not share a channel with text or defmt logging, so it runs on
//! **UART0** (TX GPIO16, RX GPIO17, 460800 8N1, no flow control) and logging
//! stays on defmt-rtt over USB-Serial-JTAG — mirroring the nRF52840 DK (UART for
//! Spinel, a separate channel for logs).
//!
//! Connect the host to the USB-to-UART bridge port (not the USB-Serial-JTAG
//! port). The ROM and 2nd-stage bootloaders print a few bytes on UART0 at boot;
//! those land before the host opens the link, and the host resyncs HDLC on the
//! first flag byte, so they do not corrupt the Spinel stream.
//!
//! # Radio capabilities
//!
//! `EspRadio` reports its capabilities unchanged and the host implements in
//! software whatever the radio does not (the RCP design — see
//! `rs_thread_ncp::rcp`). Two ESP-specific gaps carry through to the host:
//!
//! * **Energy scan** is not exposed by the esp-radio driver; `energy_scan`
//!   returns no results, so a host energy scan over this RCP reports nothing.
//!   Active (beacon) scans work.
//! * **No hardware source-address match**: ACKs always carry Frame Pending = 0,
//!   so a sleepy child of a network served by this RCP is not held awake for
//!   queued frames. (The soft-MAC in `Rcp` manages Frame Pending otherwise.)
//!
//! Transmit security and CSMA-CA backoff are done in software by `Rcp`
//! (`EspRadio` advertises no transmit-security offload), so secured frames work.
//!
//! # Status
//!
//! Built and linked but NOT yet hardware-tested — see the crate docs / PLAN.md.
//! Build: `cargo build --release --bin rcp --features rcp`.

#![no_std]
#![no_main]

use defmt::{info, warn};
use defmt_rtt as _;
use embassy_executor::Spawner;
use esp_backtrace as _;
use esp_hal::Async;
use esp_hal::uart::{Config as UartConfig, IoError, Uart};

esp_bootloader_esp_idf::esp_app_desc!();
use esp32c6_leader::{Board, CRYPTO, ext_address};
use rs_thread_ncp::rcp::{Rcp, RcpInfo, Transport};

defmt::timestamp!("{=u64:us}", embassy_time::Instant::now().as_micros());

/// Spinel UART baud rate (matches the nRF52840 RCP's VCOM link). The host
/// passes it as `?uart-baudrate=460800` in the Spinel URL.
const SPINEL_BAUD: u32 = 460_800;

/// The Spinel link: UART0 in async mode.
///
/// Reads return as soon as at least one byte is available and are
/// cancellation-safe (no byte is lost if the read future is dropped);
/// `Rcp::run` drives HDLC framing over the byte stream, so chunk boundaries do
/// not matter.
struct UartLink {
    uart: Uart<'static, Async>,
}

impl Transport for UartLink {
    type Error = IoError;

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.uart.read_async(buf).await.map_err(IoError::from)
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        let mut sent = 0;
        while sent < data.len() {
            sent += self
                .uart
                .write_async(&data[sent..])
                .await
                .map_err(IoError::from)?;
        }
        self.uart.flush_async().await.map_err(IoError::from)
    }
}

fn now_us() -> u64 {
    embassy_time::Instant::now().as_micros()
}

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    let Board {
        radio, mut uart, ..
    } = esp32c6_leader::init(&spawner);
    info!("RsThread RCP (esp32c6)");

    // UART0 to the Spinel baud, then switch the driver to async.
    uart.apply_config(&UartConfig::default().with_baudrate(SPINEL_BAUD))
        .expect("UART baud config");
    let mut io = UartLink {
        uart: uart.into_async(),
    };

    let info = RcpInfo {
        version: concat!("RSTHREAD/", env!("CARGO_PKG_VERSION"), "; RCP; esp32c6"),
        eui64: ext_address().0,
        now_us,
    };
    let Ok(mut rcp) = Rcp::new(radio, CRYPTO, info).await else {
        warn!("radio init failed");
        return;
    };
    // Returns only if the transport fails; the host resets the RCP then.
    let _ = rcp.run(&mut io).await;
    warn!("Spinel transport failed");
}
