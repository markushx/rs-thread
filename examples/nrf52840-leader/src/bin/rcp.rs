//! OpenThread-compatible radio co-processor (RCP) on the nRF52840.
//!
//! The nRF52840's 802.15.4 radio (`radio-nrf802154`) behind HDLC-lite framed
//! Spinel, served by `rs_thread_ncp::rcp::Rcp`. An OpenThread posix host
//! (`ot-br-posix`, `ot-cli`) uses it as
//!
//! ```text
//! spinel+hdlc+uart:///dev/cu.usbmodem...?uart-baudrate=460800
//! ```
//!
//! Two transports, chosen at build time:
//!
//! * **nRF52840 DK** (default): UARTE0 on the pins of the J-Link VCOM port
//!   (TX P0.06, RX P0.08, 460800 8N1, no flow control). Flashed bare-metal by
//!   probe-rs. Build: `cargo build --release --bin rcp --features rcp`.
//! * **nRF52840 Dongle** (PCA10059, feature `dongle`): USB CDC-ACM (the
//!   Dongle has no VCOM UART), linked for Nordic's USB Open Bootloader
//!   (application at 0x1000). Build:
//!   `cargo build --release --bin rcp --features rcp,dongle`.
//!   For the host the baud rate is irrelevant over a CDC-ACM virtual port.

#![no_std]
#![no_main]

use defmt::{info, warn};
use defmt_rtt as _;
use embassy_executor::Spawner;
use nrf52840_leader::{Board, CRYPTO};
use panic_probe as _;
use rs_thread_ncp::rcp::{Rcp, RcpInfo};

defmt::timestamp!("{=u64:us}", embassy_time::Instant::now().as_micros());

// ---------------------------------------------------------------------------
// nRF52840 Dongle: vector-table relocation.
//
// The Dongle's USB Open Bootloader places the MBR at 0x0 and starts the
// application at 0x1000 (see build.rs). With no SoftDevice loaded the MBR does
// not relocate the vector table for us, so VTOR still points at the MBR table
// at 0x0 and our interrupt handlers would never run. cortex-m-rt does not set
// VTOR either (it assumes the vectors are at the start of flash). Point VTOR
// at the application's vector table at 0x1000 before any interrupt is enabled.
//
// This is called as the very first statement of `main`, before
// `nrf52840_leader::init` enables any peripheral interrupt (RTC time driver,
// MPSL). From reset until then every peripheral interrupt is masked, so no
// handler can fire through the stale VTOR in the meantime. (`cortex_m_rt`'s
// `#[pre_init]` would run earlier but is deprecated.) We write the SCB VTOR
// register (0xE000_ED08) directly.
#[cfg(all(feature = "dongle", not(feature = "jlink")))]
#[inline(always)]
fn relocate_vector_table() {
    const SCB_VTOR: *mut u32 = 0xE000_ED08 as *mut u32;
    const APP_ORIGIN: u32 = 0x0000_1000;
    // SAFETY: VTOR is a valid, always-present SCB register; writing the
    // application's vector-table base is the documented relocation step.
    unsafe { core::ptr::write_volatile(SCB_VTOR, APP_ORIGIN) };
}

// ---------------------------------------------------------------------------
// DK transport: buffered UARTE on the VCOM port.
#[cfg(not(feature = "dongle"))]
mod link {
    use embassy_executor::Spawner;
    use embassy_nrf::buffered_uarte::{self, BufferedUarte, BufferedUarteRx, BufferedUarteTx};
    use embassy_nrf::interrupt::{self, InterruptExt, Priority};
    use embassy_nrf::{bind_interrupts, peripherals, uarte};
    use nrf52840_leader::Board;
    use rs_thread_ncp::rcp::Transport;
    use static_cell::StaticCell;

    bind_interrupts!(struct Irqs {
        UARTE0 => buffered_uarte::InterruptHandler<peripherals::UARTE0>;
    });

    static RX_BUF: StaticCell<[u8; 1024]> = StaticCell::new();
    static TX_BUF: StaticCell<[u8; 1024]> = StaticCell::new();

    /// The Spinel link: the buffered UARTE of the VCOM port.
    pub struct Uart {
        rx: BufferedUarteRx<'static>,
        tx: BufferedUarteTx<'static>,
    }

    impl Transport for Uart {
        type Error = buffered_uarte::Error;

        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            self.rx.read(buf).await
        }

        async fn write_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
            let mut sent = 0;
            while sent < data.len() {
                sent += self.tx.write(&data[sent..]).await?;
            }
            Ok(())
        }
    }

    /// Bring up the VCOM UARTE Spinel link.
    pub async fn open(_spawner: &Spawner, board: Board) -> (nrf52840_leader::Radio<'static>, Uart) {
        let uart = board.uart;
        // Application interrupts must stay below MPSL's priorities.
        interrupt::UARTE0.set_priority(Priority::P3);
        let mut cfg = uarte::Config::default();
        cfg.baudrate = uarte::Baudrate::Baud460800;
        let u = BufferedUarte::new(
            uart.uarte,
            uart.timer,
            uart.ppi_ch0,
            uart.ppi_ch1,
            uart.ppi_group,
            uart.rxd,
            uart.txd,
            Irqs,
            cfg,
            RX_BUF.init([0; 1024]),
            TX_BUF.init([0; 1024]),
        );
        let (rx, tx) = u.split();
        (board.radio, Uart { rx, tx })
    }
}

// ---------------------------------------------------------------------------
// Dongle transport: USB CDC-ACM.
#[cfg(feature = "dongle")]
mod link {
    use defmt::info;
    use embassy_executor::Spawner;
    use embassy_nrf::interrupt::{self, InterruptExt, Priority};
    use embassy_nrf::usb::vbus_detect::SoftwareVbusDetect;
    use embassy_nrf::usb::{self, Driver};
    use embassy_nrf::{bind_interrupts, peripherals};
    use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
    use embassy_usb::driver::EndpointError;
    use embassy_usb::{Builder, Config, UsbDevice};
    use nrf52840_leader::Board;
    use rs_thread_ncp::rcp::Transport;
    use static_cell::StaticCell;

    // The USBD peripheral interrupt. The USB power state (VBUS present, USB
    // regulator output ready) is tracked in software: with `radio-nrf802154`
    // MPSL owns the shared `CLOCK_POWER` interrupt for its clock handler, so the
    // POWER peripheral's USB-supply interrupt (and thus `HardwareVbusDetect`) is
    // not available to the application. Instead `vbus_task` polls the always-on
    // POWER `USBREGSTATUS` register and feeds the real state to a
    // `SoftwareVbusDetect` (see `open`).
    bind_interrupts!(struct Irqs {
        USBD => usb::InterruptHandler<peripherals::USBD>;
    });

    /// USB max packet size of the CDC-ACM bulk endpoints (full speed).
    const MAX_PACKET: usize = 64;

    type UsbDriver = Driver<'static, &'static SoftwareVbusDetect>;

    /// pid.codes test VID/PID (0x1209/0x0001), reserved for prototyping. This
    /// is a placeholder for development and MUST be replaced with a registered
    /// VID:PID before any distribution.
    const USB_VID: u16 = 0x1209;
    const USB_PID: u16 = 0x0001;

    /// The Spinel link: a USB CDC-ACM virtual serial port. Reads and writes are
    /// one USB packet at a time; `Rcp::run` drives HDLC framing over the byte
    /// stream, so packet boundaries do not matter.
    pub struct Usb {
        class: CdcAcmClass<'static, UsbDriver>,
        /// First successful read/write logged yet (enumeration/open evidence).
        first_rx: bool,
        first_tx: bool,
        /// Keeps the HF crystal (HFXO) running for the lifetime of the USB link;
        /// the USBD peripheral needs it. Released when the link is dropped. With
        /// `radio-embassy` HFXO runs permanently, so there is no guard.
        #[cfg(feature = "radio-nrf802154")]
        _hfclk: rs_thread_nrf::Hfclk,
    }

    impl Transport for Usb {
        type Error = EndpointError;

        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            // `read_packet` requires `buf.len() >= MAX_PACKET`; `Rcp::run`
            // passes a 64-byte buffer. A dropped future leaves the packet in
            // the endpoint buffer (the host keeps NAKing), so no byte is lost.
            let n = self.class.read_packet(buf).await?;
            if !self.first_rx {
                self.first_rx = true;
                info!(
                    "USB CDC: first packet from host ({=usize} bytes) — link up",
                    n
                );
            }
            Ok(n)
        }

        async fn write_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
            if !self.first_tx && !data.is_empty() {
                self.first_tx = true;
                info!("USB CDC: first packet to host ({=usize} bytes)", data.len());
            }
            for chunk in data.chunks(MAX_PACKET) {
                self.class.write_packet(chunk).await?;
            }
            // A transfer whose length is a non-zero multiple of the packet size
            // needs a zero-length packet to tell the host it has ended.
            if !data.is_empty() && data.len().is_multiple_of(MAX_PACKET) {
                self.class.write_packet(&[]).await?;
            }
            Ok(())
        }
    }

    #[embassy_executor::task]
    async fn usb_task(mut device: UsbDevice<'static, UsbDriver>) -> ! {
        info!("USB: device task running (driving enumeration)");
        device.run().await
    }

    /// Read the current USB supply state from the POWER peripheral's
    /// `USBREGSTATUS` register: (VBUS detected, regulator output ready). This
    /// register is always readable regardless of which handler owns the
    /// `CLOCK_POWER` interrupt.
    fn usb_reg_status() -> (bool, bool) {
        let s = embassy_nrf::pac::POWER.usbregstatus().read();
        (s.vbusdetect(), s.outputrdy())
    }

    /// Track the real USB supply state and feed it to the software VBUS detect.
    ///
    /// With `radio-nrf802154` MPSL owns the `CLOCK_POWER` interrupt, so the
    /// POWER peripheral's `USBDETECTED` / `USBPWRRDY` events never reach the USB
    /// driver (MPSL services only its clock events on that line). Polling the
    /// level-triggered `USBREGSTATUS` register is the robust substitute: the USB
    /// driver waits on `is_usb_detected()` to start enumeration and on
    /// `wait_power_ready()` before attaching the D+ pull-up, and both are driven
    /// from here.
    #[embassy_executor::task]
    async fn vbus_task(vbus: &'static SoftwareVbusDetect) -> ! {
        // Start from the "nothing connected" baseline that the software detect
        // is seeded with in `open`, then drive it to the real hardware state.
        // The transition to "detected" is what makes the USB driver begin
        // enumeration (its `poll` reports `PowerDetected`), so always replay it
        // even when VBUS is already present at boot (the bus-powered Dongle).
        let (mut detected, mut ready) = (false, false);
        loop {
            let (now_detected, now_ready) = usb_reg_status();
            if now_detected != detected {
                detected = now_detected;
                // `detected(_)` also clears the power-ready flag, so re-assert
                // readiness below after a fresh detection.
                ready = false;
                info!(
                    "USB: VBUS {}",
                    if detected { "detected" } else { "removed" }
                );
                vbus.detected(detected);
            }
            if now_ready != ready {
                ready = now_ready;
                if ready {
                    info!("USB: regulator output ready");
                    vbus.ready();
                }
            }
            embassy_time::Timer::after_millis(10).await;
        }
    }

    /// Bring up the USB CDC-ACM Spinel link and spawn the USB device task.
    pub async fn open(spawner: &Spawner, board: Board) -> (nrf52840_leader::Radio<'static>, Usb) {
        // The USBD peripheral runs off the HF crystal (HFXO). With
        // `radio-nrf802154` MPSL owns the clocks and leaves HFXO off between
        // radio activity, so hold it on for the whole USB lifetime; without it
        // the USBD `enable` never signals ready and the pull-up never attaches.
        // (With `radio-embassy` HFXO already runs permanently from
        // `embassy_nrf::init`, so no request is made.)
        #[cfg(feature = "radio-nrf802154")]
        let hfclk = {
            let g = board
                .mpsl
                .request_hfclk()
                .await
                .expect("HFXO already requested");
            rs_thread_nrf::Hfclk::wait().await.ok();
            info!("USB: HFXO running");
            g
        };

        // MPSL owns the CLOCK_POWER interrupt, so hardware VBUS detection is
        // unavailable; `vbus_task` sources the real state from USBREGSTATUS and
        // drives it from the "nothing connected" baseline the detect is seeded
        // with here. Log what the hardware reports right now for diagnostics.
        let (detected, ready) = usb_reg_status();
        info!(
            "USB: initial supply state — VBUS detected={=bool} regulator ready={=bool}",
            detected, ready
        );
        static VBUS: StaticCell<SoftwareVbusDetect> = StaticCell::new();
        let vbus = &*VBUS.init(SoftwareVbusDetect::new(false, false));
        spawner.spawn(vbus_task(vbus).unwrap());

        let driver = Driver::new(board.usbd, Irqs, vbus);

        let mut config = Config::new(USB_VID, USB_PID);
        config.manufacturer = Some("rs-thread");
        config.product = Some("rs-thread RCP (nRF52840 Dongle)");
        config.serial_number = Some("rsthread-rcp");
        config.max_power = 100;
        config.max_packet_size_0 = MAX_PACKET as u8;
        // Composite device with an Interface Association Descriptor, for
        // Windows compatibility of the CDC-ACM function.
        config.device_class = 0xEF;
        config.device_sub_class = 0x02;
        config.device_protocol = 0x01;
        config.composite_with_iads = true;

        static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
        static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
        static MSOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
        // The control-transfer buffer must hold the largest descriptor served
        // through it, including string descriptors (2 + 2 per UTF-16 unit). 64
        // bytes is too small: the product string alone is a 64-byte descriptor,
        // and embassy-usb panics ("control buffer too small") building it. 256
        // leaves ample room for every string.
        static CONTROL_BUF: StaticCell<[u8; 256]> = StaticCell::new();
        static STATE: StaticCell<State> = StaticCell::new();

        let mut builder = Builder::new(
            driver,
            config,
            CONFIG_DESC.init([0; 256]),
            BOS_DESC.init([0; 256]),
            MSOS_DESC.init([0; 256]),
            CONTROL_BUF.init([0; 256]),
        );
        let mut class = CdcAcmClass::new(&mut builder, STATE.init(State::new()), MAX_PACKET as u16);
        let device = builder.build();

        // Application interrupts must stay below MPSL's priorities.
        interrupt::USBD.set_priority(Priority::P3);
        spawner.spawn(usb_task(device).unwrap());
        info!("USB: CDC-ACM Spinel link built; waiting for host enumeration");

        // Wait until the host has configured the device and opened the port
        // (CDC DTR) before handing the link to `Rcp`. The RCP writes a Spinel
        // reset notification as its first act; writing into endpoints the host
        // has not enabled yet returns `EndpointError` and ends the Spinel loop.
        class.wait_connection().await;
        info!("USB CDC: host opened the port (DTR) — link up");

        (
            board.radio,
            Usb {
                class,
                first_rx: false,
                first_tx: false,
                #[cfg(feature = "radio-nrf802154")]
                _hfclk: hfclk,
            },
        )
    }
}

fn now_us() -> u64 {
    embassy_time::Instant::now().as_micros()
}

/// The EUI-64 of the radio: the 64-bit device ID of the chip.
fn eui64() -> [u8; 8] {
    let ficr = embassy_nrf::pac::FICR;
    let hi = ficr.deviceid(1).read();
    let lo = ficr.deviceid(0).read();
    let mut e = [0u8; 8];
    e[..4].copy_from_slice(&hi.to_be_bytes());
    e[4..].copy_from_slice(&lo.to_be_bytes());
    e
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    #[cfg(all(feature = "dongle", not(feature = "jlink")))]
    relocate_vector_table();

    let board: Board = nrf52840_leader::init(&spawner);
    info!("RsThread RCP");

    let (radio, mut io) = link::open(&spawner, board).await;

    let info = RcpInfo {
        version: concat!("RSTHREAD/", env!("CARGO_PKG_VERSION"), "; RCP; nrf52840"),
        eui64: eui64(),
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
