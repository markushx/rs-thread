//! BLE commissioning: the ESP32-C6 BLE controller of `esp-radio` (an HCI
//! transport) under `trouble-host`, as a `GattPeripheral` of rs-matter.
//!
//! The BLE host (`trouble-host`) and the BTP engine are
//! `rs_thread_matter::ble`; a host is set up for every commissioning window
//! and goes away with it.
//!
//! The controller (`BleConnector`) is created on the first window and then
//! kept for good. esp-radio 1.0.0-beta.1 counts BLE and Wi-Fi as radio users
//! but not its 802.15.4 driver: dropping the last `BleConnector` powers the
//! modem down (BT / front-end / coex clocks, modem power domain) under the
//! running Thread radio, which then neither sends nor receives. That happened
//! right after `CommissioningComplete`, when rs-matter closes the window.
//! Between windows the controller idles (no advertising, no connection).
//!
//! Dropping the host does not reach the controller either: a BLE connection
//! (and advertising) it set up stays alive in the controller. That is harmless
//! when the commissioner closes the connection itself (concurrent
//! commissioning, at `CommissioningComplete`), but in non-concurrent
//! commissioning the BLE phase ends while chip-tool keeps the connection open,
//! so [`NonConcurrent`] resets the controller (HCI Reset) at the end of each
//! BLE phase.
//!
//! The structure follows `EspBleGatt` of `rs-matter-embassy`
//! (`src/wireless/esp_ble.rs`, MIT OR Apache-2.0).

#[cfg(feature = "ble-non-concurrent")]
use bt_hci::ControllerToHostPacket;
#[cfg(feature = "ble-non-concurrent")]
use bt_hci::cmd::controller_baseband::Reset;
use bt_hci::controller::ExternalController;
use bt_hci::transport::{PacketToController, PacketToHost, Transport};
use defmt::{info, warn};
#[cfg(feature = "ble-non-concurrent")]
use embassy_sync::once_lock::OnceLock;
#[cfg(feature = "ble-non-concurrent")]
use embassy_time::{Duration, with_timeout};
use esp_hal::peripherals::BT;
use esp_radio::ble::controller::BleConnector;
use rs_matter::error::{Error, ErrorCode};
use rs_matter::stack::ble::GattPeripheral;
#[cfg(feature = "ble-non-concurrent")]
use rs_matter::stack::wireless::{GattDriver, GattTask, ThreadDriver, ThreadTask};
use rs_matter::transport::network::btp::{AdvData, Btp};
use rs_thread_matter::ble::{TroubleBtpGattContext, TroubleBtpGattPeripheral};
use static_cell::StaticCell;

/// HCI command slots of the external controller (as in rs-matter-embassy).
const SLOTS: usize = 20;

static CONNECTOR: StaticCell<BleConnector<'static>> = StaticCell::new();

/// The controller once it is up, for [`stop_controller`].
#[cfg(feature = "ble-non-concurrent")]
static ACTIVE: OnceLock<SharedConnector> = OnceLock::new();

/// The long-lived controller, shared with the per-window host.
#[derive(Clone, Copy)]
struct SharedConnector(&'static BleConnector<'static>);

impl embedded_io::ErrorType for SharedConnector {
    type Error = <BleConnector<'static> as embedded_io::ErrorType>::Error;
}

impl Transport for SharedConnector {
    // Fully qualified: `BleConnector` also has inherent blocking `read` / `write`.
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        <BleConnector<'static> as Transport>::read(self.0, rx).await
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        <BleConnector<'static> as Transport>::write(self.0, tx).await
    }
}

/// The BLE side of the radio: the BT peripheral (until the controller is up),
/// the BTP context and an RNG for the random BLE address.
pub struct EspBleGatt<R> {
    bt: Option<BT<'static>>,
    connector: Option<SharedConnector>,
    context: &'static TroubleBtpGattContext,
    rand: R,
}

impl<R> EspBleGatt<R> {
    pub fn new(bt: BT<'static>, context: &'static TroubleBtpGattContext, rand: R) -> Self {
        Self {
            bt: Some(bt),
            connector: None,
            context,
            rand,
        }
    }

    /// The controller, brought up on first use and kept afterwards.
    fn connector(&mut self) -> Result<SharedConnector, Error> {
        if let Some(c) = self.connector {
            return Ok(c);
        }
        let bt = self.bt.take().ok_or(ErrorCode::BtpError)?;
        let connector = BleConnector::new(bt, Default::default()).map_err(|e| {
            warn!("BLE: controller init failed: {}", defmt::Debug2Format(&e));
            Error::from(ErrorCode::BtpError)
        })?;
        let c = SharedConnector(CONNECTOR.init(connector));
        self.connector = Some(c);
        #[cfg(feature = "ble-non-concurrent")]
        let _ = ACTIVE.init(c);
        info!("BLE: controller up");
        Ok(c)
    }
}

impl<R> GattPeripheral for EspBleGatt<R>
where
    R: rand_core::Rng + rand_core::CryptoRng + Copy,
{
    async fn run(
        &mut self,
        btp: &Btp,
        service_name: &str,
        service_adv: &AdvData,
    ) -> Result<(), Error> {
        let controller = ExternalController::<_, SLOTS>::new(self.connector()?);
        let mut peripheral =
            TroubleBtpGattPeripheral::new(controller, Some(self.rand), self.context);
        let r = peripheral.run(btp, service_name, service_adv).await;
        info!("BLE: host down (controller kept)");
        r
    }
}

/// Reset the BLE controller (if it is up): drops its connection and stops
/// advertising, so that BLE no longer takes radio time from 802.15.4. The
/// controller stays powered (see the module docs). The events it answers
/// with are read and discarded here; the next host resets it again anyway.
#[cfg(feature = "ble-non-concurrent")]
async fn stop_controller() {
    let Some(c) = ACTIVE.try_get().copied() else {
        return;
    };
    if let Err(e) = c.write(&Reset::new()).await {
        warn!("BLE: controller reset failed: {}", defmt::Debug2Format(&e));
        return;
    }
    let mut buf = [0u8; 259];
    let mut drained = 0;
    while let Ok(Ok(_)) = with_timeout(
        Duration::from_millis(50),
        c.read::<ControllerToHostPacket>(&mut buf),
    )
    .await
    {
        drained += 1;
    }
    info!("BLE: controller reset ({} events drained)", drained);
}

/// Non-concurrent commissioning with the kept controller: the driver `W`
/// (a `ThreadCoexRunner`), with the BLE controller reset after each BLE phase.
#[cfg(feature = "ble-non-concurrent")]
pub struct NonConcurrent<W>(pub W);

#[cfg(feature = "ble-non-concurrent")]
impl<W: GattDriver> GattDriver for NonConcurrent<W> {
    async fn run<T>(&mut self, task: T) -> Result<(), Error>
    where
        T: GattTask,
    {
        let r = GattDriver::run(&mut self.0, task).await;
        stop_controller().await;
        r
    }
}

#[cfg(feature = "ble-non-concurrent")]
impl<W: ThreadDriver> ThreadDriver for NonConcurrent<W> {
    type NetCtl<'t>
        = W::NetCtl<'t>
    where
        Self: 't;

    async fn run<T>(&mut self, task: T) -> Result<(), Error>
    where
        T: ThreadTask,
    {
        ThreadDriver::run(&mut self.0, task).await
    }
}
