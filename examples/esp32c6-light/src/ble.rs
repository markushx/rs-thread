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
//! The structure follows `EspBleGatt` of `rs-matter-embassy`
//! (`src/wireless/esp_ble.rs`, MIT OR Apache-2.0).

use bt_hci::controller::ExternalController;
use bt_hci::transport::{PacketToController, PacketToHost, Transport};
use defmt::{info, warn};
use esp_hal::peripherals::BT;
use esp_radio::ble::controller::BleConnector;
use rs_matter::error::{Error, ErrorCode};
use rs_matter::stack::ble::GattPeripheral;
use rs_matter::transport::network::btp::{AdvData, Btp};
use rs_thread_matter::ble::{TroubleBtpGattContext, TroubleBtpGattPeripheral};
use static_cell::StaticCell;

/// HCI command slots of the external controller (as in rs-matter-embassy).
const SLOTS: usize = 20;

static CONNECTOR: StaticCell<BleConnector<'static>> = StaticCell::new();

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
