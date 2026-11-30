//! [`Radio`] over the 802.15.4 driver of `esp-radio`
//! (`esp_radio::ieee802154`).
//!
//! # Capabilities
//!
//! The hardware does what has to happen within the 802.15.4 turnaround time:
//! address filtering, ACKs for received frames (`RX_ACK`) and the wait for
//! the ACK of a transmitted frame, with its timeout (`TX_ACK`,
//! `ACK_TIMEOUT`). An ACK sent from software cannot meet the ~864 µs
//! `macAckWaitDuration`, and a parent that misses its child's ACKs
//! retransmits every frame and eventually drops the child.
//!
//! The rs-thread soft-MAC does the rest: CSMA-CA backoff, retransmissions and
//! transmit security. When the MAC asks for CCA (`cca_threshold` is `Some`)
//! the hardware runs it before the frame.
//!
//! The driver reports a failed transmission without its cause. A frame that
//! asked for an ACK and failed is reported as [`RadioErrorKind::RxAckTimeout`]
//! (the CCA of such a frame failing looks the same); one that did not ask for
//! an ACK as [`RadioErrorKind::TxFailed`]. The MAC retries both.
//!
//! esp-radio does not expose the source-address-match table, so the hardware
//! ACK carries Frame Pending = 0 (`SRC_MATCH` is not reported). A sleepy child
//! of an ESP32 parent therefore does not stay awake for queued frames.
//!
//! Energy scan is not exposed by the driver's public API; `energy_scan`
//! uses the default no-op implementation (returns `RSSI_INVALID`).
//!
//! Sleep mode is not exposed; `set_sleep` is a no-op. Without `AUTO_SLEEP`
//! the MAC drives sleep/wake explicitly through `set_sleep` / `set_receive`,
//! but the receiver simply stays on until another channel or stop is requested.
//!
//! # ISR-to-async bridging
//!
//! The driver fires `fn()` callbacks from its interrupt handler. Two module-
//! level `Signal` values bridge those callbacks to the async `transmit` and
//! `receive` futures. Only one `EspRadio` instance may exist at a time (a
//! constraint the firmware naturally satisfies).
//!
//! # BLE coexistence
//!
//! The ESP32-C6 shares one RF front end between BLE and 802.15.4. The Matter
//! light runs BLE (commissioning) and Thread one after the other, which needs
//! no coexistence arbitration.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use esp_hal::peripherals::IEEE802154;
use esp_radio::ieee802154::{CcaMode, Config, Ieee802154};
use rs_thread_platform::radio::{
    Capabilities, Config as RadioConfig, MacCapabilities, PsduRxInfo, PsduTxInfo, RadioCaps,
    RadioError, RadioErrorKind, SrcMatchConfig,
};

/// Length of the 802.15.4 FCS, part of every PSDU passed to and from the MAC.
const FCS_LEN: usize = 2;
/// Maximum PSDU length including the FCS (`aMaxPHYPacketSize`).
const MAX_PSDU_LEN: usize = 127;

// Module-level signals: safe because there is exactly one EspRadio at a time.
/// The end of a transmission: `true` when the frame went out, `false` when
/// the driver gave up (CCA failure, abort).
static TX_DONE: Signal<CriticalSectionRawMutex, bool> = Signal::new();
static RX_AVAIL: Signal<CriticalSectionRawMutex, ()> = Signal::new();

fn on_tx_done() {
    TX_DONE.signal(true);
}

fn on_tx_failed() {
    TX_DONE.signal(false);
}

fn on_rx_avail() {
    RX_AVAIL.signal(());
}

/// ESP32-C6/H2 IEEE 802.15.4 radio.
///
/// The hardware channel, PAN ID, short address and extended address are
/// configured via [`set_config`](rs_thread_platform::radio::Radio::set_config);
/// the radio is kept in continuous-receive mode between transmissions (no
/// hardware sleep).
///
/// The 802.15.4 driver (PHY, MAC and its coex PTI table) is brought up only
/// when the MAC first receives or transmits. Until then the RF front end is
/// free for BLE.
pub struct EspRadio<'d> {
    /// The peripheral until the driver is created from it.
    periph: Option<IEEE802154<'d>>,
    hw: Option<Ieee802154<'d>>,
    /// The last config pushed to the hardware, to detect changes.
    cfg: Config,
    /// Whether the receiver is currently on (`start_receive` was called).
    receiving: bool,
}

impl core::fmt::Debug for EspRadio<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EspRadio")
            .field("channel", &self.cfg.channel)
            .field("receiving", &self.receiving)
            .finish_non_exhaustive()
    }
}

impl<'d> EspRadio<'d> {
    /// Create an `EspRadio` over the 802.15.4 peripheral. The driver is
    /// initialised on first use (see the type docs).
    pub fn new(periph: IEEE802154<'d>) -> Self {
        // Start with a known config: hardware address filtering and ACKs
        // (sent and awaited), channel 11. The addresses come with
        // `set_config`.
        let cfg = Config {
            promiscuous: false,
            auto_ack_tx: true,
            auto_ack_rx: true,
            enhance_ack_tx: true,
            coordinator: false,
            rx_when_idle: false,
            txpower: RadioCaps::DEFAULT_TX_POWER,
            channel: 11,
            cca_threshold: RadioCaps::DEFAULT_CCA_THRESHOLD,
            cca_mode: CcaMode::Carrier,
            pan_id: None,
            short_addr: None,
            ext_addr: None,
            ..Config::default()
        };
        Self {
            periph: Some(periph),
            hw: None,
            cfg,
            receiving: false,
        }
    }

    /// The driver, brought up (with the current config and the callbacks)
    /// on first use.
    fn hw(&mut self) -> &mut Ieee802154<'d> {
        if self.hw.is_none() {
            let periph = self.periph.take().expect("802.15.4 peripheral");
            let mut hw = Ieee802154::new(periph);
            hw.set_tx_done_callback_fn(on_tx_done);
            hw.set_tx_failed_callback_fn(on_tx_failed);
            hw.set_rx_available_callback_fn(on_rx_avail);
            hw.set_config(self.cfg);
            self.hw = Some(hw);
        }
        self.hw.as_mut().expect("802.15.4 driver")
    }
}

/// Error type for `EspRadio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspRadioError(RadioErrorKind);

impl RadioError for EspRadioError {
    fn kind(&self) -> RadioErrorKind {
        self.0
    }
}

impl rs_thread_platform::radio::Radio for EspRadio<'_> {
    type Error = EspRadioError;

    async fn init(&mut self) -> Result<RadioCaps, Self::Error> {
        Ok(RadioCaps {
            // The ACK wait has a hardware timeout; no energy scan, no timed
            // TX/RX, no auto-sleep, no transmit security offload.
            phy: Capabilities::TRANSMIT_FRAME_POWER | Capabilities::ACK_TIMEOUT,
            // ACKs and address filtering in hardware; no source-match table
            // (see the module docs).
            mac: MacCapabilities::TX_ACK
                | MacCapabilities::RX_ACK
                | MacCapabilities::PROMISCUOUS
                | MacCapabilities::FILTER_PAN_ID
                | MacCapabilities::FILTER_SHORT_ADDR
                | MacCapabilities::FILTER_EXT_ADDR,
            // ESP32-C6 802.15.4 receiver sensitivity (datasheet: −100 dBm typ.).
            receive_sensitivity: -100,
            default_tx_power: RadioCaps::DEFAULT_TX_POWER,
            default_cca_threshold: RadioCaps::DEFAULT_CCA_THRESHOLD,
            clock: None,
            csl_accuracy_ppm: u8::MAX,
            csl_uncertainty: u8::MAX,
            receive_at_lead_us: 0,
            bus_speed: 0,
            bus_latency_us: 0,
            csl_receive_on_after_us: RadioCaps::DEFAULT_CSL_RECEIVE_ON_AFTER_US,
        })
    }

    async fn set_config(&mut self, config: &RadioConfig) -> Result<(), Self::Error> {
        self.cfg.pan_id = config.pan_id;
        self.cfg.short_addr = config.short_addr;
        self.cfg.ext_addr = config.ext_addr;
        self.cfg.promiscuous = config.promiscuous;
        // Before the driver is up the config waits for it.
        if let Some(hw) = self.hw.as_mut() {
            hw.set_config(self.cfg);
        }
        Ok(())
    }

    async fn set_src_match_config(&mut self, _config: &SrcMatchConfig) -> Result<(), Self::Error> {
        // No hardware source-match table; the soft-MAC manages Frame Pending.
        Ok(())
    }

    async fn set_receive(&mut self, channel: u8) -> Result<(), Self::Error> {
        self.cfg.channel = channel;
        let cfg = self.cfg;
        self.hw().set_config(cfg);
        if !self.receiving {
            self.hw().start_receive();
            self.receiving = true;
        }
        Ok(())
    }

    async fn set_sleep(&mut self) -> Result<(), Self::Error> {
        // The driver has no explicit sleep; the receiver stays on.
        // The MAC will call `set_receive` when it wants frames again.
        self.receiving = false;
        Ok(())
    }

    async fn transmit(
        &mut self,
        psdu: &mut [u8],
        _psdu_tx: &mut PsduTxInfo,
        channel: u8,
        power: i8,
        cca_threshold: Option<i8>,
        ack_psdu_buf: Option<&mut [u8]>,
    ) -> Result<Option<PsduRxInfo>, Self::Error> {
        // Switch channel, power and CCA threshold if needed. With a threshold
        // the hardware runs an energy-detect CCA before the frame.
        let cca_threshold_dbm = cca_threshold.unwrap_or(self.cfg.cca_threshold);
        if self.cfg.channel != channel
            || self.cfg.txpower != power
            || self.cfg.cca_threshold != cca_threshold_dbm
        {
            self.cfg.channel = channel;
            self.cfg.txpower = power;
            self.cfg.cca_threshold = cca_threshold_dbm;
            self.cfg.cca_mode = CcaMode::Ed;
            let cfg = self.cfg;
            self.hw().set_config(cfg);
        }

        // `psdu` is the whole PSDU including its two FCS bytes (the MAC's
        // convention, as on the nRF backend). `transmit_raw` writes the PHR
        // (`psdu.len()`, FCS included) itself and the hardware overwrites the
        // last two bytes with the computed FCS, so the PSDU goes in as is.
        // Prefixing a length byte here would put it inside the MPDU.
        if !(FCS_LEN + 1..=MAX_PSDU_LEN).contains(&psdu.len()) {
            return Err(EspRadioError(RadioErrorKind::TxInvalid));
        }

        // Clear any stale TX-done signal from a previous transmit.
        TX_DONE.reset();

        // Hand the frame to the driver.
        self.hw()
            .transmit_raw(psdu, cca_threshold.is_some())
            .map_err(|_| EspRadioError(RadioErrorKind::TxInvalid))?;

        // Wait for the TX-done or TX-failed ISR callback.
        let sent = TX_DONE.wait().await;

        // Restart receive on the same channel (the driver stops RX during TX).
        if self.receiving {
            self.hw().start_receive();
        }

        // Frame Control bit 5: Acknowledgment Request. With it set the
        // hardware waited for the ACK (auto_ack_tx).
        let ack_request = psdu[0] & 0x20 != 0;

        if !sent {
            // No ACK (or a busy channel, which the driver does not tell
            // apart); the MAC retries either way.
            let kind = if ack_request {
                RadioErrorKind::RxAckTimeout
            } else {
                RadioErrorKind::TxFailed
            };
            return Err(EspRadioError(kind));
        }
        if !ack_request {
            return Ok(None);
        }

        // Hand the hardware-received ACK to the MAC, which checks its
        // sequence number and Frame Pending bit. The ACK PSDU has the same
        // layout as a received frame: PHR, then RSSI / LQI in place of the FCS.
        let Some(buf) = ack_psdu_buf else {
            return Ok(None);
        };
        let Some(ack) = self.hw().get_ack_frame() else {
            return Err(EspRadioError(RadioErrorKind::RxAckInvalid));
        };
        let len = usize::from(ack.data[0] & 0x7f).min(ack.data.len() - 1);
        if len <= FCS_LEN || len > buf.len() {
            return Err(EspRadioError(RadioErrorKind::RxAckInvalid));
        }
        buf[..len].copy_from_slice(&ack.data[1..1 + len]);
        Ok(Some(PsduRxInfo {
            len,
            channel: ack.channel,
            rssi: Some(buf[len - 2] as i8),
            lqi: Some(buf[len - 1]),
            timestamp_us: None,
            ack_security: None,
            acked_with_frame_pending: None,
        }))
    }

    async fn receive(&mut self, psdu_buf: &mut [u8]) -> Result<PsduRxInfo, Self::Error> {
        // Nothing can arrive before the driver is up; the MAC drops this
        // future when it turns the receiver on (`set_receive`).
        let Some(hw) = self.hw.as_mut() else {
            return core::future::pending().await;
        };
        loop {
            if let Some(raw) = hw.raw_received() {
                // raw.data[0] is the PHR: the PSDU length including the two
                // FCS bytes, which follow in raw.data[1..]. The MAC expects
                // the PSDU with its FCS (it strips the last two bytes itself),
                // so report the full PHR length.
                let psdu_len = usize::from(raw.data[0] & 0x7f).min(raw.data.len() - 1);
                // Guard against a malformed length byte from the hardware.
                if psdu_len <= FCS_LEN {
                    continue;
                }
                if psdu_len > psdu_buf.len() {
                    // Frame larger than provided buffer; discard.
                    rs_thread_core::warn!(
                        "EspRadio: received frame too large ({} bytes)",
                        psdu_len
                    );
                    continue;
                }
                psdu_buf[..psdu_len].copy_from_slice(&raw.data[1..1 + psdu_len]);
                // The hardware checks the FCS and does not store it: the two
                // FCS bytes hold the RSSI and the LQI instead (as read by
                // `Ieee802154::received()` and esp-rs/openthread).
                let rssi = psdu_buf[psdu_len - 2] as i8;
                let lqi = psdu_buf[psdu_len - 1];
                return Ok(PsduRxInfo {
                    len: psdu_len,
                    channel: raw.channel,
                    rssi: Some(rssi),
                    lqi: Some(lqi),
                    timestamp_us: None,
                    ack_security: None,
                    acked_with_frame_pending: None,
                });
            }
            // With rx_when_idle=false (the esp-ieee802154 default) the hardware
            // goes IDLE after each received frame via next_operation().  Restart
            // reception so the radio is not stuck IDLE between frames.
            // ieee802154_receive() is a no-op when the state is already Receive.
            if self.receiving {
                hw.start_receive();
            }
            // No frame ready; wait for the RX-available ISR callback.
            // Reset first so a signal fired after the raw_received() check
            // but before wait() does not get lost (Signal holds one slot).
            RX_AVAIL.reset();
            // Check one more time after reset to close the race window.
            if hw.raw_received().is_none() {
                RX_AVAIL.wait().await;
            }
        }
    }
}
