//! The public API of the [`Instance`]: a loose mirror of the OpenThread
//! `otInstance` / `otThread*` / `otDataset*` / `otIp6*` / `otUdp*` /
//! `otIcmp6*` functions in idiomatic Rust.

use core::net::{Ipv6Addr, SocketAddrV6};

#[cfg(feature = "ping")]
use heapless::Deque;
use rand_core::{CryptoRng, Rng};
use rs_thread_core::settings::SettingsKey;
use rs_thread_core::time::Instant;
use rs_thread_core::types::{
    ExtAddress, ExtPanId, NetworkKey, NetworkName, Prefix64, Pskc, Rloc16,
};
use rs_thread_core::{Error, Result};
use rs_thread_mesh::netdata::local::{ExternalRouteConfig, OnMeshPrefixConfig};
use rs_thread_meshcop::dataset::Dataset;
use rs_thread_meshcop::dataset::DatasetType;
use rs_thread_meshcop::tlv::SecurityPolicy;
use rs_thread_mle::Role;
use rs_thread_mle::persist::Restored;
use rs_thread_mle::tlv::{DeviceMode, LeaderData, Timestamp};
#[cfg(feature = "ping")]
use rs_thread_net::header::PROTO_ICMP6;
use rs_thread_net::header::PROTO_UDP;
#[cfg(feature = "ping")]
use rs_thread_net::icmp6::{Icmp6Header, TYPE_ECHO_REPLY, TYPE_ECHO_REQUEST};
#[cfg(feature = "ping")]
use rs_thread_net::ip6::{Delivery, SendInfo};
use rs_thread_net::netif::UnicastAddress;
use rs_thread_net::udp::{RecvInfo, SocketHandle, UdpSendOpts};
use rs_thread_platform::SettingsStore;

use crate::InstanceCrypto;

#[cfg(feature = "border-router")]
use crate::DnsSrpService;
#[cfg(any(feature = "ping", feature = "border-router"))]
use crate::Event;
use crate::Instance;

/// A UDP socket of the application (OT `otUdpSocket`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpSocket(pub(crate) SocketHandle);

/// A received ICMPv6 echo reply.
#[cfg(feature = "ping")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingReply {
    /// The replying address.
    pub src: Ipv6Addr,
    /// Identifier of the request.
    pub id: u16,
    /// Sequence number of the request.
    pub seq: u16,
    /// Payload length.
    pub payload_len: usize,
    /// Hop limit of the reply.
    pub hop_limit: u8,
    /// Arrival time.
    pub at: Instant,
}

#[cfg(feature = "ping")]
#[derive(Debug, Default)]
pub(crate) struct PingState {
    replies: Deque<PingReply, 4>,
}

pub(crate) fn placeholder_key() -> NetworkKey {
    NetworkKey([0; 16])
}

impl<S: SettingsStore, C: InstanceCrypto, R: Rng + CryptoRng> Instance<S, C, R> {
    // ------------------------------------------------------------ link

    /// Enable or disable the IPv6 interface (OT `otIp6SetEnabled`).
    pub fn ip6_set_enabled(&mut self, enabled: bool) {
        self.ip6_enabled = enabled;
        if !enabled {
            self.thread_stop();
        }
        // As OT's `MeshForwarder::Start` / `Stop`: the receiver is on while
        // idle only with the interface up (MLE narrows it down per role once
        // Thread runs). With the interface down the radio sleeps, which
        // leaves a radio shared with BLE (ESP32) free for commissioning.
        // Once Thread runs, the setting is MLE's (a sleepy child keeps it off).
        if self.mle.role() == Role::Disabled {
            self.core.mac.set_rx_on_when_idle(enabled);
        }
    }

    /// Start Thread (OT `otThreadSetEnabled(true)`): restore the stored
    /// network or attach with the Active Dataset; if no router answers an
    /// FTD forms a new partition as its leader.
    ///
    /// [`Error::InvalidState`] without an enabled interface or a complete
    /// Active Dataset.
    pub fn thread_start(&mut self, now: Instant) -> Result<()> {
        self.start_inner(now, false)
    }

    /// OT `Mle::Restore` at instance initialisation: a stored network
    /// information record (of this Thread version, with an attached role and
    /// a valid RLOC16) gives the extended address and the Mesh Local IID back
    /// right after a reset, before Thread is started. A device that reports
    /// its extended address before it starts (a test harness, a commissioner
    /// that allow-lists it) then sees the identity its network knows.
    pub(crate) fn restore_boot_identity(&mut self) {
        use rs_thread_mle::env::MleEnv as _;
        let Some(info) = self.core.load_network_info() else {
            return;
        };
        let attached = Role::from_u8(info.role).is_some_and(|r| r.is_attached());
        if info.version == rs_thread_mle::consts::THREAD_VERSION
            && attached
            && info.rloc16 != Rloc16::INVALID
        {
            self.core
                .apply_restored_identity(&info.ext_address, &info.ml_iid);
            self.mle.restore_device_mode(info.device_mode);
        }
    }

    /// Set the extended address (OT `otLinkSetExtendedAddress`) and with it
    /// the link-local address. [`Error::InvalidState`] while Thread is
    /// started.
    pub fn set_ext_address(&mut self, ext: ExtAddress) -> Result<()> {
        if self.started {
            return Err(Error::InvalidState);
        }
        use rs_thread_mle::env::MleEnv as _;
        let iid = self.core.ml_iid;
        self.core.apply_restored_identity(&ext, &iid);
        Ok(())
    }

    /// Whether the IPv6 interface is enabled.
    pub fn ip6_enabled(&self) -> bool {
        self.ip6_enabled
    }

    /// The History Tracker lists (OT `otHistoryTracker*`).
    #[cfg(feature = "history-tracker")]
    pub fn history(&self) -> &crate::history::HistoryTracker {
        &self.glue.history
    }

    /// The device mode (receiver on when idle, FTD, full Network Data).
    pub fn link_mode(&self) -> DeviceMode {
        self.mle.device_mode()
    }

    /// Change the device mode (OT `otThreadSetLinkMode`).
    pub fn set_link_mode(&mut self, mode: DeviceMode, now: Instant) -> Result<()> {
        self.core.now = now;
        #[cfg(feature = "history-tracker")]
        let old = self.mle.device_mode();
        self.mle.set_device_mode(&mut self.core, now, mode)?;
        #[cfg(feature = "history-tracker")]
        if old != self.mle.device_mode() {
            self.history_record_net_info(now);
        }
        self.poll(now);
        Ok(())
    }

    /// Start Thread and become the leader of a new partition at once (OT
    /// `otThreadBecomeLeader`).
    #[cfg(feature = "ftd")]
    pub fn become_leader(&mut self, now: Instant) -> Result<()> {
        if self.mle.role() != Role::Disabled {
            // Thread is running (detached or attached): a new partition
            // with this device as its leader (OT `Mle::BecomeLeader`).
            self.core.now = now;
            self.mle.become_leader(&mut self.core, now, false)?;
            self.poll(now);
            return Ok(());
        }
        self.start_inner(now, true)
    }

    fn start_inner(&mut self, now: Instant, lead: bool) -> Result<()> {
        self.core.now = now;
        if !self.ip6_enabled || self.mle.role() != Role::Disabled {
            return Err(Error::InvalidState);
        }
        // The Active Dataset: the one in RAM or the stored one.
        {
            let (ds, mut env) = self.core.ds();
            if !ds.is_saved(DatasetType::Active) {
                let _ = ds.restore(&mut env, now, DatasetType::Active);
            }
            if !ds.is_saved(DatasetType::Active) {
                return Err(Error::InvalidState);
            }
            let _ = ds.restore(&mut env, now, DatasetType::Pending);
        }
        self.load_iid_secret();
        #[cfg(feature = "bbr")]
        self.load_dad_counter();
        self.started = true;
        self.sync_netif();
        // OT restores the network information once, when the instance is
        // created. After `thread stop` the parent is invalid, so a child
        // attaches with a Parent Request; a router or leader keeps its RLOC16
        // and restores its role with Link Requests.
        let boot = core::mem::take(&mut self.restore_pending);
        let released = core::mem::take(&mut self.rloc_released);
        let restore = boot || (!released && self.stored_role_is_router());
        let restored = if lead || !restore {
            Err(Error::NotFound)
        } else {
            // The device mode was restored at creation; a `mode` set since
            // then stays.
            self.mle.restore_keeping_mode(&mut self.core, now)
        };
        match restored {
            Ok(Restored::Router { role, .. }) => {
                self.glue.restoring_leader = role == Role::Leader;
                #[cfg(feature = "ftd")]
                self.mle.restore_children(&mut self.core, now);
            }
            Ok(Restored::Child { .. }) => {}
            Err(_) => {
                self.mle.start(&mut self.core, now)?;
                #[cfg(feature = "ftd")]
                if lead {
                    self.mle.become_leader(&mut self.core, now, false)?;
                }
            }
        }
        self.poll(now);
        Ok(())
    }

    fn stored_role_is_router(&mut self) -> bool {
        use rs_thread_mle::env::MleEnv as _;
        self.core
            .load_network_info()
            .and_then(|i| Role::from_u8(i.role))
            .is_some_and(|r| r.is_router_or_leader())
    }

    fn load_iid_secret(&mut self) {
        let mut b = [0u8; 32];
        match self
            .core
            .settings
            .get(SettingsKey::SlaacIidSecretKey, 0, &mut b)
        {
            Ok(32) => self.core.iid_secret = b,
            _ => {
                let _ = self
                    .core
                    .settings
                    .set(SettingsKey::SlaacIidSecretKey, &self.core.iid_secret);
            }
        }
    }

    /// Stop Thread (OT `otThreadSetEnabled(false)`).
    pub fn thread_stop(&mut self) {
        if self.mle.role() == Role::Disabled {
            return;
        }
        self.mle.stop(&mut self.core);
        self.started = false;
        self.fwd.clear();
        self.core.mac.stop_polling();
        self.poll(self.core.now);
    }

    /// Erase all persistent settings and stop (OT `otInstanceFactoryReset`).
    pub fn factory_reset(&mut self) {
        self.thread_stop();
        self.core.settings.wipe();
    }

    /// The settings store (read access, for example to serialise it for
    /// persistence; see [`SettingsStore::change_count`]).
    pub fn settings(&self) -> &S {
        &self.core.settings
    }

    /// The settings store with write access, for restoring persisted
    /// settings before [`thread_start`](Self::thread_start) (the instance
    /// reads datasets, network info and the SLAAC secret when it starts).
    /// Changing settings of a running node behind its back is not
    /// supported.
    pub fn settings_mut(&mut self) -> &mut S {
        &mut self.core.settings
    }

    /// Consume the instance and return its settings store (a power cycle in
    /// tests: build a new instance from the old settings).
    pub fn into_settings(self) -> S {
        self.core.settings
    }

    // ------------------------------------------------------------ getters

    /// Thread role.
    pub fn role(&self) -> Role {
        self.mle.role()
    }

    /// RLOC16 ([`Rloc16::INVALID`] while detached).
    pub fn rloc16(&self) -> Rloc16 {
        let r = self.mle.rloc16();
        // After a reset OpenThread still reports the RLOC16 it restored
        // from the settings while the Thread protocol is disabled.
        if r == Rloc16::INVALID
            && self.mle.role() == Role::Disabled
            && let Some(i) = rs_thread_mle::MleEnv::load_network_info(&self.core)
        {
            return i.rloc16;
        }
        r
    }

    /// Partition ID.
    pub fn partition_id(&self) -> u32 {
        self.mle.leader_data().partition_id
    }

    /// Leader Data (partition ID, weight, Network Data versions, leader
    /// router ID).
    pub fn leader_data(&self) -> LeaderData {
        *self.mle.leader_data()
    }

    /// The extended address.
    pub fn ext_address(&self) -> ExtAddress {
        self.core.ext
    }

    /// The mesh-local EID.
    pub fn ml_eid(&self) -> Ipv6Addr {
        self.core.ml_eid_addr()
    }

    /// The RLOC address, while attached.
    pub fn rloc(&self) -> Option<Ipv6Addr> {
        self.core.ip6.netif.rloc()
    }

    /// The RLOC address built from the current RLOC16, also while detached
    /// (OT `otThreadGetRloc`).
    pub fn rloc_or_invalid(&self) -> Ipv6Addr {
        self.core
            .cfg
            .cur
            .mesh_local_prefix
            .with_iid(&rs_thread_core::types::Iid::from_locator(self.rloc16().0))
    }

    /// The link-local address.
    pub fn link_local(&self) -> Option<Ipv6Addr> {
        self.core.ip6.netif.link_local()
    }

    /// The unicast addresses of the interface.
    pub fn unicast_addresses(&self) -> impl Iterator<Item = &UnicastAddress> {
        self.core.ip6.netif.unicast_addresses()
    }

    /// The subscribed multicast addresses (fixed ones first).
    pub fn multicast_addresses(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.core.ip6.netif.multicast_addresses()
    }

    /// Add a manually configured unicast address (OT `otIp6AddUnicastAddress`).
    pub fn add_unicast_address(&mut self, addr: Ipv6Addr, prefix_len: u8) -> Result<()> {
        self.core.ip6.netif.add_unicast(UnicastAddress {
            addr,
            prefix_len,
            origin: rs_thread_net::netif::AddressOrigin::Manual,
            preferred: true,
            valid: true,
            scope_override: None,
            rloc: false,
            mesh_local: false,
        })
    }

    /// Remove a unicast address (OT `otIp6RemoveUnicastAddress`).
    pub fn remove_unicast_address(&mut self, addr: &Ipv6Addr) -> Result<()> {
        self.core.ip6.netif.remove_unicast(addr)
    }

    /// The factory-assigned EUI-64.
    pub fn eui64(&self) -> ExtAddress {
        self.cm.eui64
    }

    /// The Network Data as this device has it.
    pub fn network_data(&self) -> rs_thread_mesh::netdata::NetworkDataView<'_> {
        self.core.netdata.view()
    }

    /// The MLE state (router table, children, parent).
    pub fn mle(&self) -> &rs_thread_mle::Mle<{ crate::CHILDREN }> {
        &self.mle
    }

    /// The MAC (counters, addresses).
    pub fn mac(&self) -> &crate::stack::StackMac<C> {
        &self.core.mac
    }

    /// Entries of the address cache.
    pub fn address_cache(&self) -> impl Iterator<Item = rs_thread_net::resolver::EntryInfo> + '_ {
        self.resolver.iter()
    }

    /// Set the data poll period of a sleepy end device (OT
    /// `otLinkSetPollPeriod`); `None` returns to the default derived from
    /// the child timeout. The shorter of the two is used.
    pub fn set_poll_period(&mut self, period: Option<rs_thread_core::time::Duration>) {
        self.core.user_poll_period = period;
        self.core.apply_poll_period();
    }

    /// The poll period `otLinkGetPollPeriod` reports: the default derived
    /// from the child timeout, or the one set with
    /// [`set_poll_period`](Self::set_poll_period) if shorter.
    pub fn poll_period(&self) -> rs_thread_core::time::Duration {
        let default = self.mle.default_poll_period();
        self.core
            .user_poll_period
            .map_or(default, |p| p.min(default))
    }

    // ------------------------------------------------------------ MLE settings

    /// The CSL period in units of 10 symbols (160 us), 0 if CSL is off.
    #[cfg(feature = "csl")]
    pub fn csl_period(&self) -> u16 {
        self.mle.csl_period()
    }

    /// The CSL channel (0: the PAN channel).
    #[cfg(feature = "csl")]
    pub fn csl_channel(&self) -> u8 {
        self.mle.csl_channel()
    }

    /// The CSL synchronized timeout in seconds.
    #[cfg(feature = "csl")]
    pub fn csl_timeout(&self) -> u32 {
        self.mle.csl_timeout()
    }

    /// Set the CSL period in units of 10 symbols (OT `otLinkSetCslPeriod`,
    /// 0 turns CSL off). A child tells its parent.
    #[cfg(feature = "csl")]
    pub fn set_csl_period(&mut self, period: u16, now: Instant) {
        self.core.now = now;
        self.mle.set_csl_period(&mut self.core, now, period);
        self.poll(now);
    }

    /// Set the CSL channel (0: the PAN channel).
    #[cfg(feature = "csl")]
    pub fn set_csl_channel(&mut self, channel: u8, now: Instant) {
        self.core.now = now;
        self.mle.set_csl_channel(&mut self.core, now, channel);
        self.poll(now);
    }

    /// Set the CSL synchronized timeout in seconds.
    #[cfg(feature = "csl")]
    pub fn set_csl_timeout(&mut self, secs: u32, now: Instant) {
        self.core.now = now;
        self.mle.set_csl_timeout(&mut self.core, now, secs);
        self.core.apply_poll_period();
        self.poll(now);
    }

    /// The CSL clock accuracy of the radio (PPM) and its uncertainty (10 us).
    #[cfg(feature = "csl")]
    pub fn csl_clock_accuracy(&self) -> (u8, u8) {
        let c = self.core.mac.caps();
        (c.csl_accuracy_ppm, c.csl_uncertainty)
    }

    /// The child timeout in seconds (OT `otThreadGetChildTimeout`).
    pub fn child_timeout(&self) -> u32 {
        self.mle.child_timeout()
    }

    /// Set the child timeout (OT `otThreadSetChildTimeout`, clamped to
    /// 5 s ..= 8 h). A child tells its parent.
    pub fn set_child_timeout(&mut self, secs: u32, now: Instant) {
        self.core.now = now;
        self.mle.set_timeout(&mut self.core, now, secs);
        self.core.apply_poll_period();
        self.poll(now);
    }

    /// Number of children the router accepts (OT
    /// `otThreadGetMaxAllowedChildren`).
    pub fn max_children(&self) -> usize {
        self.mle.children().max_allowed()
    }

    /// Limit the number of children (OT `otThreadSetMaxAllowedChildren`).
    /// [`Error::InvalidArgs`] unless `1..=`[`CHILDREN`](crate::CHILDREN);
    /// [`Error::InvalidState`] while there are children.
    pub fn set_max_children(&mut self, max: usize) -> Result<()> {
        self.mle.children_mut().set_max_allowed(max)
    }

    /// Free a router ID (leader only, OT `otThreadReleaseRouterId`).
    #[cfg(feature = "ftd")]
    pub fn release_router_id(&mut self, id: u8, now: Instant) -> Result<()> {
        self.core.now = now;
        self.mle.release_router_id(&mut self.core, now, id)?;
        self.poll(now);
        Ok(())
    }

    /// Prefer this router ID when requesting one or starting as leader (OT
    /// `otThreadSetPreferredRouterId`); only while disabled or detached.
    #[cfg(feature = "ftd")]
    pub fn set_preferred_router_id(&mut self, id: u8) -> Result<()> {
        self.mle.set_preferred_router_id(id)
    }

    /// The router ID range the leader assigns from (OT
    /// `otThreadGetRouterIdRange`).
    #[cfg(feature = "ftd")]
    pub fn router_id_range(&self) -> (u8, u8) {
        let c = &self.mle.config().router;
        (c.router_id_min, c.router_id_max)
    }

    /// Set the router ID range (OT `otThreadSetRouterIdRange`).
    #[cfg(feature = "ftd")]
    pub fn set_router_id_range(&mut self, min: u8, max: u8) -> Result<()> {
        self.mle.set_router_id_range(min, max)
    }

    /// The parent priority of Parent Responses: -1, 0, 1, or -2 when
    /// derived from the child table (OT `otThreadGetParentPriority`).
    #[cfg(feature = "ftd")]
    pub fn parent_priority(&self) -> i8 {
        self.mle.config().router.parent_priority
    }

    /// Fix the parent priority (OT `otThreadSetParentPriority`).
    #[cfg(feature = "ftd")]
    pub fn set_parent_priority(&mut self, priority: i8) -> Result<()> {
        self.mle.set_parent_priority(priority)
    }

    /// The partition ID used when this device becomes leader of a new
    /// partition, 0 for a random one (OT `otThreadGetPreferredLeaderPartitionId`).
    #[cfg(feature = "ftd")]
    pub fn preferred_partition_id(&self) -> u32 {
        self.mle.config().router.preferred_partition_id
    }

    /// Set the partition ID to use as leader (OT
    /// `otThreadSetPreferredLeaderPartitionId`), 0 for random.
    #[cfg(feature = "ftd")]
    pub fn set_preferred_partition_id(&mut self, id: u32) {
        self.mle.router_config_mut().preferred_partition_id = id;
    }

    /// Seconds a freed 6LoWPAN Context ID stays unusable (OT
    /// `otThreadGetContextIdReuseDelay`).
    #[cfg(feature = "ftd")]
    pub fn context_id_reuse_delay(&self) -> u32 {
        self.leader.context_id_reuse_delay().as_secs() as u32
    }

    /// Set the Context ID reuse delay in seconds (OT
    /// `otThreadSetContextIdReuseDelay`).
    #[cfg(feature = "ftd")]
    pub fn set_context_id_reuse_delay(&mut self, secs: u32) {
        self.leader
            .set_context_id_reuse_delay(rs_thread_core::time::Duration::from_secs(secs.into()));
    }

    /// Child supervision interval a sleepy child asks of its parent, in
    /// seconds (OT `otChildSupervisionGetInterval`).
    pub fn supervision_interval(&self) -> u16 {
        self.mle.supervision_interval()
    }

    /// Set the supervision interval (OT `otChildSupervisionSetInterval`).
    pub fn set_supervision_interval(&mut self, secs: u16, now: Instant) {
        self.core.now = now;
        self.mle.set_supervision_interval(&mut self.core, now, secs);
        self.poll(now);
    }

    /// Seconds without a frame from the parent before a sleepy child probes
    /// it (OT `otChildSupervisionGetCheckTimeout`).
    pub fn supervision_check_timeout(&self) -> u16 {
        self.mle.supervision_check_timeout()
    }

    /// Set the supervision check timeout (OT
    /// `otChildSupervisionSetCheckTimeout`).
    pub fn set_supervision_check_timeout(&mut self, secs: u16, now: Instant) {
        self.mle.set_supervision_check_timeout(now, secs);
        self.poll(now);
    }

    /// Supervision check timeouts so far (OT
    /// `otChildSupervisionGetCheckFailureCounter`).
    pub fn supervision_check_failures(&self) -> u16 {
        self.mle.supervision_check_failures()
    }

    /// Reset the supervision check failure counter.
    pub fn reset_supervision_check_failures(&mut self) {
        self.mle.reset_supervision_check_failures();
    }

    /// The current key sequence counter (OT `otThreadGetKeySequenceCounter`).
    pub fn key_sequence_counter(&self) -> u32 {
        self.core.mac.security().key_sequence()
    }

    /// Set the key sequence counter (OT `otThreadSetKeySequenceCounter`);
    /// restarts the key switch guard timer. [`Error::InvalidArgs`] if lower
    /// than the current one.
    pub fn set_key_sequence_counter(&mut self, counter: u32, now: Instant) -> Result<()> {
        self.core.mac.security_mut().set_key_sequence(
            counter,
            rs_thread_mac::security::KeySeqUpdate::FORCE_RESET_GUARD,
            now,
        )?;
        // OT stores the settings on every key sequence change, also while
        // not attached (an existing record gets the new key sequence).
        let _ = self.mle.store(&mut self.core);
        self.poll(now);
        Ok(())
    }

    /// The key switch guard time in hours (OT `otThreadGetKeySwitchGuardTime`).
    pub fn key_switch_guard_time(&self) -> u16 {
        self.core.mac.security().key_switch_guard_hours()
    }

    /// Set the key switch guard time in hours (OT
    /// `otThreadSetKeySwitchGuardTime`).
    pub fn set_key_switch_guard_time(&mut self, hours: u16) {
        self.core
            .mac
            .security_mut()
            .set_key_switch_guard_hours(hours);
    }

    /// Set the interface identifier of the mesh-local EID (OT
    /// `otIp6SetMeshLocalIid`). [`Error::InvalidState`] unless Thread is
    /// disabled.
    pub fn set_ml_eid_iid(&mut self, iid: rs_thread_core::types::Iid) -> Result<()> {
        if self.mle.role() != Role::Disabled {
            return Err(Error::InvalidState);
        }
        self.core.ml_iid = iid;
        self.core.ip6.netif.set_mesh_local_eid(&iid)
    }

    /// Leave the network politely (OT `otThreadDetachGracefully`): a child
    /// informs its parent, a router releases its router ID; the device then
    /// stops and raises [`Event::DetachedGracefully`].
    /// [`Error::Busy`] while a detach runs.
    pub fn detach_gracefully(&mut self, now: Instant) -> Result<()> {
        self.core.now = now;
        let was_router = self.mle.role() == Role::Router;
        self.mle.detach_gracefully(&mut self.core, now)?;
        self.rloc_released = was_router;
        self.poll(now);
        Ok(())
    }

    // ------------------------------------------------------------ datasets

    /// Set the Active Dataset (OT `otDatasetSetActive`): stored, and applied
    /// at once while Thread is disabled.
    pub fn set_active_dataset(&mut self, d: &Dataset, now: Instant) -> Result<()> {
        self.set_dataset(DatasetType::Active, d, now)
    }

    /// Set the Pending Dataset (OT `otDatasetSetPending`).
    pub fn set_pending_dataset(&mut self, d: &Dataset, now: Instant) -> Result<()> {
        self.set_dataset(DatasetType::Pending, d, now)
    }

    fn set_dataset(&mut self, t: DatasetType, d: &Dataset, now: Instant) -> Result<()> {
        self.core.now = now;
        let r = {
            let (ds, mut env) = self.core.ds();
            ds.save_local(&mut env, now, t, d)
        };
        self.sync_key_reset();
        self.poll(now);
        r
    }

    /// Request a change of parts of the Active Dataset through a Pending
    /// Dataset (OT `otDatasetUpdaterRequestUpdate`). `changes` holds the TLVs
    /// to change; the end is [`Event::DatasetUpdateDone`].
    #[cfg(feature = "ftd")]
    pub fn dataset_updater_request(&mut self, changes: &Dataset, now: Instant) -> Result<()> {
        self.core.now = now;
        let mut ticks = [0u32; 2];
        for t in &mut ticks {
            *t = self.core.rng.next_u32();
        }
        let r = {
            let (ds, mut env) = self.core.ds();
            self.updater
                .request_update(ds, &mut env, now, changes, ticks)
        };
        self.sync_key_reset();
        self.poll(now);
        r
    }

    /// Forget a Dataset Updater request (OT `otDatasetUpdaterCancelUpdate`).
    #[cfg(feature = "ftd")]
    pub fn dataset_updater_cancel(&mut self) {
        self.updater.cancel_update();
    }

    /// A Dataset Updater request is pending (OT `otDatasetUpdaterIsUpdateOngoing`).
    #[cfg(feature = "ftd")]
    pub fn dataset_updater_is_ongoing(&self) -> bool {
        self.updater.is_update_ongoing()
    }

    /// The Active Dataset, if there is one.
    pub fn active_dataset(&self, now: Instant) -> Option<Dataset> {
        self.core.datasets.read(DatasetType::Active, now)
    }

    /// The Pending Dataset, if there is one.
    pub fn pending_dataset(&self, now: Instant) -> Option<Dataset> {
        self.core.datasets.read(DatasetType::Pending, now)
    }

    /// A new complete Active Dataset with random credentials (OT
    /// `otDatasetCreateNewNetwork`).
    pub fn create_dataset(&mut self, channel: u8) -> Result<Dataset> {
        let mut d = Dataset::new();
        d.set_timestamp(
            DatasetType::Active,
            &Timestamp {
                seconds: 1,
                ticks: 0,
                authoritative: false,
            },
        )?;
        let mut key = [0u8; 16];
        self.core.rng.fill_bytes(&mut key);
        d.set_network_key(&NetworkKey(key))?;
        let mut xpan = [0u8; 8];
        self.core.rng.fill_bytes(&mut xpan);
        d.set_ext_pan_id(&ExtPanId(xpan))?;
        let mut mlp = [0u8; 8];
        self.core.rng.fill_bytes(&mut mlp);
        mlp[0] = 0xfd;
        mlp[6] = 0;
        mlp[7] = 0;
        d.set_mesh_local_prefix(&Prefix64(mlp))?;
        let mut pan = [0u8; 2];
        self.core.rng.fill_bytes(&mut pan);
        let pan = u16::from_le_bytes(pan);
        d.set_pan_id(if pan == 0xffff { 0xfffe } else { pan })?;
        let mut pskc = [0u8; 16];
        self.core.rng.fill_bytes(&mut pskc);
        d.set_pskc(&Pskc(pskc))?;
        d.set_network_name(&NetworkName::new("RsThread")?)?;
        d.set_channel(channel)?;
        d.set_channel_mask(0x07ff_f800)?;
        d.set_security_policy(&SecurityPolicy::default())?;
        Ok(d)
    }

    // ------------------------------------------------------------ Network Data

    /// Local Network Data changes are registered with the leader only when
    /// [`register_netdata`](Self::register_netdata) is called (OT: the
    /// `otBorderRouterAdd*` / `otServerAdd*` calls do not register), instead of
    /// at once. The default is to register at once.
    pub fn set_manual_netdata_registration(&mut self, manual: bool) {
        self.glue.manual_netdata_registration = manual;
    }

    /// Register the local Network Data with the leader (OT
    /// `otBorderRouterRegister`, `otServerRegister`).
    pub fn register_netdata(&mut self) {
        self.notifier
            .event(rs_thread_mesh::netdata::notifier::NotifierEvent::LocalChanged);
    }

    fn local_netdata_changed(&mut self) {
        if !self.glue.manual_netdata_registration {
            self.register_netdata();
        }
    }

    /// Add an on-mesh prefix to the local Network Data (OT
    /// `otBorderRouterAddOnMeshPrefix`); the notifier registers it with the
    /// leader.
    pub fn add_on_mesh_prefix(&mut self, cfg: OnMeshPrefixConfig) -> Result<()> {
        // As in OT, a Domain Prefix belongs to the Backbone Router role: it
        // is in the Network Data only while that role is enabled.
        #[cfg(feature = "bbr-server")]
        if cfg.flags.has(rs_thread_mesh::netdata::tlv::BrFlags::DP) {
            return self.bbr_set_domain_prefix(cfg);
        }
        self.local.add_on_mesh_prefix(cfg)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Add an external route to the local Network Data (OT
    /// `otBorderRouterAddRoute`).
    pub fn add_external_route(&mut self, cfg: ExternalRouteConfig) -> Result<()> {
        self.local.add_external_route(cfg)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Remove an on-mesh prefix from the local Network Data (OT
    /// `otBorderRouterRemoveOnMeshPrefix`).
    pub fn remove_on_mesh_prefix(
        &mut self,
        prefix: &rs_thread_mesh::netdata::tlv::NetPrefix,
    ) -> Result<()> {
        #[cfg(feature = "bbr-server")]
        match self.bbr_remove_domain_prefix(prefix) {
            Err(Error::NotFound) => {}
            r => return r,
        }
        self.local.remove_on_mesh_prefix(prefix)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Remove an external route from the local Network Data (OT
    /// `otBorderRouterRemoveRoute`).
    pub fn remove_external_route(
        &mut self,
        prefix: &rs_thread_mesh::netdata::tlv::NetPrefix,
    ) -> Result<()> {
        self.local.remove_external_route(prefix)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Ask the neighbor `dst` (link-local address) for a Link Metrics
    /// Report (OT `otLinkMetricsQuery`): a single probe of `metrics` for
    /// `series_id` 0, else the report of that Forward Tracking Series. The
    /// answer is [`Event::LinkMetricsReport`].
    #[cfg(feature = "link-metrics")]
    pub fn link_metrics_query(
        &mut self,
        dst: &core::net::Ipv6Addr,
        series_id: u8,
        metrics: Option<&rs_thread_mle::link_metrics::Metrics>,
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let r = self
            .mle
            .link_metrics_query(&mut self.core, dst, series_id, metrics);
        self.poll(now);
        r
    }

    /// Register (`metrics` given) or clear a Forward Tracking Series on the
    /// neighbor `dst` (OT `otLinkMetricsConfigForwardTrackingSeries`); the
    /// answer is [`Event::LinkMetricsManagement`].
    #[cfg(feature = "link-metrics")]
    pub fn link_metrics_forward_series(
        &mut self,
        dst: &core::net::Ipv6Addr,
        series_id: u8,
        flags: &rs_thread_mle::link_metrics::SeriesFlags,
        metrics: Option<&rs_thread_mle::link_metrics::Metrics>,
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let r =
            self.mle
                .link_metrics_forward_series(&mut self.core, dst, series_id, flags, metrics);
        self.poll(now);
        r
    }

    /// Configure Enhanced-ACK based probing on the neighbor `dst` (OT
    /// `otLinkMetricsConfigEnhAckProbing`).
    #[cfg(feature = "link-metrics")]
    pub fn link_metrics_enh_ack(
        &mut self,
        dst: &core::net::Ipv6Addr,
        flags: rs_thread_mle::link_metrics::EnhAckFlags,
        metrics: Option<&rs_thread_mle::link_metrics::Metrics>,
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let r = self
            .mle
            .link_metrics_enh_ack(&mut self.core, dst, flags, metrics);
        self.poll(now);
        r
    }

    /// Send a Link Probe of `len` bytes for series `series_id` (OT
    /// `otLinkMetricsSendLinkProbe`).
    #[cfg(feature = "link-metrics")]
    pub fn link_metrics_probe(
        &mut self,
        dst: &core::net::Ipv6Addr,
        series_id: u8,
        len: u8,
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let r = self
            .mle
            .link_metrics_probe(&mut self.core, dst, series_id, len);
        self.poll(now);
        r
    }

    /// Whether this device may be a router: the configuration, the device
    /// type and the Security Policy (OT `otThreadIsRouterEligible`).
    pub fn is_router_eligible(&self) -> bool {
        #[cfg(feature = "ftd")]
        return self.mle.is_router_eligible();
        #[cfg(not(feature = "ftd"))]
        false
    }

    /// The router configuration (eligibility, upgrade and downgrade
    /// thresholds, selection jitter, leader weight) for changes by the
    /// application, such as the CLI.
    pub fn router_config_mut(&mut self) -> &mut rs_thread_mle::router_config::RouterConfig {
        self.mle.router_config_mut()
    }

    /// Publish this device as the DNS/SRP server in the Network Data (OT
    /// `otNetDataPublishDnsSrpService*`).
    #[cfg(feature = "border-router")]
    pub fn publish_dns_srp_service(&mut self, service: DnsSrpService, now: Instant) {
        let attached = self.mle.role().is_attached();
        let ctx = rs_thread_mesh::netdata::publisher::PublishContext {
            attached,
            router_or_leader: self.mle.role().is_router_or_leader(),
            rloc16: self.mle.rloc16(),
            leader: self.core.netdata.view(),
            ml_eid: self.core.ml_eid_addr(),
        };
        let mut pe: heapless::Vec<_, 4> = heapless::Vec::new();
        self.publisher
            .publish_dns_srp(service, &ctx, &mut self.local, now, &mut |e| {
                let _ = pe.push(e);
            });
        for e in pe {
            #[cfg(feature = "srp-server")]
            self.srp_server_publisher_event(&e, now);
            self.core.push_event(Event::Publisher(e));
        }
        self.poll(now);
    }

    /// Run a publisher operation on a prefix or route and deliver its events.
    #[cfg(feature = "border-router")]
    fn publisher_prefix_op(
        &mut self,
        now: Instant,
        f: impl FnOnce(
            &mut rs_thread_mesh::netdata::publisher::Publisher<{ crate::config::PUBLISHER_ENTRIES }>,
            &mut rs_thread_mesh::netdata::local::LocalData,
            &mut dyn FnMut(rs_thread_mesh::netdata::publisher::PublisherEvent),
        ) -> Result<()>,
    ) -> Result<()> {
        let mut pe: heapless::Vec<_, 4> = heapless::Vec::new();
        let r = f(&mut self.publisher, &mut self.local, &mut |e| {
            let _ = pe.push(e);
        });
        for e in pe {
            self.core.push_event(Event::Publisher(e));
        }
        self.poll(now);
        r
    }

    /// Publish an on-mesh prefix: it is added to the local Network Data only
    /// while fewer than the desired number of better entries exist (OT
    /// `otNetDataPublishOnMeshPrefix`).
    #[cfg(feature = "border-router")]
    pub fn publish_on_mesh_prefix(&mut self, cfg: OnMeshPrefixConfig, now: Instant) -> Result<()> {
        self.publisher_prefix_op(now, |p, l, ev| p.publish_on_mesh_prefix(cfg, l, now, ev))
    }

    /// Publish an external route (OT `otNetDataPublishExternalRoute`).
    #[cfg(feature = "border-router")]
    pub fn publish_external_route(&mut self, cfg: ExternalRouteConfig, now: Instant) -> Result<()> {
        self.publisher_prefix_op(now, |p, l, ev| p.publish_external_route(cfg, l, now, ev))
    }

    /// Replace the published external route `old` (OT
    /// `otNetDataReplacePublishedExternalRoute`).
    #[cfg(feature = "border-router")]
    pub fn replace_published_external_route(
        &mut self,
        old: rs_thread_mesh::netdata::tlv::NetPrefix,
        cfg: ExternalRouteConfig,
        now: Instant,
    ) -> Result<()> {
        self.publisher_prefix_op(now, |p, l, ev| {
            p.replace_external_route(old, cfg, l, now, ev)
        })
    }

    /// Stop publishing a prefix or route (OT `otNetDataUnpublishPrefix`).
    #[cfg(feature = "border-router")]
    pub fn unpublish_prefix(
        &mut self,
        prefix: &rs_thread_mesh::netdata::tlv::NetPrefix,
        now: Instant,
    ) -> Result<()> {
        let r = self.publisher_prefix_op(now, |p, l, ev| p.unpublish_prefix(prefix, l, ev));
        self.notifier
            .event(rs_thread_mesh::netdata::notifier::NotifierEvent::LocalChanged);
        r
    }

    /// The published prefix or route is in the local Network Data (OT
    /// `otNetDataIsPrefixAdded`).
    #[cfg(feature = "border-router")]
    pub fn is_published_prefix_added(
        &self,
        prefix: &rs_thread_mesh::netdata::tlv::NetPrefix,
    ) -> bool {
        self.publisher.is_prefix_added(prefix)
    }

    /// Stop publishing the DNS/SRP service.
    #[cfg(feature = "border-router")]
    pub fn unpublish_dns_srp_service(&mut self, now: Instant) {
        let mut pe: heapless::Vec<_, 4> = heapless::Vec::new();
        self.publisher.unpublish_dns_srp(&mut self.local, &mut |e| {
            let _ = pe.push(e);
        });
        for e in pe {
            self.core.push_event(Event::Publisher(e));
        }
        self.notifier
            .event(rs_thread_mesh::netdata::notifier::NotifierEvent::LocalChanged);
        self.poll(now);
    }

    /// Add a service to the local Network Data (OT `otServerAddService`).
    pub fn add_service(
        &mut self,
        cfg: rs_thread_mesh::netdata::local::ServiceConfig,
    ) -> Result<()> {
        self.local.add_service(cfg)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Find the closest destination of an anycast address (OT
    /// `otThreadLocateAnycastDestination`); the result is
    /// [`Event::AnycastLocated`]. [`Error::InvalidState`] without an RLOC.
    pub fn anycast_locate(&mut self, anycast: core::net::Ipv6Addr, now: Instant) -> Result<()> {
        let own = self.mle.rloc16();
        if own == Rloc16::INVALID {
            return Err(Error::InvalidState);
        }
        self.core.now = now;
        let src = self.core.cfg.cur.mesh_local_prefix.rloc(own);
        let r = rs_thread_mesh::netdata::anycast::send_anycast_locate(
            &mut self.agent,
            now,
            &mut self.prng,
            &mut self.sink,
            src,
            anycast,
        );
        self.poll(now);
        r
    }

    /// Remove a service from the local Network Data.
    pub fn remove_service(&mut self, enterprise_number: u32, service_data: &[u8]) -> Result<()> {
        self.local.remove_service(enterprise_number, service_data)?;
        self.local_netdata_changed();
        Ok(())
    }

    /// Serve extra TMF resources with `handler` (the request payload goes in,
    /// the response comes out). Replaces an earlier handler.
    ///
    /// The URIs the node serves itself need no slot (and keep their own
    /// handler); the others go into the
    /// agent's table of `TMF_RESOURCES` entries (OT keeps extra resources in
    /// a caller-owned list instead). A URI registered by an earlier call is
    /// kept. [`Error::NoBufs`] if the table cannot hold the new URIs; then
    /// nothing was registered and the earlier handler stays.
    pub fn set_tmf_extension(
        &mut self,
        uris: &[crate::TmfUri],
        handler: crate::TmfExtension,
    ) -> Result<()> {
        let mut new: heapless::Vec<crate::TmfUri, { crate::config::TMF_RESOURCES }> =
            heapless::Vec::new();
        for u in uris {
            if !crate::tmf::is_builtin(*u)
                && !new.contains(u)
                && !self.agent.endpoint().has_resource(u.path())
            {
                new.push(*u).map_err(|_| Error::NoBufs)?;
            }
        }
        if new.len() > self.agent.endpoint().free_resources() {
            return Err(Error::NoBufs);
        }
        for u in new {
            self.agent.register(u)?;
        }
        self.tmf_ext = Some(handler);
        Ok(())
    }

    /// The local Network Data (what this device registers).
    pub fn local_data(&self) -> &rs_thread_mesh::netdata::local::LocalData {
        &self.local
    }

    // ------------------------------------------------------------ UDP

    /// Open a UDP socket (OT `otUdpOpen`).
    pub fn udp_open(&mut self) -> Result<UdpSocket> {
        self.udp.open().map(UdpSocket)
    }

    /// Bind a socket (OT `otUdpBind`); port 0 picks an ephemeral port.
    pub fn udp_bind(&mut self, s: UdpSocket, local: SocketAddrV6) -> Result<()> {
        self.udp.bind(s.0, local, &self.core.ip6.netif)
    }

    /// Close a socket (OT `otUdpClose`).
    pub fn udp_close(&mut self, s: UdpSocket) -> Result<()> {
        self.udp.close(s.0)
    }

    /// The local address of a socket.
    pub fn udp_local_addr(&self, s: UdpSocket) -> Result<SocketAddrV6> {
        self.udp.local_addr(s.0)
    }

    /// Send a datagram (OT `otUdpSend`).
    pub fn udp_send_to(
        &mut self,
        s: UdpSocket,
        dst: SocketAddrV6,
        payload: &[u8],
        opts: &UdpSendOpts,
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let mut buf = [0u8; rs_thread_net::header::MAX_DATAGRAM_LEN];
        let (info, n) = self.udp.build_send(
            s.0,
            Some(dst),
            opts,
            payload,
            &mut buf,
            &self.core.ip6.netif,
        )?;
        self.ip6_send(now, &info, PROTO_UDP, &buf[..n])?;
        self.poll(now);
        Ok(())
    }

    /// Receive a queued datagram into `buf` (`None` if there is none).
    pub fn udp_recv(&mut self, s: UdpSocket, buf: &mut [u8]) -> Result<Option<RecvInfo>> {
        self.udp.recv(s.0, buf)
    }

    /// Whether a datagram is queued on the socket ([`udp_recv`](Self::udp_recv)
    /// would return it).
    pub fn udp_has_data(&self, s: UdpSocket) -> Result<bool> {
        self.udp.has_data(s.0)
    }

    /// Accept UDP datagrams to `port` without link-layer security (OT
    /// `otIp6AddUnsecurePort`).
    pub fn add_unsecure_port(&mut self, port: u16) -> Result<()> {
        if self.glue.unsecure_ports.contains(&port) {
            return Ok(());
        }
        self.glue
            .unsecure_ports
            .push(port)
            .map_err(|_| Error::NoBufs)
    }

    /// Subscribe to a multicast address (OT `otIp6SubscribeMulticastAddress`).
    pub fn subscribe_multicast(&mut self, addr: Ipv6Addr) -> Result<()> {
        self.core.ip6.netif.subscribe_external(addr)
    }

    /// Leave a multicast address subscribed with
    /// [`subscribe_multicast`](Self::subscribe_multicast) (OT
    /// `otIp6UnsubscribeMulticastAddress`); [`Error::NotFound`] if it was
    /// not subscribed.
    pub fn unsubscribe_multicast(&mut self, addr: Ipv6Addr) -> Result<()> {
        self.core.ip6.netif.unsubscribe_external(&addr)
    }

    // ------------------------------------------------------------ ICMPv6

    /// Send an ICMPv6 echo request (OT `otIcmp6SendEchoRequest`); the reply
    /// is [`Event::PingReply`] / [`take_ping_reply`](Self::take_ping_reply).
    #[cfg(feature = "ping")]
    pub fn ping(
        &mut self,
        dst: Ipv6Addr,
        src: Option<Ipv6Addr>,
        id: u16,
        seq: u16,
        payload: &[u8],
        now: Instant,
    ) -> Result<()> {
        self.core.now = now;
        let mut buf = [0u8; 1280];
        let total = Icmp6Header::LEN + payload.len();
        let o = buf.get_mut(..total).ok_or(Error::NoBufs)?;
        let mut data = [0u8; 4];
        data[..2].copy_from_slice(&id.to_be_bytes());
        data[2..].copy_from_slice(&seq.to_be_bytes());
        Icmp6Header {
            ty: TYPE_ECHO_REQUEST,
            code: 0,
            checksum: 0,
            data,
        }
        .write(o)?;
        o[Icmp6Header::LEN..].copy_from_slice(payload);
        let mut info = SendInfo::new(dst);
        info.src = src;
        info.multicast_loop = true;
        self.ip6_send(now, &info, PROTO_ICMP6, &buf[..total])?;
        self.poll(now);
        Ok(())
    }

    /// The oldest unread echo reply.
    #[cfg(feature = "ping")]
    pub fn take_ping_reply(&mut self) -> Option<PingReply> {
        self.ping.replies.pop_front()
    }

    /// The oldest unread echo reply with identifier `id` and sequence number
    /// `seq`; other replies stay queued.
    #[cfg(feature = "ping")]
    pub fn take_ping_reply_matching(&mut self, id: u16, seq: u16) -> Option<PingReply> {
        let n = self.ping.replies.len();
        let mut found = None;
        for _ in 0..n {
            let Some(r) = self.ping.replies.pop_front() else {
                break;
            };
            if found.is_none() && r.id == id && r.seq == seq {
                found = Some(r);
            } else {
                let _ = self.ping.replies.push_back(r);
            }
        }
        found
    }

    #[cfg(feature = "ping")]
    pub(crate) fn ping_received(&mut self, now: Instant, d: &Delivery, bytes: &[u8]) {
        let Ok(h) = Icmp6Header::parse(bytes) else {
            return;
        };
        if h.ty != TYPE_ECHO_REPLY {
            return;
        }
        let r = PingReply {
            src: d.src,
            id: h.echo_id(),
            seq: h.echo_seq(),
            payload_len: bytes.len().saturating_sub(Icmp6Header::LEN),
            hop_limit: d.hop_limit,
            at: now,
        };
        if self.ping.replies.is_full() {
            let _ = self.ping.replies.pop_front();
        }
        let _ = self.ping.replies.push_back(r);
        self.core.push_event(Event::PingReply);
    }
}
