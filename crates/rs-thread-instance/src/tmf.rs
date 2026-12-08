//! TMF: the request handlers of this node, the outcomes of its own
//! requests and the timers of the agent.

use heapless::Vec;
use rand_core::{CryptoRng, Rng};
use rs_thread_coap::endpoint::{Event as CoapEvent, Request, ResourceId};
use rs_thread_coap::message::Code;
use rs_thread_coap::tmf::{Handler, Responder, TmfEnv, TmfRx};
use rs_thread_coap::uri::Uri;
use rs_thread_core::crypto::CryptoBackend;
use rs_thread_core::time::Instant;
use rs_thread_core::types::{Prefix64, Rloc16};
use rs_thread_mesh::address::{self, AddressAction, AddressErrorOutcome};
use rs_thread_mesh::netdata::anycast;
#[cfg(feature = "ftd")]
use rs_thread_mesh::netdata::leader::{Changed, Leader};
#[cfg(feature = "ftd")]
use rs_thread_mesh::netdata::server_data;
use rs_thread_mesh::netdata::server_data::USER_SERVER_DATA;
#[cfg(feature = "ftd")]
use rs_thread_mesh::router_id;
use rs_thread_meshcop::dataset::DatasetType;
use rs_thread_meshcop::mgmt;
#[cfg(feature = "ftd")]
use rs_thread_meshcop::mgmt::MgmtCommand;
use rs_thread_mle::Mle;
use rs_thread_net::resolver::{AddressResolver, ResolverEvent};
use rs_thread_net::udp::UdpMeta;
use rs_thread_platform::SettingsStore;

use crate::InstanceCrypto;

use crate::Instance;
use crate::stack::{CHILDREN, Core};
#[cfg(feature = "ftd")]
use crate::stack::{NETDATA_LEN, SolicitCmd};

/// The URIs this node serves, matched in code (OT `Tmf::Agent::HandleResource`
/// switches on `UriFromPath`); the agent's resource table holds only the
/// URIs of [`Instance::set_tmf_extension`].
pub(crate) fn is_builtin(uri: Uri) -> bool {
    match uri {
        Uri::AddressNotify
        | Uri::AddressError
        | Uri::AnycastLocate
        | Uri::DuaRegistrationNotify
        | Uri::DiagnosticGetRequest
        | Uri::DiagnosticGetQuery
        | Uri::DiagnosticReset
        | Uri::DiagnosticGetAnswer
        | Uri::ActiveGet
        | Uri::PendingGet
        | Uri::DatasetChanged => true,
        #[cfg(feature = "scan-servers")]
        Uri::EnergyScan | Uri::PanIdQuery | Uri::AnnounceBegin => true,
        #[cfg(feature = "commissioner")]
        Uri::EnergyReport | Uri::PanIdConflict => true,
        // Relay of Joiner DTLS records: the Joiner Router takes `/c/tx`, the
        // Commissioner / Border Agent `/c/rx`.
        #[cfg(feature = "ftd")]
        Uri::RelayTx => true,
        #[cfg(feature = "commissioner")]
        Uri::RelayRx => true,
        // Leader / router side requests (OT: `OPENTHREAD_FTD` handlers).
        #[cfg(feature = "ftd")]
        Uri::AddressSolicit
        | Uri::AddressRelease
        | Uri::AddressQuery
        | Uri::ServerData
        | Uri::ActiveSet
        | Uri::PendingSet
        | Uri::ActiveReplace
        // The leader's commissioner session.
        | Uri::LeaderPetition
        | Uri::LeaderKeepAlive
        | Uri::CommissionerSet
        | Uri::CommissionerGet => true,
        // The Backbone Router role (answered while it is enabled).
        #[cfg(feature = "bbr-server")]
        Uri::DuaRegistrationRequest | Uri::Mlr => true,
        _ => false,
    }
}

/// [`is_builtin`] as the agent's resolver.
pub(crate) fn builtin_resource(path: &str) -> Option<ResourceId> {
    Uri::from_path(path)
        .filter(|u| is_builtin(*u))
        .map(|u| ResourceId(u.id()))
}

struct MlTmfEnv(Prefix64);

impl TmfEnv for MlTmfEnv {
    fn is_mesh_local(&self, a: &core::net::Ipv6Addr) -> bool {
        rs_thread_net::addr::is_mesh_local(a, &self.0)
    }
}

/// What a handler leaves for after the dispatch (it cannot reach the agent).
#[derive(Default)]
struct Deferred {
    actions: Vec<AddressAction, 4>,
    events: Vec<ResolverEvent, 4>,
    #[cfg(feature = "ftd")]
    sd_changed: Changed,
    #[cfg(feature = "ftd")]
    outcomes: Vec<mgmt::SetOutcome, 2>,
    #[cfg(feature = "bbr")]
    duplicate_dua: bool,
    reset_counters: bool,
    diag_event: bool,
    #[cfg(feature = "commissioner")]
    scan_event: Option<crate::Event>,
    diag_answer: Option<(core::net::Ipv6Addr, crate::diag::Out)>,
    relay: Option<crate::cm_comm::Relay>,
}

impl<S, C: CryptoBackend, R> NodeHandler<'_, S, C, R> {
    /// Keep a relay / dataset-changed request for after the dispatch (it
    /// needs the commissioning roles and the agent).
    fn defer_relay(&mut self, uri: Uri, req: &Request<'_>) {
        let con = req.msg.ty() == rs_thread_coap::message::Type::Con;
        if let Ok(v) = Vec::from_slice(req.msg.payload()) {
            self.out.relay = Some((uri, con, v));
        }
    }
}

struct NodeHandler<'a, S, C: CryptoBackend, R> {
    mle: &'a mut Mle<CHILDREN>,
    core: &'a mut Core<S, C, R>,
    #[cfg(feature = "ftd")]
    leader: &'a mut Leader<NETDATA_LEN>,
    #[cfg(feature = "ftd")]
    ls: &'a mut rs_thread_meshcop::leader::LeaderState,
    resolver: &'a mut AddressResolver<{ crate::config::RESOLVER_ENTRIES }>,
    #[cfg(feature = "bbr")]
    bbrg: &'a mut crate::bbr::BbrGlue,
    diag_in: &'a mut heapless::Deque<crate::diag::Answer, 2>,
    #[cfg(any(feature = "scan-servers", feature = "commissioner"))]
    scan: &'a mut crate::scan::ScanState,
    ext: Option<crate::TmfExtension>,
    now: Instant,
    out: Deferred,
}

impl<S: SettingsStore, C: InstanceCrypto, R: Rng + CryptoRng> Handler for NodeHandler<'_, S, C, R> {
    fn handle(&mut self, uri: Uri, req: &Request<'_>, rsp: &mut dyn Responder) {
        let now = self.now;
        let iid = self.core.ml_iid;
        match uri {
            #[cfg(feature = "ftd")]
            Uri::AddressSolicit => {
                if let Some(h) =
                    router_id::handle_address_solicit(self.mle, self.core, now, req, rsp)
                    && let Some(old) = h.stale_rloc16
                {
                    self.resolver.remove_entries_for_rloc16(old);
                }
            }
            #[cfg(feature = "ftd")]
            Uri::AddressRelease => {
                router_id::handle_address_release(self.mle, self.core, now, req, rsp);
            }
            #[cfg(feature = "ftd")]
            Uri::AddressQuery => {
                if let Some(a) =
                    address::handle_address_query(&self.core.ip6.netif, self.mle, &iid, now, req)
                {
                    let _ = self.out.actions.push(a);
                }
            }
            Uri::AddressNotify => {
                let events = &mut self.out.events;
                address::handle_address_notify(self.resolver, now, req, rsp, &mut |e| {
                    let _ = events.push(e);
                });
            }
            Uri::AddressError => {
                match address::handle_address_error(
                    &mut self.core.ip6.netif,
                    self.mle,
                    &iid,
                    #[cfg(feature = "bbr")]
                    &self.bbrg.bbr,
                    req,
                    rsp,
                ) {
                    AddressErrorOutcome::Ignored | AddressErrorOutcome::AddressRemoved => {}
                    #[cfg(feature = "bbr")]
                    AddressErrorOutcome::DuplicateDomainUnicast => self.out.duplicate_dua = true,
                    AddressErrorOutcome::ChildAddressRemoved(a) => {
                        let _ = self.out.actions.push(a);
                    }
                }
            }
            #[cfg(feature = "ftd")]
            Uri::ServerData => {
                if let Some(c) =
                    server_data::handle_server_data(self.leader, self.mle, self.core, now, req, rsp)
                {
                    self.out.sd_changed.any |= c.any;
                    self.out.sd_changed.stable |= c.stable;
                }
            }
            Uri::DiagnosticGetRequest => {
                // OT drops the request unless it is a confirmable POST.
                if req.msg.ty() != rs_thread_coap::message::Type::Con {
                    return;
                }
                let o = crate::diag::build_response(self.mle, self.core, req.msg.payload());
                let _ = rsp.respond(Code::CHANGED, &o.buf);
            }
            Uri::DiagnosticGetQuery => {
                if req.msg.ty() == rs_thread_coap::message::Type::Con {
                    let _ = rsp.respond(Code::CHANGED, &[]);
                }
                let o = crate::diag::build_answer(self.mle, self.core, req.msg.payload());
                self.out.diag_answer = Some((req.ctx.peer.addr, o));
            }
            Uri::DiagnosticGetAnswer => {
                if req.msg.ty() == rs_thread_coap::message::Type::Con {
                    let _ = rsp.respond(Code::CHANGED, &[]);
                }
                if let Ok(v) = Vec::from_slice(req.msg.payload()) {
                    if self.diag_in.is_full() {
                        let _ = self.diag_in.pop_front();
                    }
                    let _ = self.diag_in.push_back((req.ctx.peer.addr, v));
                    self.out.diag_event = true;
                }
            }
            Uri::DiagnosticReset => {
                if req.msg.ty() != rs_thread_coap::message::Type::Con {
                    return;
                }
                // OT: only a leading Type List TLV is honoured; MAC counters
                // are the one counter set kept here.
                let p = req.msg.payload();
                if p.first() == Some(&crate::diag::tlv::TYPE_LIST) {
                    let n = usize::from(p.get(1).copied().unwrap_or(0));
                    if let Some(t) = p.get(2..2 + n)
                        && t.contains(&crate::diag::tlv::MAC_COUNTERS)
                    {
                        self.out.reset_counters = true;
                    }
                }
                let _ = rsp.respond(Code::CHANGED, &[]);
            }
            #[cfg(feature = "bbr")]
            Uri::DuaRegistrationNotify => {
                if req.msg.ty() == rs_thread_coap::message::Type::Con {
                    let _ = rsp.respond(Code::CHANGED, &[]);
                }
                let mut v: Vec<u8, 64> = Vec::new();
                if v.extend_from_slice(req.msg.payload()).is_ok() {
                    let _ = self.bbrg.ntf_inbox.push_back(v);
                }
            }
            #[cfg(feature = "bbr-server")]
            Uri::DuaRegistrationRequest | Uri::Mlr if self.bbrg.server.is_enabled() => {
                self.handle_bbr_request(uri, req, rsp);
            }
            Uri::AnycastLocate => {
                anycast::handle_anycast_locate(iid, self.mle.rloc16(), req, rsp);
            }
            Uri::ActiveGet => {
                mgmt::handle_get(&self.core.datasets, now, DatasetType::Active, req, rsp);
            }
            Uri::PendingGet => {
                mgmt::handle_get(&self.core.datasets, now, DatasetType::Pending, req, rsp);
            }
            #[cfg(feature = "ftd")]
            Uri::ActiveSet | Uri::PendingSet | Uri::ActiveReplace => {
                let (t, cmd) = match uri {
                    Uri::ActiveSet => (DatasetType::Active, MgmtCommand::Set),
                    Uri::ActiveReplace => (DatasetType::Active, MgmtCommand::Replace),
                    _ => (DatasetType::Pending, MgmtCommand::Set),
                };
                // OT `FindCommissioningSessionId`: the Session ID of the
                // Commissioning Data in the Network Data.
                let session_id = rs_thread_meshcop::leader::session_id(self.leader);
                let (ds, mut env) = self.core.ds();
                env.session_id = session_id;
                let o = mgmt::handle_set(ds, &mut env, now, t, cmd, req, rsp);
                let _ = self.out.outcomes.push(o);
                // OT `KeyManager::SetNetworkKey` resets the neighbors'
                // frame counters right away.
                if core::mem::take(&mut self.core.cfg.key_changed) {
                    self.mle.reset_frame_counters();
                }
            }
            #[cfg(feature = "ftd")]
            Uri::LeaderPetition | Uri::LeaderKeepAlive | Uri::CommissionerSet => {
                use rs_thread_meshcop::leader;
                let is_leader = self.mle.role() == rs_thread_mle::Role::Leader;
                let changed = match uri {
                    Uri::LeaderPetition => {
                        let mlp = self.core.cfg.cur.mesh_local_prefix;
                        leader::handle_petition(
                            self.ls,
                            self.leader,
                            is_leader,
                            &mlp,
                            now,
                            req,
                            rsp,
                        )
                    }
                    Uri::LeaderKeepAlive => {
                        leader::handle_keep_alive(self.ls, self.leader, is_leader, now, req, rsp)
                    }
                    _ => leader::handle_commissioner_set(self.leader, is_leader, req, rsp),
                };
                self.out.sd_changed.any |= changed;
            }
            #[cfg(feature = "ftd")]
            Uri::CommissionerGet => {
                let is_leader = self.mle.role() == rs_thread_mle::Role::Leader;
                rs_thread_meshcop::leader::handle_commissioner_get(
                    self.leader,
                    is_leader,
                    req,
                    rsp,
                );
            }
            #[cfg(feature = "scan-servers")]
            Uri::EnergyScan => self.scan.srv.energy.handle_request(now, req, rsp),
            #[cfg(feature = "scan-servers")]
            Uri::PanIdQuery => self.scan.srv.panid.handle_request(now, req, rsp),
            #[cfg(feature = "scan-servers")]
            Uri::AnnounceBegin => self.scan.srv.announce.handle_request(now, req, rsp),
            #[cfg(feature = "commissioner")]
            Uri::EnergyReport => {
                if let Some(r) = rs_thread_meshcop::scan::parse_energy_report(req, rsp)
                    && let Ok(list) = Vec::from_slice(r.energy_list)
                {
                    self.scan.energy_report = Some((r.channel_mask, list));
                    self.out.scan_event = Some(crate::Event::EnergyReport);
                }
            }
            #[cfg(feature = "commissioner")]
            Uri::PanIdConflict => {
                if let Some(c) = rs_thread_meshcop::scan::parse_pan_id_conflict(req, rsp) {
                    self.out.scan_event = Some(crate::Event::PanIdConflict {
                        pan_id: c.pan_id,
                        channel_mask: c.channel_mask,
                    });
                }
            }
            Uri::DatasetChanged => {
                let _ = rsp.respond(Code::CHANGED, &[]);
                self.defer_relay(uri, req);
            }
            Uri::RelayTx | Uri::RelayRx => self.defer_relay(uri, req),
            other => {
                if let Some(f) = self.ext
                    && let Some((code, body)) = f(other, req.msg.payload())
                {
                    let _ = rsp.respond(code, &body);
                }
            }
        }
    }
}

#[cfg(feature = "bbr-server")]
impl<S: SettingsStore, C: InstanceCrypto, R: Rng + CryptoRng> NodeHandler<'_, S, C, R> {
    /// `/n/dr` and `/n/mr` at the Backbone Router (OT
    /// `Manager::HandleDuaRegistration`, `HandleMulticastListenerRegistration`).
    fn handle_bbr_request(&mut self, uri: Uri, req: &Request<'_>, rsp: &mut dyn Responder) {
        use rs_thread_mesh::bbr_server::{BbrContext, Reply};
        if !self.bbrg.server.is_enabled() || req.msg.ty() != rs_thread_coap::message::Type::Con {
            return;
        }
        let ctx = BbrContext {
            attached: self.mle.role().is_attached(),
            is_leader: self.mle.role() == rs_thread_mle::Role::Leader,
            rloc16: self.mle.rloc16().0,
            leader: &self.bbrg.bbr,
        };
        let payload = req.msg.payload();
        let reply = if uri == Uri::Mlr {
            let session = self.core.netdata.view().commissioning_data().and_then(|d| {
                rs_thread_meshcop::tlv::Tlvs(d)
                    .commissioner_session_id()
                    .ok()
            });
            self.bbrg
                .server
                .handle_mlr_request(payload, self.now, session, &ctx)
        } else {
            let mut i = [0u8; 8];
            i.copy_from_slice(&req.ctx.peer.addr.octets()[8..]);
            let peer = rs_thread_core::types::Iid(i);
            let rloc = if peer.is_rloc() { peer.locator() } else { None };
            self.bbrg.server.handle_dua_request(payload, rloc, &ctx)
        };
        match reply {
            Reply::Drop => {}
            Reply::Payload(p) => {
                let _ = rsp.respond(Code::CHANGED, &p);
            }
            Reply::Empty(c) => {
                let _ = rsp.respond(Code::new(c >> 5, c & 0x1f), &[]);
            }
        }
    }
}

impl<S: SettingsStore, C: InstanceCrypto, R: Rng + CryptoRng> Instance<S, C, R> {
    /// A datagram for the TMF port.
    pub(crate) fn handle_tmf(&mut self, now: Instant, meta: &UdpMeta, payload: &[u8]) {
        let env = MlTmfEnv(self.core.cfg.cur.mesh_local_prefix);
        let mut h = NodeHandler {
            mle: &mut self.mle,
            core: &mut self.core,
            #[cfg(feature = "ftd")]
            leader: &mut self.leader,
            #[cfg(feature = "ftd")]
            ls: &mut self.cm.leader,
            resolver: &mut self.resolver,
            #[cfg(feature = "bbr")]
            bbrg: &mut self.bbrg,
            diag_in: &mut self.diag_in,
            #[cfg(any(feature = "scan-servers", feature = "commissioner"))]
            scan: &mut self.scan,
            ext: self.tmf_ext,
            now,
            out: Deferred::default(),
        };
        let r = self
            .agent
            .handle_dispatch(now, &mut self.sink, &env, meta, payload, &mut h);
        let mut out = core::mem::take(&mut h.out);
        let relay = out.relay.take();
        match r {
            TmfRx::Response { user, msg, peer } => {
                if self.commissioning_response(now, user, Ok((msg.code(), msg.payload()))) {
                    // The Commissioner or the Border Agent took it.
                } else {
                    #[cfg(feature = "ftd")]
                    let solicit = router_id::client_response(user, &msg);
                    #[cfg(not(feature = "ftd"))]
                    let solicit: Option<()> = None;
                    if let Some(_rep) = solicit {
                        #[cfg(feature = "ftd")]
                        self.mle.address_solicit_reply(&mut self.core, now, _rep);
                    } else if user == USER_SERVER_DATA {
                        self.notifier.response(now, true);
                    } else if user == crate::diag::USER_DIAG_GET {
                        if let Ok(v) = Vec::from_slice(msg.payload()) {
                            if self.diag_in.is_full() {
                                let _ = self.diag_in.pop_front();
                            }
                            let _ = self.diag_in.push_back((peer.addr, v));
                            self.core.push_event(crate::Event::DiagAnswer);
                        }
                    } else {
                        #[cfg(feature = "bbr")]
                        let bbr_handled = self.bbrg.queue_outcome(
                            user,
                            crate::bbr::Outcome::Response(msg.code(), {
                                let mut v = Vec::new();
                                let _ = v.extend_from_slice(msg.payload());
                                v
                            }),
                        );
                        #[cfg(not(feature = "bbr"))]
                        let bbr_handled = false;
                        if !bbr_handled {
                            if let Some(t) = mgmt::set_user_type(user) {
                                let _ = mgmt::set_response(&msg);
                                self.core.datasets.mgmt_set_finished(now, t);
                            } else if user == anycast::USER_ANYCAST_LOCATE
                                && let Ok(l) = anycast::parse_response(
                                    &msg,
                                    self.core.cfg.cur.mesh_local_prefix,
                                )
                            {
                                self.core.push_event(crate::Event::AnycastLocated(Ok((
                                    l.ml_eid, l.rloc16.0,
                                ))));
                            }
                        }
                    }
                }
            }
            TmfRx::Failed { user, .. } => self.tmf_failed(now, user, false),
            _ => {}
        }
        #[cfg(feature = "ftd")]
        if out.sd_changed.any {
            self.leader_changed(now);
        }
        for a in out.actions {
            let own = self.mle.rloc16();
            let _ = address::send_action(
                &mut self.agent,
                now,
                &mut self.prng,
                &mut self.sink,
                own,
                &self.core,
                &a,
            );
        }
        for e in out.events {
            self.handle_resolver_event(now, e);
        }
        #[cfg(feature = "ftd")]
        for o in out.outcomes {
            if let Some(session) = o.notify_commissioner {
                let _ = session;
            }
        }
        #[cfg(feature = "bbr")]
        if out.duplicate_dua {
            self.bbrg.duplicate_dua = true;
        }
        if out.diag_event {
            self.core.push_event(crate::Event::DiagAnswer);
        }
        #[cfg(feature = "commissioner")]
        if let Some(e) = out.scan_event {
            self.core.push_event(e);
        }
        if out.reset_counters {
            self.core.mac.reset_counters();
        }
        if let Some(r) = relay {
            self.handle_relay(now, r);
        }
        if let Some((dst, o)) = out.diag_answer {
            let own = self.mle.rloc16();
            let mlp = self.core.cfg.cur.mesh_local_prefix;
            let _ = self.agent.post(
                now,
                &mut self.prng,
                &mut self.sink,
                dst,
                (own != Rloc16::INVALID).then(|| mlp.rloc(own)),
                rs_thread_core::message::Priority::Normal,
                Uri::DiagnosticGetAnswer,
                &o.buf,
                None,
            );
        }
    }

    fn tmf_failed(&mut self, now: Instant, user: u32, timeout: bool) {
        let e = if timeout {
            rs_thread_core::Error::ResponseTimeout
        } else {
            rs_thread_core::Error::Abort
        };
        if self.commissioning_response(now, user, Err(e)) {
            return;
        }
        #[cfg(feature = "ftd")]
        if let Some(r) = router_id::client_failure(user) {
            self.mle.address_solicit_reply(&mut self.core, now, r);
            return;
        }
        if user == anycast::USER_ANYCAST_LOCATE {
            self.core.push_event(crate::Event::AnycastLocated(Err(e)));
        } else if user == USER_SERVER_DATA {
            self.notifier.response(now, false);
        } else {
            #[cfg(feature = "bbr")]
            let bbr_handled = self.bbrg.queue_outcome(
                user,
                if timeout {
                    crate::bbr::Outcome::Timeout
                } else {
                    crate::bbr::Outcome::Failed
                },
            );
            #[cfg(not(feature = "bbr"))]
            let bbr_handled = false;
            if !bbr_handled && let Some(t) = mgmt::set_user_type(user) {
                self.core.datasets.mgmt_set_finished(now, t);
            }
        }
    }

    /// TMF timers and the requests MLE and the dataset managers queued.
    #[inline(never)]
    pub(crate) fn service_tmf(&mut self, now: Instant) -> bool {
        let mut busy = false;
        #[cfg(feature = "ftd")]
        {
            while let Some(cmd) = self.core.solicit.pop_front() {
                busy = true;
                match cmd {
                    SolicitCmd::Request(r) => {
                        let _ = self.solicit.request_router_id(&r);
                    }
                    SolicitCmd::Release(r) => self.solicit.release_router_id(r),
                }
            }
            if self.solicit.is_pending() {
                busy = true;
                self.solicit.flush(
                    &mut self.agent,
                    now,
                    &mut self.prng,
                    &mut self.sink,
                    &mut self.mle,
                    &mut self.core,
                );
            }
        }
        while let Some(ev) = self.agent.poll(now, &mut self.sink) {
            busy = true;
            let CoapEvent::Timeout { user } = ev;
            self.tmf_failed(now, user, true);
        }
        let mut evs: Vec<ResolverEvent, 4> = Vec::new();
        self.resolver.poll(now, &mut |e| {
            let _ = evs.push(e);
        });
        for e in evs {
            busy = true;
            self.handle_resolver_event(now, e);
        }
        // Local datasets newer than the network's go to the leader.
        let role = self.mle.role();
        if role.is_attached() && role != rs_thread_mle::Role::Leader {
            let mlp = self.core.cfg.cur.mesh_local_prefix;
            let own = self.mle.rloc16();
            let n = mgmt::flush_set_requests(
                &mut self.core.datasets,
                &mut self.agent,
                now,
                &mut self.prng,
                &mut self.sink,
                role,
                &mlp,
                own,
            );
            busy |= n > 0;
        }
        busy
    }
}
