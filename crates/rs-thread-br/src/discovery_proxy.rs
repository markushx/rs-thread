//! Discovery proxy (RFC 8766): answers Thread clients' DNS-SD queries for
//! services on the backbone link by browsing them over mDNS.
//!
//! The Thread-side DNS-SD server (in the `rs-thread` instance) answers browse
//! and resolve queries from the border router's SRP registry. When a query
//! names a service that is *not* in that registry, the border router can act
//! as a discovery proxy: translate the query into an mDNS query on the
//! backbone link, collect the responses, and return them to the Thread client
//! as unicast DNS answers — so a Thread device can discover, say, a printer
//! advertised over mDNS on the home LAN.
//!
//! This module is the host-side engine. Given a raw DNS-SD query it runs the
//! mDNS browse (via `mdns-sd`), translates the names between the Thread-side
//! domain (default `default.service.arpa.`) and mDNS `.local.`, and builds the
//! DNS response. The query/response builder is pure and unit-tested; the mDNS
//! browse is the only I/O.
//!
//! # Scope
//!
//! The engine answers service browse (`PTR` on `_app._proto.<domain>`),
//! instance resolve (`SRV` / `TXT` / `ANY` on `<instance>._app._proto.<domain>`,
//! with the companion `SRV` / `TXT` / `AAAA` records in the additional section
//! so a client can connect without a follow-up) and host address resolution
//! (`AAAA` on a non-service `<host>.<domain>`, resolved over mDNS). Wiring the
//! instance's unanswered queries through to this engine is done separately.

use std::io;
use std::net::{IpAddr, Ipv6Addr};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};
use mdns_sd::{HostnameResolutionEvent, ResolvedService, ServiceDaemon, ServiceEvent};
use tokio::time::{Duration, Instant};

/// TTL (seconds) on the records the proxy returns. mDNS data is ephemeral, so
/// a short TTL keeps a Thread client's cache close to the backbone's state.
const DISCOVERY_TTL: u32 = 120;

/// Default time to wait for mDNS responses before answering.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// Discovery proxy engine.
pub struct DiscoveryProxy {
    daemon: ServiceDaemon,
    /// The Thread-side domain, normalised to a trailing dot and lowercase
    /// (e.g. `"default.service.arpa."`).
    domain: String,
    timeout: Duration,
}

impl std::fmt::Debug for DiscoveryProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryProxy")
            .field("domain", &self.domain)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl DiscoveryProxy {
    /// Creates a discovery proxy that maps `domain` (the Thread-side DNS-SD
    /// domain) to the backbone's mDNS `.local.` domain.
    pub fn new(domain: &str) -> io::Result<Self> {
        let daemon = ServiceDaemon::new().map_err(|e| io::Error::other(format!("mdns-sd: {e}")))?;
        Ok(Self {
            daemon,
            domain: normalize_domain(domain),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Overrides how long to wait for mDNS responses (default two seconds).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Shuts down the mDNS daemon.
    pub fn shutdown(&self) {
        if let Err(e) = self.daemon.shutdown() {
            log::debug!("DiscoveryProxy: daemon shutdown: {e}");
        }
    }

    /// Answers a raw DNS-SD query by browsing the backbone over mDNS.
    ///
    /// Returns the DNS response bytes. A query that is not a supported DNS-SD
    /// query for this proxy's domain gets an authoritative `NXDOMAIN`.
    pub async fn answer(&self, raw: &[u8]) -> io::Result<Vec<u8>> {
        let query =
            Message::from_vec(raw).map_err(|e| io::Error::other(format!("DNS parse: {e}")))?;
        let id = query.metadata.id;
        let Some(question) = query.queries.first() else {
            return empty_response(id, None, ResponseCode::FormErr);
        };
        let qname = question.name().to_ascii().to_ascii_lowercase();
        let Some(target) = Target::parse(&qname, question.query_type(), &self.domain) else {
            return empty_response(id, Some(question), ResponseCode::NXDomain);
        };

        match &target {
            Target::Browse { ty } | Target::Instance { ty, .. } => {
                let ty_local = format!("{ty}.local.");
                let resolved = self.browse(&ty_local).await?;
                let found: Vec<Found> = resolved.iter().filter_map(Found::from_resolved).collect();
                build_response(id, question, &self.domain, &found, &target)
            }
            Target::HostAddr { host } => {
                let host_local = format!("{host}.local.");
                let addrs = self.resolve_host(&host_local).await?;
                build_host_response(id, question, &self.domain, host, &addrs)
            }
        }
    }

    /// Resolves `host_local` (e.g. `"printer.local."`) to its IPv6 addresses
    /// on the backbone over mDNS.
    async fn resolve_host(&self, host_local: &str) -> io::Result<Vec<Ipv6Addr>> {
        let timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX);
        let rx = self
            .daemon
            .resolve_hostname(host_local, Some(timeout_ms))
            .map_err(|e| io::Error::other(format!("mdns-sd resolve {host_local}: {e}")))?;

        let deadline = Instant::now() + self.timeout;
        let mut addrs = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv_async()).await {
                Ok(Ok(HostnameResolutionEvent::AddressesFound(_, set))) => {
                    for a in set {
                        if let IpAddr::V6(v6) = a.to_ip_addr() {
                            addrs.push(v6);
                        }
                    }
                }
                // Done, channel closed, or deadline elapsed.
                Ok(Ok(HostnameResolutionEvent::SearchTimeout(_))) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(_)) => {}
            }
        }
        Ok(addrs)
    }

    /// Browses `ty_local` (e.g. `"_ipp._tcp.local."`) on the backbone and
    /// collects the resolved services until the timeout elapses.
    async fn browse(&self, ty_local: &str) -> io::Result<Vec<ResolvedService>> {
        let rx = self
            .daemon
            .browse(ty_local)
            .map_err(|e| io::Error::other(format!("mdns-sd browse {ty_local}: {e}")))?;

        let deadline = Instant::now() + self.timeout;
        let mut found = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv_async()).await {
                Ok(Ok(ServiceEvent::ServiceResolved(rs))) => found.push(*rs),
                Ok(Ok(_)) => {}
                // Channel closed or deadline elapsed.
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = self.daemon.stop_browse(ty_local);
        Ok(found)
    }
}

/// Normalises a domain to lowercase with a single trailing dot.
fn normalize_domain(domain: &str) -> String {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{d}.")
}

/// What a DNS-SD query asks of the proxy.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// Browse a service type: `PTR` on `_app._proto.<domain>`.
    Browse { ty: String },
    /// Resolve one instance: `SRV` / `TXT` / `ANY` on
    /// `<instance>._app._proto.<domain>`.
    Instance { ty: String, instance: String },
    /// Resolve a host's addresses: `AAAA` on `<host>.<domain>` (a name that is
    /// not a service type).
    HostAddr { host: String },
}

impl Target {
    /// Parses a query name (lowercase, trailing dot) under `domain` into a
    /// browse, resolve or host-address target, or `None` if it is not a query
    /// this proxy answers.
    fn parse(qname: &str, qtype: RecordType, domain: &str) -> Option<Target> {
        let rest = qname.strip_suffix(domain)?.strip_suffix('.')?;
        if rest.is_empty() {
            return None;
        }
        let labels: Vec<&str> = rest.split('.').collect();
        let n = labels.len();
        // A service type is the last two labels, `_app._proto`.
        let is_service = n >= 2
            && (labels[n - 1] == "_tcp" || labels[n - 1] == "_udp")
            && labels[n - 2].starts_with('_');
        if !is_service {
            // Any other name is a host: answer its AAAA over mDNS.
            return matches!(qtype, RecordType::AAAA).then(|| Target::HostAddr {
                host: rest.to_owned(),
            });
        }
        let ty = format!("{}.{}", labels[n - 2], labels[n - 1]);
        if n == 2 {
            // Bare service type → browse.
            matches!(qtype, RecordType::PTR | RecordType::ANY).then_some(Target::Browse { ty })
        } else {
            // Instance name in front of the service type → resolve.
            let instance = labels[..n - 2].join(".");
            matches!(qtype, RecordType::SRV | RecordType::TXT | RecordType::ANY)
                .then_some(Target::Instance { ty, instance })
        }
    }
}

/// A resolved backbone service, domain-independent (names carry no domain
/// suffix), decoupled from `mdns-sd` so the response builder is testable.
#[derive(Debug, Clone)]
struct Found {
    /// Instance label, DNS-escaped as mDNS gave it (e.g. `"Office Printer"`).
    instance: String,
    /// Service type without domain (e.g. `"_ipp._tcp"`).
    ty: String,
    /// Host label(s) without domain (e.g. `"printer"`).
    host: String,
    port: u16,
    addrs: Vec<Ipv6Addr>,
    txt: Vec<(String, Vec<u8>)>,
}

impl Found {
    fn from_resolved(rs: &ResolvedService) -> Option<Found> {
        let ty = rs.ty_domain.strip_suffix(".local.")?.to_owned();
        let instance = rs
            .fullname
            .strip_suffix(&rs.ty_domain)?
            .strip_suffix('.')?
            .to_owned();
        let host = rs
            .host
            .strip_suffix(".local.")
            .unwrap_or_else(|| rs.host.trim_end_matches('.'))
            .to_owned();
        let addrs = rs
            .addresses
            .iter()
            .filter_map(|a| match a.to_ip_addr() {
                std::net::IpAddr::V6(v6) => Some(v6),
                std::net::IpAddr::V4(_) => None,
            })
            .collect();
        let txt = rs
            .txt_properties
            .iter()
            .map(|p| (p.key().to_owned(), p.val().unwrap_or(&[]).to_vec()))
            .collect();
        Some(Found {
            instance,
            ty,
            host,
            port: rs.port,
            addrs,
            txt,
        })
    }
}

fn name(s: &str) -> io::Result<Name> {
    Name::from_ascii(s).map_err(|e| io::Error::other(format!("bad name {s}: {e}")))
}

fn txt_rdata(f: &Found) -> io::Result<RData> {
    let entries = f.txt.iter().map(|(k, v)| {
        let mut e = k.clone().into_bytes();
        if !v.is_empty() {
            e.push(b'=');
            e.extend_from_slice(v);
        }
        e
    });
    let txt =
        rdata::TXT::try_new(entries).map_err(|e| io::Error::other(format!("TXT build: {e}")))?;
    Ok(RData::TXT(txt))
}

/// Adds a service's `SRV`, `TXT` and `AAAA` records to the additional section.
fn add_companions(
    resp: &mut Message,
    f: &Found,
    domain: &str,
    instance_name: &Name,
) -> io::Result<()> {
    let host_name = name(&format!("{}.{domain}", f.host))?;
    resp.add_additional(Record::from_rdata(
        instance_name.clone(),
        DISCOVERY_TTL,
        RData::SRV(rdata::SRV::new(0, 0, f.port, host_name.clone())),
    ));
    resp.add_additional(Record::from_rdata(
        instance_name.clone(),
        DISCOVERY_TTL,
        txt_rdata(f)?,
    ));
    for a in &f.addrs {
        resp.add_additional(Record::from_rdata(
            host_name.clone(),
            DISCOVERY_TTL,
            RData::AAAA(rdata::AAAA(*a)),
        ));
    }
    Ok(())
}

/// Builds the DNS response for `target` from the resolved backbone services,
/// translating names from `.local.` into `domain`.
fn build_response(
    id: u16,
    question: &Query,
    domain: &str,
    found: &[Found],
    target: &Target,
) -> io::Result<Vec<u8>> {
    let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
    resp.metadata.authoritative = true;
    resp.queries.push(question.clone());

    match target {
        Target::Browse { ty } => {
            for f in found.iter().filter(|f| &f.ty == ty) {
                let instance_name = name(&format!("{}.{}.{domain}", f.instance, f.ty))?;
                let ptr_owner = name(&format!("{}.{domain}", f.ty))?;
                resp.add_answer(Record::from_rdata(
                    ptr_owner,
                    DISCOVERY_TTL,
                    RData::PTR(rdata::PTR(instance_name.clone())),
                ));
                add_companions(&mut resp, f, domain, &instance_name)?;
            }
        }
        Target::Instance { ty, instance } => {
            if let Some(f) = found
                .iter()
                .find(|f| &f.ty == ty && &f.instance == instance)
            {
                let instance_name = name(&format!("{}.{}.{domain}", f.instance, f.ty))?;
                let host_name = name(&format!("{}.{domain}", f.host))?;
                let qtype = question.query_type();
                if matches!(qtype, RecordType::SRV | RecordType::ANY) {
                    resp.add_answer(Record::from_rdata(
                        instance_name.clone(),
                        DISCOVERY_TTL,
                        RData::SRV(rdata::SRV::new(0, 0, f.port, host_name.clone())),
                    ));
                }
                if matches!(qtype, RecordType::TXT | RecordType::ANY) {
                    resp.add_answer(Record::from_rdata(
                        instance_name.clone(),
                        DISCOVERY_TTL,
                        txt_rdata(f)?,
                    ));
                }
                for a in &f.addrs {
                    resp.add_additional(Record::from_rdata(
                        host_name.clone(),
                        DISCOVERY_TTL,
                        RData::AAAA(rdata::AAAA(*a)),
                    ));
                }
            }
        }
        // Host-address queries are answered by build_host_response.
        Target::HostAddr { .. } => {}
    }

    if resp.answers.is_empty() && resp.metadata.response_code == ResponseCode::NoError {
        resp.metadata.response_code = ResponseCode::NXDomain;
    }
    resp.to_vec()
        .map_err(|e| io::Error::other(format!("DNS serialize: {e}")))
}

/// Builds an `AAAA` response for a host, translating its `.local.` name into
/// `domain`.
fn build_host_response(
    id: u16,
    question: &Query,
    domain: &str,
    host: &str,
    addrs: &[Ipv6Addr],
) -> io::Result<Vec<u8>> {
    let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
    resp.metadata.authoritative = true;
    resp.queries.push(question.clone());
    let host_name = name(&format!("{host}.{domain}"))?;
    for a in addrs {
        resp.add_answer(Record::from_rdata(
            host_name.clone(),
            DISCOVERY_TTL,
            RData::AAAA(rdata::AAAA(*a)),
        ));
    }
    if resp.answers.is_empty() {
        resp.metadata.response_code = ResponseCode::NXDomain;
    }
    resp.to_vec()
        .map_err(|e| io::Error::other(format!("DNS serialize: {e}")))
}

fn empty_response(id: u16, question: Option<&Query>, rcode: ResponseCode) -> io::Result<Vec<u8>> {
    let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
    resp.metadata.authoritative = true;
    resp.metadata.response_code = rcode;
    if let Some(q) = question {
        resp.queries.push(q.clone());
    }
    resp.to_vec()
        .map_err(|e| io::Error::other(format!("DNS serialize: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::DNSClass;

    const DOMAIN: &str = "default.service.arpa.";

    fn found(instance: &str, ty: &str, host: &str, port: u16, addr: &str) -> Found {
        Found {
            instance: instance.to_owned(),
            ty: ty.to_owned(),
            host: host.to_owned(),
            port,
            addrs: vec![addr.parse().unwrap()],
            txt: vec![("path".to_owned(), b"/ipp".to_vec())],
        }
    }

    fn question(name_str: &str, qtype: RecordType) -> Query {
        let mut q = Query::query(Name::from_ascii(name_str).unwrap(), qtype);
        q.set_query_class(DNSClass::IN);
        q
    }

    #[test]
    fn parse_browse_and_instance() {
        assert_eq!(
            Target::parse("_ipp._tcp.default.service.arpa.", RecordType::PTR, DOMAIN),
            Some(Target::Browse {
                ty: "_ipp._tcp".into()
            })
        );
        assert_eq!(
            Target::parse(
                "office._ipp._tcp.default.service.arpa.",
                RecordType::SRV,
                DOMAIN
            ),
            Some(Target::Instance {
                ty: "_ipp._tcp".into(),
                instance: "office".into()
            })
        );
        // A non-service name with AAAA → host address lookup.
        assert_eq!(
            Target::parse("printer.default.service.arpa.", RecordType::AAAA, DOMAIN),
            Some(Target::HostAddr {
                host: "printer".into()
            })
        );
        // Not under the domain, or a non-service name with a non-AAAA type.
        assert_eq!(
            Target::parse("_ipp._tcp.example.com.", RecordType::PTR, DOMAIN),
            None
        );
        assert_eq!(
            Target::parse("printer.default.service.arpa.", RecordType::SRV, DOMAIN),
            None
        );
        // Wrong qtype for the shape.
        assert_eq!(
            Target::parse("_ipp._tcp.default.service.arpa.", RecordType::SRV, DOMAIN),
            None
        );
    }

    #[test]
    fn browse_response_has_ptr_and_companions() {
        let q = question("_ipp._tcp.default.service.arpa.", RecordType::PTR);
        let target = Target::Browse {
            ty: "_ipp._tcp".into(),
        };
        let f = vec![found("office", "_ipp._tcp", "printer", 631, "2001:db8::7")];
        let bytes = build_response(0x1234, &q, DOMAIN, &f, &target).unwrap();

        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.metadata.id, 0x1234);
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(msg.answers.len(), 1);
        let ptr = &msg.answers[0];
        assert_eq!(ptr.record_type(), RecordType::PTR);
        assert_eq!(ptr.name.to_ascii(), "_ipp._tcp.default.service.arpa.");
        if let RData::PTR(p) = &ptr.data {
            assert_eq!(p.0.to_ascii(), "office._ipp._tcp.default.service.arpa.");
        } else {
            panic!("expected PTR rdata");
        }
        // SRV + TXT + AAAA come along in additional, with names in the domain.
        let types: Vec<RecordType> = msg.additionals.iter().map(|r| r.record_type()).collect();
        assert!(types.contains(&RecordType::SRV));
        assert!(types.contains(&RecordType::TXT));
        assert!(types.contains(&RecordType::AAAA));
        let srv = msg
            .additionals
            .iter()
            .find(|r| r.record_type() == RecordType::SRV)
            .unwrap();
        if let RData::SRV(s) = &srv.data {
            assert_eq!(s.port, 631);
            assert_eq!(s.target.to_ascii(), "printer.default.service.arpa.");
        } else {
            panic!("expected SRV rdata");
        }
    }

    #[test]
    fn instance_resolve_answers_srv_and_txt() {
        let q = question("office._ipp._tcp.default.service.arpa.", RecordType::ANY);
        let target = Target::Instance {
            ty: "_ipp._tcp".into(),
            instance: "office".into(),
        };
        let f = vec![found("office", "_ipp._tcp", "printer", 631, "2001:db8::7")];
        let bytes = build_response(1, &q, DOMAIN, &f, &target).unwrap();
        let msg = Message::from_vec(&bytes).unwrap();
        let types: Vec<RecordType> = msg.answers.iter().map(|r| r.record_type()).collect();
        assert!(types.contains(&RecordType::SRV));
        assert!(types.contains(&RecordType::TXT));
        // AAAA for the host is in additional.
        assert!(
            msg.additionals
                .iter()
                .any(|r| r.record_type() == RecordType::AAAA)
        );
    }

    #[test]
    fn host_addr_response_has_aaaa() {
        let q = question("printer.default.service.arpa.", RecordType::AAAA);
        let a: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let b: Ipv6Addr = "2001:db8::8".parse().unwrap();
        let bytes = build_host_response(9, &q, DOMAIN, "printer", &[a, b]).unwrap();
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(msg.answers.len(), 2);
        for rec in &msg.answers {
            assert_eq!(rec.record_type(), RecordType::AAAA);
            assert_eq!(rec.name.to_ascii(), "printer.default.service.arpa.");
        }
        // No addresses → NXDOMAIN.
        let empty = build_host_response(9, &q, DOMAIN, "printer", &[]).unwrap();
        let msg = Message::from_vec(&empty).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn unknown_instance_is_nxdomain() {
        let q = question("ghost._ipp._tcp.default.service.arpa.", RecordType::SRV);
        let target = Target::Instance {
            ty: "_ipp._tcp".into(),
            instance: "ghost".into(),
        };
        let f = vec![found("office", "_ipp._tcp", "printer", 631, "2001:db8::7")];
        let bytes = build_response(2, &q, DOMAIN, &f, &target).unwrap();
        let msg = Message::from_vec(&bytes).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn domain_is_normalised() {
        assert_eq!(normalize_domain("Default.Service.Arpa"), DOMAIN);
        assert_eq!(normalize_domain("default.service.arpa."), DOMAIN);
    }
}
