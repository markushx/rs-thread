//! SRP advertising proxy: bridges Thread SRP registrations to backbone mDNS.
//!
//! Thread devices register services via SRP (RFC 9448) with the border router's
//! SRP server.  This module re-advertises those registrations via DNS-SD / mDNS
//! on the backbone link using the `mdns-sd` crate so that backbone hosts can
//! discover Thread devices through standard mDNS discovery.
//!
//! Additionally, a `_meshcop._udp` service is advertised so that Thread
//! Commissioning apps can find this border router.
//!
//! # Usage
//!
//! ```ignore
//! let mut proxy = SrpProxy::new();
//! proxy.start(49191).await?;
//!
//! // Feed SRP server events:
//! proxy.register(SrpService { .. }).await?;
//! proxy.unregister_host("mydevice.local.").await?;
//! ```

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mdns_sd::{DaemonEvent, Receiver, ServiceDaemon, ServiceInfo};

/// The host addresses worth advertising on the backbone: the off-mesh
/// routable ones. Link-local (`fe80::/10`), unspecified, loopback and
/// multicast addresses are dropped — a Thread SRP client in auto-address mode
/// already omits its mesh-local and link-local addresses, so what remains is
/// the set backbone hosts can actually reach (via the border router's RIO).
fn routable_addrs(addrs: &[Ipv6Addr]) -> Vec<IpAddr> {
    addrs
        .iter()
        .filter(|a| {
            !a.is_unspecified()
                && !a.is_loopback()
                && !a.is_multicast()
                && (a.segments()[0] & 0xffc0) != 0xfe80 // not link-local fe80::/10
        })
        .map(|a| IpAddr::V6(*a))
        .collect()
}

/// A service registered via Thread SRP and to be re-advertised on the backbone.
#[derive(Debug, Clone)]
pub struct SrpService {
    /// Service instance name (e.g. `"My Thread Device"`).
    pub instance_name: String,
    /// Service type without the `.local.` suffix (e.g. `"_http._tcp"`).
    pub service_type: String,
    /// Port the service listens on.
    pub port: u16,
    /// TXT record key-value pairs.
    pub txt: Vec<(String, Vec<u8>)>,
    /// Hostname of the service host (should end with `.local.`).
    pub host_name: String,
    /// IPv6 addresses for the host.
    pub host_addrs: Vec<std::net::Ipv6Addr>,
}

/// SRP advertising proxy.
///
/// Keeps the mapping from SRP host names to active mDNS service registrations.
/// Call [`start`](Self::start) once before feeding SRP events.
pub struct SrpProxy {
    /// mDNS daemon, present after `start()`.
    daemon: Option<ServiceDaemon>,
    /// Tracks the mDNS full-name for every registered service so we can
    /// unregister it on host removal.
    registered: HashMap<String, Vec<String>>,
    /// The daemon's monitor channel, from which name conflicts (RFC 6762
    /// probing renamed one of our records) are drained by
    /// [`take_name_conflicts`](Self::take_name_conflicts).
    monitor: Option<Receiver<DaemonEvent>>,
}

impl std::fmt::Debug for SrpProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrpProxy")
            .field("active_hosts", &self.registered.len())
            .finish()
    }
}

impl SrpProxy {
    /// Creates a new proxy.  Call [`start`](Self::start) to begin advertising.
    pub fn new() -> Self {
        Self {
            daemon: None,
            registered: HashMap::new(),
            monitor: None,
        }
    }

    /// Starts the mDNS daemon and advertises `_meshcop._udp` for this border
    /// router on `border_agent_port`.
    /// Starts the mDNS daemon and advertises `_meshcop._udp` with `service_name`
    /// as the instance name (e.g. `"rs-thread BorderRouter #A1B2"`).
    pub fn start(&mut self, service_name: &str, border_agent_port: u16) -> std::io::Result<()> {
        let daemon =
            ServiceDaemon::new().map_err(|e| std::io::Error::other(format!("mdns-sd: {e}")))?;
        // Watch the daemon's events so name conflicts (a probe rename) can be
        // reported back to the SRP server.
        self.monitor = daemon.monitor().ok();

        // Build the host name for DNS-SD host record from the system hostname.
        let host = std::process::Command::new("hostname")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|| "rsthread-br".to_owned());
        let host_name = format!("{host}.local.");

        let mut props = HashMap::new();
        props.insert("sb".to_string(), "0x0000".to_string());
        props.insert("vn".to_string(), "rs-thread".to_string());

        match ServiceInfo::new(
            "_meshcop._udp.local.",
            service_name,
            &host_name,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            border_agent_port,
            props,
        ) {
            Ok(info) => {
                // Let mdns-sd pick up the host's real IP addresses automatically
                // instead of relying on the UNSPECIFIED placeholder we passed.
                let info = info.enable_addr_auto();
                daemon
                    .register(info)
                    .map_err(|e| std::io::Error::other(format!("mdns-sd register meshcop: {e}")))?;
                log::info!("SrpProxy: advertised _meshcop._udp on port {border_agent_port}");
            }
            Err(e) => {
                log::warn!("SrpProxy: could not build _meshcop._udp ServiceInfo: {e}");
            }
        }

        self.daemon = Some(daemon);
        Ok(())
    }

    /// Registers or updates a service received via Thread SRP.
    ///
    /// If a service with the same instance name already exists it is first
    /// unregistered, then re-registered with the new details.
    pub fn register(&mut self, service: SrpService) -> std::io::Result<()> {
        let Some(daemon) = self.daemon.as_ref() else {
            return Err(std::io::Error::other("SrpProxy::start() not called"));
        };

        // Ensure the service type ends with `.local.`
        let svc_domain = if service.service_type.ends_with(".local.") {
            service.service_type.clone()
        } else {
            format!("{}.local.", service.service_type)
        };

        // Build TXT properties.
        let props: HashMap<String, String> = service
            .txt
            .iter()
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect();

        let host_name = if service.host_name.ends_with(".local.") {
            service.host_name.clone()
        } else {
            format!("{}.local.", service.host_name)
        };

        // Advertise the SRP-registered IPv6 addresses as the host's AAAA
        // records, so backbone resolvers can actually reach the Thread device.
        // Only the off-mesh-routable ones are published (see `routable_addrs`);
        // an empty set still registers the SRV/TXT/PTR records (no AAAA).
        let addrs = routable_addrs(&service.host_addrs);
        if addrs.is_empty() {
            log::warn!(
                "SrpProxy: {} has no routable address to advertise",
                service.instance_name
            );
        }
        let info = ServiceInfo::new(
            &svc_domain,
            &service.instance_name,
            &host_name,
            &addrs[..],
            service.port,
            props,
        )
        .map_err(|e| std::io::Error::other(format!("mdns-sd ServiceInfo: {e}")))?;

        let full_name = info.get_fullname().to_owned();

        // Remove any previous registration for the same instance.
        if let Some(old_names) = self.registered.get(&service.host_name) {
            for name in old_names.iter().filter(|n| n.as_str() == full_name) {
                let _ = daemon.unregister(name);
            }
        }

        daemon
            .register(info)
            .map_err(|e| std::io::Error::other(format!("mdns-sd register: {e}")))?;

        log::info!(
            "SrpProxy: registered {} ({}) on port {}",
            service.instance_name,
            svc_domain,
            service.port
        );

        self.registered
            .entry(service.host_name)
            .or_default()
            .push(full_name);

        Ok(())
    }

    /// Shuts down the mDNS daemon.  Call this before process exit to let the
    /// daemon send mDNS goodbye packets and stop its background thread.
    pub fn shutdown(&self) {
        if let Some(daemon) = self.daemon.as_ref()
            && let Err(e) = daemon.shutdown()
        {
            log::debug!("SrpProxy: daemon shutdown: {e}");
        }
    }

    /// Removes all services registered for `host_name` (SRP host removal or
    /// lease expiry).
    pub fn unregister_host(&mut self, host_name: &str) -> std::io::Result<()> {
        let Some(daemon) = self.daemon.as_ref() else {
            return Ok(());
        };
        if let Some(names) = self.registered.remove(host_name) {
            for name in names {
                if let Err(e) = daemon.unregister(&name) {
                    log::warn!("SrpProxy: failed to unregister {name}: {e}");
                }
            }
            log::info!("SrpProxy: unregistered host {host_name}");
        }
        Ok(())
    }

    /// Drains the name-conflict events seen since the last call: each is the
    /// original name of a record that RFC 6762 probing found already claimed on
    /// the link and that `mdns-sd` therefore renamed. The advertising proxy
    /// treats such a rename as a conflict and rejects the SRP update, rather
    /// than letting the device be advertised under a changed name.
    pub fn take_name_conflicts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(rx) = &self.monitor {
            while let Ok(ev) = rx.try_recv() {
                if let DaemonEvent::NameChange(change) = ev {
                    out.push(change.original);
                }
            }
        }
        out
    }
}

/// Whether any `conflicts` name (from [`SrpProxy::take_name_conflicts`]) refers
/// to `host_name` or to one of the service instance labels in `instances` — the
/// records of the update being advertised.
pub fn conflicts_match(conflicts: &[String], host_name: &str, instances: &[String]) -> bool {
    let strip = |s: &str| s.trim_end_matches('.').to_owned();
    let host = strip(host_name);
    conflicts.iter().any(|c| {
        let c = strip(c);
        c == host || instances.iter().any(|i| c.starts_with(&format!("{i}.")))
    })
}

impl Default for SrpProxy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicts_match_host_and_instances() {
        let conflicts = vec![
            "office._ipp._tcp.local.".to_owned(),
            "printer.local.".to_owned(),
        ];
        // Host-name conflict (trailing dot ignored).
        assert!(conflicts_match(&conflicts, "printer.local", &[]));
        // Service-instance conflict matched by its label prefix.
        assert!(conflicts_match(
            &conflicts,
            "other.local.",
            &["office".to_owned()]
        ));
        // No overlap.
        assert!(!conflicts_match(
            &conflicts,
            "other.local.",
            &["lobby".to_owned()]
        ));
        assert!(!conflicts_match(
            &[],
            "printer.local.",
            &["office".to_owned()]
        ));
    }

    #[test]
    fn routable_addrs_drops_unreachable() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let global: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let ula: Ipv6Addr = "fd11:22::9".parse().unwrap();
        let out = routable_addrs(&[ll, global, ula, Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST]);
        // Link-local, unspecified and loopback are dropped; the global and the
        // ULA (an OMR-prefixed address) survive, in order.
        assert_eq!(out, vec![IpAddr::V6(global), IpAddr::V6(ula)]);
    }

    #[test]
    fn service_info_carries_ipv6_addresses() {
        // The ServiceInfo the proxy registers must carry the routable IPv6
        // addresses as the host's records (no mDNS daemon needed to check).
        let global: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let addrs = routable_addrs(&[global, "fe80::1".parse().unwrap()]);
        let info = ServiceInfo::new(
            "_http._tcp.local.",
            "dev",
            "dev.local.",
            &addrs[..],
            8080,
            HashMap::<String, String>::new(),
        )
        .unwrap();
        assert_eq!(info.get_addresses().len(), 1);
        assert!(info.get_addresses().contains(&IpAddr::V6(global)));
    }
}
