//! Compact queue of completed DNS queries.
//!
//! OpenThread hands a DNS response to the callback of the query and keeps
//! nothing (`Dns::Client`, `otDnsAddressCallback` and friends); results
//! live in the caller's buffer for the duration of the callback. The
//! instance API is poll based ([`crate::Event::DnsResult`] and
//! `Instance::dns_take_result`), so the results are queued until the
//! application takes them.
//!
//! The queue stores the results variable-length encoded in one byte buffer
//! instead of as fixed-size [`DnsOutcome`] values (about 2 kB each, whatever
//! the content): an address result takes 20 to 100 bytes, a service about
//! 100. A result is decoded again when it is taken.
//!
//! Record layout: `len:u16 | query id | tag | payload`, `len` counting the
//! whole record. When a new result does not fit, the oldest results are
//! dropped until it does (as the fixed 2-slot queue did). A result larger
//! than the whole buffer becomes [`DnsError::NoBufs`]; a browse result is
//! first shortened instance by instance.

use core::net::Ipv6Addr;

use heapless::{String, Vec};
use rs_thread_dns::client::{
    AddressInfo, DnsError, MAX_ADDRS, MAX_LABEL, QueryId, ResolvedAddresses, ResolvedService,
};

use crate::dns_srp::{BrowseInstance, DnsOutcome};

const TAG_ADDRESS: u8 = 0;
const TAG_BROWSE: u8 = 1;
const TAG_SERVICE: u8 = 2;
#[cfg(feature = "srp-server")]
const TAG_RECORDS: u8 = 3;
const TAG_FAILED: u8 = 4;

/// Sink of the encoder: counts or stores bytes.
trait Sink {
    fn put(&mut self, b: &[u8]);
}

struct Count(usize);
impl Sink for Count {
    fn put(&mut self, b: &[u8]) {
        self.0 += b.len();
    }
}
impl<const N: usize> Sink for Vec<u8, N> {
    fn put(&mut self, b: &[u8]) {
        // The caller made room (sized with `Count`).
        let _ = self.extend_from_slice(b);
    }
}

fn put_addrs(s: &mut impl Sink, a: &[AddressInfo]) {
    s.put(&[a.len() as u8]);
    for i in a {
        s.put(&i.addr.octets());
        s.put(&i.ttl.to_le_bytes());
    }
}

fn put_service(s: &mut impl Sink, v: &ResolvedService) {
    s.put(&v.priority.to_le_bytes());
    s.put(&v.weight.to_le_bytes());
    s.put(&v.port.to_le_bytes());
    s.put(&v.ttl.to_le_bytes());
    s.put(&v.txt_ttl.to_le_bytes());
    s.put(&[v.host.len() as u8]);
    s.put(v.host.as_bytes());
    s.put(&(v.txt.len() as u16).to_le_bytes());
    s.put(&v.txt);
    put_addrs(s, &v.addrs);
}

/// Encode a whole record (length prefix included). `browse_n` is the
/// number of browse instances to keep.
fn put_record(s: &mut impl Sink, id: QueryId, o: &DnsOutcome, browse_n: usize, len: u16) {
    s.put(&len.to_le_bytes());
    match o {
        DnsOutcome::Address(a) => {
            s.put(&[id.0, TAG_ADDRESS]);
            put_addrs(s, &a.addrs);
        }
        DnsOutcome::Browse(b) => {
            s.put(&[id.0, TAG_BROWSE, browse_n as u8]);
            for i in b.iter().take(browse_n) {
                s.put(&[i.label.len() as u8]);
                s.put(i.label.as_bytes());
                match &i.info {
                    Some(v) => {
                        s.put(&[1]);
                        put_service(s, v);
                    }
                    None => s.put(&[0]),
                }
            }
        }
        DnsOutcome::Service(v) => {
            s.put(&[id.0, TAG_SERVICE]);
            put_service(s, v);
        }
        #[cfg(feature = "srp-server")]
        DnsOutcome::Records(m) => {
            s.put(&[id.0, TAG_RECORDS]);
            s.put(&(m.len() as u16).to_le_bytes());
            s.put(m);
        }
        DnsOutcome::Failed(e) => {
            let (c, r) = match e {
                DnsError::NotFound => (0, 0),
                DnsError::ResponseTimeout => (1, 0),
                DnsError::Rcode(r) => (2, *r),
                DnsError::Parse => (3, 0),
                DnsError::Truncated => (4, 0),
                DnsError::NoBufs => (5, 0),
                DnsError::Aborted => (6, 0),
            };
            s.put(&[id.0, TAG_FAILED, c, r]);
        }
    }
}

/// Reader over one record; every getter returns `None` past the end.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn addrs(&mut self) -> Option<Vec<AddressInfo, MAX_ADDRS>> {
        let n = self.u8()?;
        let mut v = Vec::new();
        for _ in 0..n {
            let a: [u8; 16] = self.take(16)?.try_into().ok()?;
            let ttl = self.u32()?;
            v.push(AddressInfo {
                addr: Ipv6Addr::from(a),
                ttl,
            })
            .ok()?;
        }
        Some(v)
    }
    fn service(&mut self) -> Option<ResolvedService> {
        let priority = self.u16()?;
        let weight = self.u16()?;
        let port = self.u16()?;
        let ttl = self.u32()?;
        let txt_ttl = self.u32()?;
        let n = self.u8()? as usize;
        let host = String::try_from(core::str::from_utf8(self.take(n)?).ok()?).ok()?;
        let n = self.u16()? as usize;
        let txt = Vec::from_slice(self.take(n)?).ok()?;
        let addrs = self.addrs()?;
        Some(ResolvedService {
            priority,
            weight,
            port,
            ttl,
            host,
            txt,
            txt_ttl,
            addrs,
        })
    }
}

fn decode(rec: &[u8]) -> Option<(QueryId, DnsOutcome)> {
    let mut r = Rd(rec.get(2..)?);
    let id = QueryId(r.u8()?);
    let o = match r.u8()? {
        TAG_ADDRESS => DnsOutcome::Address(ResolvedAddresses { addrs: r.addrs()? }),
        TAG_BROWSE => {
            let n = r.u8()?;
            let mut v = Vec::new();
            for _ in 0..n {
                let l = r.u8()? as usize;
                let label: String<MAX_LABEL> =
                    String::try_from(core::str::from_utf8(r.take(l)?).ok()?).ok()?;
                let info = if r.u8()? == 1 {
                    Some(r.service()?)
                } else {
                    None
                };
                v.push(BrowseInstance { label, info }).ok()?;
            }
            DnsOutcome::Browse(v)
        }
        TAG_SERVICE => DnsOutcome::Service(r.service()?),
        #[cfg(feature = "srp-server")]
        TAG_RECORDS => {
            let n = r.u16()? as usize;
            DnsOutcome::Records(Vec::from_slice(r.take(n)?).ok()?)
        }
        TAG_FAILED => {
            let c = r.u8()?;
            let rc = r.u8()?;
            DnsOutcome::Failed(match c {
                0 => DnsError::NotFound,
                1 => DnsError::ResponseTimeout,
                2 => DnsError::Rcode(rc),
                3 => DnsError::Parse,
                4 => DnsError::Truncated,
                5 => DnsError::NoBufs,
                _ => DnsError::Aborted,
            })
        }
        _ => return None,
    };
    Some((id, o))
}

/// Queue of completed queries in `N` bytes.
#[derive(Debug)]
pub(crate) struct ResultStore<const N: usize> {
    buf: Vec<u8, N>,
    count: usize,
}

impl<const N: usize> ResultStore<N> {
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            count: 0,
        }
    }

    /// Number of queued results.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Bytes in use.
    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.buf.len()
    }

    fn rec_len(&self, off: usize) -> usize {
        usize::from(u16::from_le_bytes([self.buf[off], self.buf[off + 1]]))
    }

    fn remove(&mut self, off: usize) {
        let l = self.rec_len(off);
        self.buf.copy_within(off + l.., off);
        self.buf.truncate(self.buf.len() - l);
        self.count -= 1;
    }

    /// Append a result, dropping the oldest ones if it does not fit.
    pub fn push(&mut self, id: QueryId, o: &DnsOutcome) {
        let size = |o: &DnsOutcome, n: usize| {
            let mut c = Count(0);
            put_record(&mut c, id, o, n, 0);
            c.0
        };
        let mut n = match o {
            DnsOutcome::Browse(b) => b.len(),
            _ => 0,
        };
        let mut len = size(o, n);
        let failed = DnsOutcome::Failed(DnsError::NoBufs);
        let mut o = o;
        while len > N {
            if n > 0 {
                n -= 1;
            } else {
                o = &failed;
            }
            len = size(o, n);
        }
        while self.buf.len() + len > N && self.count > 0 {
            self.remove(0);
        }
        put_record(&mut self.buf, id, o, n, len as u16);
        self.count += 1;
    }

    /// Remove and decode the record at byte offset `off`.
    fn take_at(&mut self, off: usize) -> Option<(QueryId, DnsOutcome)> {
        let l = self.rec_len(off);
        let r = decode(&self.buf[off..off + l]);
        self.remove(off);
        r
    }

    /// The oldest result.
    pub fn pop_front(&mut self) -> Option<(QueryId, DnsOutcome)> {
        while self.count > 0 {
            // A record that does not decode (cannot happen) is dropped.
            if let Some(r) = self.take_at(0) {
                return Some(r);
            }
        }
        None
    }

    /// The query id of the `n`-th queued result (0 = oldest).
    pub fn id_at(&self, n: usize) -> Option<QueryId> {
        let mut off = 0;
        for _ in 0..n.min(self.count) {
            off += self.rec_len(off);
        }
        (n < self.count).then(|| QueryId(self.buf[off + 2]))
    }

    /// The oldest result of query `id` among the first `limit` results.
    pub fn take_for(&mut self, id: QueryId, limit: usize) -> Option<DnsOutcome> {
        let mut off = 0;
        for _ in 0..self.count.min(limit) {
            if self.buf[off + 2] == id.0 {
                return self.take_at(off).map(|(_, o)| o);
            }
            off += self.rec_len(off);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn addr(n: u16) -> AddressInfo {
        AddressInfo {
            addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n),
            ttl: 300 + u32::from(n),
        }
    }

    fn addrs(k: u16) -> DnsOutcome {
        let mut a = ResolvedAddresses::default();
        for i in 0..k {
            a.addrs.push(addr(i)).unwrap();
        }
        DnsOutcome::Address(a)
    }

    fn service(txt_len: usize) -> DnsOutcome {
        DnsOutcome::Service(ResolvedService {
            priority: 1,
            weight: 2,
            port: 5683,
            ttl: 120,
            host: String::try_from("host.default.service.arpa.").unwrap(),
            txt: Vec::from_slice(&[7u8; 256][..txt_len]).unwrap(),
            txt_ttl: 60,
            addrs: Vec::from_slice(&[addr(1), addr(2)]).unwrap(),
        })
    }

    fn browse(n: usize, with_info: bool) -> DnsOutcome {
        let mut v = Vec::new();
        for i in 0..n {
            let mut label = String::new();
            let _ = core::fmt::Write::write_fmt(&mut label, format_args!("inst{i}"));
            let info = with_info.then(|| match service(200) {
                DnsOutcome::Service(s) => s,
                _ => unreachable!(),
            });
            v.push(BrowseInstance { label, info }).unwrap();
        }
        DnsOutcome::Browse(v)
    }

    #[test]
    fn sizes() {
        std::println!(
            "old queue {} B, new store {} B, DnsOutcome {} B",
            core::mem::size_of::<heapless::Deque<(QueryId, DnsOutcome), 2>>(),
            core::mem::size_of::<ResultStore<{ crate::config::DNS_RESULT_BYTES }>>(),
            core::mem::size_of::<DnsOutcome>()
        );
    }

    #[test]
    fn mixed_sizes_round_trip_in_order() {
        let mut s = ResultStore::<1024>::new();
        let items = [
            (QueryId(1), addrs(1)),
            (QueryId(2), service(100)),
            (QueryId(3), DnsOutcome::Failed(DnsError::Rcode(5))),
            (QueryId(4), addrs(4)),
            (QueryId(5), browse(2, false)),
        ];
        for (id, o) in &items {
            s.push(*id, o);
        }
        assert_eq!(s.len(), 5);
        // Compact: far below 5 fixed-size records.
        assert!(s.used() < 600, "{}", s.used());
        // Take one out of the middle, then the rest in order.
        assert_eq!(s.take_for(QueryId(3), 5), Some(items[2].1.clone()));
        assert_eq!(s.take_for(QueryId(3), 5), None);
        for i in [0, 1, 3, 4] {
            assert_eq!(s.pop_front(), Some(items[i].clone()));
        }
        assert_eq!(s.pop_front(), None);
        assert_eq!(s.used(), 0);
    }

    #[test]
    fn take_for_respects_limit() {
        let mut s = ResultStore::<1024>::new();
        s.push(QueryId(1), &addrs(1));
        s.push(QueryId(2), &addrs(2));
        assert_eq!(s.take_for(QueryId(2), 1), None);
        assert_eq!(s.take_for(QueryId(2), 2), Some(addrs(2)));
    }

    #[test]
    fn overflow_drops_oldest() {
        let mut s = ResultStore::<400>::new();
        // ~ 160 B each: two fit, the third evicts the oldest.
        s.push(QueryId(1), &service(100));
        s.push(QueryId(2), &service(100));
        assert_eq!(s.len(), 2);
        s.push(QueryId(3), &service(100));
        assert_eq!(s.len(), 2);
        assert_eq!(s.pop_front().map(|r| r.0), Some(QueryId(2)));
        assert_eq!(s.pop_front().map(|r| r.0), Some(QueryId(3)));
        // Many small ones: many more than 2 fit.
        for i in 0..10 {
            s.push(QueryId(i), &addrs(1));
        }
        assert_eq!(s.len(), 10);
    }

    #[test]
    fn oversize_becomes_nobufs_and_browse_is_shortened() {
        let mut s = ResultStore::<300>::new();
        s.push(QueryId(1), &service(256));
        assert_eq!(
            s.pop_front(),
            Some((QueryId(1), DnsOutcome::Failed(DnsError::NoBufs)))
        );
        // Four instances with full info do not fit: the first ones are kept.
        s.push(QueryId(2), &browse(4, true));
        let Some((_, DnsOutcome::Browse(b))) = s.pop_front() else {
            panic!()
        };
        assert!(!b.is_empty() && b.len() < 4);
        assert_eq!(b[0].label.as_str(), "inst0");
        assert_eq!(s.used(), 0);
    }
}
