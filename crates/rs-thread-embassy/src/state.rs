//! Shared state of one node: the instance, the notification state and the
//! cheap `Copy` handle.

use core::cell::{Cell, UnsafeCell};
use core::future::poll_fn;
use core::mem::MaybeUninit;
use core::ptr::addr_of_mut;
use core::task::Poll;

// embassy-sync 0.9: `RawMutex` is now a `ScopedRawMutex + ConstInit` marker;
// the scoped closure lock is `with_lock` (reachable via the supertrait bound).
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::signal::Signal;
use embassy_sync::waitqueue::{MultiWakerRegistration, WakerRegistration};
use heapless::Deque;
use rand_core::{CryptoRng, Rng};
use rs_thread_core::time::Instant;
use rs_thread_instance::{
    DiscoverResult, Event, Instance, InstanceCrypto, Rloc16, Role, UDP_SOCKETS,
    UdpSocket as RawUdpSocket,
};
use rs_thread_platform::{Clock, SettingsStore};

/// Capacity of the application event queue ([`RsThread::next_event`]).
pub const EVENT_QUEUE_LEN: usize = 16;

/// Number of tasks that can wait on one notification at the same time
/// without a spurious wake-up of the others: if more register, every
/// registered waiter is woken (it re-checks its condition and registers
/// again), so waiting stays correct for any number of tasks.
pub const WAITERS: usize = 8;

fn push_drop_oldest<T, const N: usize>(q: &mut Deque<T, N>, v: T) {
    if q.is_full() {
        let _ = q.pop_front();
    }
    let _ = q.push_back(v);
}

pub(crate) struct UdpSlot {
    pub(crate) sock: Option<RawUdpSocket>,
    pub(crate) waker: WakerRegistration,
}

pub(crate) struct State<S, C: InstanceCrypto, R> {
    pub(crate) inst: Instance<S, C, R>,
    generation: u32,
    /// The last seen [`SettingsStore::change_count`].
    settings_changes: u32,
    changed: MultiWakerRegistration<WAITERS>,
    events: Deque<Event, EVENT_QUEUE_LEN>,
    event_waiters: MultiWakerRegistration<WAITERS>,
    pub(crate) tx_waiters: MultiWakerRegistration<WAITERS>,
    pub(crate) udp: [UdpSlot; UDP_SOCKETS],
    /// Waiters of the async request wrappers ([`crate::requests`]): woken on
    /// every state event and when `req_deadline` passes.
    pub(crate) req_waiters: MultiWakerRegistration<WAITERS>,
    /// The earliest timeout of a pending request (`run` wakes at it).
    pub(crate) req_deadline: Option<Instant>,
    /// The last Joiner result, `None` while joining or before a join.
    #[cfg(feature = "joiner")]
    pub(crate) joiner_result: Option<Result<(), rs_thread_core::Error>>,
    #[cfg(feature = "ping")]
    pub(crate) ping_seq: u16,
    /// Results of the running discovery scan (`None`: done).
    pub(crate) disc_q: Deque<Option<DiscoverResult>, 16>,
    /// Results of the running energy scan (`None`: done).
    pub(crate) energy_q: Deque<Option<(u8, i8)>, 32>,
    /// A transmit / energy scan was started by `run` but its future was
    /// dropped before the result was reported.
    pub(crate) interrupted: bool,
}

impl<S: SettingsStore, C: InstanceCrypto, R: Rng + CryptoRng> State<S, C, R> {
    /// Move the instance events into the notification state and wake the
    /// waiters.
    pub(crate) fn drain(&mut self) {
        let mut changed = false;
        while let Some(ev) = self.inst.poll_event() {
            #[cfg(feature = "joiner")]
            if let Event::JoinerResult(r) = ev {
                self.joiner_result = Some(r);
            }
            match ev {
                Event::DiscoverResult(r) => push_drop_oldest(&mut self.disc_q, Some(r)),
                Event::DiscoverDone => push_drop_oldest(&mut self.disc_q, None),
                Event::EnergyScanResult { channel, max_rssi } => {
                    push_drop_oldest(&mut self.energy_q, Some((channel, max_rssi)));
                }
                Event::EnergyScanDone => push_drop_oldest(&mut self.energy_q, None),
                _ => {}
            }
            if matches!(ev, Event::UdpReadable(_)) {
                // Handled by the per-socket wakers below (the instance
                // queue may drop events, the sockets' queues do not).
                continue;
            }
            changed = true;
            if self.events.is_full() {
                let _ = self.events.pop_front();
            }
            let _ = self.events.push_back(ev);
        }
        let sc = self.inst.settings().change_count();
        if sc != self.settings_changes {
            self.settings_changes = sc;
            changed = true;
        }
        if changed {
            self.generation = self.generation.wrapping_add(1);
            self.changed.wake();
            self.event_waiters.wake();
            self.req_waiters.wake();
        }
        for slot in &mut self.udp {
            if let Some(s) = slot.sock
                && self.inst.udp_has_data(s).unwrap_or(false)
            {
                slot.waker.wake();
            }
        }
    }
}

/// The state behind the raw mutex `M`: like `Mutex<M, RefCell<T>>`, but the
/// value can be initialised in place ([`Resources::init`]).
struct Guarded<M: RawMutex, T> {
    raw: M,
    busy: Cell<bool>,
    data: UnsafeCell<T>,
}

// SAFETY: access to `data` is serialised by the raw mutex (as in embassy's
// `Mutex`), `busy` is only touched inside it.
#[allow(unsafe_code)]
unsafe impl<M: RawMutex + Sync + Send, T: Send> Sync for Guarded<M, T> {}
// SAFETY: as embassy's `Mutex`.
#[allow(unsafe_code)]
unsafe impl<M: RawMutex + Send, T: Send> Send for Guarded<M, T> {}

/// The storage of one Thread node: the [`Instance`], the clock and the
/// notification state. Create it once (in a `static`, `StaticCell` or on the
/// stack), then make an [`RsThread`] handle with [`RsThread::new`].
///
/// The instance is tens of kB: on a small target build the whole thing in
/// place with [`Resources::init`] (no stack temporary of that size) instead
/// of [`Resources::new`].
///
/// Type parameters: `M` the raw mutex, `K` the [`Clock`], `S` / `C` / `R` as
/// in [`Instance`].
pub struct Resources<M: RawMutex, K, S, C: InstanceCrypto, R> {
    clock: K,
    state: Guarded<M, State<S, C, R>>,
    kick: Signal<M, ()>,
}

impl<M: RawMutex, K, S, C: InstanceCrypto, R> core::fmt::Debug for Resources<M, K, S, C, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Resources").finish_non_exhaustive()
    }
}

impl<M: RawMutex, K: Clock, S, C: InstanceCrypto, R> Resources<M, K, S, C, R> {
    /// Wrap an initialized instance. `clock` is the time source for the API
    /// calls (the driver's [`Alarm`](rs_thread_platform::Alarm) must run on
    /// the same time base).
    ///
    /// This moves the instance (tens of kB) through the stack; use
    /// [`init`](Self::init) on small targets.
    pub fn new(instance: Instance<S, C, R>, clock: K) -> Self {
        let mut slot = MaybeUninit::<Self>::uninit();
        Self::init(&mut slot, clock, |i| {
            i.write(instance);
        });
        // SAFETY: `init` initialised the whole value.
        #[allow(unsafe_code)]
        unsafe {
            slot.assume_init()
        }
    }

    /// Initialise the resources in place in `slot` (a `StaticCell` or a
    /// `static`). `init_instance` initialises the instance in its final
    /// location, typically with [`Instance::init`]:
    ///
    /// ```ignore
    /// let res = Resources::init(RES.uninit(), clock, |slot| {
    ///     Instance::init(slot, config, settings, crypto, rng);
    /// });
    /// ```
    ///
    /// `init_instance` must initialise its argument completely.
    #[allow(unsafe_code)]
    pub fn init(
        slot: &mut MaybeUninit<Self>,
        clock: K,
        init_instance: impl FnOnce(&mut MaybeUninit<Instance<S, C, R>>),
    ) -> &mut Self {
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid for writes of `Self`; every field is written
        // exactly once and `init_instance` initialises the instance (its
        // contract) before the value is used.
        unsafe {
            addr_of_mut!((*p).clock).write(clock);
            addr_of_mut!((*p).kick).write(Signal::new());
            let g = addr_of_mut!((*p).state);
            addr_of_mut!((*g).raw).write(M::INIT);
            addr_of_mut!((*g).busy).write(Cell::new(false));
            let s: *mut State<S, C, R> = UnsafeCell::raw_get(addr_of_mut!((*g).data));
            init_instance(&mut *(addr_of_mut!((*s).inst) as *mut MaybeUninit<Instance<S, C, R>>));
            addr_of_mut!((*s).generation).write(0);
            addr_of_mut!((*s).settings_changes).write(0);
            addr_of_mut!((*s).changed).write(MultiWakerRegistration::new());
            addr_of_mut!((*s).events).write(Deque::new());
            addr_of_mut!((*s).event_waiters).write(MultiWakerRegistration::new());
            addr_of_mut!((*s).tx_waiters).write(MultiWakerRegistration::new());
            addr_of_mut!((*s).udp).write(core::array::from_fn(|_| UdpSlot {
                sock: None,
                waker: WakerRegistration::new(),
            }));
            addr_of_mut!((*s).req_waiters).write(MultiWakerRegistration::new());
            addr_of_mut!((*s).req_deadline).write(None);
            #[cfg(feature = "joiner")]
            addr_of_mut!((*s).joiner_result).write(None);
            #[cfg(feature = "ping")]
            addr_of_mut!((*s).ping_seq).write(0);
            addr_of_mut!((*s).disc_q).write(Deque::new());
            addr_of_mut!((*s).energy_q).write(Deque::new());
            addr_of_mut!((*s).interrupted).write(false);
            &mut *p
        }
    }

    /// Take the instance back (e.g. to reuse its settings for a restart).
    pub fn into_instance(self) -> Instance<S, C, R> {
        self.state.data.into_inner().inst
    }

    pub(crate) fn clock(&self) -> &K {
        &self.clock
    }

    pub(crate) fn kick(&self) -> &Signal<M, ()> {
        &self.kick
    }

    pub(crate) fn lock<T>(&self, f: impl FnOnce(&mut State<S, C, R>) -> T) -> T {
        self.state.raw.with_lock(|| {
            assert!(!self.state.busy.replace(true), "already borrowed");
            struct Release<'a>(&'a Cell<bool>);
            impl Drop for Release<'_> {
                fn drop(&mut self) {
                    self.0.set(false);
                }
            }
            let _release = Release(&self.state.busy);
            // SAFETY: the raw mutex and the `busy` flag make this the only
            // reference to the data (a re-entrant call panics above).
            #[allow(unsafe_code)]
            f(unsafe { &mut *self.state.data.get() })
        })
    }
}

/// A cheap `Copy` handle on a [`Resources`].
pub struct RsThread<'a, M: RawMutex, K, S, C: InstanceCrypto, R> {
    pub(crate) res: &'a Resources<M, K, S, C, R>,
}

impl<M: RawMutex, K, S, C: InstanceCrypto, R> Clone for RsThread<'_, M, K, S, C, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: RawMutex, K, S, C: InstanceCrypto, R> Copy for RsThread<'_, M, K, S, C, R> {}

impl<M: RawMutex, K, S, C: InstanceCrypto, R> core::fmt::Debug for RsThread<'_, M, K, S, C, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsThread").finish_non_exhaustive()
    }
}

impl<'a, M, K, S, C, R> RsThread<'a, M, K, S, C, R>
where
    M: RawMutex,
    K: Clock,
    S: SettingsStore,
    C: InstanceCrypto,
    R: Rng + CryptoRng,
{
    /// A handle on `resources`.
    pub fn new(resources: &'a Resources<M, K, S, C, R>) -> Self {
        Self { res: resources }
    }

    /// The current time of the node's clock.
    pub fn now(&self) -> Instant {
        self.res.clock.now()
    }

    /// Synchronous access to the whole [`Instance`] API, with the current
    /// time. The driver is woken afterwards (so a new deadline or a queued
    /// transmission is picked up) and the instance events are published to
    /// the waiters.
    ///
    /// Keep `f` short: it runs with the node locked (in a critical section
    /// for `CriticalSectionRawMutex`). Calling another method of the handle
    /// from inside `f` panics.
    pub fn with<T>(&self, f: impl FnOnce(&mut Instance<S, C, R>, Instant) -> T) -> T {
        let now = self.res.clock.now();
        let out = self.res.lock(|s| {
            let out = f(&mut s.inst, now);
            s.drain();
            out
        });
        self.res.kick.signal(());
        out
    }

    /// Start Thread (see [`Instance::thread_start`]); enables the IPv6
    /// interface first.
    pub fn thread_start(&self) -> rs_thread_core::Result<()> {
        self.with(|i, now| {
            i.ip6_set_enabled(true);
            i.thread_start(now)
        })
    }

    /// Start Thread and become the leader of a new partition at once (see
    /// [`Instance::become_leader`]); enables the IPv6 interface first.
    #[cfg(feature = "ftd")]
    pub fn become_leader(&self) -> rs_thread_core::Result<()> {
        self.with(|i, now| {
            i.ip6_set_enabled(true);
            i.become_leader(now)
        })
    }

    /// Stop Thread (see [`Instance::thread_stop`]).
    pub fn thread_stop(&self) {
        self.with(|i, _| i.thread_stop());
    }

    /// Set the Active Dataset (see [`Instance::set_active_dataset`]).
    pub fn set_active_dataset(
        &self,
        dataset: &rs_thread_instance::Dataset,
    ) -> rs_thread_core::Result<()> {
        self.with(|i, now| i.set_active_dataset(dataset, now))
    }

    /// Subscribe to a multicast address (see
    /// [`Instance::subscribe_multicast`]); already subscribed is not an error.
    pub fn join_multicast(&self, addr: core::net::Ipv6Addr) -> rs_thread_core::Result<()> {
        match self.with(|i, _| i.subscribe_multicast(addr)) {
            Err(rs_thread_core::Error::Already) => Ok(()),
            r => r,
        }
    }

    /// Leave a multicast address (see [`Instance::unsubscribe_multicast`]).
    pub fn leave_multicast(&self, addr: core::net::Ipv6Addr) -> rs_thread_core::Result<()> {
        self.with(|i, _| i.unsubscribe_multicast(addr))
    }

    /// The current Thread role.
    pub fn role(&self) -> Role {
        self.res.lock(|s| s.inst.role())
    }

    /// The current RLOC16.
    pub fn rloc16(&self) -> Rloc16 {
        self.res.lock(|s| s.inst.rloc16())
    }

    /// The notification generation: incremented on every state event. Use
    /// with [`wait_changed_after`](Self::wait_changed_after) for a loop
    /// without a lost wake-up.
    pub fn generation(&self) -> u32 {
        self.res.lock(|s| s.generation)
    }

    /// Wait until the node's state changes (role, RLOC16, partition,
    /// addresses, Network Data, datasets, child / router table, joiner,
    /// clients, ...: any [`Event`] except UDP readiness).
    ///
    /// Any number of tasks can wait at once; all are woken. Changes before
    /// the first poll of the returned future are not reported: check the
    /// state, then wait (or use [`wait_changed_after`](Self::wait_changed_after)
    /// with a generation read before the check).
    pub async fn wait_changed(&self) {
        let g = self.generation();
        self.wait_changed_after(g).await;
    }

    /// Wait until [`generation`](Self::generation) differs from `generation`.
    pub async fn wait_changed_after(&self, generation: u32) {
        poll_fn(|cx| {
            self.res.lock(|s| {
                if s.generation != generation {
                    Poll::Ready(())
                } else {
                    s.changed.register(cx.waker());
                    Poll::Pending
                }
            })
        })
        .await;
    }

    /// The next application [`Event`] (OpenThread: the state-changed, UDP
    /// excluded, ICMP, joiner and client result callbacks).
    ///
    /// The queue holds [`EVENT_QUEUE_LEN`] events. If the application falls
    /// behind, the oldest events are dropped (the instance queue behaves the
    /// same and coalesces its own events). Several tasks may call this; each
    /// event goes to one of them. Use [`wait_changed`](Self::wait_changed)
    /// when only "something changed" matters.
    pub async fn next_event(&self) -> Event {
        poll_fn(|cx| {
            self.res.lock(|s| match s.events.pop_front() {
                Some(e) => Poll::Ready(e),
                None => {
                    s.event_waiters.register(cx.waker());
                    Poll::Pending
                }
            })
        })
        .await
    }
}
