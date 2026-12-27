//! Port of upstream `Floodgate`: requests on a gate send all but their last byte (threaded) or
//! their final frame (HTTP/2), then go out together once the gate opens.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::watch;

use crate::engine::{Job, lock};
use crate::script::SendSlot;

pub(crate) struct Gate {
    /// Requests that have not reached the gate yet; starts at 1 for the first request.
    remaining: AtomicUsize,
    /// Queued requests on this gate not yet dispatched as completed on the script thread.
    active: AtomicUsize,
    /// Requests queued on this gate; fixed once it opens.
    size: AtomicUsize,
    opening: AtomicBool,
    open: watch::Sender<bool>,
    /// Gated HTTP/2 jobs, sent as one single-packet batch when the gate opens.
    pub(crate) pending: Mutex<Vec<Job>>,
    /// Requests that came to [`Gate::seat`].
    arrived: watch::Sender<usize>,
    /// The shared slots of a threaded gate, taken all at once.
    seats: Mutex<Vec<SendSlot>>,
    seated: watch::Sender<bool>,
    /// `(ttfb_us, id)` of every answered request, for `req.order`.
    answered: Mutex<Vec<(i64, u64)>>,
}

impl Gate {
    pub(crate) fn new() -> Gate {
        Gate {
            remaining: AtomicUsize::new(1),
            active: AtomicUsize::new(1),
            size: AtomicUsize::new(1),
            opening: AtomicBool::new(false),
            open: watch::Sender::new(false),
            pending: Mutex::new(Vec::new()),
            arrived: watch::Sender::new(0),
            seats: Mutex::new(Vec::new()),
            seated: watch::Sender::new(false),
            answered: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn record_answer(&self, id: u64, ttfb_us: i64) {
        lock(&self.answered).push((ttfb_us, id));
    }

    /// Upstream `order`: how many answered requests on this gate had a lower TTFB (ties broken
    /// by id); 0 = answered first. Final once the whole gate has answered.
    pub(crate) fn rank(&self, id: u64, ttfb_us: i64) -> i64 {
        let key = (ttfb_us, id);
        lock(&self.answered).iter().filter(|&&a| a < key).count() as i64
    }

    pub(crate) fn add_waiter(&self) {
        self.remaining.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        self.size.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn finish_one(&self) {
        let _ = self
            .active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    }

    pub(crate) fn size(&self) -> usize {
        self.size.load(Ordering::SeqCst)
    }

    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Puts back a request that reached the gate but has to be sent again.
    pub(crate) fn rewait(&self) {
        self.remaining.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn remaining(&self) -> usize {
        self.remaining.load(Ordering::SeqCst)
    }

    pub(crate) fn report_ready_without_waiting(&self) {
        let _ = self
            .remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    }

    /// Counts this request as ready and waits for the gate to open. Returns at once, without
    /// counting, when the gate is already open.
    pub(crate) async fn wait_for_go(&self) {
        if self.is_open() {
            return;
        }
        let mut rx = self.open.subscribe();
        self.report_ready_without_waiting();
        let _ = rx.wait_for(|open| *open).await;
    }

    /// Waits until every request of the gate, whose size is fixed by now, is in [`Gate::seat`].
    pub(crate) async fn all_arrived(&self) {
        let size = self.size();
        let mut arrived = self.arrived.subscribe();
        let _ = arrived.wait_for(|n| *n >= size).await;
    }

    /// Hands out `slots` to the requests waiting in [`Gate::seat`].
    pub(crate) fn set_seats(&self, slots: Vec<SendSlot>) {
        *lock(&self.seats) = slots;
        self.seated.send_replace(true);
    }

    /// One of the gate's slots, once it has them; `None` when there are fewer than requests.
    pub(crate) async fn seat(&self) -> Option<SendSlot> {
        self.arrived.send_modify(|n| *n += 1);
        let _ = self.seated.subscribe().wait_for(|seated| *seated).await;
        lock(&self.seats).pop()
    }

    pub(crate) fn is_open(&self) -> bool {
        *self.open.borrow()
    }

    pub(crate) fn is_opening(&self) -> bool {
        self.opening.load(Ordering::SeqCst)
    }

    /// Fixes the size of the gate; whether this is the first call.
    pub(crate) fn set_opening(&self) -> bool {
        !self.opening.swap(true, Ordering::SeqCst)
    }

    pub(crate) fn open(&self) {
        self.open.send_replace(true);
    }
}
