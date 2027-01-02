use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use concord_common::Address;
use concord_common::sync::lock;
use tokio::sync::mpsc;
use tokio::time::Instant;

const QUEUE: usize = 64;
const DEFRAG_TTL: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 512;
const MAX_DEFRAG_ENTRIES: usize = 128;
const MAX_DEFRAG_BYTES: usize = 512 * 1024;

type DefragKey = (u32, u16);

/// Connection-level budgets enforced by [`Sessions`].
struct SessionLimits {
    max_sessions: usize,
    max_defrag_entries: usize,
    max_defrag_bytes: usize,
    max_packet_bytes: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        SessionLimits {
            max_sessions: MAX_SESSIONS,
            max_defrag_entries: MAX_DEFRAG_ENTRIES,
            max_defrag_bytes: MAX_DEFRAG_BYTES,
            max_packet_bytes: usize::from(u16::MAX),
        }
    }
}

/// Heap bytes owned by a stored fragment destination address.
fn heap_bytes(addr: &Address) -> usize {
    match addr {
        Address::Domain(host, _) if host.is_heap_allocated() => host.capacity(),
        Address::Domain(..) | Address::Socket(_) => 0,
    }
}

/// `addr` counts only on the first piece of a datagram.
pub struct Fragment {
    pub packet: u16,
    pub index: u8,
    pub total: u8,
    pub addr: Option<Address>,
    pub data: Bytes,
}

struct Pending {
    total: u8,
    pieces: Vec<(u8, Bytes)>,
    payload_bytes: usize,
    addr: Option<Address>,
    touched: Instant,
}

/// What one more piece costs against the byte budget. Each is charged two slots because a growing
/// `Vec` can hold as many spare slots as used ones.
fn piece_cost(part: &Fragment) -> usize {
    let addr = part.addr.as_ref().filter(|_| part.index == 0);
    2 * size_of::<(u8, Bytes)>() + part.data.len() + addr.map_or(0, heap_bytes)
}

impl Pending {
    fn held(&self) -> usize {
        size_of::<Self>()
            + self.pieces.len() * 2 * size_of::<(u8, Bytes)>()
            + self.payload_bytes
            + self.addr.as_ref().map_or(0, heap_bytes)
    }

    fn push(&mut self, part: Fragment) {
        if part.index == 0 {
            self.addr = part.addr;
        }
        self.payload_bytes += part.data.len();
        // A slice would keep the whole receive buffer alive.
        self.pieces
            .push((part.index, Bytes::copy_from_slice(&part.data)));
    }

    fn assemble(mut self) -> Option<(Address, Bytes)> {
        if self.payload_bytes == 0 {
            return None;
        }
        self.pieces.sort_unstable_by_key(|(index, _)| *index);
        let mut whole = Vec::with_capacity(self.payload_bytes);
        for (_, piece) in &self.pieces {
            whole.extend_from_slice(piece);
        }
        self.addr.map(|addr| (addr, Bytes::from(whole)))
    }
}

struct Entry {
    generation: u64,
    queue: mpsc::Sender<(Address, Bytes)>,
}

struct State {
    sessions: HashMap<u32, Entry>,
    pending: HashMap<DefragKey, Pending>,
    next_generation: u64,
    closed: bool,
}

impl State {
    fn evict(&mut self, id: u32) {
        if self.sessions.remove(&id).is_some() {
            self.pending.retain(|&(session, _), _| session != id);
        }
    }

    /// Stores one piece and takes out the packet it completes.
    fn reassemble(
        &mut self,
        key: DefragKey,
        part: Fragment,
        limits: &SessionLimits,
    ) -> Option<Pending> {
        let total = part.total;
        if part.index >= total {
            return None;
        }
        let now = Instant::now();
        let mut held = 0;
        self.pending.retain(|&id, entry| {
            let keep = now.duration_since(entry.touched) < DEFRAG_TTL
                && (id != key || entry.total == total);
            if keep {
                held += entry.held();
            }
            keep
        });
        let mut need = piece_cost(&part);
        let mut own = 0;
        if let Some(entry) = self.pending.get_mut(&key) {
            entry.touched = now;
            if entry.pieces.iter().any(|(index, _)| *index == part.index) {
                return None;
            }
            if entry.payload_bytes + part.data.len() > limits.max_packet_bytes {
                self.pending.remove(&key);
                return None;
            }
            own = entry.held();
        } else {
            need += size_of::<Pending>();
        }
        if own + need > limits.max_defrag_bytes {
            return None;
        }
        // A lossy link leaves packets that never complete, so the stalest give way to progress.
        while held + need > limits.max_defrag_bytes
            || (own == 0 && self.pending.len() >= limits.max_defrag_entries)
        {
            let others = self.pending.iter().filter(|(id, _)| **id != key);
            let (&stalest, _) = others.min_by_key(|(_, entry)| entry.touched)?;
            held -= self.pending.remove(&stalest)?.held();
        }
        let entry = self.pending.entry(key).or_insert_with(|| Pending {
            total,
            pieces: Vec::new(),
            payload_bytes: 0,
            addr: None,
            touched: now,
        });
        entry.push(part);
        if entry.pieces.len() < usize::from(total) {
            return None;
        }
        self.pending.remove(&key)
    }
}

trait SessionOwner: Send + Sync {
    fn remove_instance(&self, id: u32, generation: u64);
}

#[derive(Clone)]
pub struct Registration {
    owner: Weak<dyn SessionOwner>,
    id: u32,
    generation: u64,
}

impl Registration {
    /// Gives the id up unless a later session holds it. What the inbox has queued stays readable.
    pub fn release(&self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.remove_instance(self.id, self.generation);
        }
    }
}

pub struct Inbox {
    rx: mpsc::Receiver<(Address, Bytes)>,
    registration: Registration,
}

impl Inbox {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Address, Bytes)>> {
        self.rx.poll_recv(cx)
    }

    pub fn registration(&self) -> Registration {
        self.registration.clone()
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        self.registration.release();
    }
}

struct SessionsInner {
    state: Mutex<State>,
    limits: SessionLimits,
}

impl SessionOwner for SessionsInner {
    fn remove_instance(&self, id: u32, generation: u64) {
        let mut state = lock(&self.state);
        if state
            .sessions
            .get(&id)
            .is_some_and(|e| e.generation == generation)
        {
            state.evict(id);
        }
    }
}

pub struct Sessions {
    inner: Arc<SessionsInner>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::with_limits(SessionLimits::default())
    }
}

impl Sessions {
    /// Uses the default connection budgets with a protocol-specific packet limit.
    pub fn new(max_packet_bytes: usize) -> Self {
        Self::with_limits(SessionLimits {
            max_packet_bytes,
            ..SessionLimits::default()
        })
    }

    fn with_limits(limits: SessionLimits) -> Self {
        Sessions {
            inner: Arc::new(SessionsInner {
                state: Mutex::new(State {
                    sessions: HashMap::new(),
                    pending: HashMap::new(),
                    next_generation: 1,
                    closed: false,
                }),
                limits,
            }),
        }
    }

    /// Opens a session under the id `pick` returns; `pick` is told which ids are taken.
    pub fn register(
        &self,
        pick: impl FnOnce(&dyn Fn(u32) -> bool) -> Option<u32>,
    ) -> Option<(u32, Inbox)> {
        let mut state = lock(&self.inner.state);
        if state.closed {
            return None;
        }
        let id = pick(&|id| state.sessions.contains_key(&id))?;
        if state.sessions.contains_key(&id)
            || state.sessions.len() >= self.inner.limits.max_sessions
        {
            return None;
        }
        let generation = state.next_generation;
        state.next_generation += 1;
        let (queue, rx) = mpsc::channel(QUEUE);
        state.sessions.insert(id, Entry { generation, queue });
        let owner: Weak<dyn SessionOwner> =
            Arc::downgrade(&(Arc::clone(&self.inner) as Arc<dyn SessionOwner>));
        Some((
            id,
            Inbox {
                rx,
                registration: Registration {
                    owner,
                    id,
                    generation,
                },
            },
        ))
    }

    /// Removes the current session registered under `id` (protocol-level Dissociate).
    pub fn remove(&self, id: u32) {
        lock(&self.inner.state).evict(id);
    }

    /// Closes admission and clears all active sessions and pending fragments atomically.
    pub fn close(&self) {
        let mut state = lock(&self.inner.state);
        state.closed = true;
        state.sessions.clear();
        state.pending.clear();
    }

    pub fn deliver(&self, id: u32, part: Fragment) {
        let limits = &self.inner.limits;
        if part.data.len() > limits.max_packet_bytes {
            return;
        }
        let mut state = lock(&self.inner.state);
        let Some(queue) = state.sessions.get(&id).map(|e| e.queue.clone()) else {
            return;
        };
        let whole = if part.total <= 1 {
            drop(state);
            part.addr.map(|addr| (addr, part.data))
        } else {
            let done = state.reassemble((id, part.packet), part, limits);
            drop(state);
            done.and_then(Pending::assemble)
        };
        if let Some(whole) = whole {
            let _ = queue.try_send(whole);
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit tests"
)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Barrier;

    use super::*;

    async fn recv(inbox: &mut Inbox) -> Option<(Address, Bytes)> {
        poll_fn(|cx| inbox.poll_recv(cx)).await
    }

    /// Never waits: a datagram that was not reassembled fails the test instead of hanging it.
    fn queued(inbox: &mut Inbox) -> Option<(Address, Bytes)> {
        match inbox.poll_recv(&mut Context::from_waker(std::task::Waker::noop())) {
            Poll::Ready(item) => item,
            Poll::Pending => None,
        }
    }

    fn held(sessions: &Sessions) -> usize {
        lock(&sessions.inner.state)
            .pending
            .values()
            .map(Pending::held)
            .sum()
    }

    fn pending(sessions: &Sessions) -> usize {
        lock(&sessions.inner.state).pending.len()
    }

    fn registered(sessions: &Sessions) -> usize {
        lock(&sessions.inner.state).sessions.len()
    }

    fn piece_id(
        packet: u16,
        index: u8,
        total: u8,
        addr: Option<&'static str>,
        data: &'static [u8],
    ) -> Fragment {
        Fragment {
            packet,
            index,
            total,
            addr: addr.map(|host| Address::new(host, 53)),
            data: Bytes::from_static(data),
        }
    }

    fn piece(index: u8, total: u8, addr: Option<&'static str>, data: &'static [u8]) -> Fragment {
        piece_id(9, index, total, addr, data)
    }

    #[tokio::test]
    async fn fragments_join_in_any_order_and_the_first_names_the_address() {
        let sessions = Sessions::default();
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece(2, 3, Some("c"), b"cc"));
        sessions.deliver(id, piece(1, 3, None, b"bb"));
        sessions.deliver(id, piece(2, 3, Some("z"), b"zz"));
        sessions.deliver(id, piece(0, 3, Some("a"), b"aa"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn single_packet_respects_max_packet_bytes_and_stray_index_is_dropped() {
        let sessions = Sessions::new(4);
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Single packet within limit passes through zero-copy without touching defrag.
        let backing = Bytes::from(vec![b'x'; 4]);
        let ptr = backing.as_ptr();
        sessions.deliver(
            id,
            Fragment {
                packet: 1,
                index: 0,
                total: 1,
                addr: Some(Address::new("a", 53)),
                data: backing,
            },
        );
        let (addr, got) = recv(&mut inbox).await.unwrap();
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(got.as_ptr(), ptr);

        // Single packet exceeding max_packet_bytes is rejected on the common path.
        sessions.deliver(id, piece(0, 1, Some("a"), b"12345"));
        // Stray fragment index >= total is dropped.
        sessions.deliver(id, piece(2, 2, Some("a"), b"x"));
        // All-empty fragmented datagram is dropped.
        sessions.deliver(id, piece_id(2, 0, 2, Some("a"), b""));
        sessions.deliver(id, piece_id(2, 1, 2, None, b""));

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn a_session_gets_its_datagrams_and_a_taken_id_is_skipped() {
        let sessions = Sessions::default();
        let (first, mut a) = sessions.register(|taken| (!taken(1)).then_some(1)).unwrap();
        let (second, mut b) = sessions
            .register(|taken| (1..).find(|id| !taken(*id)))
            .unwrap();
        assert_eq!((first, second), (1, 2));
        sessions.deliver(second, piece(0, 1, Some("b"), b"hi"));
        let (addr, data) = recv(&mut b).await.unwrap();
        assert_eq!((addr, &data[..]), (Address::new("b", 53), &b"hi"[..]));
        sessions.close();
        assert!(recv(&mut a).await.is_none());
    }

    #[tokio::test]
    async fn session_quota_enforces_cap_releases_and_readmits() {
        let sessions = Sessions::with_limits(SessionLimits {
            max_sessions: 2,
            ..SessionLimits::default()
        });
        assert_eq!(sessions.inner.limits.max_sessions, 2);
        let (_, inbox1) = sessions.register(|_| Some(1)).unwrap();
        let (_, inbox2) = sessions.register(|_| Some(2)).unwrap();
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(registered(&sessions), 2);

        // Dropping an Inbox releases its exact slot and returns quota.
        drop(inbox1);
        assert_eq!(registered(&sessions), 1);
        let (_, _inbox3) = sessions.register(|_| Some(3)).unwrap();
        assert_eq!(registered(&sessions), 2);

        drop(inbox2);
        assert_eq!(registered(&sessions), 1);
        sessions.close();
        assert_eq!(registered(&sessions), 0);
    }

    #[tokio::test]
    async fn close_atomically_blocks_concurrent_register_and_zeros_all_quotas() {
        let sessions = Arc::new(Sessions::default());
        let (id, _inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece_id(10, 0, 3, Some("a"), b"hello"));

        let ready = Arc::new(Barrier::new(2));
        let after_close = Arc::new(Barrier::new(2));
        let s_worker = Arc::clone(&sessions);
        let r_worker = Arc::clone(&ready);
        let a_worker = Arc::clone(&after_close);

        let handle = std::thread::spawn(move || {
            r_worker.wait();
            a_worker.wait();
            // Simulate a late handle_uni task arriving at register/deliver right after close().
            let reg = s_worker.register(|_| Some(2));
            s_worker.deliver(1, piece_id(10, 1, 3, None, b"world"));
            reg.is_none()
        });

        ready.wait();
        sessions.close();
        after_close.wait();
        assert!(handle.join().unwrap(), "register after close must fail");
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(registered(&sessions), 0);
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn recreated_session_inherits_neither_fragments_nor_inbox_release() {
        let sessions = Sessions::default();
        let (_, old_inbox) = sessions.register(|_| Some(7)).unwrap();
        sessions.deliver(7, piece(0, 2, Some("old"), b"old"));
        sessions.remove(7);
        let (_, mut new_inbox) = sessions.register(|_| Some(7)).unwrap();

        drop(old_inbox);
        sessions.deliver(7, piece(1, 2, None, b"live"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(new_inbox.poll_recv(&mut cx).is_pending());

        sessions.deliver(7, piece(0, 2, Some("ok"), b"still "));
        let Poll::Ready(Some((addr, data))) = new_inbox.poll_recv(&mut cx) else {
            panic!("recreated session did not receive its datagram");
        };
        assert_eq!(
            (addr, &data[..]),
            (Address::new("ok", 53), &b"still live"[..])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_packets_expire_across_sessions_and_leave_with_theirs() {
        let sessions = Sessions::with_limits(SessionLimits {
            max_sessions: 4,
            max_defrag_entries: 2,
            max_defrag_bytes: 16 * 1024,
            max_packet_bytes: 4096,
        });
        let (s1, mut i1) = sessions.register(|_| Some(1)).unwrap();
        let (s2, _i2) = sessions.register(|_| Some(2)).unwrap();

        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"));
        sessions.deliver(s2, piece_id(1, 0, 2, Some("b"), b"bb"));
        assert_eq!(pending(&sessions), 2);

        // Duplicate fragment at 8s refreshes s1's idle deadline (matching upstream WithUpdateAgeOnGet),
        // while s2 remains untouched since t=0.
        tokio::time::advance(Duration::from_secs(8)).await;
        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"));

        // At 11s (> DEFRAG_TTL = 10s), untouched s2 expires while s1 stays alive until t=18s.
        tokio::time::advance(Duration::from_secs(3)).await;
        sessions.deliver(s1, piece_id(3, 0, 2, Some("d"), b"hi"));
        assert_eq!(pending(&sessions), 2);
        sessions.deliver(s1, piece_id(3, 1, 2, None, b"!"));
        let (addr, data) = queued(&mut i1).unwrap();
        assert_eq!((addr, &data[..]), (Address::new("d", 53), &b"hi!"[..]));
        assert_eq!(pending(&sessions), 1);

        // At 18s (10s after s1's t=8s refresh), s1's incomplete entry also expires.
        tokio::time::advance(Duration::from_secs(7)).await;
        sessions.deliver(s1, piece_id(4, 0, 2, Some("e"), b"part"));
        assert_eq!(pending(&sessions), 1);
        assert!(held(&sessions) > 0);
        // Removing a session purges its pending fragments and returns all quotas.
        sessions.remove(s1);
        assert!(recv(&mut i1).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fragments_with_per_piece_gap_under_ttl_reassemble_past_total_ttl() {
        let sessions = Sessions::default();
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Each inter-fragment gap (6s) is under DEFRAG_TTL (10s), while total duration (12s) exceeds it.
        sessions.deliver(sid, piece_id(7, 0, 3, Some("slow"), b"aa"));
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 1, 3, None, b"bb"));
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 2, 3, None, b"cc"));

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("slow", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);

        // A gap reaching DEFRAG_TTL still expires the incomplete packet and releases its quotas.
        sessions.deliver(sid, piece_id(8, 0, 3, Some("late"), b"xx"));
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(8, 1, 3, None, b"yy"));
        tokio::time::advance(DEFRAG_TTL).await;
        sessions.deliver(sid, piece_id(8, 2, 3, None, b"zz"));
        assert_eq!(pending(&sessions), 1);

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_drops_its_stalest_packet_for_a_new_one() {
        let sessions = Sessions::default();
        let (lossy, _inbox) = sessions.register(|_| Some(1)).unwrap();
        let (sid, mut inbox) = sessions.register(|_| Some(2)).unwrap();
        for packet in 0..128 {
            sessions.deliver(lossy, piece_id(packet, 0, 2, Some("a"), b"lost"));
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        sessions.deliver(lossy, piece_id(0, 0, 2, Some("a"), b"lost"));
        assert_eq!(pending(&sessions), 128);

        sessions.deliver(sid, piece_id(1, 0, 2, Some("b"), b"he"));
        sessions.deliver(sid, piece_id(1, 1, 2, None, b"re"));
        let (_, data) = queued(&mut inbox).unwrap();
        assert_eq!(&data[..], b"here");
        let state = lock(&sessions.inner.state);
        assert_eq!(state.pending.len(), 127);
        assert!(!state.pending.contains_key(&(lossy, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_byte_budget_makes_room_for_new_and_held_packets() {
        const BIG: &[u8] = &[0; 30_000];
        let sessions = Sessions::default();
        let (lossy, _inbox) = sessions.register(|_| Some(1)).unwrap();
        let (sid, mut inbox) = sessions.register(|_| Some(2)).unwrap();
        sessions.deliver(sid, piece_id(1, 0, 2, Some("b"), BIG));
        for packet in 0..16 {
            tokio::time::advance(Duration::from_millis(1)).await;
            sessions.deliver(lossy, piece_id(packet, 0, 2, Some("a"), BIG));
        }
        assert_eq!(pending(&sessions), 17);

        sessions.deliver(sid, piece_id(1, 1, 2, None, BIG));
        let (_, held_packet) = queued(&mut inbox).unwrap();
        assert_eq!(held_packet.len(), 2 * BIG.len());

        sessions.deliver(lossy, piece_id(16, 0, 2, Some("a"), BIG));
        sessions.deliver(sid, piece_id(2, 0, 2, Some("b"), BIG));
        sessions.deliver(sid, piece_id(2, 1, 2, None, BIG));
        let (_, new_packet) = queued(&mut inbox).unwrap();
        assert_eq!(new_packet.len(), 2 * BIG.len());
        assert!(held(&sessions) <= MAX_DEFRAG_BYTES);
    }

    #[test]
    fn default_session_limits_match_derived_budgets() {
        let limits = SessionLimits::default();
        assert_eq!(limits.max_sessions, 512);
        assert_eq!(limits.max_defrag_entries, 128);
        assert_eq!(limits.max_defrag_bytes, 524_288);
        assert_eq!(limits.max_packet_bytes, usize::from(u16::MAX));
    }

    #[tokio::test]
    async fn stored_pieces_are_detached_and_charged_with_their_slots_and_address() {
        let sessions = Sessions::default();
        let (sid, _inbox) = sessions.register(|_| Some(1)).unwrap();
        // A 1-byte slice of a 64 KiB buffer, as Quinn hands datagrams out of its receive slab.
        let slab = Bytes::from(vec![0xAB; 64 * 1024]);
        let range = slab.as_ptr_range();
        let addr = Address::new("a-very-long-domain-name-exceeding-24-bytes.example.com", 53);
        let addr_bytes = heap_bytes(&addr);
        assert!(addr_bytes > 0);
        sessions.deliver(
            sid,
            Fragment {
                packet: 1,
                index: 0,
                total: 255,
                addr: Some(addr),
                data: slab.slice(0..1),
            },
        );
        let stored = lock(&sessions.inner.state).pending[&(sid, 1)].pieces[0]
            .1
            .as_ptr();
        assert!(!range.contains(&stored), "piece retains the receive slab");
        assert_eq!(
            held(&sessions),
            size_of::<Pending>() + 2 * size_of::<(u8, Bytes)>() + 1 + addr_bytes
        );
        // What is allocated stays within the two slots charged per piece, plus two spare slots in
        // the first allocation, however many pieces the peer announces.
        for index in 1..6u8 {
            let state = lock(&sessions.inner.state);
            let pieces = &state.pending[&(sid, 1)].pieces;
            assert!(pieces.capacity() <= 2 * pieces.len() + 2, "{index}");
            drop(state);
            sessions.deliver(
                sid,
                Fragment {
                    packet: 1,
                    index,
                    total: 255,
                    addr: None,
                    data: slab.slice(0..1),
                },
            );
        }
        let state = lock(&sessions.inner.state);
        let pieces = &state.pending[&(sid, 1)].pieces;
        assert_eq!(pieces.len(), 6);
        assert!(pieces.capacity() > 4 && pieces.capacity() <= 2 * pieces.len() + 2);
    }

    #[tokio::test]
    async fn a_changed_total_replaces_the_pending_packet() {
        let sessions = Sessions::default();
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(sid, piece_id(3, 0, 2, Some("old"), b"old"));
        sessions.deliver(sid, piece_id(3, 0, 3, Some("new"), b"aa"));
        sessions.deliver(sid, piece_id(3, 1, 3, None, b"bb"));
        assert!(queued(&mut inbox).is_none());
        sessions.deliver(sid, piece_id(3, 2, 3, None, b"cc"));
        let (addr, data) = queued(&mut inbox).unwrap();
        assert_eq!((addr, &data[..]), (Address::new("new", 53), &b"aabbcc"[..]));
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn a_piece_larger_than_the_budget_pushes_nothing_out() {
        let sessions = Sessions::with_limits(SessionLimits {
            max_defrag_bytes: 1024,
            ..SessionLimits::default()
        });
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(sid, piece_id(1, 0, 2, Some("a"), b"he"));
        sessions.deliver(sid, piece_id(2, 0, 2, Some("b"), &[0; 1024]));
        sessions.deliver(sid, piece_id(1, 1, 2, None, b"re"));
        let (_, data) = queued(&mut inbox).unwrap();
        assert_eq!(&data[..], b"here");
        assert_eq!(held(&sessions), 0);
    }

    #[test]
    fn address_addr_cost_distinguishes_inline_and_heap_domains() {
        let inline = Address::new("a.test", 53);
        let Address::Domain(ref inline_host, _) = inline else {
            panic!("expected domain");
        };
        assert!(!inline_host.is_heap_allocated());
        assert_eq!(heap_bytes(&inline), 0);

        let long = Address::new("a-very-long-domain-name-exceeding-24-bytes.example.com", 53);
        let Address::Domain(ref long_host, _) = long else {
            panic!("expected domain");
        };
        assert!(long_host.is_heap_allocated());
        assert_eq!(heap_bytes(&long), long_host.capacity());
        assert!(heap_bytes(&long) >= long_host.len());

        let sock = Address::new("1.1.1.1", 53);
        assert_eq!(heap_bytes(&sock), 0);
    }
}
