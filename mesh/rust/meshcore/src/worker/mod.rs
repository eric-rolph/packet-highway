//! Single-threaded mesh worker: command dispatch, lifecycle, and state ownership.
//!
//! Protocol logic is split across focused submodules:
//! * [`outbound`] — sealing, transmission, sender-key distribution/rotation, acks.
//! * [`inbound`] — ingest, unsealing, replay verification, frame acceptance, relaying.
//! * [`housekeeping`] — periodic tick, dedup LRU, peer table, outbox/relay flushing.

mod housekeeping;
mod inbound;
mod outbound;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crate::crypto::{self, Identity, PeerId};
use crate::event::Event;
use crate::frame::{self, FrameKind};
use crate::now_ms;
use crate::outbox::Outbox;
use crate::prekey::{PeerPrekey, PrekeyRing};
use crate::relaycache::RelayCache;
use crate::replay::ReplayWindow;
use crate::senderkey::{ChainStore, SenderChain};
use crate::types::{Config, CoreError, EventSink, Peer, PlatformRadio};

/// How many recently-seen message ids we remember for loop suppression.
pub(super) const DEDUP_CAPACITY: usize = 4096;
/// Cadence of the housekeeping tick (retransmit, peer expiry).
const TICK: Duration = Duration::from_millis(250);
/// A peer we have not heard from in this long is considered gone.
pub(super) const PEER_TTL: Duration = Duration::from_secs(30);
/// How often to re-emit our discovery beacon.
pub(super) const BEACON_INTERVAL_MS: u64 = 2_000;
/// Cap on the inbox, drained synchronously by JS via `receive_message`.
const INBOX_CAPACITY: usize = 256;

/// Commands sent from [`crate::MeshCore`] into the worker thread.
pub(crate) enum Command {
    Start,
    Stop,
    /// Owned copy of an inbound advertisement. The FFI layer only ever borrows
    /// the platform's buffer; this is where the one unavoidable copy happens.
    Ingest {
        rssi: i8,
        bytes: Vec<u8>,
    },
    Send {
        to: Option<PeerId>,
        body: Vec<u8>,
        msg_id: [u8; 16],
    },
    Shutdown,
}

/// Shared handles bridging [`crate::MeshCore`] and [`Worker`].
pub(crate) struct SharedState {
    pub(crate) running: Arc<AtomicBool>,
    pub(crate) seq: Arc<AtomicU32>,
    pub(crate) peers: Arc<Mutex<HashMap<PeerId, Peer>>>,
    pub(crate) inbox: Arc<Mutex<VecDeque<Event>>>,
    pub(crate) outbox_len: Arc<AtomicU64>,
    pub(crate) carried_len: Arc<AtomicU64>,
}

pub(crate) struct Worker {
    config: Config,
    identity: Identity,
    epoch: u64,
    counter: u64,
    radio: Arc<dyn PlatformRadio>,
    sink: Arc<dyn EventSink>,
    running: Arc<AtomicBool>,
    seq: Arc<AtomicU32>,
    peers: Arc<Mutex<HashMap<PeerId, Peer>>>,
    inbox: Arc<Mutex<VecDeque<Event>>>,
    outbox: Outbox,
    outbox_len: Arc<AtomicU64>,
    carried_len: Arc<AtomicU64>,
    /// Our own rotating prekeys — the forward-secrecy ring.
    prekeys: PrekeyRing,
    /// Prekeys advertised by peers, after signature verification.
    peer_prekeys: HashMap<PeerId, PeerPrekey>,
    /// Key for this node's channel. Derived once at construction — it is a
    /// SHA-256, and it is on the path of every beacon.
    network_key: [u8; 32],
    /// Our broadcast chain, ratcheted once per broadcast.
    sender_chain: SenderChain,
    /// Peers' broadcast chains, as distributed to us.
    chains: ChainStore,
    /// Peers we have handed our current chain to. Empty means nobody could read
    /// a ratcheted broadcast yet, so we fall back to the group key.
    chain_shared_with: HashSet<PeerId>,
    /// Directed frames we are carrying for peers we cannot currently see.
    relay_cache: RelayCache,
    replay: HashMap<PeerId, ReplayWindow>,
    seen: VecDeque<[u8; 16]>,
    seen_set: HashMap<[u8; 16], u64>,
    last_beacon_ms: u64,
}

impl Worker {
    pub(crate) fn new(
        config: Config,
        identity: Identity,
        epoch: u64,
        radio: Arc<dyn PlatformRadio>,
        sink: Arc<dyn EventSink>,
        shared: SharedState,
    ) -> Result<Self, CoreError> {
        let network_key = crypto::network_key(&config.channel_secret);
        Ok(Self {
            config,
            identity,
            epoch,
            counter: 0,
            radio,
            sink,
            running: shared.running,
            seq: shared.seq,
            peers: shared.peers,
            inbox: shared.inbox,
            outbox: Outbox::default(),
            outbox_len: shared.outbox_len,
            carried_len: shared.carried_len,
            network_key,
            prekeys: PrekeyRing::new(now_ms())?,
            peer_prekeys: HashMap::new(),
            sender_chain: SenderChain::new(now_ms())?,
            chains: ChainStore::default(),
            chain_shared_with: HashSet::new(),
            relay_cache: RelayCache::default(),
            replay: HashMap::new(),
            seen: VecDeque::with_capacity(DEDUP_CAPACITY),
            seen_set: HashMap::new(),
            last_beacon_ms: 0,
        })
    }

    pub(crate) fn run(&mut self, rx: mpsc::Receiver<Command>) {
        loop {
            match rx.recv_timeout(TICK) {
                Ok(Command::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Ok(cmd) => self.handle(cmd),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            self.tick();
        }
        let _ = self.radio.stop_advertising();
        let _ = self.radio.stop_scanning();
        self.running.store(false, Ordering::Release);
    }

    fn handle(&mut self, cmd: Command) {
        let result = match cmd {
            Command::Start => self.do_start(),
            Command::Stop => self.do_stop(),
            Command::Ingest { rssi, bytes } => self.do_ingest(rssi, &bytes),
            Command::Send { to, body, msg_id } => self.do_send(to, &body, msg_id),
            Command::Shutdown => Ok(()),
        };
        if let Err(e) = result {
            self.emit(Event::error(self.tick_seq(), &e.to_string()));
        }
    }

    /// Consume the next per-session counter. Every sealed frame gets a distinct
    /// one, which is what the recipient's replay window keys off.
    fn next_counter(&mut self) -> u64 {
        let c = self.counter;
        self.counter += 1;
        c
    }

    fn do_start(&mut self) -> Result<(), CoreError> {
        self.radio.start_scanning()?;
        self.running.store(true, Ordering::Release);
        self.send_beacon()?;
        self.emit(Event::transport_state(self.tick_seq(), true));
        Ok(())
    }

    fn do_stop(&mut self) -> Result<(), CoreError> {
        self.radio.stop_advertising()?;
        self.radio.stop_scanning()?;
        self.running.store(false, Ordering::Release);
        self.emit(Event::transport_state(self.tick_seq(), false));
        Ok(())
    }

    /// The beacon does double duty: it announces us to neighbours *and*
    /// publishes the signed prekey they need to send us forward-secret mail.
    /// Bundling them means forward secrecy costs no extra traffic.
    fn send_beacon(&mut self) -> Result<(), CoreError> {
        let counter = self.next_counter();
        let nickname = self.config.nickname.clone();
        let bundle = self.prekeys.bundle(&self.identity);
        let wire = frame::build(
            &self.identity,
            &frame::Outgoing {
                recipient: crypto::BROADCAST_ID,
                msg_id: crypto::random_16()?,
                epoch: self.epoch,
                counter,
                ttl: 1, // a beacon describes us; it is never relayed
                body: &bundle,
                nickname: &nickname,
                kind: FrameKind::Beacon,
                sealing: frame::Sealing::Network {
                    key: &self.network_key,
                },
            },
        )?;
        self.radio.start_advertising(&wire)?;
        self.last_beacon_ms = now_ms();
        Ok(())
    }

    fn push_inbox(&self, ev: Event) {
        if let Ok(mut inbox) = self.inbox.lock() {
            // Bounded: if JS never drains, drop oldest rather than grow forever.
            if inbox.len() >= INBOX_CAPACITY {
                inbox.pop_front();
            }
            inbox.push_back(ev);
        }
    }

    fn emit(&self, ev: Event) {
        self.sink.emit(ev);
    }

    fn tick_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }
}
