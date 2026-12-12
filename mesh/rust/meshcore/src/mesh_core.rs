//! Owning handle to the mesh and thread-safe API exposed to callers / FFI.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::crypto::{self, Identity, PeerId};
use crate::event::Event;
use crate::frame;
use crate::now_ms;
use crate::types::{Config, CoreError, EventSink, Peer, PlatformRadio};
use crate::worker::{Command, SharedState, Worker};

/// Owning handle to the mesh. The FFI layer keeps exactly one and hands out a
/// raw pointer to it.
pub struct MeshCore {
    tx: mpsc::Sender<Command>,
    running: Arc<AtomicBool>,
    seq: Arc<AtomicU32>,
    identity: Identity,
    peers: Arc<Mutex<HashMap<PeerId, Peer>>>,
    /// Synchronous drain queue for the JSI pull path (`receive_message`).
    inbox: Arc<Mutex<VecDeque<Event>>>,
    /// Depth of the retransmit queue, readable without touching the worker.
    outbox_len: Arc<AtomicU64>,
    /// How many frames we are carrying for absent peers, same access pattern.
    carried_len: Arc<AtomicU64>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl MeshCore {
    pub fn new(
        config: Config,
        radio: Arc<dyn PlatformRadio>,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self, CoreError> {
        let identity = match config.identity_seed {
            Some(seed) => Identity::from_seed(seed),
            None => Identity::generate()?,
        };
        let epoch = config.epoch.unwrap_or_else(now_ms);

        let (tx, rx) = mpsc::channel();
        let running = Arc::new(AtomicBool::new(false));
        let seq = Arc::new(AtomicU32::new(0));
        let peers: Arc<Mutex<HashMap<PeerId, Peer>>> = Arc::new(Mutex::new(HashMap::new()));
        let inbox = Arc::new(Mutex::new(VecDeque::new()));
        let outbox_len = Arc::new(AtomicU64::new(0));
        let carried_len = Arc::new(AtomicU64::new(0));

        let shared = SharedState {
            running: running.clone(),
            seq: seq.clone(),
            peers: peers.clone(),
            inbox: inbox.clone(),
            outbox_len: outbox_len.clone(),
            carried_len: carried_len.clone(),
        };

        let mut worker_state = Worker::new(config, identity.clone(), epoch, radio, sink, shared)?;

        // A single OS thread, not a tokio runtime. The workload is timer-driven
        // and IO-free from Rust's point of view (the radio is someone else's
        // event loop), so an async runtime would only add binary size.
        let worker = std::thread::Builder::new()
            .name("meshcore".into())
            .stack_size(512 * 1024)
            .spawn(move || worker_state.run(rx))
            .map_err(|e| CoreError::Radio(e.to_string()))?;

        Ok(Self {
            tx,
            running,
            seq,
            identity,
            peers,
            inbox,
            outbox_len,
            carried_len,
            worker: Some(worker),
        })
    }

    pub fn public_key(&self) -> PeerId {
        self.identity.public_id()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Number of directed messages awaiting an ack.
    pub fn outbox_len(&self) -> u64 {
        self.outbox_len.load(Ordering::Relaxed)
    }

    /// Number of frames we are holding on behalf of peers we cannot currently
    /// see — mail this node is carrying for the mesh rather than for itself.
    /// Not yet surfaced through the C ABI; see `relaycache.rs`.
    pub fn carried_len(&self) -> u64 {
        self.carried_len.load(Ordering::Relaxed)
    }

    pub fn start_broadcasting(&self) -> Result<(), CoreError> {
        self.tx
            .send(Command::Start)
            .map_err(|_| CoreError::NotRunning)
    }

    pub fn stop_broadcasting(&self) -> Result<(), CoreError> {
        self.tx
            .send(Command::Stop)
            .map_err(|_| CoreError::NotRunning)
    }

    /// Queue a message. Returns the 16-byte message id immediately; delivery is
    /// reported later as a `MessageDelivered` (or `MessageExpired`) event.
    /// `to == None` broadcasts.
    pub fn send_message(&self, to: Option<PeerId>, body: &[u8]) -> Result<[u8; 16], CoreError> {
        if body.is_empty() {
            return Err(CoreError::InvalidArgument("empty body"));
        }
        if body.len() > frame::MAX_BODY {
            return Err(CoreError::InvalidArgument("body exceeds MAX_BODY"));
        }
        let msg_id = crypto::random_16()?;
        self.tx
            .send(Command::Send {
                to,
                body: body.to_vec(),
                msg_id,
            })
            .map_err(|_| CoreError::NotRunning)?;
        Ok(msg_id)
    }

    /// Feed a raw advertisement / GATT write captured by the platform radio.
    ///
    /// `bytes` is **borrowed** for the duration of this call only. This is the
    /// single hottest inbound path, so the copy into the worker queue is the
    /// only allocation.
    pub fn ingest(&self, rssi: i8, bytes: &[u8]) -> Result<(), CoreError> {
        if bytes.is_empty() || bytes.len() > frame::MAX_FRAME {
            return Err(CoreError::InvalidArgument("advertisement length"));
        }
        self.tx
            .send(Command::Ingest {
                rssi,
                bytes: bytes.to_vec(),
            })
            .map_err(|_| CoreError::NotRunning)
    }

    /// Synchronously pop one pending event, if any.
    ///
    /// The push path ([`EventSink`]) is the primary one; this exists so a JSI
    /// caller on the JS thread can drain without a thread hop — useful when JS
    /// wakes up from background and wants whatever accumulated.
    pub fn receive_message(&self) -> Option<Event> {
        self.inbox.lock().ok()?.pop_front()
    }

    pub fn peers(&self) -> Vec<Peer> {
        self.peers
            .lock()
            .map(|p| p.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }
}

impl Drop for MeshCore {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(w) = self.worker.take() {
            // Join, don't detach: the platform radio trait object is owned by
            // the worker and may hold a JNI global ref / ObjC strong ref that
            // must be released before the caller unloads us.
            let _ = w.join();
        }
    }
}
