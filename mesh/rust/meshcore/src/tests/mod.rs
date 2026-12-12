//! Host-side end-to-end tests for [`crate::MeshCore`] — no device needed.

mod messaging;
mod outbox;
mod relay;
mod security;
mod sender_keys;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{
    crypto, frame, senderkey, Config, CoreError, Event, EventKind, EventSink, MeshCore, PeerId,
    PlatformRadio,
};

#[derive(Default)]
pub(super) struct NullRadio {
    pub(super) sent: Mutex<Vec<Vec<u8>>>,
    pub(super) direct_ok: AtomicBool,
}

impl NullRadio {
    pub(super) fn drain(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

impl PlatformRadio for NullRadio {
    fn start_advertising(&self, p: &[u8]) -> Result<(), CoreError> {
        self.sent.lock().unwrap().push(p.to_vec());
        Ok(())
    }
    fn stop_advertising(&self) -> Result<(), CoreError> {
        Ok(())
    }
    fn start_scanning(&self) -> Result<(), CoreError> {
        Ok(())
    }
    fn stop_scanning(&self) -> Result<(), CoreError> {
        Ok(())
    }
    fn send_direct(&self, _: &PeerId, p: &[u8]) -> Result<(), CoreError> {
        if self.direct_ok.load(Ordering::Relaxed) {
            self.sent.lock().unwrap().push(p.to_vec());
            Ok(())
        } else {
            Err(CoreError::UnknownPeer)
        }
    }
}

#[derive(Default)]
pub(super) struct CollectSink {
    pub(super) events: Mutex<Vec<Event>>,
}

impl CollectSink {
    pub(super) fn kinds(&self) -> Vec<u8> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.kind_tag())
            .collect()
    }

    pub(super) fn bodies(&self) -> Vec<Vec<u8>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::MessageReceived { body, .. } => Some(body.clone()),
                _ => None,
            })
            .collect()
    }

    /// Forward-secrecy flag of each received message, in arrival order.
    pub(super) fn fs_flags(&self) -> Vec<bool> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::MessageReceived { forward_secret, .. } => Some(*forward_secret),
                _ => None,
            })
            .collect()
    }

    pub(super) fn count(&self, tag: u8) -> usize {
        self.kinds().iter().filter(|k| **k == tag).count()
    }
}

impl EventSink for CollectSink {
    fn emit(&self, e: Event) {
        self.events.lock().unwrap().push(e);
    }
}

pub(super) struct Node {
    pub(super) core: MeshCore,
    pub(super) radio: Arc<NullRadio>,
    pub(super) sink: Arc<CollectSink>,
}

pub(super) fn node(nickname: &str, seed: u8) -> Node {
    // The production interval, so no other test is silently rotating.
    node_with(nickname, seed, senderkey::ROTATE_INTERVAL_MS)
}

pub(super) fn node_with(nickname: &str, seed: u8, chain_rotate_ms: u64) -> Node {
    let radio = Arc::new(NullRadio::default());
    let sink = Arc::new(CollectSink::default());
    let core = MeshCore::new(
        Config {
            nickname: nickname.into(),
            identity_seed: Some([seed; 32]),
            ttl: 4,
            epoch: Some(1),
            channel_secret: crypto::OPEN_CHANNEL.to_vec(),
            chain_rotate_ms,
        },
        radio.clone(),
        sink.clone(),
    )
    .unwrap();
    Node { core, radio, sink }
}

pub(super) fn settle() {
    std::thread::sleep(Duration::from_millis(200));
}

/// A node on its own channel, to test that meshes actually separate.
pub(super) fn node_on_channel(nickname: &str, seed: u8, channel: &[u8]) -> Node {
    let radio = Arc::new(NullRadio::default());
    let sink = Arc::new(CollectSink::default());
    let core = MeshCore::new(
        Config {
            nickname: nickname.into(),
            identity_seed: Some([seed; 32]),
            ttl: 4,
            epoch: Some(1),
            channel_secret: channel.to_vec(),
            chain_rotate_ms: senderkey::ROTATE_INTERVAL_MS,
        },
        radio.clone(),
        sink.clone(),
    )
    .unwrap();
    Node { core, radio, sink }
}

/// The default channel these test nodes all join.
pub(super) fn open_key() -> &'static [u8; 32] {
    static K: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    K.get_or_init(|| crypto::network_key(crypto::OPEN_CHANNEL))
}

/// Hand everything `from` put on the air to `to`, as a radio would.
pub(super) fn deliver(from: &Node, to: &Node) {
    for wire in from.radio.drain() {
        to.core.ingest(-55, &wire).unwrap();
    }
    settle();
}

/// Give A and B a chance to exchange beacons and sender keys.
pub(super) fn introduce(a: &Node, b: &Node) {
    deliver(a, b);
    deliver(b, a);
    deliver(a, b);
    deliver(b, a);
    a.radio.drain();
    b.radio.drain();
}

/// Like `deliver`, but hands back what crossed the air so a test can assert
/// on the frames themselves. Draining without delivering would discard a
/// sender-key distribution and make the peer look broken.
pub(super) fn deliver_and_capture(from: &Node, to: &Node) -> Vec<Vec<u8>> {
    let wires = from.radio.drain();
    for w in &wires {
        to.core.ingest(-55, w).unwrap();
    }
    settle();
    wires
}

pub(super) fn last_broadcast_chain_id(wires: &[Vec<u8>]) -> Option<u32> {
    wires
        .iter()
        .filter_map(|w| frame::parse(w).ok().and_then(|p| p.sk))
        .map(|sk| sk.chain_id)
        .next_back()
}
