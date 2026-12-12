//! Periodic housekeeping tick, dedup LRU, peer table updates, and wake/relay flushes.

use std::sync::atomic::Ordering;

use crate::crypto::PeerId;
use crate::event::Event;
use crate::now_ms;
use crate::outbox;
use crate::types::Peer;

use super::{Worker, BEACON_INTERVAL_MS, DEDUP_CAPACITY, PEER_TTL};

impl Worker {
    pub(super) fn tick(&mut self) {
        let now = now_ms();

        // Expire stale peers.
        let mut gone = Vec::new();
        if let Ok(mut peers) = self.peers.lock() {
            peers.retain(|id, p| {
                let alive = now.saturating_sub(p.last_seen_ms) < PEER_TTL.as_millis() as u64;
                if !alive {
                    gone.push(*id);
                }
                alive
            });
        }
        for id in gone {
            self.emit(Event::peer_lost(self.tick_seq(), id));
        }

        if !self.running.load(Ordering::Acquire) {
            return;
        }

        // Stop carrying mail the sender has already given up on — delivering it
        // would contradict a `messageExpired` the user has already been shown.
        if self.relay_cache.expire(now) > 0 {
            self.sync_carried_len();
        }

        // Retransmit and expire.
        for item in self.outbox.take_due(now) {
            match item.due {
                outbox::Due::Retry(wire) => {
                    self.transmit(&item.recipient, &wire);
                }
                outbox::Due::Expired => {
                    // Only the user's own messages produce a receipt. A
                    // distribution that timed out is reported to nobody — the
                    // next prekey rotation queues a fresh one anyway.
                    if item.traffic == outbox::Traffic::User {
                        self.emit(Event::message_expired(
                            self.tick_seq(),
                            item.msg_id,
                            "no ack",
                        ));
                    }
                }
            }
        }
        self.sync_outbox_len();

        // Replacing the broadcast chain bounds how long a stolen one keeps
        // reading. Cheap when nobody holds our chain yet — the redistribution
        // loop is over `peer_prekeys`, which is empty on a node with no peers.
        if self.sender_chain.is_due(now, self.config.chain_rotate_ms) {
            if let Err(e) = self.rotate_sender_chain(now) {
                self.emit(Event::error(self.tick_seq(), &e.to_string()));
            }
        }

        // Rotating retires the prekey peers are currently addressing, so the
        // beacon has to go out immediately — otherwise senders keep using a
        // generation we are counting down to destroying.
        let rotated = match self.prekeys.rotate_if_due(now) {
            Ok(r) => r,
            Err(e) => {
                self.emit(Event::error(self.tick_seq(), &e.to_string()));
                false
            }
        };

        // Re-beacon so peers that arrive mid-session still find us.
        if rotated || now.saturating_sub(self.last_beacon_ms) >= BEACON_INTERVAL_MS {
            if let Err(e) = self.send_beacon() {
                self.emit(Event::error(self.tick_seq(), &e.to_string()));
            }
        }
    }

    /// Whether this peer is currently in our table — i.e. reachable right now,
    /// so a frame we just flooded stood a chance of landing.
    pub(super) fn knows_peer(&self, peer: &PeerId) -> bool {
        self.peers
            .lock()
            .map(|p| p.contains_key(peer))
            .unwrap_or(false)
    }

    pub(super) fn sync_carried_len(&self) {
        self.carried_len
            .store(self.relay_cache.len() as u64, Ordering::Relaxed);
    }

    pub(super) fn sync_outbox_len(&self) {
        // `user_len`, not `len`: a queued sender-key distribution is not a
        // message the user is waiting on, and counting it would make the UI's
        // pending badge tick up on its own.
        self.outbox_len
            .store(self.outbox.user_len() as u64, Ordering::Relaxed);
    }

    /// Returns `true` if we had already seen this id.
    pub(super) fn remember(&mut self, id: [u8; 16]) -> bool {
        if self.seen_set.contains_key(&id) {
            return true;
        }
        if self.seen.len() == DEDUP_CAPACITY {
            if let Some(old) = self.seen.pop_front() {
                self.seen_set.remove(&old);
            }
        }
        self.seen.push_back(id);
        self.seen_set.insert(id, now_ms());
        false
    }

    pub(super) fn touch_peer(&mut self, id: PeerId, nickname: String, rssi: i8, hops: u8) {
        let mut is_new = false;
        if let Ok(mut peers) = self.peers.lock() {
            let entry = peers.entry(id).or_insert_with(|| {
                is_new = true;
                Peer {
                    id,
                    nickname: nickname.clone(),
                    rssi,
                    last_seen_ms: 0,
                    hops,
                }
            });
            entry.rssi = rssi;
            entry.hops = hops;
            entry.last_seen_ms = now_ms();
            if !nickname.is_empty() {
                entry.nickname = nickname.clone();
            }
        }
        if is_new {
            self.emit(Event::peer_discovered(
                self.tick_seq(),
                id,
                &nickname,
                rssi,
                hops,
            ));
            // Anything queued for this peer becomes due right now. This is what
            // makes "walks back into range" feel instant instead of waiting out
            // an exponential backoff.
            if self.outbox.wake_for_peer(&id, now_ms()) > 0 {
                self.flush_woken(&id);
            }
            // And anything we were carrying *for* them on someone else's behalf.
            // This is the delivery that could not have happened otherwise: the
            // sender may be long out of range, and we are the only node that
            // still has the frame.
            for wire in self.relay_cache.take_for_peer(&id) {
                let _ = self.radio.start_advertising(&wire);
            }
            self.sync_carried_len();
        }
    }

    fn flush_woken(&mut self, peer: &PeerId) {
        let now = now_ms();
        for item in self.outbox.take_due(now) {
            if item.recipient != *peer {
                continue; // another peer's entry that happened to also be due
            }
            if let outbox::Due::Retry(wire) = item.due {
                self.transmit(peer, &wire);
            }
        }
    }
}
