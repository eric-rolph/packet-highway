//! Inbound advertisement ingest, unsealing, anti-replay, frame dispatch, and relaying.

use crate::event::{self, Event};
use crate::frame::{self, FrameKind, ParsedFrame};
use crate::now_ms;
use crate::outbox;
use crate::prekey;
use crate::replay::{ReplayVerdict, ReplayWindow};
use crate::senderkey;
use crate::types::CoreError;

use super::Worker;

impl Worker {
    pub(super) fn do_ingest(&mut self, rssi: i8, bytes: &[u8]) -> Result<(), CoreError> {
        let parsed = frame::parse(bytes)?;

        // 1. Loop suppression before any crypto work — cheapest rejection first.
        if self.remember(parsed.msg_id) {
            return Ok(());
        }

        // Never process our own re-flood as if it were someone else's frame.
        if parsed.sender == self.identity.public_id() {
            return Ok(());
        }

        let for_us = parsed.recipient == self.identity.public_id() || parsed.is_broadcast();

        // 2. Only frames we can authenticate get to touch any state. A directed
        //    frame for someone else is relayed unopened at step 4.
        if for_us {
            match self.unseal(&parsed) {
                Ok(plaintext) => self.accept(&parsed, plaintext, rssi)?,
                Err(e) => {
                    // The air is full of other people's traffic; only surface
                    // failures on frames that were addressed to us specifically.
                    if !parsed.is_broadcast() {
                        self.emit(Event::error(self.tick_seq(), &e.to_string()));
                    }
                }
            }
        }

        // 3. Relay: decrement TTL and re-flood. Done for frames not addressed
        //    to us (we are a relay) and for broadcasts (we are a repeater).
        //    Note this happens without a key — that is the point of a mesh.
        if parsed.ttl > 1 && parsed.recipient != self.identity.public_id() {
            let relayed = frame::relay(bytes)?;
            let _ = self.radio.start_advertising(&relayed);

            // 4. Carry it. Re-flooding once only helps if someone in range can
            //    reach the recipient *now*; holding it means the message can
            //    travel with us instead. Only for a peer we cannot see — one
            //    already in the table just received the flood above.
            if !parsed.is_broadcast() && !self.knows_peer(&parsed.recipient) {
                self.relay_cache
                    .store(parsed.recipient, parsed.msg_id, relayed, now_ms());
                self.sync_carried_len();
            }
        }
        Ok(())
    }

    /// Pick the opening key that matches how the sender sealed the frame.
    ///
    /// The choice is driven entirely by authenticated header bits, so an
    /// attacker cannot downgrade us onto a weaker key: flipping `FLAG_FS` or
    /// the prekey generation changes the AAD and the AEAD fails.
    fn unseal(&mut self, parsed: &ParsedFrame<'_>) -> Result<Vec<u8>, CoreError> {
        if parsed.is_broadcast() {
            let Some(sk) = parsed.sk else {
                return frame::open(
                    &self.identity,
                    parsed,
                    frame::Opening::Network {
                        key: &self.network_key,
                    },
                );
            };
            // Disjoint field borrows: `chains` mutably, `identity` shared.
            let chain = self
                .chains
                .get_mut(&parsed.sender, sk.chain_id)
                .ok_or(CoreError::Crypto("no sender key for this chain"))?;
            let derived = chain
                .derive(sk.index)
                .ok_or(CoreError::Crypto("sender key index out of range"))?;
            let plaintext = frame::open(
                &self.identity,
                parsed,
                frame::Opening::SenderKey { key: &derived.key },
            )?;
            // Only now. Committing before the AEAD verified would let anyone
            // put a frame on the air that ratchets us past the real sender's
            // messages and destroys the keys for them.
            chain.commit(derived);
            return Ok(plaintext);
        }
        match &parsed.fs {
            Some(fs) => {
                // A generation we no longer hold means the prekey has been
                // rotated out. The message is unrecoverable — that is the
                // forward-secrecy guarantee working, not a failure to handle.
                let prekey = self
                    .prekeys
                    .get(fs.generation)
                    .ok_or(CoreError::Crypto("prekey generation expired"))?;
                frame::open(
                    &self.identity,
                    parsed,
                    frame::Opening::ForwardSecret {
                        prekey_secret: prekey.secret(),
                    },
                )
            }
            None => frame::open(&self.identity, parsed, frame::Opening::Static),
        }
    }

    /// Handle a frame whose AEAD has verified.
    ///
    /// The replay check lives here, *after* verification, deliberately: checking
    /// before would let an attacker spray forged counters and lock out the real
    /// sender, converting a replay defence into a denial of service.
    fn accept(
        &mut self,
        parsed: &ParsedFrame<'_>,
        plaintext: Vec<u8>,
        rssi: i8,
    ) -> Result<(), CoreError> {
        let verdict = match self.replay.get_mut(&parsed.sender) {
            Some(w) => w.admit(parsed.epoch, parsed.counter),
            None => {
                self.replay.insert(
                    parsed.sender,
                    ReplayWindow::new(parsed.epoch, parsed.counter),
                );
                ReplayVerdict::Fresh
            }
        };
        if verdict != ReplayVerdict::Fresh {
            // Silent drop: a replay is an attack or a stale relay, and neither
            // is worth waking the UI for.
            return Ok(());
        }

        // Verified and fresh, so this peer is real and reachable.
        self.touch_peer(parsed.sender, parsed.nickname.clone(), rssi, parsed.hops);

        match parsed.kind {
            FrameKind::Beacon => {
                // The bundle is signature-checked against the sender's Ed25519
                // id inside parse_bundle, so a mesh member cannot advertise a
                // prekey under someone else's name and collect their mail.
                // The epoch comes from the authenticated header, so it orders
                // bundles across the peer's restarts — without it, generations
                // restart at 0 and a rebooted peer can never replace the prekey
                // we hold, which blackholes everything we send them until we
                // happen to pass their old generation again.
                if let Some(bundle) = prekey::parse_bundle(&parsed.sender, parsed.epoch, &plaintext)
                {
                    let entry = self.peer_prekeys.entry(parsed.sender);
                    let installed = match entry {
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            // Only move forward, on (epoch, generation). A newer
                            // session always wins; within one session a captured
                            // beacon still cannot pin a peer to an older prekey
                            // whose secret is closer to expiry.
                            if bundle.supersedes(o.get()) {
                                o.insert(bundle);
                                true
                            } else {
                                false
                            }
                        }
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(bundle);
                            true
                        }
                    };
                    // A fresh prekey is both the first chance and every later
                    // chance to hand this peer our broadcast chain. Riding the
                    // rotation means a lost distribution self-heals within one
                    // `prekey::ROTATE_INTERVAL_MS` instead of never.
                    if installed {
                        self.send_sender_key(&parsed.sender)?;
                    }
                }
            }
            FrameKind::SenderKey => {
                // Authenticity comes from the frame: it was sealed to us by
                // this sender, so the chain it carries is theirs to announce.
                if let Some(dist) = senderkey::parse_distribution(&plaintext) {
                    self.chains.install(parsed.sender, &dist);
                }
                // Ack even if the body was malformed. The sender is retrying
                // until it hears back, and a peer that keeps re-sending a frame
                // we will never accept is worse than one that stops.
                self.send_ack(&parsed.sender, parsed.msg_id)?;
            }
            FrameKind::Ack => {
                if plaintext.len() == 16 {
                    let mut acked = [0u8; 16];
                    acked.copy_from_slice(&plaintext);
                    match self.outbox.ack(&acked) {
                        Some(outbox::Traffic::User) => {
                            self.sync_outbox_len();
                            self.emit(Event::message_delivered(self.tick_seq(), acked, true));
                        }
                        // A distribution landing is protocol housekeeping. The
                        // user never sent it, so there is nothing to report.
                        Some(outbox::Traffic::Internal) => self.sync_outbox_len(),
                        None => {}
                    }
                }
            }
            FrameKind::Message => {
                let ev = Event::message_received(
                    self.tick_seq(),
                    event::ReceivedMessage {
                        sender: parsed.sender,
                        msg_id: parsed.msg_id,
                        ttl: parsed.ttl,
                        hops: parsed.hops,
                        rssi,
                        forward_secret: parsed.is_forward_secret(),
                        body: plaintext,
                    },
                );
                self.push_inbox(ev.clone());
                self.emit(ev);

                // Only directed messages are acked — a broadcast would draw an
                // ack from every listener at once.
                if !parsed.is_broadcast() {
                    self.send_ack(&parsed.sender, parsed.msg_id)?;
                }
            }
        }
        Ok(())
    }
}
