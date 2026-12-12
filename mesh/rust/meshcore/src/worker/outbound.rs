//! Outbound frame sealing, transmission, sender-key distribution, and acks.

use std::sync::atomic::Ordering;

use crate::crypto::{self, PeerId};
use crate::event::Event;
use crate::frame::{self, FrameKind};
use crate::now_ms;
use crate::outbox;
use crate::senderkey::SenderChain;
use crate::types::CoreError;

use super::Worker;

impl Worker {
    pub(super) fn do_send(
        &mut self,
        to: Option<PeerId>,
        body: &[u8],
        msg_id: [u8; 16],
    ) -> Result<(), CoreError> {
        if !self.running.load(Ordering::Acquire) {
            return Err(CoreError::NotRunning);
        }
        let recipient = to.unwrap_or(crypto::BROADCAST_ID);
        let wire = self.seal(recipient, msg_id, body, FrameKind::Message)?;

        // Mark our own id as seen so a neighbour's re-flood does not loop back.
        self.remember(msg_id);
        self.transmit(&recipient, &wire);

        match to {
            Some(peer) => {
                // Directed: hold it until the recipient acks. This is the
                // store-and-forward half — see outbox.rs.
                if let Some(dropped) =
                    self.outbox
                        .push(msg_id, peer, wire, outbox::Traffic::User, now_ms())
                {
                    self.emit(Event::message_expired(
                        self.tick_seq(),
                        dropped,
                        "outbox full",
                    ));
                }
                self.sync_outbox_len();
            }
            None => {
                // Broadcast has no single recipient to ack, so "on the air" is
                // the only delivery signal that exists.
                self.emit(Event::message_delivered(self.tick_seq(), msg_id, false));
            }
        }
        Ok(())
    }

    /// Seal a frame, choosing the strongest key agreement available.
    ///
    /// Directed frames use the forward-secret prekey path when we hold a
    /// verified prekey for the recipient, and fall back to static-static when we
    /// do not — sending something the recipient can read beats refusing, and the
    /// receiver is told which it got so the UI need not imply a guarantee that
    /// is absent.
    ///
    /// Broadcasts use the sender-key ratchet once at least one peer holds our
    /// chain, and the group key before that. Beacons are always group-sealed:
    /// they carry the prekey bundle a peer needs to *receive* a chain, so
    /// sealing them to a chain would be a bootstrap that requires itself.
    ///
    /// A message queued before we learned the recipient's prekey keeps the
    /// fallback sealing for its retries: the outbox stores sealed bytes on
    /// purpose (re-sealing would burn replay counters), so the upgrade only
    /// applies to messages sent after the beacon arrives.
    fn seal(
        &mut self,
        recipient: PeerId,
        msg_id: [u8; 16],
        body: &[u8],
        kind: FrameKind,
    ) -> Result<Vec<u8>, CoreError> {
        let counter = self.next_counter();
        let mut out = frame::Outgoing {
            recipient,
            msg_id,
            epoch: self.epoch,
            counter,
            ttl: self.config.ttl,
            body,
            nickname: "",
            kind,
            sealing: frame::Sealing::Network {
                key: &self.network_key,
            },
        };

        if recipient == crypto::BROADCAST_ID {
            if kind == FrameKind::Beacon || self.chain_shared_with.is_empty() {
                return frame::build(&self.identity, &out);
            }
            // Taking the key advances the chain and erases what produced it,
            // whether or not the frame ever reaches the air. That is the
            // intended direction to fail in: a key too few, never one reused.
            let chain_id = self.sender_chain.chain_id();
            let (key, index) = self
                .sender_chain
                .next_message_key()
                .ok_or(CoreError::Crypto("sender chain exhausted"))?;
            out.sealing = frame::Sealing::SenderKey {
                chain_id,
                index,
                key: &key,
            };
            return frame::build(&self.identity, &out);
        }

        match self.peer_prekeys.get(&recipient).copied() {
            Some(prekey) => {
                // Fresh per message. It is dropped — and zeroized — when this
                // scope ends, which is the step that makes the frame forward
                // secret rather than merely encrypted.
                let ephemeral = crypto::random_secret()?;
                out.sealing = frame::Sealing::ForwardSecret {
                    ephemeral: &ephemeral,
                    prekey: &prekey,
                };
                frame::build(&self.identity, &out)
            }
            None => {
                out.sealing = frame::Sealing::Static;
                frame::build(&self.identity, &out)
            }
        }
    }

    /// Put a frame on the air, preferring a GATT connection when we have one.
    /// Returns true if it went out directly rather than by flooding.
    pub(super) fn transmit(&self, recipient: &PeerId, wire: &[u8]) -> bool {
        if *recipient != crypto::BROADCAST_ID && self.radio.send_direct(recipient, wire).is_ok() {
            return true;
        }
        let _ = self.radio.start_advertising(wire);
        false
    }

    /// Hand one peer our broadcast chain, over the directed forward-secret path.
    ///
    /// This frame is the hinge of the whole construction: it is the only place
    /// a chain key travels, and it must never be broadcast. Sealed under a
    /// prekey that will be zeroized minutes from now, it is what stops a
    /// recorded session from being decrypted by a later device seizure.
    ///
    /// We send the chain *as it stands*, so the peer reads from here on and
    /// nothing before — no retroactive access for someone who just walked in.
    ///
    /// Queued in the outbox rather than fired and forgotten. Losing this one
    /// frame costs the peer every broadcast we make until the next
    /// redistribution, which is exactly the failure the outbox exists to
    /// prevent; it is tagged `Internal` so the retries stay invisible to the UI.
    pub(super) fn send_sender_key(&mut self, to: &PeerId) -> Result<(), CoreError> {
        if !self.running.load(Ordering::Acquire) {
            return Ok(());
        }
        let msg_id = crypto::random_16()?;
        let dist = self.sender_chain.distribution();
        let wire = self.seal(*to, msg_id, &dist, FrameKind::SenderKey)?;
        self.transmit(to, &wire);

        // Any earlier distribution to this peer describes chain state we have
        // moved past — retrying it would spend air re-announcing a position we
        // no longer broadcast from.
        self.outbox.drop_superseded_internal(to);
        self.outbox
            .push(msg_id, *to, wire, outbox::Traffic::Internal, now_ms());

        // Marked shared optimistically, on send rather than on ack. Waiting for
        // the ack would leave `chain_shared_with` empty for a round trip, and
        // `seal` would spend that window emitting group-key broadcasts — a
        // downgrade, which is worse than a peer briefly missing one message.
        self.chain_shared_with.insert(*to);
        Ok(())
    }

    /// Throw the broadcast chain away and hand every peer a fresh one.
    ///
    /// This is what gives broadcasts post-compromise security. The ratchet
    /// cannot: `ck_{i+1}` follows from `ck_i`, so a stolen chain reads forward
    /// forever. Only randomness the attacker never saw recovers, so the chain is
    /// **replaced**, not stepped.
    ///
    /// `chain_shared_with` is cleared and refilled inside one call. That matters:
    /// while it is empty, `seal` would fall back to the group key, and a
    /// rotation that downgraded every broadcast in the gap would be worse than
    /// not rotating. The worker is single-threaded, so no broadcast can be sealed
    /// between the clear and the re-sends.
    ///
    /// A peer that misses its copy reads nothing from us until the next
    /// beacon-triggered redistribution — the same one-interval hole §9 already
    /// records for a lost distribution, not a new failure mode.
    pub(super) fn rotate_sender_chain(&mut self, now: u64) -> Result<(), CoreError> {
        // The old chain's key is zeroized as it drops.
        self.sender_chain = SenderChain::new(now)?;
        self.chain_shared_with.clear();

        let peers: Vec<PeerId> = self.peer_prekeys.keys().copied().collect();
        for peer in peers {
            self.send_sender_key(&peer)?;
        }
        Ok(())
    }

    pub(super) fn send_ack(&mut self, to: &PeerId, acked: [u8; 16]) -> Result<(), CoreError> {
        let wire = self.seal(*to, crypto::random_16()?, &acked, FrameKind::Ack)?;
        self.transmit(to, &wire);
        Ok(())
    }
}
