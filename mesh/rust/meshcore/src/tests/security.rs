//! Prekey forward secrecy, static fallback, restart recovery, and forgery rejection tests.

use crate::{crypto, frame, FrameKind, Identity, PrekeyRing};

use super::{deliver, node, open_key, settle};

/// End to end: once B's beacon has taught A its prekey, A's directed
/// messages are forward secret and B says so.
#[test]
fn directed_messages_become_forward_secret_once_the_prekey_is_known() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // B's beacon carries its signed prekey bundle.
    deliver(&b, &a);

    a.core
        .send_message(Some(b.core.public_key()), b"forward secret")
        .unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"forward secret".to_vec()]);
    assert_eq!(
        b.sink.fs_flags(),
        vec![true],
        "should have used the prekey path"
    );
}

/// And when it has not, the message still gets through — but is reported
/// honestly as not forward secret rather than silently claiming to be.
#[test]
fn a_message_to_an_unseen_peer_falls_back_and_admits_it() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // Deliberately do NOT give A B's beacon: A has no prekey for B.
    b.radio.drain();

    a.core
        .send_message(Some(b.core.public_key()), b"no prekey yet")
        .unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"no prekey yet".to_vec()]);
    assert_eq!(b.sink.fs_flags(), vec![false], "fallback must not claim FS");
}

/// End to end: Bob restarts with the same persisted identity, so his prekey
/// generations start over at 0. Before the epoch was part of the ordering,
/// Alice refused every post-restart bundle and kept sealing to a prekey Bob
/// had already zeroized — a silent one-way blackhole for minutes.
#[test]
fn a_restarted_peer_can_replace_the_prekey_we_hold() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();

    let bob = Identity::from_seed([2u8; 32]);

    // Bob's long-running session: a beacon at a high generation.
    let mut old_ring = PrekeyRing::new(0).unwrap();
    for i in 1..=5u64 {
        old_ring.rotate(i).unwrap();
    }
    let beacon = |ring: &PrekeyRing, epoch: u64, counter: u64, msg_id: [u8; 16]| {
        frame::build(
            &bob,
            &frame::Outgoing {
                recipient: crypto::BROADCAST_ID,
                msg_id,
                epoch,
                counter,
                ttl: 1,
                body: &ring.bundle(&bob),
                nickname: "bob",
                kind: FrameKind::Beacon,
                sealing: frame::Sealing::Network { key: open_key() },
            },
        )
        .unwrap()
    };

    a.core
        .ingest(-40, &beacon(&old_ring, 100, 0, [1u8; 16]))
        .unwrap();
    settle();

    // Bob reboots: same identity, fresh ring at generation 0, later epoch.
    let new_ring = PrekeyRing::new(0).unwrap();
    assert_eq!(new_ring.current().generation, 0, "precondition");
    a.core
        .ingest(-40, &beacon(&new_ring, 101, 0, [2u8; 16]))
        .unwrap();
    settle();
    a.radio.drain();

    // Alice must now seal to Bob's *live* prekey, which only he can open.
    a.core
        .send_message(Some(bob.public_id()), b"after your reboot")
        .unwrap();
    settle();

    // ParsedFrame borrows the wire buffer, so keep the buffers alive and
    // parse inside the loop rather than carrying parsed frames out of it.
    let opened = a.radio.drain().into_iter().any(|w| {
        let Ok(p) = frame::parse(&w) else {
            return false;
        };
        if p.kind != FrameKind::Message || !p.is_forward_secret() {
            return false;
        }
        frame::open(
            &bob,
            &p,
            frame::Opening::ForwardSecret {
                prekey_secret: new_ring.current().secret(),
            },
        )
        .is_ok()
    });
    assert!(
        opened,
        "Alice must seal to the prekey Bob actually holds after restarting"
    );
}

/// A peer that impersonates another in a beacon must not be able to install
/// a prekey under the victim's id — otherwise directed mail to the victim
/// would be sealed to a key the attacker holds.
#[test]
fn a_forged_prekey_bundle_is_not_installed() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();

    let victim = Identity::from_seed([42u8; 32]);
    let attacker_ring = PrekeyRing::new(0).unwrap();
    let attacker = Identity::from_seed([43u8; 32]);

    // A beacon that *claims* to be from the victim, but whose bundle is
    // signed by the attacker. It is sealed with the network key, which the
    // attacker legitimately holds — the signature is the only thing
    // standing between them and the victim's mail.
    let forged_bundle = attacker_ring.bundle(&attacker);
    let wire = frame::build(
        &victim,
        &frame::Outgoing {
            recipient: crypto::BROADCAST_ID,
            msg_id: [77u8; 16],
            epoch: 9,
            counter: 0,
            ttl: 1,
            body: &forged_bundle,
            nickname: "victim",
            kind: FrameKind::Beacon,
            sealing: frame::Sealing::Network { key: open_key() },
        },
    )
    .unwrap();

    a.core.ingest(-40, &wire).unwrap();
    settle();
    a.radio.drain();

    // A now sends to the victim. If the forged prekey had been installed,
    // the frame would carry FLAG_FS and be readable by the attacker.
    a.core
        .send_message(Some(victim.public_id()), b"secret")
        .unwrap();
    settle();

    let sent_fs = a
        .radio
        .drain()
        .into_iter()
        .filter_map(|w| frame::parse(&w).ok().map(|p| p.is_forward_secret()))
        .any(|fs| fs);
    assert!(
        !sent_fs,
        "a forged bundle must not be used to seal anything"
    );
}
