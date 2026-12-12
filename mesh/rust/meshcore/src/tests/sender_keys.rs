//! Sender-key broadcast ratcheting, distribution retry, rotation, and reordering tests.

use std::time::Duration;

use crate::{event, frame, outbox, FrameKind};

use super::{
    deliver, deliver_and_capture, introduce, last_broadcast_chain_id, node, node_with, settle,
};

/// A node with nobody to hand its chain to has only the group key, and must
/// say so rather than defaulting the flag to true.
#[test]
fn a_broadcast_before_any_chain_is_distributed_is_not_forward_secret() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // A has not heard B's beacon, so A has distributed its chain to nobody.
    b.radio.drain();

    a.core.send_message(None, b"everyone").unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"everyone".to_vec()]);
    assert_eq!(b.sink.fs_flags(), vec![false], "group key, and admits it");
}

/// The headline of this increment: once a peer holds our chain, broadcasts
/// stop being sealed under the constant-derived group key.
#[test]
fn broadcasts_become_forward_secret_once_a_peer_holds_the_chain() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();
    introduce(&a, &b);

    a.core.send_message(None, b"ratcheted").unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"ratcheted".to_vec()]);
    assert_eq!(
        b.sink.fs_flags(),
        vec![true],
        "a distributed chain must be used"
    );
}

/// The chain key is the one secret that would undo everything if it were
/// broadcast. It must only ever leave over a directed, forward-secret frame.
#[test]
fn a_chain_key_is_never_broadcast() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    deliver(&b, &a); // A learns B's prekey and distributes its chain

    let mut seen_distribution = false;
    for wire in a.radio.drain() {
        let p = frame::parse(&wire).unwrap();
        if p.kind != FrameKind::SenderKey {
            continue;
        }
        seen_distribution = true;
        assert!(!p.is_broadcast(), "a chain key was put on the air for all");
        assert!(
            p.is_forward_secret(),
            "a chain key must not ride the static fallback"
        );
    }
    assert!(seen_distribution, "A should have distributed its chain");
}

/// Sender keys are per-sender by construction: a node that never received
/// the distribution cannot read the broadcast, even though it is a member
/// of the mesh and holds the group key.
#[test]
fn a_peer_without_the_chain_cannot_read_a_ratcheted_broadcast() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    let c = node("carol", 3);
    for n in [&a, &b, &c] {
        n.core.start_broadcasting().unwrap();
    }
    settle();

    // C is a fully paid-up mesh member: it has A's beacon and the group
    // key. What it does not have is A's chain, because A never heard C.
    deliver(&a, &c);
    assert!(
        c.sink.count(event::KIND_PEER_DISCOVERED) >= 1,
        "precondition: C can see A"
    );
    introduce(&a, &b);

    a.core.send_message(None, b"not for carol").unwrap();
    settle();
    deliver(&a, &c);

    assert!(
        c.sink.bodies().is_empty(),
        "the group key must not open a ratcheted broadcast"
    );
}

/// The failure this increment closes: the distribution is lost on the air.
/// Before the outbox carried it, B stayed unable to read A's broadcasts
/// until the next prekey rotation a minute later. Now the retry recovers it.
#[test]
fn a_dropped_sender_key_distribution_is_retried() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // A hears B and queues a distribution...
    deliver(&b, &a);
    // ...which the radio then loses entirely.
    let dropped: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::SenderKey)
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(dropped.len(), 1, "precondition: exactly one went out");

    // B has nothing, so this broadcast is unreadable to it.
    a.core.send_message(None, b"lost to bob").unwrap();
    settle();
    deliver(&a, &b);
    assert!(
        b.sink.bodies().is_empty(),
        "precondition: B cannot read yet"
    );

    // Wait out one backoff. The outbox re-sends the distribution.
    std::thread::sleep(Duration::from_millis(outbox::BASE_BACKOFF_MS + 400));
    deliver(&a, &b);

    a.core.send_message(None, b"bob can read this").unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(
        b.sink.bodies(),
        vec![b"bob can read this".to_vec()],
        "the retried distribution must restore readability"
    );
}

/// Retrying protocol frames must not invent receipts for messages the user
/// never sent, nor inflate the count the UI shows.
#[test]
fn sender_key_retries_are_invisible_to_the_user() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    deliver(&b, &a); // A queues a distribution for B
    assert_eq!(
        a.core.outbox_len(),
        0,
        "housekeeping must not show as pending"
    );

    // Let it be acked, and confirm no delivery receipt surfaced.
    deliver(&a, &b);
    deliver(&b, &a);
    assert_eq!(
        a.sink.count(event::KIND_MESSAGE_DELIVERED),
        0,
        "a distribution ack is not a delivery receipt"
    );
    assert_eq!(a.sink.count(event::KIND_MESSAGE_EXPIRED), 0);
    assert_eq!(a.core.outbox_len(), 0);
}

/// Post-compromise security for broadcasts. A stolen chain must stop being
/// useful, and the only thing that achieves that is replacing it with
/// randomness the attacker never saw — then getting the replacement out
/// without dropping a message or falling back to the group key on the way.
///
/// Timings are chosen so exactly one rotation lands inside the test: the
/// introduction finishes around 600ms, the interval fires at 1200ms, and the
/// next would not be due until 2400ms — well after the last assertion.
#[test]
fn the_sender_chain_rotates_and_peers_keep_reading() {
    let a = node_with("alice", 1, 1200);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // A leaner introduction than `introduce`, to leave room before the
    // interval fires: B's beacon teaches A, A's reply carries the chain.
    deliver(&b, &a);
    deliver(&a, &b);
    a.radio.drain();
    b.radio.drain();

    a.core.send_message(None, b"before rotation").unwrap();
    settle();
    let before = last_broadcast_chain_id(&deliver_and_capture(&a, &b))
        .expect("the pre-rotation broadcast should be ratcheted");

    // Cross the interval. The tick replaces the chain; the next delivery
    // carries the fresh distribution to B.
    std::thread::sleep(Duration::from_millis(500));
    deliver_and_capture(&a, &b);

    a.core.send_message(None, b"after rotation").unwrap();
    settle();
    let after = last_broadcast_chain_id(&deliver_and_capture(&a, &b))
        .expect("the post-rotation broadcast should be ratcheted");

    assert_ne!(before, after, "the chain must be replaced, not stepped");

    let mut bodies = b.sink.bodies();
    bodies.sort();
    assert_eq!(
        bodies,
        vec![b"after rotation".to_vec(), b"before rotation".to_vec()],
        "rotation must not cost the peer a message"
    );
    assert_eq!(
        b.sink.fs_flags(),
        vec![true; 2],
        "rotation must never downgrade to the group key"
    );
}

/// BLE reorders. The skip cache has to make that survivable, or the ratchet
/// would trade confidentiality for dropped messages.
#[test]
fn reordered_ratcheted_broadcasts_all_decode() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();
    introduce(&a, &b);

    for body in [b"one".as_slice(), b"two", b"three"] {
        a.core.send_message(None, body).unwrap();
    }
    settle();

    let mut messages: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::Message)
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(messages.len(), 3);
    messages.reverse();

    for wire in messages {
        b.core.ingest(-55, &wire).unwrap();
    }
    settle();

    let mut bodies = b.sink.bodies();
    bodies.sort();
    assert_eq!(
        bodies,
        vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()],
        "out-of-order arrival must not cost a message"
    );
    assert_eq!(b.sink.fs_flags(), vec![true; 3]);
}
