//! Multi-hop relaying and delay-tolerant carry-cache tests.

use super::{deliver, node, settle};

#[test]
fn a_relay_carries_a_frame_it_cannot_read() {
    let a = node("alice", 1);
    let relay = node("relay", 2);
    let c = node("carol", 3);
    a.core.start_broadcasting().unwrap();
    relay.core.start_broadcasting().unwrap();
    c.core.start_broadcasting().unwrap();
    settle();

    // A sends to C, who is not in range. Only the relay hears it.
    a.core
        .send_message(Some(c.core.public_key()), b"two hops")
        .unwrap();
    settle();
    deliver(&a, &relay);

    // The relay cannot decrypt it...
    assert!(
        relay.sink.bodies().is_empty(),
        "relay must not read the payload"
    );
    // ...but it re-floods it, and C can.
    deliver(&relay, &c);
    assert_eq!(c.sink.bodies(), vec![b"two hops".to_vec()]);
}

/// The delivery that could not happen before: the sender and the recipient
/// are never in range at the same time, and the message crosses anyway
/// because a relay carried it.
#[test]
fn a_relay_carries_a_frame_to_a_peer_that_arrives_later() {
    let a = node("alice", 1);
    let relay = node("relay", 2);
    let c = node("carol", 3);
    for n in [&a, &relay, &c] {
        n.core.start_broadcasting().unwrap();
    }
    settle();

    // Carol is nowhere to be seen. Alice sends to her; only the relay hears.
    a.core
        .send_message(Some(c.core.public_key()), b"carried mail")
        .unwrap();
    settle();
    deliver(&a, &relay);
    assert!(
        relay.sink.bodies().is_empty(),
        "the relay must not be able to read what it carries"
    );

    // Alice now leaves entirely — nothing more of hers reaches anyone.
    a.radio.drain();
    relay.radio.drain();

    // Carol walks into range of the relay. Her beacon is the trigger.
    deliver(&c, &relay);
    deliver(&relay, &c);

    assert_eq!(
        c.sink.bodies(),
        vec![b"carried mail".to_vec()],
        "the relay should have handed over the frame it was holding"
    );
}

/// Carrying is for peers we cannot reach. A frame for someone already in
/// the table was just flooded to them; holding a copy would crowd out mail
/// that actually needs carrying.
#[test]
fn a_frame_for_a_visible_peer_is_not_carried() {
    let a = node("alice", 1);
    let relay = node("relay", 2);
    let c = node("carol", 3);
    for n in [&a, &relay, &c] {
        n.core.start_broadcasting().unwrap();
    }
    settle();

    // The relay can see Carol before the message arrives.
    deliver(&c, &relay);
    relay.radio.drain();

    a.core
        .send_message(Some(c.core.public_key()), b"she is right there")
        .unwrap();
    settle();
    deliver(&a, &relay);

    // Re-flooded once and reaching her, without being held.
    deliver(&relay, &c);
    assert_eq!(c.sink.bodies(), vec![b"she is right there".to_vec()]);
    assert_eq!(
        relay.core.carried_len(),
        0,
        "a visible peer's mail must not occupy the carry buffer"
    );
}

/// The counterpart, so the two together pin the predicate rather than just
/// its happy path: an unreachable recipient *is* carried.
#[test]
fn a_frame_for_an_unseen_peer_is_carried() {
    let a = node("alice", 1);
    let relay = node("relay", 2);
    let c = node("carol", 3);
    a.core.start_broadcasting().unwrap();
    relay.core.start_broadcasting().unwrap();
    settle();

    // Carol never beacons, so the relay has never seen her.
    a.core
        .send_message(Some(c.core.public_key()), b"hold this")
        .unwrap();
    settle();
    deliver(&a, &relay);

    assert_eq!(
        relay.core.carried_len(),
        1,
        "an unreachable recipient's mail must be carried"
    );
}
