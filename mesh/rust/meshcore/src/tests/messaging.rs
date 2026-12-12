//! Broadcast roundtrip, deduplication, anti-replay, and channel separation tests.

use crate::{crypto, event, frame, FrameKind, Identity};

use super::{deliver, node, node_on_channel, open_key, settle};

#[test]
fn roundtrip_broadcast_between_two_cores() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    a.core.send_message(None, b"hello mesh").unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"hello mesh".to_vec()]);
    assert!(
        b.sink.count(event::KIND_PEER_DISCOVERED) >= 1,
        "B should discover A"
    );
}

#[test]
fn duplicate_frames_are_suppressed() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();

    let sender = Identity::from_seed([9u8; 32]);
    let wire = frame::build(
        &sender,
        &frame::Outgoing {
            recipient: crypto::BROADCAST_ID,
            msg_id: [7u8; 16],
            epoch: 1,
            counter: 0,
            ttl: 4,
            body: b"dup",
            nickname: "",
            kind: FrameKind::Message,
            sealing: frame::Sealing::Network { key: open_key() },
        },
    )
    .unwrap();

    for _ in 0..5 {
        a.core.ingest(-40, &wire).unwrap();
    }
    settle();
    assert_eq!(a.sink.count(event::KIND_MESSAGE_RECEIVED), 1);
}

/// The dedup LRU catches identical frames; this catches the same *content*
/// re-sealed under a fresh msg_id, which dedup cannot see.
#[test]
fn a_replayed_counter_is_rejected_even_with_a_fresh_msg_id() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();

    let sender = Identity::from_seed([9u8; 32]);
    let build = |msg_id: [u8; 16], counter: u64| {
        frame::build(
            &sender,
            &frame::Outgoing {
                recipient: crypto::BROADCAST_ID,
                msg_id,
                epoch: 5,
                counter,
                ttl: 4,
                body: b"transfer $100",
                nickname: "",
                kind: FrameKind::Message,
                sealing: frame::Sealing::Network { key: open_key() },
            },
        )
        .unwrap()
    };

    a.core.ingest(-40, &build([1u8; 16], 0)).unwrap();
    a.core.ingest(-40, &build([2u8; 16], 1)).unwrap();
    settle();
    assert_eq!(a.sink.count(event::KIND_MESSAGE_RECEIVED), 2);

    // Same counters, different msg_ids: the dedup cache sees nothing wrong,
    // the replay window does.
    a.core.ingest(-40, &build([3u8; 16], 0)).unwrap();
    a.core.ingest(-40, &build([4u8; 16], 1)).unwrap();
    settle();
    assert_eq!(
        a.sink.count(event::KIND_MESSAGE_RECEIVED),
        2,
        "replayed counters must not be delivered"
    );
}

/// The point of the channel secret: two meshes in the same room are
/// invisible to each other rather than merely uninteresting to each other.
#[test]
fn nodes_on_different_channels_cannot_see_each_other() {
    let a = node_on_channel("alice", 1, b"channel-one");
    let b = node_on_channel("bob", 2, b"channel-two");
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // Beacons are the bootstrap, so if separation holds anywhere it must
    // hold here: B must not even learn that A exists.
    deliver(&a, &b);
    deliver(&b, &a);
    assert_eq!(
        b.sink.count(event::KIND_PEER_DISCOVERED),
        0,
        "a foreign beacon must not produce a peer"
    );
    assert_eq!(a.sink.count(event::KIND_PEER_DISCOVERED), 0);

    a.core.send_message(None, b"not for you").unwrap();
    settle();
    deliver(&a, &b);
    assert!(
        b.sink.bodies().is_empty(),
        "a foreign broadcast must not decrypt"
    );
}

/// The other half of the predicate: the same secret still forms one mesh.
/// Without this, a bug that made *every* channel unreadable would pass the
/// separation test above.
#[test]
fn nodes_sharing_a_channel_secret_form_one_mesh() {
    let a = node_on_channel("alice", 1, b"shared-secret");
    let b = node_on_channel("bob", 2, b"shared-secret");
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    a.core.send_message(None, b"hello channel").unwrap();
    settle();
    deliver(&a, &b);

    assert_eq!(b.sink.bodies(), vec![b"hello channel".to_vec()]);
    assert!(b.sink.count(event::KIND_PEER_DISCOVERED) >= 1);
}

#[test]
fn our_own_reflooded_frame_is_ignored() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();
    a.core.send_message(None, b"echo").unwrap();
    settle();

    // Feed A's own traffic straight back, as a neighbour's relay would.
    for wire in a.radio.drain() {
        a.core.ingest(-30, &wire).unwrap();
    }
    settle();
    assert_eq!(a.sink.count(event::KIND_MESSAGE_RECEIVED), 0);
}
