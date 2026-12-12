//! Outbox acknowledgements, retries, byte-identical replays, and wake-on-discovery tests.

use std::time::Duration;

use crate::{event, frame, outbox, EventKind, FrameKind};

use super::{deliver, node, settle};

#[test]
fn a_directed_message_is_acked_and_leaves_the_outbox() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    b.core.start_broadcasting().unwrap();
    settle();

    // Let them see each other first.
    deliver(&a, &b);
    deliver(&b, &a);

    let msg_id = a
        .core
        .send_message(Some(b.core.public_key()), b"private")
        .unwrap();
    settle();
    assert_eq!(a.core.outbox_len(), 1, "directed message waits for an ack");

    deliver(&a, &b);
    assert_eq!(b.sink.bodies(), vec![b"private".to_vec()]);

    // B's ack travels back.
    deliver(&b, &a);
    assert_eq!(a.core.outbox_len(), 0, "ack must clear the outbox");

    let delivered_direct = a.sink.events.lock().unwrap().iter().any(|e| {
        matches!(&e.kind, EventKind::MessageDelivered { msg_id: m, direct: true }
                          if *m == msg_id)
    });
    assert!(delivered_direct, "an acked message reports direct delivery");
}

#[test]
fn a_broadcast_is_reported_delivered_without_an_ack() {
    let a = node("alice", 1);
    a.core.start_broadcasting().unwrap();
    settle();
    a.core.send_message(None, b"to everyone").unwrap();
    settle();

    assert_eq!(a.core.outbox_len(), 0, "broadcasts are not retried");
    assert_eq!(a.sink.count(event::KIND_MESSAGE_DELIVERED), 1);
}

#[test]
fn an_unacked_message_is_retried() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    settle();

    a.core
        .send_message(Some(b.core.public_key()), b"are you there")
        .unwrap();
    settle();
    a.radio.drain(); // discard the first transmission

    // Wait past the first backoff and confirm the frame goes out again.
    std::thread::sleep(Duration::from_millis(outbox::BASE_BACKOFF_MS + 400));
    let retried: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::Message)
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !retried.is_empty(),
        "an unacked directed message must be retried"
    );
    assert_eq!(a.core.outbox_len(), 1);
}

/// Retries must reuse the original bytes. Re-sealing would burn a counter
/// per attempt and punch holes in the recipient's replay window.
#[test]
fn retries_reuse_the_original_frame() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    settle();

    a.core
        .send_message(Some(b.core.public_key()), b"same bytes")
        .unwrap();
    settle();
    let first: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::Message)
                .unwrap_or(false)
        })
        .collect();

    std::thread::sleep(Duration::from_millis(outbox::BASE_BACKOFF_MS + 400));
    let second: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::Message)
                .unwrap_or(false)
        })
        .collect();

    assert_eq!(
        first.first(),
        second.first(),
        "retry must be byte-identical"
    );
}

#[test]
fn a_peer_walking_into_range_flushes_the_queue_immediately() {
    let a = node("alice", 1);
    let b = node("bob", 2);
    a.core.start_broadcasting().unwrap();
    settle();

    // B is not visible yet, so this queues.
    a.core
        .send_message(Some(b.core.public_key()), b"waiting for you")
        .unwrap();
    settle();
    assert_eq!(a.core.outbox_len(), 1);
    a.radio.drain();

    // B appears. Its beacon should trigger an immediate flush, well inside
    // the exponential backoff.
    b.core.start_broadcasting().unwrap();
    settle();
    deliver(&b, &a);

    let resent: Vec<_> = a
        .radio
        .drain()
        .into_iter()
        .filter(|w| {
            frame::parse(w)
                .map(|p| p.kind == FrameKind::Message)
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !resent.is_empty(),
        "discovering the recipient must flush the queue"
    );
}
