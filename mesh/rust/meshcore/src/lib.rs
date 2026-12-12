//! # meshcore
//!
//! Pure-Rust mesh messaging core. **This crate contains no FFI and no platform
//! code** — it is a `rlib` that can be unit-tested and fuzzed on the host.
//! All platform capability (the BLE radio) is injected as a trait object, and
//! all output leaves via an [`EventSink`]. The `meshcore-ffi` crate is the only
//! place `extern "C"` / `#[no_mangle]` appears.
//!
//! ## Why the radio is a trait and not Rust code
//!
//! Rust cannot drive the BLE radio on either mobile platform. iOS exposes only
//! CoreBluetooth (Objective-C, requires an app-owned run loop and Info.plist
//! entitlements); Android exposes only `BluetoothLeScanner`/`BluetoothLeAdvertiser`
//! through the Java framework, and background scanning is bound to a Java
//! foreground `Service`. Crates like `btleplug` do not target either platform.
//!
//! So the split is:
//!
//! * **Rust owns**: framing, dedup, anti-replay, TTL/flood routing,
//!   store-and-forward, session key agreement, AEAD, retransmit timers,
//!   peer table.
//! * **Platform owns**: turning the radio on, emitting an advertisement blob
//!   Rust handed it, and pushing received advertisement blobs back down.
//!
//! Rust stays the brain; the platform is a dumb pipe. That is also the split
//! that keeps 95% of the logic host-testable.

use std::time::{SystemTime, UNIX_EPOCH};

pub mod crypto;
pub mod event;
pub mod frame;
mod mesh_core;
pub mod outbox;
pub mod prekey;
pub mod relaycache;
pub mod replay;
pub mod senderkey;
mod types;
mod worker;

#[cfg(test)]
mod tests;

pub use crypto::{Identity, PeerId};
pub use event::{Event, EventKind};
pub use frame::{FrameError, FrameKind, ParsedFrame};
pub use mesh_core::MeshCore;
pub use outbox::Outbox;
pub use prekey::{PeerPrekey, PrekeyRing};
pub use relaycache::RelayCache;
pub use replay::{ReplayVerdict, ReplayWindow};
pub use senderkey::{ChainStore, SenderChain};
pub use types::{Config, CoreError, EventSink, Peer, PlatformRadio};

/// Bumped whenever the C ABI or the binary event layout changes. The native
/// layer asserts this at install time so a stale `.so` can never silently
/// mis-decode events.
pub const ABI_VERSION: u32 = 4;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
