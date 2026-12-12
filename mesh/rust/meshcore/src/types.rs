//! Core public types, injected platform traits, configuration, and errors.

use crate::crypto::{self, PeerId};
use crate::event::Event;
use crate::frame::FrameError;
use crate::senderkey;

/// Max hops a flooded frame may take before it is dropped.
const DEFAULT_TTL: u8 = 6;

// ---------------------------------------------------------------------------
// Injected platform capability
// ---------------------------------------------------------------------------

/// The BLE radio, implemented by the native layer (CoreBluetooth / Android BLE).
///
/// Implementations are called from the core's worker thread, never from the JS
/// thread, and must not block for long — enqueue and return.
pub trait PlatformRadio: Send + Sync {
    /// Begin advertising `payload` (already framed + encrypted by the core).
    /// The slice is **borrowed** — copy it if you need it past the call.
    fn start_advertising(&self, payload: &[u8]) -> Result<(), CoreError>;
    fn stop_advertising(&self) -> Result<(), CoreError>;
    fn start_scanning(&self) -> Result<(), CoreError>;
    fn stop_scanning(&self) -> Result<(), CoreError>;
    /// Best-effort directed send over a GATT connection, when one exists.
    /// Returning `Err` makes the core fall back to flooding.
    fn send_direct(&self, peer: &PeerId, payload: &[u8]) -> Result<(), CoreError>;
}

/// Where the core pushes asynchronous events. Implemented by the FFI layer,
/// which forwards to C / JNI. Called from the worker thread.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    NotRunning,
    InvalidArgument(&'static str),
    Crypto(&'static str),
    UnknownPeer,
    Radio(String),
    Frame(FrameError),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::NotRunning => write!(f, "core is not broadcasting"),
            CoreError::InvalidArgument(w) => write!(f, "invalid argument: {w}"),
            CoreError::Crypto(w) => write!(f, "crypto failure: {w}"),
            CoreError::UnknownPeer => write!(f, "unknown peer"),
            CoreError::Radio(w) => write!(f, "radio failure: {w}"),
            CoreError::Frame(e) => write!(f, "frame error: {e:?}"),
        }
    }
}

impl From<FrameError> for CoreError {
    fn from(e: FrameError) -> Self {
        CoreError::Frame(e)
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Config {
    /// Human-visible name broadcast in the beacon. Truncated to 20 bytes.
    pub nickname: String,
    /// 32-byte seed for the long-term identity key. `None` = generate.
    pub identity_seed: Option<[u8; 32]>,
    pub ttl: u8,
    /// Session epoch, stamped into every frame for anti-replay. Defaults to the
    /// wall clock at construction; pass a persisted boot counter if you have
    /// one (see `replay.rs` for why that is better).
    pub epoch: Option<u64>,
    /// The secret that defines which mesh this node is part of.
    ///
    /// Everything readable without a prior exchange — beacons, and broadcasts
    /// from a node that has not yet handed anyone a sender chain — is sealed
    /// under a key derived from this. Nodes that do not share it are invisible
    /// to each other: their frames fail authentication and are dropped as
    /// noise, which is also what stops two unrelated meshes in the same room
    /// from relaying for each other.
    ///
    /// Defaults to `crypto::OPEN_CHANNEL`, a published value naming the mesh
    /// anyone can join. That default is *not* a secret and is not treated as
    /// one; supply your own bytes to get a mesh only its members can read.
    pub channel_secret: Vec<u8>,
    /// How long a broadcast sender chain lives before it is replaced and
    /// redistributed. This is the post-compromise exposure window for
    /// broadcasts, traded against one directed frame per peer per rotation —
    /// a real deployment knob, not a constant in disguise. See `senderkey.rs`.
    pub chain_rotate_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            nickname: String::from("anon"),
            identity_seed: None,
            ttl: DEFAULT_TTL,
            epoch: None,
            channel_secret: crypto::OPEN_CHANNEL.to_vec(),
            chain_rotate_ms: senderkey::ROTATE_INTERVAL_MS,
        }
    }
}

// ---------------------------------------------------------------------------
// Peer table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: PeerId,
    pub nickname: String,
    pub rssi: i8,
    pub last_seen_ms: u64,
    pub hops: u8,
}
