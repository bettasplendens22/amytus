//! Public facade (ADR D5b): the embedder-facing API.
//!
//! Invariants this module enforces:
//! - **FFI-clean surface**: bytes, strings, flat enums, a callback trait.
//!   No `async fn`, generics, or lifetimes cross this boundary.
//! - **`core` owns its runtime**: a Tokio runtime on a dedicated thread
//!   with an explicit 8 MiB stack; embedders never
//!   manage the reactor.
//! - **Injected storage**: the store path arrives in [`MessengerConfig`];
//!   nothing here assumes a platform directory.
//! - **Callback delivery**: incoming events surface via [`MessengerEvents`],
//!   never via polled futures.
//!
//! Contact cards extend the crypto bundle (PROTOCOL.md §2) with the mixnet
//! address, under a signature by the bundle's Ed25519 identity. The first
//! message carries a slim intro INSIDE the E2E plaintext
//! (reply address + Ed25519 identity) — the full card does not fit in the
//! init record's inner budget, and the responder does not need it: the
//! initiator's Curve25519 identity is already authenticated by Olm's 3DH.
//! Consequence (declared): a responder-side contact can reply on the
//! established session but cannot re-initiate if the session is lost —
//! re-establishment needs a fresh card scan.
//!
//! **Profile persistence (ADR D8)**: the default mode is an ephemeral profile —
//! identity, contacts, sessions and message history exist only in RAM and
//! are gone when the app closes; every launch mints a fresh, independent
//! identity (and therefore a new contact card). The persistence toggle is
//! an explicit opt-in: while ON, the whole profile is sealed into the
//! encrypted store on every change and restored at startup; switching OFF
//! deletes everything stored. Ephemeral startups defensively wipe any
//! leftovers a crash might have stranded.
//!
//! **Address announcements**: a mixnet address is not forever — the
//! ephemeral→persistent transition mints new transport keys on the next
//! launch, and a persistent client changes address if its gateway ever
//! disappears. Peers keep sending to the address they last saw, so every
//! startup announces the current address to each restored contact through
//! the established session (authenticated by the ratchet, invisible to the
//! user). Limitation (declared): a peer that is offline for the
//! announcement — or whose own address changed at the same time — misses
//! it and needs a fresh card scan.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use vodozemac::Ed25519Signature;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::bundle::{BUNDLE_LEN, ContactBundle, MLKEM768_PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::crypto::handshake;
use crate::crypto::identity::Identity;
use crate::crypto::session::{EstablishedSession, OpenedUnder, initiates_epoch};
use crate::protocol::envelope::{KEM_CIPHERTEXT_LEN, RECORD_LEN};
use crate::storage::{EncryptedStore, StorageError};
use crate::transport::nym::{NetworkSelection, NymTransport};
use crate::transport::{Incoming, MixnetAddress, MixnetTransport};

use std::error::Error;
use std::fmt;

/// Runtime thread stack (Windows main threads get 1 MiB; nym-sdk's connect
/// future overflows it in debug builds).
const RUNTIME_STACK_BYTES: usize = 8 * 1024 * 1024;

const KEY_CONTACTS: &str = "contacts/v1";
const KEY_PERSIST: &str = "settings/persist-messages";
const KEY_SEEN_INITS: &str = "handshake/seen-inits";
const SESSION_PICKLE_LABEL: &[u8] = b"am-v1/pickle/session";

/// Facade text limits. Conservative: the wire budget is
/// `MAX_SESSION_PAYLOAD` (≈2004 B) minus Olm framing for session messages,
/// and `MAX_INIT_PAYLOAD` (≈916 B) minus PreKey framing minus the intro
/// (address + identity) for the FIRST message to a contact. Exceeding a
/// budget used to surface as an opaque "sealing failed"; now it is a clear
/// error before anything is painted or sealed. No segmentation in v1
/// (declared).
const MAX_TEXT_BYTES: usize = 1600;
const MAX_FIRST_TEXT_BYTES: usize = 400;

/// Replay guard (PROTOCOL.md §6.3): Olm session ids of every init record we
/// ever responded to. A replayed init deterministically reproduces its
/// session id; a legitimate re-establishment carries fresh ephemeral keys
/// and therefore a new id. Bounded FIFO: only valid inits (holders of our
/// card) can add entries, and 512 spans far more handshakes than a 1:1
/// messenger sees in a profile's lifetime.
const SEEN_INITS_CAP: usize = 512;

/// Contact card format version (out-of-band only; never on the wire).
const CARD_VERSION: u8 = 2;
/// The first card format, which left the address unsigned. Recognized only
/// to reject it with a useful error; accepting it would be a downgrade.
const CARD_VERSION_1: u8 = 1;
const CARD_SIGNING_CONTEXT: &[u8] = b"am-v2/contact-card";
// Inner app-message kinds (PROTOCOL.md §5 registry). Unknown kinds are
// dropped SILENTLY — mixed-version chats degrade instead of erroring.
const APP_KIND_TEXT: u8 = 0; // id-less text; decoded, never sent
const APP_KIND_INTRO: u8 = 1;
const APP_KIND_ADDRESS: u8 = 2;
const APP_KIND_ACK: u8 = 3;
const APP_KIND_TEXT_V2: u8 = 4; // msg_id (8) ‖ utf8
// 5, 6, 7 — reserved, not assigned: they fall under the unknown-kind rule.
const APP_KIND_TTL_UPDATE: u8 = 8;
// Outer-layer re-keying (exact body lengths; never acked, shown or stored).
const APP_KIND_REKEY_EK: u8 = 9; // epoch (8) ‖ ML-KEM-768 encapsulation key (1184)
const APP_KIND_REKEY_CT: u8 = 10; // epoch (8) ‖ ML-KEM-768 ciphertext (1088)
const APP_KIND_REKEY_DONE: u8 = 11; // epoch (8); the responder echoes it
/// Big-endian `u64` epoch at the start of every re-key body.
const REKEY_EPOCH_LEN: usize = 8;

/// Store key for the blocklist (curve identities of deleted-and-blocked
/// contacts).
const KEY_BLOCKLIST: &str = "contacts/blocklist";
const IDENTITY_LEN: usize = 32;
/// Wire size of a message id (random per message; hex in the API).
const MSG_ID_LEN: usize = 8;

/// On-disk format version for the history and contacts blobs. Version 1
/// blobs (no leading version byte — their first byte is a u32 count MSB,
/// always 0) still load with defaults and are rewritten on save. v3 adds
/// a per-entry kind byte to the history blob.
/// On the contacts blob v3 keeps the v2 layout but marks that `verified`
/// flags were confirmed against the Curve25519-bound safety number; flags
/// from v2 blobs (Ed-only, spoofable digits) load as unverified. Contacts
/// v4 appends the optional pending handshake init record ([`PendingInit`]).
/// Contacts v5 appends the re-key counters and stores sessions in the
/// epoch-aware export layout; sessions inside v1–v4 blobs use the earlier
/// layout. A contacts blob opening with any other byte was written by a
/// newer version and is refused instead of being misread.
const BLOB_VERSION_2: u8 = 2;
const BLOB_VERSION_3: u8 = 3;
const BLOB_VERSION_4: u8 = 4;
const BLOB_VERSION_5: u8 = 5;

/// History entry kinds (storage v3). Only text exists; entries of any
/// other kind are skipped on load.
const HISTORY_KIND_TEXT: u8 = 0;

/// Period of the maintenance tick (retransmission, disappearing-message
/// expiry).
const MAINTENANCE_TICK_SECS: u64 = 10;

/// Retransmission schedule for unacknowledged own messages: seconds to wait
/// after each send before the next one. The mixnet gives no delivery
/// guarantee. A lost text would otherwise sit at "sent" forever — and a
/// lost FIRST record (the handshake init) would leave the peer without a
/// session, unable to open anything that follows. Past the last retry the
/// message is reported as `"failed"`. Every retry is one more
/// indistinguishable 2048-byte record.
const RETRY_DELAYS_SECS: [u64; 5] = [20, 60, 180, 600, 1800];

/// Seconds to wait after send number `retries` (0 = the original send)
/// before retrying — or, once the retries are used up, before giving up.
fn retry_delay_secs(retries: usize) -> u64 {
    RETRY_DELAYS_SECS
        .get(retries)
        .copied()
        .unwrap_or(RETRY_DELAYS_SECS[RETRY_DELAYS_SECS.len() - 1])
}

/// Outer-layer re-keying: a new epoch is due after this many texts (sent
/// plus received) since the last epoch change or session creation.
const REKEY_AFTER_MESSAGES: u32 = 50;
/// A new epoch is also due once this much time has passed since the last
/// epoch change, provided at least one text was exchanged meanwhile.
const REKEY_AFTER_SECS: u64 = 24 * 3600;
/// How long the previous epoch's keys keep opening records still in flight
/// once both sides use the new ones.
const REKEY_GRACE_SECS: u64 = 60;
/// After an offer went unanswered through the whole retry schedule (most
/// likely a peer whose version drops unknown kinds), it is held back this
/// long before the next round. The offer itself is kept.
const REKEY_PROBE_HOLD_SECS: u64 = 7 * 24 * 3600;

/// Whether a new re-key epoch is due, given the texts exchanged and the
/// unix time of the last epoch change. A clock going backwards counts as
/// no time passed.
fn rekey_due(messages: u32, since: u64, now: u64) -> bool {
    messages >= REKEY_AFTER_MESSAGES
        || (messages > 0 && now.saturating_sub(since) >= REKEY_AFTER_SECS)
}

/// What to do with a re-key message (our offer or our completion notice)
/// that still waits for the peer's reaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RekeyResendAction {
    /// Its retry delay has not passed yet.
    Wait,
    /// Send it again.
    Resend,
    /// The retry schedule is used up.
    GiveUp,
}

/// Re-send decision on the [`RETRY_DELAYS_SECS`] schedule: `retries` re-sends
/// so far, `elapsed_secs` since the last send.
fn rekey_resend_action(retries: usize, elapsed_secs: u64) -> RekeyResendAction {
    if elapsed_secs < retry_delay_secs(retries) {
        RekeyResendAction::Wait
    } else if retries >= RETRY_DELAYS_SECS.len() {
        RekeyResendAction::GiveUp
    } else {
        RekeyResendAction::Resend
    }
}

/// When the previous epoch's keys are dropped, counted from `now`.
fn grace_deadline(now: std::time::Instant) -> std::time::Instant {
    now + std::time::Duration::from_secs(REKEY_GRACE_SECS)
}

/// Persistent mode: own unacknowledged messages younger than this get a
/// fresh round of retransmission after a restart.
const RETRY_REQUEUE_HORIZON_SECS: u64 = 3600;

/// How many times a responder repeats the first-message ack when the same
/// init record arrives again for its LIVE session (the initiator
/// retransmitting because that ack was lost). Bounded so a replayed record
/// cannot be used as an unlimited trigger for outbound traffic.
const MAX_INIT_REACKS: u8 = 6;

/// Per-contact memory of recently received message ids, so a retransmitted
/// text is acknowledged again but never shown twice — even after the
/// original entry expired from the history.
const RECENT_INBOUND_CAP: usize = 512;

/// Store prefix of the per-contact history blobs.
const HISTORY_PREFIX: &str = "messages/";

fn history_key(contact_id: u64) -> String {
    format!("{HISTORY_PREFIX}{contact_id}")
}

/// Facade-level failures surfaced synchronously from [`Messenger`] calls.
#[derive(Debug)]
#[non_exhaustive]
pub enum MessengerError {
    /// The runtime thread could not be spawned.
    Thread,
    /// The messenger is already shut down.
    Closed,
    /// The OS randomness source failed.
    Randomness,
    /// The text exceeds the per-message byte limit.
    TextTooLong,
}

impl fmt::Display for MessengerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thread => f.write_str("failed to spawn messenger runtime thread"),
            Self::Closed => f.write_str("messenger is shut down"),
            Self::Randomness => f.write_str("OS randomness source failed"),
            Self::TextTooLong => f.write_str("message exceeds the per-message byte limit"),
        }
    }
}

impl Error for MessengerError {}

/// Startup configuration. Everything is injected — no platform assumptions.
pub struct MessengerConfig {
    /// Path of the encrypted store file (embedder-chosen directory).
    pub storage_path: PathBuf,
    /// Store passphrase (Argon2id-derived key).
    pub passphrase: Vec<u8>,
    /// Which Nym network to join.
    pub network: NetworkSelection,
}

/// Embedder callbacks. Called from the messenger runtime thread — keep
/// implementations quick and non-blocking (hand off to your UI loop).
pub trait MessengerEvents: Send + Sync + 'static {
    /// The messenger is connected; `own_card` is the base64 contact card to
    /// share out-of-band (copy/paste over a channel you trust).
    fn on_ready(&self, own_card: String);
    /// A contact now exists (added locally or discovered via handshake).
    fn on_new_contact(&self, contact_id: u64, alias: String);
    /// A message arrived on an established session. `message_id` keys later
    /// expiry events (empty only for id-less legacy peers); `timestamp` is
    /// unix seconds at receive time.
    fn on_message(&self, contact_id: u64, text: String, message_id: String, timestamp: u64);
    /// Something failed asynchronously. Informational — the engine keeps
    /// running unless the transport disconnected.
    fn on_error(&self, context: String);
    /// Startup replay of stored history (only when persistence is ON).
    /// `mine` distinguishes our sent messages from the peer's;
    /// `message_id` is the 16-hex-char id and `delivered` its ack state
    /// (peer messages are always delivered).
    fn on_history_message(
        &self,
        contact_id: u64,
        mine: bool,
        text: String,
        message_id: String,
        delivered: bool,
        timestamp: u64,
    ) {
        let _ = (contact_id, mine, text, message_id, delivered, timestamp);
    }
    /// One of OUR messages changed delivery state. `message_id` is the id
    /// `send_text` returned; `state` is `"sent"`, `"delivered"` or
    /// `"failed"`.
    fn on_message_state(&self, contact_id: u64, message_id: String, state: String) {
        let _ = (contact_id, message_id, state);
    }
    /// Answer to `get_safety_number` / follow-up to `set_verified`: the
    /// 60-digit safety number (12 space-separated groups) for this contact
    /// and whether the user marked it verified. Compare the digits with the
    /// contact over a channel you already trust. `epoch` is the session's
    /// current outer-layer key epoch: 0 when there is no session or it has
    /// not been re-keyed yet.
    fn on_safety_number(&self, contact_id: u64, digits: String, verified: bool, epoch: u64) {
        let _ = (contact_id, digits, verified, epoch);
    }
    /// A contact (and its history) was deleted.
    fn on_contact_removed(&self, contact_id: u64) {
        let _ = contact_id;
    }
    /// The conversation's disappearing-messages TTL changed (locally or
    /// announced by the peer). 0 = off.
    fn on_ttl_changed(&self, contact_id: u64, seconds: u32) {
        let _ = (contact_id, seconds);
    }
    /// A message reached its TTL and was deleted locally.
    fn on_message_expired(&self, contact_id: u64, message_id: String) {
        let _ = (contact_id, message_id);
    }
    /// The persistence mode changed (or its initial value at startup).
    /// `enabled == false` means the ephemeral profile (RAM-only).
    fn on_persistence_changed(&self, enabled: bool) {
        let _ = enabled;
    }
    /// The conversation's outer-layer keys moved to a new epoch (`epoch`
    /// counts the re-keys since the session was established).
    fn on_session_rekeyed(&self, contact_id: u64, epoch: u64) {
        let _ = (contact_id, epoch);
    }
    /// Startup failed before the engine could run (wrong passphrase, store
    /// or network failure). The messenger thread has exited — the embedder
    /// should return to its unlock flow.
    fn on_startup_failed(&self, reason: String) {
        self.on_error(reason);
    }
}

/// Directory holding the persistent nym gateway/client keys, next to the
/// encrypted store. Wiped together with the profile (D8): stale transport
/// keys are linkable identity material.
fn nym_storage_dir(storage_path: &std::path::Path) -> PathBuf {
    storage_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("nym-keys")
}

/// Why a contact card was rejected.
#[derive(Debug, PartialEq, Eq)]
enum CardError {
    /// Not a card, or one that is structurally invalid.
    Malformed,
    /// A version 1 card, whose address is not authenticated.
    OldVersion,
    /// The bundle or one of the two signatures failed verification.
    Verification,
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("invalid contact card"),
            Self::OldVersion => {
                f.write_str("this contact card uses an old format — ask your contact for a new one")
            }
            Self::Verification => f.write_str("contact card failed verification"),
        }
    }
}

/// A parsed, signature-verified contact card (PROTOCOL.md §2): crypto
/// bundle + mixnet address, shared out-of-band. Layout:
/// `version(1) ‖ bundle ‖ addr_len(2, BE) ‖ address ‖ card_sig(64)`.
struct ContactCard {
    /// The serialized card, exactly as verified.
    bytes: Vec<u8>,
    bundle: ContactBundle,
    address: String,
}

/// What `card_sig` covers, given every card byte that precedes it.
fn card_signed_message(signed: &[u8]) -> Vec<u8> {
    [CARD_SIGNING_CONTEXT, signed].concat()
}

impl ContactCard {
    /// Serializes and signs our own card. `None` if the address is empty or
    /// too long for its length field.
    fn issue(identity: &Identity, bundle: &ContactBundle, address: &str) -> Option<Vec<u8>> {
        let address_len = u16::try_from(address.len()).ok().filter(|len| *len > 0)?;
        let mut out = Vec::with_capacity(1 + BUNDLE_LEN + 2 + address.len() + SIGNATURE_LEN);
        out.push(CARD_VERSION);
        out.extend_from_slice(&bundle.to_bytes());
        out.extend_from_slice(&address_len.to_be_bytes());
        out.extend_from_slice(address.as_bytes());
        let signature = identity.sign(&card_signed_message(&out));
        out.extend_from_slice(&signature.to_bytes());
        Some(out)
    }

    /// Parses a card and verifies both its signatures. Never panics on
    /// arbitrary input (fuzzed).
    fn from_bytes(bytes: &[u8]) -> Result<Self, CardError> {
        match bytes.first() {
            Some(&CARD_VERSION) => {}
            Some(&CARD_VERSION_1) => return Err(CardError::OldVersion),
            _ => return Err(CardError::Malformed),
        }
        let (signed, signature) = bytes
            .split_last_chunk::<SIGNATURE_LEN>()
            .ok_or(CardError::Malformed)?;

        let mut cursor = Cursor::new(signed);
        cursor.take_bytes(1).ok_or(CardError::Malformed)?; // version, checked above
        let bundle_bytes = cursor.take_bytes(BUNDLE_LEN).ok_or(CardError::Malformed)?;
        let address_len = cursor.take_u16().ok_or(CardError::Malformed)?;
        let address = cursor
            .take_bytes(usize::from(address_len))
            .ok_or(CardError::Malformed)?;
        if address.is_empty() || !cursor.rest().is_empty() {
            return Err(CardError::Malformed);
        }
        let address = String::from_utf8(address.to_vec()).map_err(|_| CardError::Malformed)?;

        let bundle =
            ContactBundle::from_bytes(bundle_bytes).map_err(|_| CardError::Verification)?;
        let signature =
            Ed25519Signature::from_slice(signature).map_err(|_| CardError::Verification)?;
        bundle
            .identity_ed25519
            .verify(&card_signed_message(signed), &signature)
            .map_err(|_| CardError::Verification)?;

        Ok(Self {
            bytes: bytes.to_vec(),
            bundle,
            address,
        })
    }

    fn from_base64(card: &str) -> Result<Self, CardError> {
        let bytes = vodozemac::base64_decode(card).map_err(|_| CardError::Malformed)?;
        Self::from_bytes(&bytes)
    }
}

enum Command {
    AddContact {
        card: String,
        alias: String,
    },
    SendText {
        contact_id: u64,
        text: String,
        id: [u8; MSG_ID_LEN],
    },
    GetSafetyNumber(u64),
    SetVerified(u64, bool),
    RenameContact(u64, String),
    DeleteContact {
        contact_id: u64,
        block: bool,
    },
    SetTtl(u64, u32),
    SetPersistence(bool),
    RequestRekey(u64),
    Shutdown,
}

/// The messenger handle. Cheap to call from any thread; all methods are
/// fire-and-forget — results and failures surface via [`MessengerEvents`].
pub struct Messenger {
    commands: UnboundedSender<Command>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Messenger {
    /// Starts the messenger over the real Nym mixnet.
    pub fn start(
        config: MessengerConfig,
        events: Arc<dyn MessengerEvents>,
    ) -> Result<Self, MessengerError> {
        Self::start_impl::<NymTransport>(config, events, None)
    }

    /// Test entry point: run over an injected, pre-connected transport.
    #[doc(hidden)]
    pub fn start_with_transport<T: MixnetTransport>(
        config: MessengerConfig,
        events: Arc<dyn MessengerEvents>,
        transport: T,
    ) -> Result<Self, MessengerError> {
        Self::start_impl(config, events, Some(transport))
    }

    fn start_impl<T: MixnetTransport>(
        config: MessengerConfig,
        events: Arc<dyn MessengerEvents>,
        injected: Option<T>,
    ) -> Result<Self, MessengerError> {
        let (commands, receiver) = mpsc::unbounded_channel();
        let thread = std::thread::Builder::new()
            .name("am-messenger".to_owned())
            .stack_size(RUNTIME_STACK_BYTES)
            .spawn(move || runtime_main(config, events, injected, receiver))
            .map_err(|_| MessengerError::Thread)?;
        Ok(Self {
            commands,
            thread: Some(thread),
        })
    }

    /// Registers a contact from a base64 card. Result arrives via
    /// `on_new_contact` (or `on_error`).
    pub fn add_contact(&self, card_base64: String, alias: String) -> Result<(), MessengerError> {
        self.commands
            .send(Command::AddContact {
                card: card_base64,
                alias,
            })
            .map_err(|_| MessengerError::Closed)
    }

    /// Sends a text message; returns the message id (16 hex chars) that
    /// later `on_message_state` events reference. The first message to a
    /// contact carries the handshake; failures surface via `on_error`.
    pub fn send_text(&self, contact_id: u64, text: String) -> Result<String, MessengerError> {
        // Synchronous upper-bound check: a rejection AFTER the UI painted
        // its optimistic bubble would leave a ghost message.
        // The tighter first-message budget still validates in the engine.
        if text.len() > MAX_TEXT_BYTES {
            return Err(MessengerError::TextTooLong);
        }
        let mut id = [0u8; MSG_ID_LEN];
        getrandom::fill(&mut id).map_err(|_| MessengerError::Randomness)?;
        self.commands
            .send(Command::SendText {
                contact_id,
                text,
                id,
            })
            .map_err(|_| MessengerError::Closed)?;
        Ok(hex_id(&id))
    }

    /// Renames a contact; confirmation re-arrives via `on_new_contact`.
    pub fn rename_contact(&self, contact_id: u64, alias: String) -> Result<(), MessengerError> {
        self.commands
            .send(Command::RenameContact(contact_id, alias))
            .map_err(|_| MessengerError::Closed)
    }

    /// Deletes a contact with its history. With `block`, init
    /// records from that identity are dropped silently from now on —
    /// without it, a peer who still holds your card can re-handshake and
    /// reappear. Confirmation via `on_contact_removed`.
    pub fn delete_contact(&self, contact_id: u64, block: bool) -> Result<(), MessengerError> {
        self.commands
            .send(Command::DeleteContact { contact_id, block })
            .map_err(|_| MessengerError::Closed)
    }

    /// Sets the conversation's disappearing-messages TTL in seconds
    /// (0 = off); announced to the peer through the session. Applies to
    /// messages sent AFTER the change. Confirmation via `on_ttl_changed`.
    pub fn set_ttl(&self, contact_id: u64, seconds: u32) -> Result<(), MessengerError> {
        self.commands
            .send(Command::SetTtl(contact_id, seconds))
            .map_err(|_| MessengerError::Closed)
    }

    /// Requests the safety number for a contact; arrives via
    /// `on_safety_number`.
    pub fn get_safety_number(&self, contact_id: u64) -> Result<(), MessengerError> {
        self.commands
            .send(Command::GetSafetyNumber(contact_id))
            .map_err(|_| MessengerError::Closed)
    }

    /// Asks for an outer-layer re-key of this conversation now. Honoured
    /// only when it is this side's turn to start the next epoch and no
    /// re-key is under way; otherwise it has no effect. Completion arrives
    /// via `on_session_rekeyed`.
    pub fn request_rekey(&self, contact_id: u64) -> Result<(), MessengerError> {
        self.commands
            .send(Command::RequestRekey(contact_id))
            .map_err(|_| MessengerError::Closed)
    }

    /// Marks (or unmarks) a contact's safety number as verified by the
    /// user. Confirmation arrives via `on_safety_number`.
    pub fn set_verified(&self, contact_id: u64, verified: bool) -> Result<(), MessengerError> {
        self.commands
            .send(Command::SetVerified(contact_id, verified))
            .map_err(|_| MessengerError::Closed)
    }

    /// Switches profile persistence (ADR D8). `false` (the default) is the
    /// ephemeral profile: nothing survives closing the app, and anything
    /// previously stored is DELETED the moment you switch it off. `true`
    /// seals identity, contacts, sessions and history into the encrypted
    /// store from now on. Confirmation arrives via `on_persistence_changed`.
    pub fn set_persistence(&self, enabled: bool) -> Result<(), MessengerError> {
        self.commands
            .send(Command::SetPersistence(enabled))
            .map_err(|_| MessengerError::Closed)
    }

    /// Shuts down: drains outbound traffic, disconnects, joins the runtime.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Messenger {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn runtime_main<T: MixnetTransport>(
    mut config: MessengerConfig,
    events: Arc<dyn MessengerEvents>,
    injected: Option<T>,
    receiver: UnboundedReceiver<Command>,
) {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            events.on_error(format!("runtime build failed: {e}"));
            return;
        }
    };
    runtime.block_on(async move {
        // The store opens FIRST: a wrong passphrase must fail fast, before
        // any network activity, and the persisted mode decides whether the
        // transport uses stable (persistent) or ephemeral keys.
        let opened = EncryptedStore::open(&config.storage_path, &config.passphrase);
        // The passphrase has served its only purpose.
        config.passphrase.zeroize();
        let store = match opened {
            Ok(store) => store,
            Err(e) => {
                events.on_startup_failed(format!("cannot open store: {e}"));
                return;
            }
        };
        let persist = matches!(store.get(KEY_PERSIST), Ok(Some(v)) if v == [1]);
        let nym_dir = nym_storage_dir(&config.storage_path);

        match injected {
            Some(transport) => {
                run_engine(store, nym_dir, events, transport, receiver).await;
            }
            None => {
                let connected = if persist {
                    NymTransport::connect_persistent(config.network, &nym_dir).await
                } else {
                    NymTransport::connect(config.network).await
                };
                match connected {
                    Ok(transport) => {
                        run_engine(store, nym_dir, events, transport, receiver).await;
                    }
                    Err(e) => events.on_startup_failed(format!("mixnet connect failed: {e}")),
                }
            }
        }
    });
}

async fn run_engine<T: MixnetTransport>(
    store: EncryptedStore,
    nym_dir: PathBuf,
    events: Arc<dyn MessengerEvents>,
    transport: T,
    receiver: UnboundedReceiver<Command>,
) {
    match Engine::init(store, nym_dir, events.clone(), transport) {
        Ok(engine) => engine.run(receiver).await,
        Err(e) => events.on_startup_failed(format!("startup failed: {e}")),
    }
}

struct ContactState {
    id: u64,
    alias: String,
    /// Where records for this contact are sent.
    address: String,
    /// Curve25519 identity — dedupe key, authenticated by Olm on inbound.
    curve_identity: [u8; IDENTITY_LEN],
    /// Ed25519 identity when known (safety numbers).
    ed_identity: Option<[u8; IDENTITY_LEN]>,
    /// Full serialized card when this contact was scanned (needed to
    /// initiate; responder-side contacts lack it — declared limitation).
    full_card: Option<Vec<u8>>,
    session: Option<EstablishedSession>,
    /// Safety number marked verified by the user (storage v2; used by F3).
    verified: bool,
    /// Disappearing-messages TTL in seconds, 0 = off (storage v2; F5).
    ttl_seconds: u32,
    /// Set while a session WE initiated is unconfirmed (storage v4).
    pending_init: Option<PendingInit>,
    /// Texts sent and received since the last epoch change or session
    /// creation (storage v5).
    rekey_messages: u32,
    /// Unix seconds of the last epoch change or session creation
    /// (storage v5).
    rekey_since: u64,
    /// Unix seconds before which our outstanding offer is not sent again;
    /// 0 = no hold (storage v5).
    rekey_hold_until: u64,
    /// Re-send state of our outstanding offer or of our completion notice
    /// (RAM only).
    rekey_resend: Option<RekeyResend>,
    /// When the previous epoch's keys are dropped (RAM only; unset while
    /// the peer may still seal under them).
    previous_keys_until: Option<std::time::Instant>,
}

/// Re-send state of the one re-key message we wait on per contact. For a
/// completion notice, `retries` reaching the schedule length means the
/// re-sends are exhausted and stay stopped: any later record of ours
/// confirms the switch anyway.
struct RekeyResend {
    /// Re-sends so far (index into [`RETRY_DELAYS_SECS`]).
    retries: usize,
    last_sent: std::time::Instant,
}

/// What one maintenance pass does about a contact's re-keying.
enum RekeyStep {
    /// Nothing to send.
    Idle,
    /// The unanswered offer was held back; persist, send nothing.
    Held,
    /// Send (or create and send) our offer, then record `retries` re-sends.
    Offer { retries: usize },
    /// Send our completion notice, then record `retries` re-sends.
    Done { retries: usize },
}

impl ContactState {
    /// Fresh re-key bookkeeping for a session that was just created or
    /// replaced (always at epoch 0).
    fn reset_rekey(&mut self) {
        self.rekey_messages = 0;
        self.rekey_since = unix_now();
        self.rekey_hold_until = 0;
        self.rekey_resend = None;
        self.previous_keys_until = None;
    }

    /// Whether this side may start the next epoch now: a confirmed session,
    /// our turn, nothing under way, no hold, and the previous epoch's keys
    /// already retired (a new exchange would cut their grace period short).
    fn may_start_rekey(&self, own_ik: &[u8; IDENTITY_LEN], wall: u64) -> bool {
        let Some(session) = self.session.as_ref() else {
            return false;
        };
        self.pending_init.is_none()
            && wall >= self.rekey_hold_until
            && !session.rekey_in_progress()
            && !session.awaiting_confirmation()
            && !session.has_previous_keys()
            && session
                .epoch()
                .checked_add(1)
                .is_some_and(|next| initiates_epoch(next, own_ik, &self.curve_identity))
    }

    /// Decides this pass's re-key step. Only the give-up of an unanswered
    /// offer changes state here (reported as [`RekeyStep::Held`]).
    fn next_rekey_step(
        &mut self,
        own_ik: &[u8; IDENTITY_LEN],
        now: std::time::Instant,
        wall: u64,
    ) -> RekeyStep {
        let resend = self.rekey_resend.as_ref().map(|resend| {
            let elapsed = now.saturating_duration_since(resend.last_sent);
            (resend.retries, elapsed.as_secs())
        });
        let Some(session) = self.session.as_ref() else {
            return RekeyStep::Idle;
        };
        if session.offer_pending() {
            if wall < self.rekey_hold_until {
                return RekeyStep::Idle;
            }
            return match resend {
                // Not being re-sent (held back earlier, or a restart): the
                // same offer goes out again once a re-key is due, so an
                // idle conversation produces no re-key traffic.
                None if rekey_due(self.rekey_messages, self.rekey_since, wall) => {
                    RekeyStep::Offer { retries: 0 }
                }
                None => RekeyStep::Idle,
                Some((retries, elapsed)) => match rekey_resend_action(retries, elapsed) {
                    RekeyResendAction::Wait => RekeyStep::Idle,
                    RekeyResendAction::Resend => RekeyStep::Offer {
                        retries: retries + 1,
                    },
                    RekeyResendAction::GiveUp => {
                        self.rekey_hold_until = wall.saturating_add(REKEY_PROBE_HOLD_SECS);
                        self.rekey_resend = None;
                        // The cadence starts over: activity after the hold
                        // decides when the offer is tried again.
                        self.rekey_messages = 0;
                        self.rekey_since = wall;
                        RekeyStep::Held
                    }
                },
            };
        }
        if session.awaiting_confirmation() {
            return match resend {
                // Not started yet (e.g. after a restart): start it once.
                None => RekeyStep::Done { retries: 0 },
                // Exhausted: stays stopped.
                Some((retries, _)) if retries >= RETRY_DELAYS_SECS.len() => RekeyStep::Idle,
                Some((retries, elapsed)) => match rekey_resend_action(retries, elapsed) {
                    RekeyResendAction::Resend => RekeyStep::Done {
                        retries: retries + 1,
                    },
                    RekeyResendAction::Wait | RekeyResendAction::GiveUp => RekeyStep::Idle,
                },
            };
        }
        if self.may_start_rekey(own_ik, wall)
            && rekey_due(self.rekey_messages, self.rekey_since, wall)
        {
            RekeyStep::Offer { retries: 0 }
        } else {
            RekeyStep::Idle
        }
    }
}

/// The handshake init record of a session we initiated, kept until the peer
/// proves it holds that session (any record of theirs opens on it). Until
/// then the init is re-sent verbatim on the retransmission schedule: the
/// responder's replay guard makes duplicates harmless.
struct PendingInit {
    /// The complete 2048-byte init record.
    record: Vec<u8>,
    /// Id of the message that travelled inside the init.
    first_id: [u8; MSG_ID_LEN],
}

/// Retransmission state of one unacknowledged own message.
struct PendingSend {
    contact_id: u64,
    /// Re-sends so far (index into [`RETRY_DELAYS_SECS`]).
    retries: usize,
    last_sent: std::time::Instant,
}

/// One message in a conversation (storage v3 layout).
struct HistoryEntry {
    /// Random per-message id (hex form in the public API). Storage v1
    /// entries load with a zero id, which never matches an ack.
    id: [u8; MSG_ID_LEN],
    mine: bool,
    /// For own messages: whether the peer's ack arrived. Peer messages are
    /// always delivered.
    delivered: bool,
    /// Unix seconds at send/receive time (0 for storage v1 entries).
    timestamp: u64,
    /// Reserved for disappearing messages (F5); 0 = never expires.
    ttl: u32,
    /// Always [`HISTORY_KIND_TEXT`] (kept on disk for format stability).
    kind: u8,
    /// The message text.
    text: String,
}

struct Engine<T: MixnetTransport> {
    store: EncryptedStore,
    /// Persistent nym key directory — wiped with the profile.
    nym_dir: PathBuf,
    identity: Identity,
    transport: T,
    contacts: Vec<ContactState>,
    /// Canonical conversation history: contact id → entries in order.
    history: HashMap<u64, Vec<HistoryEntry>>,
    /// Own messages awaiting their ack, by message id (RAM only; rebuilt
    /// from the history after a restart).
    outbox: HashMap<[u8; MSG_ID_LEN], PendingSend>,
    /// Recently received message ids per contact (retransmission dedupe).
    recent_inbound: HashMap<u64, VecDeque<[u8; MSG_ID_LEN]>>,
    /// Repeated first-message acks per session id ([`MAX_INIT_REACKS`]).
    init_reacks: HashMap<String, u8>,
    /// ADR D8: false = ephemeral profile (RAM-only, default).
    persist: bool,
    /// Session ids of already-answered init records (replay guard, §6.3).
    seen_init_sessions: VecDeque<String>,
    /// Curve identities of deleted-and-blocked contacts: their init
    /// records are dropped silently.
    blocked: Vec<[u8; IDENTITY_LEN]>,
    next_id: u64,
    events: Arc<dyn MessengerEvents>,
}

enum Turn {
    Command(Option<Command>),
    Incoming(Result<Incoming, crate::transport::TransportError>),
    /// Periodic maintenance (retransmission, disappearing-message expiry).
    Tick,
}

/// Deletes every stored profile artifact: histories, contacts, identity.
/// The persistence flag, KDF salt and check value stay.
fn wipe_profile(store: &EncryptedStore) -> Result<(), StorageError> {
    // Every history blob in one prefix sweep — independent of the contacts
    // blob, so nothing is stranded if that blob cannot be parsed.
    store.delete_prefix(HISTORY_PREFIX)?;
    store.delete(KEY_CONTACTS)?;
    store.delete(KEY_SEEN_INITS)?;
    store.delete(KEY_BLOCKLIST)?;
    Identity::wipe(store)
}

impl<T: MixnetTransport> Engine<T> {
    fn init(
        store: EncryptedStore,
        nym_dir: PathBuf,
        events: Arc<dyn MessengerEvents>,
        transport: T,
    ) -> Result<Self, StorageError> {
        let persist_flag = store.get(KEY_PERSIST)?;
        let persist = matches!(persist_flag.as_deref(), Some([1]));

        let identity = if persist {
            Identity::load_or_generate(&store).map_err(|_| StorageError::Corrupt)?
        } else {
            // Tamper evidence: a MISSING flag next to a stored
            // profile means someone deleted the flag record to trigger this
            // very wipe — refuse instead. Legitimate states never look like
            // this: ephemeral never stores a profile, and switching persistence
            // off wipes the profile while writing the flag as [0].
            if persist_flag.is_none()
                && (store.get(KEY_CONTACTS)?.is_some() || Identity::is_stored(&store)?)
            {
                return Err(StorageError::Corrupt);
            }
            // Ephemeral profile: defensively wipe anything a crash may have
            // stranded (including persistent nym transport keys), then live
            // entirely in RAM.
            wipe_profile(&store)?;
            let _ = std::fs::remove_dir_all(&nym_dir);
            Identity::generate().map_err(|_| StorageError::Corrupt)?
        };

        let mut engine = Self {
            store,
            nym_dir,
            identity,
            transport,
            contacts: Vec::new(),
            history: HashMap::new(),
            outbox: HashMap::new(),
            recent_inbound: HashMap::new(),
            init_reacks: HashMap::new(),
            persist,
            seen_init_sessions: VecDeque::new(),
            blocked: Vec::new(),
            next_id: 1,
            events,
        };
        if engine.persist {
            engine.load_contacts()?;
            engine.load_history()?;
            engine.load_seen_inits()?;
            engine.load_blocklist()?;
            engine.requeue_unacked();
        }
        Ok(engine)
    }

    async fn run(mut self, mut receiver: UnboundedReceiver<Command>) {
        let bundle = match self.identity.bundle() {
            Ok(bundle) => bundle,
            Err(e) => {
                self.events.on_error(format!("bundle issuance failed: {e}"));
                return;
            }
        };
        let address = self.transport.local_address();
        let Some(card) = ContactCard::issue(&self.identity, &bundle, address.as_str()) else {
            self.events
                .on_error("contact card issuance failed: unusable mixnet address".to_owned());
            return;
        };
        self.events.on_ready(vodozemac::base64_encode(card));
        // Replay known contacts and (if persisted) their history so a fresh
        // embedder UI can rebuild its state.
        for contact in &self.contacts {
            self.events
                .on_new_contact(contact.id, contact.alias.clone());
        }
        self.events.on_persistence_changed(self.persist);
        for contact in &self.contacts {
            if let Some(messages) = self.history.get(&contact.id) {
                for entry in messages {
                    self.events.on_history_message(
                        contact.id,
                        entry.mine,
                        entry.text.clone(),
                        hex_id(&entry.id),
                        entry.delivered,
                        entry.timestamp,
                    );
                }
            }
        }
        // Restored contacts may know us under a previous address (the
        // ephemeral→persistent transition always changes it; gateway churn can
        // too) — announce the current one on every restored session.
        self.announce_address().await;

        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(MAINTENANCE_TICK_SECS));
        loop {
            let turn = tokio::select! {
                command = receiver.recv() => Turn::Command(command),
                incoming = self.transport.recv() => Turn::Incoming(incoming),
                _ = ticker.tick() => Turn::Tick,
            };
            match turn {
                Turn::Command(None | Some(Command::Shutdown)) => break,
                Turn::Command(Some(Command::AddContact { card, alias })) => {
                    self.handle_add_contact(&card, alias);
                }
                Turn::Command(Some(Command::SendText {
                    contact_id,
                    text,
                    id,
                })) => {
                    self.handle_send(contact_id, &text, id).await;
                }
                Turn::Command(Some(Command::GetSafetyNumber(contact_id))) => {
                    self.handle_safety_number(contact_id);
                }
                Turn::Command(Some(Command::SetVerified(contact_id, verified))) => {
                    self.handle_set_verified(contact_id, verified);
                }
                Turn::Command(Some(Command::RenameContact(contact_id, alias))) => {
                    self.handle_rename(contact_id, alias);
                }
                Turn::Command(Some(Command::DeleteContact { contact_id, block })) => {
                    self.handle_delete(contact_id, block);
                }
                Turn::Command(Some(Command::SetTtl(contact_id, seconds))) => {
                    self.handle_set_ttl(contact_id, seconds).await;
                }
                Turn::Command(Some(Command::SetPersistence(enabled))) => {
                    self.handle_set_persistence(enabled);
                }
                Turn::Command(Some(Command::RequestRekey(contact_id))) => {
                    self.handle_request_rekey(contact_id).await;
                }
                Turn::Incoming(Ok(incoming)) => self.handle_incoming(&incoming.payload).await,
                Turn::Incoming(Err(e)) => {
                    self.events.on_error(format!("transport failed: {e}"));
                    break;
                }
                Turn::Tick => self.handle_tick().await,
            }
        }

        self.transport.shutdown().await;
    }

    fn record_history(&mut self, contact_id: u64, mut entry: HistoryEntry) {
        // Single stamping point for disappearing messages: every
        // new entry inherits the conversation's current TTL.
        entry.ttl = self
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.ttl_seconds)
            .unwrap_or(0);
        self.history.entry(contact_id).or_default().push(entry);
        if self.persist
            && let Err(e) = self.save_history(contact_id)
        {
            self.events
                .on_error(format!("persisting history failed: {e}"));
        }
    }

    /// Marks the listed own messages delivered and notifies the embedder.
    /// Unknown ids are checked against the derived first-message id (the
    /// intro carries no explicit id) before being ignored — idempotent.
    fn apply_acks(&mut self, index: usize, ids: &[[u8; MSG_ID_LEN]]) {
        let contact_id = self.contacts[index].id;
        let derived = self.contacts[index]
            .session
            .as_ref()
            .map(|s| first_message_id(&s.session_id()));
        let Some(history) = self.history.get_mut(&contact_id) else {
            return;
        };
        let mut flipped: Vec<[u8; MSG_ID_LEN]> = Vec::new();
        for id in ids {
            let position = history
                .iter()
                .position(|e| e.mine && e.id == *id)
                .or_else(|| {
                    // The first message travels inside the intro: its ack
                    // uses the derived id, but the entry keeps the id the
                    // facade returned to the caller. Restricted to the
                    // FIRST own entry: a duplicate derived ack must never
                    // flip a LATER message that has its own id.
                    (Some(*id) == derived)
                        .then(|| history.iter().position(|e| e.mine))
                        .flatten()
                });
            if let Some(pos) = position
                && !history[pos].delivered
            {
                history[pos].delivered = true;
                flipped.push(history[pos].id);
            }
        }
        for id in &flipped {
            self.outbox.remove(id);
            self.events
                .on_message_state(contact_id, hex_id(id), "delivered".to_owned());
        }
        if !flipped.is_empty()
            && self.persist
            && let Err(e) = self.save_history(contact_id)
        {
            self.events
                .on_error(format!("persisting history failed: {e}"));
        }
    }

    /// Flips the listed own messages to delivered, notifies the embedder and
    /// stops their retransmission. Idempotent.
    fn mark_delivered(&mut self, contact_id: u64, ids: &[[u8; MSG_ID_LEN]]) {
        let mut flipped: Vec<[u8; MSG_ID_LEN]> = Vec::new();
        if let Some(history) = self.history.get_mut(&contact_id) {
            for id in ids {
                if let Some(entry) = history
                    .iter_mut()
                    .find(|e| e.mine && e.id == *id && !e.delivered)
                {
                    entry.delivered = true;
                    flipped.push(*id);
                }
            }
        }
        for id in ids {
            self.outbox.remove(id);
        }
        for id in &flipped {
            self.events
                .on_message_state(contact_id, hex_id(id), "delivered".to_owned());
        }
        if !flipped.is_empty()
            && self.persist
            && let Err(e) = self.save_history(contact_id)
        {
            self.events
                .on_error(format!("persisting history failed: {e}"));
        }
    }

    /// The peer just proved it holds the session we initiated: one of its
    /// records opened on it. It can only have that session by having
    /// processed our init record, so the init needs no more re-sends and
    /// the message that travelled inside it was delivered.
    fn confirm_session(&mut self, index: usize) {
        let Some(pending) = self.contacts[index].pending_init.take() else {
            return;
        };
        let contact_id = self.contacts[index].id;
        self.mark_delivered(contact_id, &[pending.first_id]);
    }

    /// Remembers an inbound message id. Returns true when it was seen
    /// before (stored history or the bounded recent-id memory).
    fn is_duplicate_inbound(&mut self, contact_id: u64, id: [u8; MSG_ID_LEN]) -> bool {
        let in_history = self
            .history
            .get(&contact_id)
            .is_some_and(|h| h.iter().any(|e| !e.mine && e.id == id));
        let recent = self.recent_inbound.entry(contact_id).or_default();
        if in_history || recent.contains(&id) {
            return true;
        }
        recent.push_back(id);
        while recent.len() > RECENT_INBOUND_CAP {
            recent.pop_front();
        }
        false
    }

    /// Persistent mode, at startup: own messages still unacknowledged get
    /// another round of retransmission (recent ones only).
    fn requeue_unacked(&mut self) {
        let wall = unix_now();
        let now = std::time::Instant::now();
        for (contact_id, entries) in &self.history {
            for entry in entries {
                if entry.mine
                    && !entry.delivered
                    && entry.timestamp > 0
                    && wall.saturating_sub(entry.timestamp) < RETRY_REQUEUE_HORIZON_SECS
                {
                    self.outbox.insert(
                        entry.id,
                        PendingSend {
                            contact_id: *contact_id,
                            retries: 0,
                            last_sent: now,
                        },
                    );
                }
            }
        }
    }

    /// Reports a send that could not even be attempted: the UI already
    /// painted an optimistic bubble under this id — flip it to failed
    /// instead of leaving a ghost "sent".
    fn fail_send(&self, contact_id: u64, id: &[u8; MSG_ID_LEN], context: String) {
        self.events.on_error(context);
        self.events
            .on_message_state(contact_id, hex_id(id), "failed".to_owned());
    }

    /// Seals and sends a delivery ack on the contact's session.
    async fn send_ack(&mut self, index: usize, ids: &[[u8; MSG_ID_LEN]]) {
        let payload = encode_ack(ids);
        let Some(session) = self.contacts[index].session.as_mut() else {
            return;
        };
        let record = match session.seal_record(&payload) {
            Ok(record) => record,
            Err(e) => {
                self.events.on_error(format!("ack sealing failed: {e}"));
                return;
            }
        };
        let recipient = MixnetAddress::from_raw(self.contacts[index].address.clone());
        if let Err(e) = self.transport.send(&recipient, record).await {
            self.events.on_error(format!("ack send failed: {e}"));
        }
    }

    fn handle_safety_number(&mut self, contact_id: u64) {
        let Some(contact) = self.contacts.iter().find(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };
        let Some(peer_ed) = contact.ed_identity else {
            self.events
                .on_error("no identity for this contact yet — exchange a message first".to_owned());
            return;
        };
        let digits = safety_digits(
            &self.identity.ed25519_identity(),
            &self.identity.curve25519_identity(),
            &peer_ed,
            &contact.curve_identity,
        );
        let epoch = contact.session.as_ref().map_or(0, |s| s.epoch());
        self.events
            .on_safety_number(contact_id, digits, contact.verified, epoch);
    }

    fn handle_set_verified(&mut self, contact_id: u64, verified: bool) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };
        self.contacts[index].verified = verified;
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
        self.handle_safety_number(contact_id);
    }

    fn handle_rename(&mut self, contact_id: u64, alias: String) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };
        self.contacts[index].alias = alias.clone();
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
        // UIs treat on_new_contact as an upsert.
        self.events.on_new_contact(contact_id, alias);
    }

    fn handle_delete(&mut self, contact_id: u64, block: bool) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };
        let contact = self.contacts.remove(index);
        if block && !self.blocked.contains(&contact.curve_identity) {
            self.blocked.push(contact.curve_identity);
        }
        self.history.remove(&contact_id);
        self.outbox
            .retain(|_, pending| pending.contact_id != contact_id);
        self.recent_inbound.remove(&contact_id);
        if let Err(e) = self.store.delete(&history_key(contact_id)) {
            self.events
                .on_error(format!("deleting history failed: {e}"));
        }
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
        self.events.on_contact_removed(contact_id);
    }

    async fn handle_set_ttl(&mut self, contact_id: u64, seconds: u32) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };
        self.contacts[index].ttl_seconds = seconds;
        // Announce through the session so the peer's side follows
        // (best-effort — their endpoint, their rules; THREAT_MODEL wording).
        if self.contacts[index].session.is_some() {
            let payload = encode_ttl_update(seconds);
            self.seal_and_send(index, &payload).await;
        }
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
        self.events.on_ttl_changed(contact_id, seconds);
    }

    fn save_blocklist(&self) -> Result<(), StorageError> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(self.blocked.len() as u32).to_be_bytes());
        for identity in &self.blocked {
            blob.extend_from_slice(identity);
        }
        self.store.put(KEY_BLOCKLIST, &blob)
    }

    fn load_blocklist(&mut self) -> Result<(), StorageError> {
        let Some(blob) = self.store.get(KEY_BLOCKLIST)? else {
            return Ok(());
        };
        let mut cursor = Cursor::new(&blob);
        let count = cursor.take_u32().ok_or(StorageError::Corrupt)?;
        for _ in 0..count {
            self.blocked.push(
                cursor
                    .take_bytes(IDENTITY_LEN)
                    .ok_or(StorageError::Corrupt)?
                    .try_into()
                    .map_err(|_| StorageError::Corrupt)?,
            );
        }
        Ok(())
    }

    fn handle_set_persistence(&mut self, enabled: bool) {
        if enabled != self.persist {
            // The flag write gates the mode switch: a stored profile whose
            // flag is missing is indistinguishable from the tampering that
            // Engine::init refuses, so never create that state.
            let flag = [u8::from(enabled)];
            if let Err(e) = self.store.put(KEY_PERSIST, &flag) {
                self.events
                    .on_error(format!("saving persistence flag failed: {e}"));
                self.events.on_persistence_changed(self.persist);
                return;
            }
            self.persist = enabled;
            if enabled {
                // Flush the entire live profile so everything up to this
                // point survives.
                if let Err(e) = self.persist_state() {
                    self.events
                        .on_error(format!("persisting profile failed: {e}"));
                }
                let ids: Vec<u64> = self.contacts.iter().map(|c| c.id).collect();
                for id in ids {
                    if let Err(e) = self.save_history(id) {
                        self.events
                            .on_error(format!("persisting history failed: {e}"));
                    }
                }
            } else {
                // Back to the ephemeral profile: everything stored is deleted
                // (persistent transport keys included); the RAM copy
                // survives only until the app closes.
                if let Err(e) = wipe_profile(&self.store) {
                    self.events
                        .on_error(format!("wiping stored profile failed: {e}"));
                }
                let _ = std::fs::remove_dir_all(&self.nym_dir);
            }
        }
        self.events.on_persistence_changed(self.persist);
    }

    fn handle_add_contact(&mut self, card_base64: &str, alias: String) {
        let card = match ContactCard::from_base64(card_base64) {
            Ok(card) => card,
            Err(e) => {
                self.events.on_error(e.to_string());
                return;
            }
        };

        let curve_identity = card.bundle.identity_curve25519.to_bytes();
        let ed_identity = *card.bundle.identity_ed25519.as_bytes();
        if let Some(existing) = self
            .contacts
            .iter_mut()
            .find(|c| c.curve_identity == curve_identity)
        {
            match existing.ed_identity {
                // The Curve25519 key is public: anyone can put it in a card
                // signed by their own identity. Nothing is touched.
                Some(stored) if stored != ed_identity => {
                    self.events.on_error(
                        "this card is signed by a different identity than the one stored for \
                         this contact — delete the contact first to accept it"
                            .to_owned(),
                    );
                    return;
                }
                Some(_) => {}
                // The safety number now covers an identity the user has not
                // compared yet.
                None => existing.verified = false,
            }
            existing.full_card = Some(card.bytes);
            existing.address = card.address;
            existing.ed_identity = Some(ed_identity);
            let (id, alias) = (existing.id, existing.alias.clone());
            if let Err(e) = self.persist_state() {
                self.events
                    .on_error(format!("persisting contact failed: {e}"));
            }
            self.events.on_new_contact(id, alias);
            return;
        }

        let id = self.next_id;
        self.next_id += 1;
        self.contacts.push(ContactState {
            id,
            alias: alias.clone(),
            address: card.address,
            curve_identity,
            ed_identity: Some(ed_identity),
            full_card: Some(card.bytes),
            session: None,
            verified: false,
            ttl_seconds: 0,
            pending_init: None,
            rekey_messages: 0,
            rekey_since: unix_now(),
            rekey_hold_until: 0,
            rekey_resend: None,
            previous_keys_until: None,
        });
        if let Err(e) = self.persist_state() {
            self.events
                .on_error(format!("persisting contact failed: {e}"));
        }
        self.events.on_new_contact(id, alias);
    }

    /// Seals the current address into every restored session and sends it to
    /// the address each contact was last known under. Failures are
    /// informational — the peer may be offline or its stored address stale
    /// (both are survivable: the peer's own announcement heals the other
    /// direction).
    async fn announce_address(&mut self) {
        let own_address = self.transport.local_address().as_str().to_owned();
        let payload = encode_address_update(&own_address);
        let mut sealed_any = false;
        for index in 0..self.contacts.len() {
            let Some(session) = self.contacts[index].session.as_mut() else {
                continue;
            };
            let record = match session.seal_record(&payload) {
                Ok(record) => record,
                Err(e) => {
                    self.events
                        .on_error(format!("address announce sealing failed: {e}"));
                    continue;
                }
            };
            sealed_any = true;
            let recipient = MixnetAddress::from_raw(self.contacts[index].address.clone());
            if let Err(e) = self.transport.send(&recipient, record).await {
                self.events
                    .on_error(format!("address announce failed: {e}"));
            }
        }
        // Sealing advanced the ratchets — the exported sessions must match.
        if sealed_any && let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    async fn handle_send(&mut self, contact_id: u64, text: &str, id: [u8; MSG_ID_LEN]) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            self.events.on_error("unknown contact".to_owned());
            return;
        };

        let has_session = self.contacts[index].session.is_some();
        let limit = if has_session {
            MAX_TEXT_BYTES
        } else {
            MAX_FIRST_TEXT_BYTES
        };
        if text.len() > limit {
            let context = format!(
                "message too long: {} bytes (limit: {limit}{})",
                text.len(),
                if has_session {
                    ""
                } else {
                    " for the first message to a contact"
                },
            );
            self.fail_send(contact_id, &id, context);
            return;
        }

        let record = if has_session {
            let payload = encode_text_v2(&id, text);
            let Some(session) = self.contacts[index].session.as_mut() else {
                return;
            };
            match session.seal_record(&payload) {
                Ok(record) => record,
                Err(e) => {
                    self.fail_send(contact_id, &id, format!("sealing failed: {e}"));
                    return;
                }
            }
        } else {
            // First message: handshake init carrying a slim intro (our
            // reply address + Ed25519 identity + the text). The intro has
            // no id field; its ack arrives under the DERIVED first-message
            // id and apply_acks maps it back to this entry.
            let Some(full_card) = self.contacts[index].full_card.as_deref() else {
                let context = "cannot initiate to this contact — add their card first";
                self.fail_send(contact_id, &id, context.to_owned());
                return;
            };
            let Ok(card) = ContactCard::from_bytes(full_card) else {
                let context = "stored contact card is corrupt";
                self.fail_send(contact_id, &id, context.to_owned());
                return;
            };
            let own_address = self.transport.local_address().as_str().to_owned();
            let payload = encode_intro(&own_address, &self.identity.ed25519_identity(), text);
            match handshake::initiate(&mut self.identity, &card.bundle, &payload) {
                Ok((session, record)) => {
                    self.contacts[index].session = Some(session);
                    self.contacts[index].reset_rekey();
                    // Kept until the peer proves it holds the session: a
                    // lost init would otherwise strand the conversation.
                    self.contacts[index].pending_init = Some(PendingInit {
                        record: record.clone(),
                        first_id: id,
                    });
                    record
                }
                Err(e) => {
                    self.fail_send(contact_id, &id, format!("handshake failed: {e}"));
                    return;
                }
            }
        };
        if has_session {
            let contact = &mut self.contacts[index];
            contact.rekey_messages = contact.rekey_messages.saturating_add(1);
        }

        let recipient = MixnetAddress::from_raw(self.contacts[index].address.clone());
        let accepted = match self.transport.send(&recipient, record).await {
            Ok(()) => true,
            Err(e) => {
                // Not final: the message is queued below and retried.
                self.events
                    .on_error(format!("send failed (will retry): {e}"));
                false
            }
        };
        // Writing to a contact whose handshake is still unconfirmed re-arms
        // the init re-send if its retries had run out: without the init the
        // peer cannot open this message either.
        if let Some(first_id) = self.contacts[index]
            .pending_init
            .as_ref()
            .map(|pending| pending.first_id)
        {
            self.outbox.entry(first_id).or_insert(PendingSend {
                contact_id,
                retries: 0,
                last_sent: std::time::Instant::now(),
            });
        }
        self.outbox.insert(
            id,
            PendingSend {
                contact_id,
                retries: 0,
                last_sent: std::time::Instant::now(),
            },
        );
        self.record_history(
            contact_id,
            HistoryEntry {
                id,
                mine: true,
                delivered: false,
                timestamp: unix_now(),
                ttl: 0,
                kind: HISTORY_KIND_TEXT,
                text: text.to_owned(),
            },
        );
        if accepted {
            self.events
                .on_message_state(contact_id, hex_id(&id), "sent".to_owned());
        }
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    /// Seals `payload` on the contact's session and sends it; reports
    /// failures via `on_error`. Returns whether the record was accepted by
    /// the transport.
    async fn seal_and_send(&mut self, index: usize, payload: &[u8]) -> bool {
        let Some(session) = self.contacts[index].session.as_mut() else {
            return false;
        };
        let record = match session.seal_record(payload) {
            Ok(record) => record,
            Err(e) => {
                self.events.on_error(format!("sealing failed: {e}"));
                return false;
            }
        };
        let recipient = MixnetAddress::from_raw(self.contacts[index].address.clone());
        if let Err(e) = self.transport.send(&recipient, record).await {
            self.events.on_error(format!("send failed: {e}"));
            return false;
        }
        true
    }

    /// Re-sends own messages whose ack is overdue ([`RETRY_DELAYS_SECS`])
    /// and reports those out of retries as failed. The message that
    /// travelled inside a still-unconfirmed handshake is re-sent as the
    /// original init record; everything else is sealed afresh.
    async fn retransmit_due(&mut self) {
        let now = std::time::Instant::now();
        // Per contact: a pending init record first (nothing else can be
        // opened without it), then texts in their sending order.
        let mut due: Vec<(u64, bool, usize, [u8; MSG_ID_LEN])> = self
            .outbox
            .iter()
            .filter(|(_, pending)| {
                now.duration_since(pending.last_sent).as_secs() >= retry_delay_secs(pending.retries)
            })
            .map(|(id, pending)| {
                let is_init = self.contacts.iter().any(|c| {
                    c.id == pending.contact_id
                        && c.pending_init.as_ref().is_some_and(|p| p.first_id == *id)
                });
                let position = self
                    .history
                    .get(&pending.contact_id)
                    .and_then(|h| h.iter().position(|e| e.mine && e.id == *id))
                    .unwrap_or(usize::MAX);
                (pending.contact_id, !is_init, position, *id)
            })
            .collect();
        due.sort_unstable();

        let mut sealed_any = false;
        for (contact_id, _, position, id) in due {
            let retries = self.outbox.get(&id).map_or(0, |pending| pending.retries);
            let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
                self.outbox.remove(&id);
                continue;
            };
            // The init is re-sent even when its message has since expired
            // from the history: the session still depends on it.
            let init_record = self.contacts[index]
                .pending_init
                .as_ref()
                .filter(|pending| pending.first_id == id)
                .map(|pending| pending.record.clone());
            let text = self
                .history
                .get(&contact_id)
                .and_then(|h| h.get(position))
                .filter(|e| e.mine && e.id == id && !e.delivered)
                .map(|e| e.text.clone());
            if init_record.is_none() && text.is_none() {
                // Message expired or already delivered.
                self.outbox.remove(&id);
                continue;
            }
            if retries >= RETRY_DELAYS_SECS.len() {
                self.outbox.remove(&id);
                self.events
                    .on_message_state(contact_id, hex_id(&id), "failed".to_owned());
                continue;
            }

            match (init_record, text) {
                (Some(record), _) => {
                    let recipient = MixnetAddress::from_raw(self.contacts[index].address.clone());
                    if let Err(e) = self.transport.send(&recipient, record).await {
                        self.events
                            .on_error(format!("handshake resend failed: {e}"));
                    }
                }
                (None, Some(text)) => {
                    let payload = encode_text_v2(&id, &text);
                    self.seal_and_send(index, &payload).await;
                    sealed_any = true;
                }
                (None, None) => {}
            }
            if let Some(pending) = self.outbox.get_mut(&id) {
                pending.retries += 1;
                pending.last_sent = now;
            }
        }
        // Sealing advanced the ratchets — the exported sessions must match.
        if sealed_any && let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    /// A duplicate of an init record we already answered. For the LIVE
    /// session of a contact this is the initiator retransmitting because
    /// our first ack never reached it: repeat that ack, a bounded number
    /// of times per session. Anything else stays silently dropped.
    async fn reack_duplicate_init(&mut self, session_id: &str) {
        let Some(index) = self.contacts.iter().position(|c| {
            c.session
                .as_ref()
                .is_some_and(|session| session.session_id() == session_id)
        }) else {
            return;
        };
        let count = self.init_reacks.entry(session_id.to_owned()).or_insert(0);
        if *count >= MAX_INIT_REACKS {
            return;
        }
        *count += 1;
        let derived = first_message_id(session_id);
        self.send_ack(index, &[derived]).await;
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    /// Periodic maintenance: retransmission, then disappearing-message
    /// expiry.
    async fn handle_tick(&mut self) {
        self.retransmit_due().await;
        self.rekey_tick().await;

        // Disappearing messages: reap expired entries — RAM and
        // store — and tell the UIs which bubbles to drop.
        let wall = unix_now();
        let contact_ids: Vec<u64> = self.history.keys().copied().collect();
        for contact_id in contact_ids {
            let Some(entries) = self.history.get_mut(&contact_id) else {
                continue;
            };
            let mut expired: Vec<[u8; MSG_ID_LEN]> = Vec::new();
            entries.retain(|entry| {
                let dead = entry.ttl > 0
                    && entry.timestamp > 0
                    && wall >= entry.timestamp + entry.ttl as u64;
                if dead {
                    expired.push(entry.id);
                }
                !dead
            });
            if expired.is_empty() {
                continue;
            }
            for id in &expired {
                self.events.on_message_expired(contact_id, hex_id(id));
            }
            if self.persist
                && let Err(e) = self.save_history(contact_id)
            {
                self.events
                    .on_error(format!("persisting history failed: {e}"));
            }
        }
    }

    /// Re-key bookkeeping after a record opened on contact `index`'s
    /// session under `under`.
    fn note_opened_under(&mut self, index: usize, under: OpenedUnder) {
        let contact = &mut self.contacts[index];
        match under {
            OpenedUnder::Promoted => {
                // We answered the peer's offer and the peer now seals under
                // the new keys: we switched too.
                contact.rekey_messages = 0;
                contact.rekey_since = unix_now();
                contact.previous_keys_until = Some(grace_deadline(std::time::Instant::now()));
                let epoch = contact.session.as_ref().map_or(0, |s| s.epoch());
                let contact_id = contact.id;
                self.events.on_session_rekeyed(contact_id, epoch);
            }
            OpenedUnder::Confirmed => {
                // The peer switched to the keys we moved to: our completion
                // notice arrived (or something later did).
                contact.rekey_resend = None;
                if contact
                    .session
                    .as_ref()
                    .is_some_and(EstablishedSession::has_previous_keys)
                {
                    contact.previous_keys_until = Some(grace_deadline(std::time::Instant::now()));
                }
            }
            OpenedUnder::Current | OpenedUnder::Previous => {}
        }
    }

    /// The peer's re-key offer: answer it if it is valid and the peer's
    /// turn. The answer is persisted BEFORE it leaves: once the peer
    /// receives it, the peer switches to keys derived from it, so a crash
    /// that lost it would leave the two sides with different keys.
    async fn handle_rekey_offer(
        &mut self,
        index: usize,
        epoch: u64,
        ek: &[u8; MLKEM768_PUBLIC_KEY_LEN],
    ) {
        let own_ik = self.identity.curve25519_identity();
        let peer_ik = self.contacts[index].curve_identity;
        let Some(session) = self.contacts[index].session.as_mut() else {
            return;
        };
        let ct = match session.rekey_respond(&own_ik, &peer_ik, epoch, ek) {
            Ok(Some(ct)) => ct,
            Ok(None) => return,
            Err(e) => {
                self.events.on_error(format!("re-key answer failed: {e}"));
                return;
            }
        };
        // The pending next layer took the extra key slot: the previous
        // epoch's keys are gone.
        self.contacts[index].previous_keys_until = None;
        if let Err(e) = self.persist_state() {
            // Unsent: the peer repeats its offer and gets the same answer.
            self.events.on_error(format!("persistence failed: {e}"));
            return;
        }
        // Sealed under the current keys: the peer cannot use new ones yet.
        let payload = encode_rekey_ct(epoch, &ct);
        self.seal_and_send(index, &payload).await;
    }

    /// The peer's answer to our offer: switch to the new keys and tell the
    /// peer under them. The switch is persisted BEFORE the notice leaves,
    /// for the same reason as the answer itself.
    async fn handle_rekey_answer(
        &mut self,
        index: usize,
        epoch: u64,
        ct: &[u8; KEM_CIPHERTEXT_LEN],
    ) {
        let own_ik = self.identity.curve25519_identity();
        let peer_ik = self.contacts[index].curve_identity;
        let Some(session) = self.contacts[index].session.as_mut() else {
            return;
        };
        match session.rekey_finish(&own_ik, &peer_ik, epoch, ct) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                self.events
                    .on_error(format!("re-key completion failed: {e}"));
                return;
            }
        }
        let contact = &mut self.contacts[index];
        contact.rekey_messages = 0;
        contact.rekey_since = unix_now();
        contact.rekey_hold_until = 0;
        contact.rekey_resend = None;
        // The previous keys stay until the peer is seen on the new ones.
        contact.previous_keys_until = None;
        let contact_id = contact.id;
        self.events.on_session_rekeyed(contact_id, epoch);
        if let Err(e) = self.persist_state() {
            // Unsent: the maintenance tick sends the notice.
            self.events.on_error(format!("persistence failed: {e}"));
            return;
        }
        let payload = encode_rekey_done(epoch);
        self.seal_and_send(index, &payload).await;
        self.contacts[index].rekey_resend = Some(RekeyResend {
            retries: 0,
            last_sent: std::time::Instant::now(),
        });
    }

    /// The peer's completion notice for `epoch`. Opening it already moved
    /// us, as the responder, to the new keys; echo it once so the initiator
    /// sees a record under those keys right away, stops re-sending the
    /// notice and can retire the previous keys even when we have nothing
    /// else to say. The initiator never echoes, so the exchange ends here.
    async fn handle_rekey_done(&mut self, index: usize, epoch: u64) {
        let own_ik = self.identity.curve25519_identity();
        let contact = &self.contacts[index];
        let answered_this_epoch = epoch > 0
            && initiates_epoch(epoch, &contact.curve_identity, &own_ik)
            && contact
                .session
                .as_ref()
                .is_some_and(|session| session.epoch() == epoch);
        if answered_this_epoch {
            let payload = encode_rekey_done(epoch);
            self.seal_and_send(index, &payload).await;
        }
    }

    /// Sends our offer for the next epoch — the outstanding one, or a new
    /// one if it is our turn — and arms its re-send schedule with
    /// `retries` re-sends done. The offer is persisted BEFORE it leaves: a
    /// peer answers only the first encapsulation key of an epoch, so one
    /// forgotten in a crash would block re-keying for good.
    async fn send_rekey_offer(&mut self, index: usize, retries: usize) {
        let own_ik = self.identity.curve25519_identity();
        let peer_ik = self.contacts[index].curve_identity;
        let Some(session) = self.contacts[index].session.as_mut() else {
            return;
        };
        let offer = match session.rekey_offer(&own_ik, &peer_ik) {
            Ok(Some(offer)) => offer,
            Ok(None) => return,
            Err(e) => {
                self.events.on_error(format!("re-key offer failed: {e}"));
                return;
            }
        };
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
            return;
        }
        let payload = encode_rekey_ek(offer.epoch, &offer.ek);
        self.seal_and_send(index, &payload).await;
        self.contacts[index].rekey_resend = Some(RekeyResend {
            retries,
            last_sent: std::time::Instant::now(),
        });
    }

    /// Re-key maintenance on every confirmed session: drop expired previous
    /// keys, re-send what the peer has not reacted to, and start a new
    /// epoch when one is due and it is our turn.
    async fn rekey_tick(&mut self) {
        let own_ik = self.identity.curve25519_identity();
        let now = std::time::Instant::now();
        let wall = unix_now();
        let mut changed = false;
        for index in 0..self.contacts.len() {
            let contact = &mut self.contacts[index];
            if contact.pending_init.is_some() {
                continue;
            }
            let Some(session) = contact.session.as_mut() else {
                continue;
            };
            if contact
                .previous_keys_until
                .is_some_and(|deadline| now >= deadline)
            {
                session.drop_previous_keys();
                contact.previous_keys_until = None;
                changed = true;
            }
            match contact.next_rekey_step(&own_ik, now, wall) {
                RekeyStep::Idle => {}
                RekeyStep::Held => changed = true,
                RekeyStep::Offer { retries } => {
                    self.send_rekey_offer(index, retries).await;
                    changed = true;
                }
                RekeyStep::Done { retries } => {
                    let epoch = contact.session.as_ref().map_or(0, |s| s.epoch());
                    // The switch must be on disk before the notice leaves.
                    if let Err(e) = self.persist_state() {
                        self.events.on_error(format!("persistence failed: {e}"));
                        continue;
                    }
                    let payload = encode_rekey_done(epoch);
                    self.seal_and_send(index, &payload).await;
                    self.contacts[index].rekey_resend = Some(RekeyResend {
                        retries,
                        last_sent: std::time::Instant::now(),
                    });
                    changed = true;
                }
            }
        }
        // Sealing advanced the ratchets — the exported sessions must match.
        if changed && let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    /// Manual re-key: starts the next epoch now if this side may (see
    /// [`ContactState::may_start_rekey`]); silently nothing otherwise.
    async fn handle_request_rekey(&mut self, contact_id: u64) {
        let Some(index) = self.contacts.iter().position(|c| c.id == contact_id) else {
            return;
        };
        let own_ik = self.identity.curve25519_identity();
        if !self.contacts[index].may_start_rekey(&own_ik, unix_now()) {
            return;
        }
        self.send_rekey_offer(index, 0).await;
        // Sealing advanced the ratchet — the exported session must match.
        if let Err(e) = self.persist_state() {
            self.events.on_error(format!("persistence failed: {e}"));
        }
    }

    async fn handle_incoming(&mut self, payload: &[u8]) {
        if payload.len() != RECORD_LEN {
            return; // ignore junk-sized traffic quietly
        }

        // Trial dispatch: known sessions first (cheap outer-AEAD rejection).
        for index in 0..self.contacts.len() {
            let Some(session) = self.contacts[index].session.as_mut() else {
                continue;
            };
            let Ok((plaintext, under)) = session.open_record_traced(payload) else {
                continue;
            };
            let contact_id = self.contacts[index].id;
            self.confirm_session(index);
            self.note_opened_under(index, under);
            // Our switch to the new keys must be on disk before anything is
            // sealed under them (the echo, acks): the peer retires the old
            // keys once it sees one such record.
            if under == OpenedUnder::Promoted
                && let Err(e) = self.persist_state()
            {
                self.events.on_error(format!("persistence failed: {e}"));
            }
            let mut ack_ids: Vec<[u8; MSG_ID_LEN]> = Vec::new();
            match decode_app_message(&plaintext) {
                Decoded::Message(AppMessage::TextV2 { id, text }) => {
                    // A retransmission of a text we already have means our
                    // ack was lost: acknowledge again, never show it twice.
                    if !self.is_duplicate_inbound(contact_id, id) {
                        let contact = &mut self.contacts[index];
                        contact.rekey_messages = contact.rekey_messages.saturating_add(1);
                        let timestamp = unix_now();
                        self.record_history(
                            contact_id,
                            HistoryEntry {
                                id,
                                mine: false,
                                delivered: true,
                                timestamp,
                                ttl: 0,
                                kind: HISTORY_KIND_TEXT,
                                text: text.clone(),
                            },
                        );
                        self.events
                            .on_message(contact_id, text, hex_id(&id), timestamp);
                    }
                    ack_ids.push(id);
                }
                Decoded::Message(AppMessage::Text(text))
                | Decoded::Message(AppMessage::Intro { text, .. }) => {
                    // Legacy id-less text (or an intro on a live session):
                    // recorded, never acked.
                    let mut id = [0u8; MSG_ID_LEN];
                    let _ = getrandom::fill(&mut id);
                    let timestamp = unix_now();
                    self.record_history(
                        contact_id,
                        HistoryEntry {
                            id,
                            mine: false,
                            delivered: true,
                            timestamp,
                            ttl: 0,
                            kind: HISTORY_KIND_TEXT,
                            text: text.clone(),
                        },
                    );
                    self.events
                        .on_message(contact_id, text, hex_id(&id), timestamp);
                }
                Decoded::Message(AppMessage::AddressUpdate(address)) => {
                    // Silent bookkeeping: replies now go to the peer's
                    // current address (authenticated by the session).
                    self.contacts[index].address = address;
                }
                Decoded::Message(AppMessage::Ack(ids)) => {
                    self.apply_acks(index, &ids);
                }
                Decoded::Message(AppMessage::TtlUpdate(seconds)) => {
                    // Peer changed the conversation TTL — mirror it
                    // (best-effort semantics, authenticated by the session).
                    self.contacts[index].ttl_seconds = seconds;
                    self.events.on_ttl_changed(contact_id, seconds);
                }
                Decoded::Message(AppMessage::RekeyEk { epoch, ek }) => {
                    self.handle_rekey_offer(index, epoch, &ek).await;
                }
                Decoded::Message(AppMessage::RekeyCt { epoch, ct }) => {
                    self.handle_rekey_answer(index, epoch, &ct).await;
                }
                Decoded::Message(AppMessage::RekeyDone(epoch)) => {
                    self.handle_rekey_done(index, epoch).await;
                }
                Decoded::UnknownKind => {
                    // A future protocol kind — dropped silently so
                    // mixed-version chats degrade instead of erroring.
                }
                Decoded::Malformed => self
                    .events
                    .on_error("peer sent an unparseable message".to_owned()),
            }
            if !ack_ids.is_empty() {
                self.send_ack(index, &ack_ids).await;
            }
            if let Err(e) = self.persist_state() {
                self.events.on_error(format!("persistence failed: {e}"));
            }
            return;
        }

        // Not for any existing session: try it as a handshake init.
        match handshake::respond(&mut self.identity, payload) {
            Ok(outcome) => {
                // Deleted-and-blocked identities cannot reappear.
                if self.blocked.contains(&outcome.peer_identity) {
                    return;
                }
                // Replay guard (§6.3): a replayed init record reproduces the
                // same Olm session id. Dropping it here means no duplicate
                // session, no re-delivered plaintext, and no live-session
                // replacement from a captured ciphertext.
                let session_id = outcome.session.session_id();
                if self.seen_init_sessions.contains(&session_id) {
                    self.reack_duplicate_init(&session_id).await;
                    return;
                }

                let Decoded::Message(AppMessage::Intro {
                    address,
                    ed_identity,
                    text,
                }) = decode_app_message(&outcome.first_plaintext)
                else {
                    // A session without a reply path is useless: first
                    // contact must carry the intro framing.
                    self.events
                        .on_error("handshake without intro dropped".to_owned());
                    return;
                };
                self.remember_init_session(session_id.clone());

                let index = match self
                    .contacts
                    .iter()
                    .position(|c| c.curve_identity == outcome.peer_identity)
                {
                    Some(existing) => {
                        // Glare: both sides sent a first message at the
                        // same moment, each initiating its own session. If
                        // both adopted the other's, they would end up on
                        // different sessions and never understand each
                        // other again. Deterministic tie-break: the session
                        // initiated by the SMALLER Curve25519 identity
                        // wins. As the winner we keep ours and drop this
                        // init (its id is already in the replay guard, so
                        // re-sends stay silent); the peer adopts our
                        // session when our init reaches it and retransmits
                        // its first text there as an ordinary message.
                        let own_curve = self.identity.curve25519_identity();
                        if self.contacts[existing].pending_init.is_some()
                            && own_curve < outcome.peer_identity
                        {
                            if let Err(e) = self.persist_state() {
                                self.events.on_error(format!("persistence failed: {e}"));
                            }
                            return;
                        }
                        // Known peer re-establishing: replace the session.
                        // A CHANGED Ed identity resets the verified flag —
                        // the safety number the user compared no longer
                        // covers this contact.
                        if self.contacts[existing].ed_identity != Some(ed_identity) {
                            self.contacts[existing].verified = false;
                        }
                        self.contacts[existing].session = Some(outcome.session);
                        self.contacts[existing].reset_rekey();
                        // Whatever we initiated before is superseded.
                        self.contacts[existing].pending_init = None;
                        self.contacts[existing].address = address;
                        self.contacts[existing].ed_identity = Some(ed_identity);
                        existing
                    }
                    None => {
                        let id = self.next_id;
                        self.next_id += 1;
                        let alias = default_alias(&outcome.peer_identity);
                        self.contacts.push(ContactState {
                            id,
                            alias: alias.clone(),
                            address,
                            curve_identity: outcome.peer_identity,
                            ed_identity: Some(ed_identity),
                            full_card: None,
                            session: Some(outcome.session),
                            verified: false,
                            ttl_seconds: 0,
                            pending_init: None,
                            rekey_messages: 0,
                            rekey_since: unix_now(),
                            rekey_hold_until: 0,
                            rekey_resend: None,
                            previous_keys_until: None,
                        });
                        self.events.on_new_contact(id, alias);
                        self.contacts.len() - 1
                    }
                };
                let contact_id = self.contacts[index].id;
                let mut entry_id = [0u8; MSG_ID_LEN];
                let _ = getrandom::fill(&mut entry_id);
                let timestamp = unix_now();
                self.record_history(
                    contact_id,
                    HistoryEntry {
                        id: entry_id,
                        mine: false,
                        delivered: true,
                        timestamp,
                        ttl: 0,
                        kind: HISTORY_KIND_TEXT,
                        text: text.clone(),
                    },
                );
                self.events
                    .on_message(contact_id, text, hex_id(&entry_id), timestamp);
                // Ack the first message under the id both sides derive
                // from the session — the intro framing carries none.
                let derived = first_message_id(&session_id);
                self.send_ack(index, &[derived]).await;
                if let Err(e) = self.persist_state() {
                    self.events.on_error(format!("persistence failed: {e}"));
                }
            }
            Err(_) => {
                // Unrecognized traffic — drop quietly (cover traffic and
                // stray records are normal on a mixnet).
            }
        }
    }

    /// Saves identity + contacts + replay guard — a no-op in the ephemeral
    /// profile (D8).
    fn persist_state(&self) -> Result<(), StorageError> {
        if !self.persist {
            return Ok(());
        }
        self.identity.save(&self.store)?;
        self.save_contacts()?;
        self.save_seen_inits()?;
        self.save_blocklist()
    }

    /// Records an answered init record's session id (bounded FIFO). The
    /// caller persists via [`Self::persist_state`] on the same code path.
    fn remember_init_session(&mut self, session_id: String) {
        self.seen_init_sessions.push_back(session_id);
        while self.seen_init_sessions.len() > SEEN_INITS_CAP {
            self.seen_init_sessions.pop_front();
        }
    }

    fn save_seen_inits(&self) -> Result<(), StorageError> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(self.seen_init_sessions.len() as u32).to_be_bytes());
        for id in &self.seen_init_sessions {
            let bytes = id.as_bytes();
            blob.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            blob.extend_from_slice(bytes);
        }
        self.store.put(KEY_SEEN_INITS, &blob)
    }

    fn load_seen_inits(&mut self) -> Result<(), StorageError> {
        let Some(blob) = self.store.get(KEY_SEEN_INITS)? else {
            return Ok(());
        };
        let mut cursor = Cursor::new(&blob);
        let count = cursor.take_u32().ok_or(StorageError::Corrupt)?;
        for _ in 0..count {
            let len = cursor.take_u16().ok_or(StorageError::Corrupt)? as usize;
            let id = String::from_utf8(
                cursor
                    .take_bytes(len)
                    .ok_or(StorageError::Corrupt)?
                    .to_vec(),
            )
            .map_err(|_| StorageError::Corrupt)?;
            self.seen_init_sessions.push_back(id);
        }
        Ok(())
    }

    fn save_history(&self, contact_id: u64) -> Result<(), StorageError> {
        let Some(messages) = self.history.get(&contact_id) else {
            return Ok(());
        };
        let mut blob = Vec::new();
        blob.push(BLOB_VERSION_3);
        blob.extend_from_slice(&(messages.len() as u32).to_be_bytes());
        for entry in messages {
            blob.extend_from_slice(&entry.id);
            blob.push(u8::from(entry.mine));
            blob.push(u8::from(entry.delivered));
            blob.extend_from_slice(&entry.timestamp.to_be_bytes());
            blob.extend_from_slice(&entry.ttl.to_be_bytes());
            blob.push(entry.kind);
            let bytes = entry.text.as_bytes();
            blob.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            blob.extend_from_slice(bytes);
        }
        self.store.put(&history_key(contact_id), &blob)
    }

    fn load_history(&mut self) -> Result<(), StorageError> {
        for contact in &self.contacts {
            let Some(blob) = self.store.get(&history_key(contact.id))? else {
                continue;
            };
            // v1 blobs start with a u32 count whose first byte is always 0;
            // v2/v3 start with their version byte (v3 adds the kind byte).
            let version = match blob.first() {
                Some(&BLOB_VERSION_3) => 3,
                Some(&BLOB_VERSION_2) => 2,
                _ => 1,
            };
            let mut cursor = Cursor::new(&blob);
            if version >= 2 {
                cursor.take_bytes(1).ok_or(StorageError::Corrupt)?;
            }
            let count = cursor.take_u32().ok_or(StorageError::Corrupt)?;
            let mut messages = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let (id, mine, delivered, timestamp, ttl) = if version >= 2 {
                    let id: [u8; MSG_ID_LEN] = cursor
                        .take_bytes(MSG_ID_LEN)
                        .ok_or(StorageError::Corrupt)?
                        .try_into()
                        .map_err(|_| StorageError::Corrupt)?;
                    let mine = cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1;
                    let delivered = cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1;
                    let timestamp = cursor.take_u64().ok_or(StorageError::Corrupt)?;
                    let ttl = cursor.take_u32().ok_or(StorageError::Corrupt)?;
                    (id, mine, delivered, timestamp, ttl)
                } else {
                    let mine = cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1;
                    // Legacy defaults: zero id (never ack-matched), assumed
                    // delivered, no timestamp, no ttl.
                    ([0u8; MSG_ID_LEN], mine, true, 0, 0)
                };
                let kind = if version >= 3 {
                    cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0]
                } else {
                    HISTORY_KIND_TEXT
                };
                let len = cursor.take_u32().ok_or(StorageError::Corrupt)? as usize;
                let text = String::from_utf8(
                    cursor
                        .take_bytes(len)
                        .ok_or(StorageError::Corrupt)?
                        .to_vec(),
                )
                .map_err(|_| StorageError::Corrupt)?;
                // Only text entries exist; anything else is not ours to show.
                if kind != HISTORY_KIND_TEXT {
                    continue;
                }
                messages.push(HistoryEntry {
                    id,
                    mine,
                    delivered,
                    timestamp,
                    ttl,
                    kind,
                    text,
                });
            }
            self.history.insert(contact.id, messages);
        }
        Ok(())
    }

    fn save_contacts(&self) -> Result<(), StorageError> {
        let pickle_key = self.store.subkey(SESSION_PICKLE_LABEL)?;
        // The blob carries exported session keys — wiped on drop.
        let mut blob = Zeroizing::new(Vec::new());
        blob.push(BLOB_VERSION_5);
        blob.extend_from_slice(&(self.contacts.len() as u32).to_be_bytes());
        for contact in &self.contacts {
            blob.extend_from_slice(&contact.id.to_be_bytes());
            let alias = contact.alias.as_bytes();
            blob.extend_from_slice(&(alias.len() as u16).to_be_bytes());
            blob.extend_from_slice(alias);
            let address = contact.address.as_bytes();
            blob.extend_from_slice(&(address.len() as u16).to_be_bytes());
            blob.extend_from_slice(address);
            blob.extend_from_slice(&contact.curve_identity);
            match &contact.ed_identity {
                Some(ed) => {
                    blob.push(1);
                    blob.extend_from_slice(ed);
                }
                None => blob.push(0),
            }
            match &contact.full_card {
                Some(card) => {
                    blob.push(1);
                    blob.extend_from_slice(&(card.len() as u32).to_be_bytes());
                    blob.extend_from_slice(card);
                }
                None => blob.push(0),
            }
            match &contact.session {
                Some(session) => {
                    blob.push(1);
                    let exported = Zeroizing::new(session.export(&pickle_key));
                    blob.extend_from_slice(&(exported.len() as u32).to_be_bytes());
                    blob.extend_from_slice(&exported);
                }
                None => blob.push(0),
            }
            blob.push(u8::from(contact.verified));
            blob.extend_from_slice(&contact.ttl_seconds.to_be_bytes());
            match &contact.pending_init {
                Some(pending) => {
                    blob.push(1);
                    blob.extend_from_slice(&pending.first_id);
                    blob.extend_from_slice(&(pending.record.len() as u32).to_be_bytes());
                    blob.extend_from_slice(&pending.record);
                }
                None => blob.push(0),
            }
            blob.extend_from_slice(&contact.rekey_messages.to_be_bytes());
            blob.extend_from_slice(&contact.rekey_since.to_be_bytes());
            blob.extend_from_slice(&contact.rekey_hold_until.to_be_bytes());
        }
        self.store.put(KEY_CONTACTS, &blob)
    }

    fn load_contacts(&mut self) -> Result<(), StorageError> {
        let Some(blob) = self.store.get(KEY_CONTACTS)?.map(Zeroizing::new) else {
            return Ok(());
        };
        let pickle_key = self.store.subkey(SESSION_PICKLE_LABEL)?;
        let mut cursor = Cursor::new(&blob);

        // v1 has no version byte: it opens with a big-endian u32 count,
        // whose first byte is 0 for any realistic count. v2 and v3 share
        // the layout; only v3+ verified flags cover the Curve25519-bound
        // safety number, so v2 flags are dropped below. v4 appends the
        // optional pending init record; v5 the re-key counters, with
        // sessions in the epoch-aware export layout. Any other first byte
        // means a newer format: refused rather than misread as v1.
        let version = match blob.first() {
            Some(&BLOB_VERSION_5) => 5,
            Some(&BLOB_VERSION_4) => 4,
            Some(&BLOB_VERSION_3) => 3,
            Some(&BLOB_VERSION_2) => 2,
            Some(&0) => 1,
            Some(_) => return Err(StorageError::UnsupportedVersion),
            None => return Err(StorageError::Corrupt),
        };
        let v2 = version >= 2;
        if v2 {
            cursor.take_bytes(1).ok_or(StorageError::Corrupt)?;
        }
        let count = cursor.take_u32().ok_or(StorageError::Corrupt)?;
        for _ in 0..count {
            let id = cursor.take_u64().ok_or(StorageError::Corrupt)?;
            let alias_len = cursor.take_u16().ok_or(StorageError::Corrupt)? as usize;
            let alias = String::from_utf8(
                cursor
                    .take_bytes(alias_len)
                    .ok_or(StorageError::Corrupt)?
                    .to_vec(),
            )
            .map_err(|_| StorageError::Corrupt)?;
            let address_len = cursor.take_u16().ok_or(StorageError::Corrupt)? as usize;
            let address = String::from_utf8(
                cursor
                    .take_bytes(address_len)
                    .ok_or(StorageError::Corrupt)?
                    .to_vec(),
            )
            .map_err(|_| StorageError::Corrupt)?;
            let curve_identity: [u8; IDENTITY_LEN] = cursor
                .take_bytes(IDENTITY_LEN)
                .ok_or(StorageError::Corrupt)?
                .try_into()
                .map_err(|_| StorageError::Corrupt)?;
            let ed_identity = if cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1 {
                Some(
                    cursor
                        .take_bytes(IDENTITY_LEN)
                        .ok_or(StorageError::Corrupt)?
                        .try_into()
                        .map_err(|_| StorageError::Corrupt)?,
                )
            } else {
                None
            };
            let full_card = if cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1 {
                let len = cursor.take_u32().ok_or(StorageError::Corrupt)? as usize;
                Some(
                    cursor
                        .take_bytes(len)
                        .ok_or(StorageError::Corrupt)?
                        .to_vec(),
                )
                // A card in the old format (or otherwise invalid) is
                // dropped; the contact, session and history stay.
                .filter(|card| ContactCard::from_bytes(card).is_ok())
            } else {
                None
            };
            let mut session = if cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1 {
                let len = cursor.take_u32().ok_or(StorageError::Corrupt)? as usize;
                let exported = cursor.take_bytes(len).ok_or(StorageError::Corrupt)?;
                let imported = if version >= 5 {
                    EstablishedSession::import(exported, &pickle_key)
                } else {
                    // Written before re-keying existed: epoch 0.
                    EstablishedSession::import_legacy(exported, &pickle_key)
                };
                Some(imported.map_err(|_| StorageError::Corrupt)?)
            } else {
                None
            };
            let (verified, ttl_seconds) = if v2 {
                let stored = cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1;
                let ttl = cursor.take_u32().ok_or(StorageError::Corrupt)?;
                // A v2 flag was confirmed against Ed-only digits that an
                // intro-side impersonator could match: re-verify.
                (stored && version >= 3, ttl)
            } else {
                (false, 0)
            };
            let pending_init =
                if version >= 4 && cursor.take_bytes(1).ok_or(StorageError::Corrupt)?[0] == 1 {
                    let first_id: [u8; MSG_ID_LEN] = cursor
                        .take_bytes(MSG_ID_LEN)
                        .ok_or(StorageError::Corrupt)?
                        .try_into()
                        .map_err(|_| StorageError::Corrupt)?;
                    let len = cursor.take_u32().ok_or(StorageError::Corrupt)? as usize;
                    let record = cursor
                        .take_bytes(len)
                        .ok_or(StorageError::Corrupt)?
                        .to_vec();
                    Some(PendingInit { record, first_id })
                } else {
                    None
                };
            let (rekey_messages, rekey_since, rekey_hold_until) = if version >= 5 {
                let messages = cursor.take_u32().ok_or(StorageError::Corrupt)?;
                let since = cursor.take_u64().ok_or(StorageError::Corrupt)?;
                let hold = cursor.take_u64().ok_or(StorageError::Corrupt)?;
                (messages, since, hold)
            } else {
                (0, unix_now(), 0)
            };
            // Previous-epoch keys left over from before the restart are
            // retired now — unless the peer may still seal under them.
            if let Some(restored) = session.as_mut()
                && !restored.awaiting_confirmation()
            {
                restored.drop_previous_keys();
            }
            self.next_id = self.next_id.max(id + 1);
            self.contacts.push(ContactState {
                id,
                alias,
                address,
                curve_identity,
                ed_identity,
                full_card,
                session,
                verified,
                ttl_seconds,
                pending_init,
                rekey_messages,
                rekey_since,
                rekey_hold_until,
                rekey_resend: None,
                previous_keys_until: None,
            });
        }
        Ok(())
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or(&[])
    }

    fn take_u16(&mut self) -> Option<u16> {
        self.take_bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn take_u32(&mut self) -> Option<u32> {
        self.take_bytes(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take_u64(&mut self) -> Option<u64> {
        self.take_bytes(8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

enum AppMessage {
    Text(String),
    Intro {
        address: String,
        ed_identity: [u8; IDENTITY_LEN],
        text: String,
    },
    /// The sender's mixnet address changed (or may have) — update the
    /// contact record. Authenticated by the session that sealed it.
    AddressUpdate(String),
    /// Delivery confirmations for the listed message ids.
    Ack(Vec<[u8; MSG_ID_LEN]>),
    /// A text carrying its message id (ack-able).
    TextV2 {
        id: [u8; MSG_ID_LEN],
        text: String,
    },
    /// The sender changed the conversation's disappearing-messages TTL
    /// (seconds; 0 = off). Applies to messages sent afterwards.
    TtlUpdate(u32),
    /// Re-key offer: the sender's fresh ML-KEM-768 encapsulation key for
    /// `epoch`.
    RekeyEk {
        epoch: u64,
        ek: Box<[u8; MLKEM768_PUBLIC_KEY_LEN]>,
    },
    /// Re-key answer: the ML-KEM-768 ciphertext for the offer of `epoch`.
    RekeyCt {
        epoch: u64,
        ct: Box<[u8; KEM_CIPHERTEXT_LEN]>,
    },
    /// Re-key completion: the sender switched to the keys of this epoch.
    RekeyDone(u64),
}

/// Outcome of decoding an inner plaintext.
enum Decoded {
    Message(AppMessage),
    /// Kind byte from a future protocol version — dropped silently.
    UnknownKind,
    /// Known kind with an invalid payload.
    Malformed,
}

fn hex_id(id: &[u8; MSG_ID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One party's identity as the safety number sees it: `Ed25519 ‖ Curve25519`.
type SafetyIdentity = [u8; 2 * IDENTITY_LEN];

fn safety_identity(ed: &[u8; IDENTITY_LEN], curve: &[u8; IDENTITY_LEN]) -> SafetyIdentity {
    let mut out = [0u8; 2 * IDENTITY_LEN];
    out[..IDENTITY_LEN].copy_from_slice(ed);
    out[IDENTITY_LEN..].copy_from_slice(curve);
    out
}

/// Safety number (PROTOCOL.md §5b): 60 decimal digits in 12 groups,
/// identical on both ends, derived from BOTH parties' `Ed25519 ‖ Curve25519`
/// identities (sorted for symmetry).
///
/// The Curve25519 key is the one Olm's 3DH actually authenticates; the
/// Ed25519 key of an intro-side contact is only a CLAIM inside the intro.
/// An Ed-only number let anyone holding someone's card open a session
/// while claiming a third party's Ed key — and pass the comparison with
/// that third party. Binding the Olm-authenticated Curve25519 key makes
/// such an impersonation show up as mismatching digits. On the card side
/// the bundle signature binds Curve25519 and ML-KEM under Ed, so verifying
/// the number still transitively authenticates the PQ key.
fn safety_digits(
    own_ed: &[u8; IDENTITY_LEN],
    own_curve: &[u8; IDENTITY_LEN],
    peer_ed: &[u8; IDENTITY_LEN],
    peer_curve: &[u8; IDENTITY_LEN],
) -> String {
    use sha2::{Digest, Sha256};
    let own = safety_identity(own_ed, own_curve);
    let peer = safety_identity(peer_ed, peer_curve);
    let (first, second) = if own <= peer {
        (own, peer)
    } else {
        (peer, own)
    };
    let mut hasher = Sha256::new();
    // New label: digits from the Ed-only derivation must never collide
    // with these (verified flags from it are reset on load — storage v3).
    hasher.update(b"am-v1/safety-curve");
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();

    let mut groups = Vec::with_capacity(12);
    for i in 0u8..12 {
        let mut expand = Sha256::new();
        expand.update(digest);
        expand.update([i]);
        let block = expand.finalize();
        let word = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        groups.push(format!("{:05}", word % 100_000));
    }
    groups.join(" ")
}

/// The intro carries no explicit message id (its framing predates acks and
/// must stay parseable by older peers). Both sides derive the SAME ack id
/// for the first message from the session id instead.
fn first_message_id(session_id: &str) -> [u8; MSG_ID_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"am-v1/first-msg");
    hasher.update(session_id.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; MSG_ID_LEN];
    id.copy_from_slice(&digest[..MSG_ID_LEN]);
    id
}

fn encode_text_v2(id: &[u8; MSG_ID_LEN], text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + MSG_ID_LEN + text.len());
    out.push(APP_KIND_TEXT_V2);
    out.extend_from_slice(id);
    out.extend_from_slice(text.as_bytes());
    out
}

fn encode_ack(ids: &[[u8; MSG_ID_LEN]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + ids.len() * MSG_ID_LEN);
    out.push(APP_KIND_ACK);
    out.push(ids.len() as u8);
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

fn encode_ttl_update(seconds: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(APP_KIND_TTL_UPDATE);
    out.extend_from_slice(&seconds.to_be_bytes());
    out
}

fn encode_intro(address: &str, ed_identity: &[u8; IDENTITY_LEN], text: &str) -> Vec<u8> {
    let address_bytes = address.as_bytes();
    let mut out = Vec::with_capacity(3 + address_bytes.len() + IDENTITY_LEN + text.len());
    out.push(APP_KIND_INTRO);
    out.extend_from_slice(&(address_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(address_bytes);
    out.extend_from_slice(ed_identity);
    out.extend_from_slice(text.as_bytes());
    out
}

fn encode_rekey_ek(epoch: u64, ek: &[u8; MLKEM768_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + REKEY_EPOCH_LEN + MLKEM768_PUBLIC_KEY_LEN);
    out.push(APP_KIND_REKEY_EK);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(ek);
    out
}

fn encode_rekey_ct(epoch: u64, ct: &[u8; KEM_CIPHERTEXT_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + REKEY_EPOCH_LEN + KEM_CIPHERTEXT_LEN);
    out.push(APP_KIND_REKEY_CT);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(ct);
    out
}

fn encode_rekey_done(epoch: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + REKEY_EPOCH_LEN);
    out.push(APP_KIND_REKEY_DONE);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

/// Splits a re-key body into its epoch and a fixed-size remainder of
/// exactly `N` bytes; `None` for any other length.
fn split_rekey_body<const N: usize>(body: &[u8]) -> Option<(u64, [u8; N])> {
    let (epoch, rest) = body.split_at_checked(REKEY_EPOCH_LEN)?;
    let epoch: [u8; REKEY_EPOCH_LEN] = epoch.try_into().ok()?;
    let rest: [u8; N] = rest.try_into().ok()?;
    Some((u64::from_be_bytes(epoch), rest))
}

fn decode_rekey_ek(body: &[u8]) -> Option<AppMessage> {
    let (epoch, ek) = split_rekey_body::<MLKEM768_PUBLIC_KEY_LEN>(body)?;
    Some(AppMessage::RekeyEk {
        epoch,
        ek: Box::new(ek),
    })
}

fn decode_rekey_ct(body: &[u8]) -> Option<AppMessage> {
    let (epoch, ct) = split_rekey_body::<KEM_CIPHERTEXT_LEN>(body)?;
    Some(AppMessage::RekeyCt {
        epoch,
        ct: Box::new(ct),
    })
}

fn decode_rekey_done(body: &[u8]) -> Option<AppMessage> {
    let (epoch, _) = split_rekey_body::<0>(body)?;
    Some(AppMessage::RekeyDone(epoch))
}

fn encode_address_update(address: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + address.len());
    out.push(APP_KIND_ADDRESS);
    out.extend_from_slice(address.as_bytes());
    out
}

fn decode_app_message(payload: &[u8]) -> Decoded {
    let Some(&kind) = payload.first() else {
        return Decoded::Malformed;
    };
    let body = &payload[1..];
    let message = match kind {
        APP_KIND_TEXT => String::from_utf8(body.to_vec()).ok().map(AppMessage::Text),
        APP_KIND_ADDRESS => String::from_utf8(body.to_vec())
            .ok()
            .filter(|address| !address.is_empty())
            .map(AppMessage::AddressUpdate),
        APP_KIND_INTRO => (|| {
            let mut cursor = Cursor::new(body);
            let address_len = cursor.take_u16()? as usize;
            let address = String::from_utf8(cursor.take_bytes(address_len)?.to_vec()).ok()?;
            let ed_identity: [u8; IDENTITY_LEN] =
                cursor.take_bytes(IDENTITY_LEN)?.try_into().ok()?;
            let text = String::from_utf8(cursor.rest().to_vec()).ok()?;
            Some(AppMessage::Intro {
                address,
                ed_identity,
                text,
            })
        })(),
        APP_KIND_ACK => (|| {
            let mut cursor = Cursor::new(body);
            let count = cursor.take_bytes(1)?[0] as usize;
            if count == 0 {
                return None;
            }
            let mut ids = Vec::with_capacity(count);
            for _ in 0..count {
                ids.push(cursor.take_bytes(MSG_ID_LEN)?.try_into().ok()?);
            }
            if !cursor.rest().is_empty() {
                return None;
            }
            Some(AppMessage::Ack(ids))
        })(),
        APP_KIND_TEXT_V2 => (|| {
            let mut cursor = Cursor::new(body);
            let id: [u8; MSG_ID_LEN] = cursor.take_bytes(MSG_ID_LEN)?.try_into().ok()?;
            let text = String::from_utf8(cursor.rest().to_vec()).ok()?;
            Some(AppMessage::TextV2 { id, text })
        })(),
        APP_KIND_TTL_UPDATE => {
            let seconds: Option<[u8; 4]> = body.try_into().ok();
            seconds.map(|b| AppMessage::TtlUpdate(u32::from_be_bytes(b)))
        }
        APP_KIND_REKEY_EK => decode_rekey_ek(body),
        APP_KIND_REKEY_CT => decode_rekey_ct(body),
        APP_KIND_REKEY_DONE => decode_rekey_done(body),
        _ => return Decoded::UnknownKind,
    };
    match message {
        Some(message) => Decoded::Message(message),
        None => Decoded::Malformed,
    }
}

/// Fuzzing entry point: decodes one inner application payload and discards
/// the result.
#[doc(hidden)]
pub fn fuzz_decode_app_message(payload: &[u8]) {
    let _ = decode_app_message(payload);
}

/// Fuzzing entry point: parses one serialized contact card and discards the
/// result.
#[doc(hidden)]
pub fn fuzz_parse_contact_card(card: &[u8]) {
    let _ = ContactCard::from_bytes(card);
}

fn default_alias(curve_identity: &[u8; IDENTITY_LEN]) -> String {
    format!(
        "contact-{:02x}{:02x}{:02x}{:02x}",
        curve_identity[0], curve_identity[1], curve_identity[2], curve_identity[3]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{ReplyTag, TransportError};
    use std::sync::Mutex;

    #[test]
    fn address_update_round_trips() {
        let encoded = encode_address_update("mix:new-address");
        match decode_app_message(&encoded) {
            Decoded::Message(AppMessage::AddressUpdate(address)) => {
                assert_eq!(address, "mix:new-address");
            }
            _ => panic!("expected an address update"),
        }
    }

    #[test]
    fn empty_address_update_is_malformed() {
        assert!(matches!(
            decode_app_message(&[APP_KIND_ADDRESS]),
            Decoded::Malformed
        ));
    }

    #[test]
    fn unknown_app_kind_is_dropped_silently() {
        assert!(matches!(
            decode_app_message(&[99, 1, 2, 3]),
            Decoded::UnknownKind
        ));
    }

    #[test]
    fn text_v2_round_trips_with_its_id() {
        let id = [7u8; MSG_ID_LEN];
        let encoded = encode_text_v2(&id, "hola");
        match decode_app_message(&encoded) {
            Decoded::Message(AppMessage::TextV2 { id: got, text }) => {
                assert_eq!(got, id);
                assert_eq!(text, "hola");
            }
            _ => panic!("expected a v2 text"),
        }
    }

    #[test]
    fn ack_round_trips_and_rejects_trailing_bytes() {
        let ids = [[1u8; MSG_ID_LEN], [2u8; MSG_ID_LEN]];
        let encoded = encode_ack(&ids);
        match decode_app_message(&encoded) {
            Decoded::Message(AppMessage::Ack(got)) => assert_eq!(got, ids.to_vec()),
            _ => panic!("expected an ack"),
        }
        let mut trailing = encode_ack(&ids);
        trailing.push(0);
        assert!(matches!(decode_app_message(&trailing), Decoded::Malformed));
    }

    #[test]
    fn legacy_text_still_decodes() {
        let mut legacy = vec![APP_KIND_TEXT];
        legacy.extend_from_slice("hi".as_bytes());
        assert!(matches!(
            decode_app_message(&legacy),
            Decoded::Message(AppMessage::Text(t)) if t == "hi"
        ));
    }

    /// Opens a session from `sender` to a fresh Bob whose intro claims
    /// `claimed_ed`, and returns `(peer view from the card, Bob's view)`:
    /// the digits the claimed Ed owner (keys `claimed_ed`, `claimed_curve`)
    /// computes from Bob's signed card, and the digits Bob computes from
    /// the claimed Ed plus the Olm-authenticated Curve25519 key.
    fn safety_views(
        sender: &mut Identity,
        claimed_ed: &[u8; IDENTITY_LEN],
        claimed_curve: &[u8; IDENTITY_LEN],
    ) -> (String, String) {
        let mut bob = Identity::generate().expect("bob");
        let bob_bundle = bob.bundle().expect("bundle");
        let intro = encode_intro("mix:sender", claimed_ed, "hi");
        let (_session, record) =
            handshake::initiate(sender, &bob_bundle, &intro).expect("initiate");
        let outcome = handshake::respond(&mut bob, &record).expect("respond");
        let Decoded::Message(AppMessage::Intro { ed_identity, .. }) =
            decode_app_message(&outcome.first_plaintext)
        else {
            panic!("expected an intro");
        };
        assert_eq!(&ed_identity, claimed_ed, "the claim itself goes through");
        let bob_view = safety_digits(
            &bob.ed25519_identity(),
            &bob.curve25519_identity(),
            &ed_identity,
            &outcome.peer_identity,
        );
        let card_view = safety_digits(
            claimed_ed,
            claimed_curve,
            bob_bundle.identity_ed25519.as_bytes(),
            &bob_bundle.identity_curve25519.to_bytes(),
        );
        (card_view, bob_view)
    }

    #[test]
    fn honest_intro_safety_numbers_match() {
        let mut alice = Identity::generate().expect("alice");
        let (ed, curve) = (alice.ed25519_identity(), alice.curve25519_identity());
        let (alice_view, bob_view) = safety_views(&mut alice, &ed, &curve);
        assert_eq!(alice_view, bob_view);
    }

    #[test]
    fn intro_claiming_someone_elses_ed_fails_safety_comparison() {
        // Mallory holds Bob's card and Alice's public Ed key, and opens a
        // session to Bob claiming to be Alice. With Ed-only digits Alice
        // and Bob would compare equal numbers; the Curve25519 binding
        // must make the impersonation visible.
        let alice = Identity::generate().expect("alice");
        let mut mallory = Identity::generate().expect("mallory");
        let (ed, curve) = (alice.ed25519_identity(), alice.curve25519_identity());
        let (alice_view, bob_view) = safety_views(&mut mallory, &ed, &curve);
        assert_ne!(
            alice_view, bob_view,
            "impersonation must show as mismatching safety numbers"
        );
    }

    #[test]
    fn first_message_id_is_deterministic_per_session() {
        assert_eq!(first_message_id("session-a"), first_message_id("session-a"));
        assert_ne!(first_message_id("session-a"), first_message_id("session-b"));
    }

    #[test]
    fn reserved_kinds_are_dropped_silently() {
        // The unassigned kinds 5, 6 and 7 must hit the unknown-kind rule:
        // no error surfaced, nothing processed.
        for kind in [5u8, 6, 7] {
            let mut payload = vec![kind];
            payload.extend_from_slice(&[0u8; 48]);
            assert!(matches!(decode_app_message(&payload), Decoded::UnknownKind));
        }
    }

    #[test]
    fn rekey_offer_round_trips() {
        let mut ek = [0u8; MLKEM768_PUBLIC_KEY_LEN];
        for (i, byte) in ek.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let encoded = encode_rekey_ek(7, &ek);
        assert_eq!(encoded.len(), 1 + REKEY_EPOCH_LEN + MLKEM768_PUBLIC_KEY_LEN);
        match decode_app_message(&encoded) {
            Decoded::Message(AppMessage::RekeyEk { epoch, ek: got }) => {
                assert_eq!(epoch, 7);
                assert_eq!(*got, ek);
            }
            _ => panic!("expected a re-key offer"),
        }
    }

    #[test]
    fn rekey_answer_round_trips() {
        let mut ct = [0u8; KEM_CIPHERTEXT_LEN];
        for (i, byte) in ct.iter_mut().enumerate() {
            *byte = (i % 241) as u8;
        }
        let encoded = encode_rekey_ct(u64::MAX, &ct);
        assert_eq!(encoded.len(), 1 + REKEY_EPOCH_LEN + KEM_CIPHERTEXT_LEN);
        match decode_app_message(&encoded) {
            Decoded::Message(AppMessage::RekeyCt { epoch, ct: got }) => {
                assert_eq!(epoch, u64::MAX);
                assert_eq!(*got, ct);
            }
            _ => panic!("expected a re-key answer"),
        }
    }

    #[test]
    fn rekey_done_round_trips() {
        let encoded = encode_rekey_done(0x0102_0304_0506_0708);
        assert_eq!(encoded.len(), 1 + REKEY_EPOCH_LEN);
        assert_eq!(&encoded[1..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(matches!(
            decode_app_message(&encoded),
            Decoded::Message(AppMessage::RekeyDone(0x0102_0304_0506_0708))
        ));
    }

    #[test]
    fn rekey_messages_of_the_wrong_length_are_malformed() {
        let full = [
            encode_rekey_ek(1, &[9u8; MLKEM768_PUBLIC_KEY_LEN]),
            encode_rekey_ct(1, &[9u8; KEM_CIPHERTEXT_LEN]),
            encode_rekey_done(1),
        ];
        for encoded in full {
            let kind = encoded[0];
            let mut longer = encoded.clone();
            longer.push(0);
            let shorter = &encoded[..encoded.len() - 1];
            for payload in [&longer[..], shorter, &[kind][..], &encoded[..5]] {
                assert!(
                    matches!(decode_app_message(payload), Decoded::Malformed),
                    "kind {kind}, {} bytes",
                    payload.len()
                );
            }
        }
    }

    #[test]
    fn rekey_kinds_are_known_and_reserved_kinds_stay_unknown() {
        // 9, 10 and 11 are assigned now: a bad body is malformed, not unknown.
        for kind in [9u8, 10, 11] {
            let mut payload = vec![kind];
            payload.extend_from_slice(&[0u8; 48]);
            assert!(matches!(decode_app_message(&payload), Decoded::Malformed));
        }
        for kind in [5u8, 6, 7, 12] {
            assert!(matches!(
                decode_app_message(&[kind, 0, 0, 0, 0, 0, 0, 0, 0]),
                Decoded::UnknownKind
            ));
        }
    }

    #[test]
    fn rekey_due_truth_table() {
        let now = 10 * REKEY_AFTER_SECS;
        // Message threshold.
        assert!(!rekey_due(REKEY_AFTER_MESSAGES - 1, now, now));
        assert!(rekey_due(REKEY_AFTER_MESSAGES, now, now));
        // Time alone never triggers: an idle conversation stays put.
        assert!(!rekey_due(0, now - 2 * REKEY_AFTER_SECS, now));
        // One text and a day.
        assert!(rekey_due(1, now - REKEY_AFTER_SECS, now));
        assert!(!rekey_due(1, now - REKEY_AFTER_SECS + 1, now));
        // A clock going backwards does not underflow.
        assert!(!rekey_due(1, now + 1000, now));
        assert!(!rekey_due(1, u64::MAX, 0));
    }

    #[test]
    fn rekey_resend_follows_the_retry_schedule() {
        use super::RekeyResendAction::{GiveUp, Resend, Wait};
        assert_eq!(rekey_resend_action(0, 0), Wait);
        assert_eq!(rekey_resend_action(0, RETRY_DELAYS_SECS[0] - 1), Wait);
        assert_eq!(rekey_resend_action(0, RETRY_DELAYS_SECS[0]), Resend);
        for (retries, delay) in RETRY_DELAYS_SECS.iter().copied().enumerate() {
            assert_eq!(rekey_resend_action(retries, delay - 1), Wait);
            assert_eq!(rekey_resend_action(retries, delay), Resend);
        }
        let used_up = RETRY_DELAYS_SECS.len();
        let last = RETRY_DELAYS_SECS[used_up - 1];
        assert_eq!(rekey_resend_action(used_up, last - 1), Wait);
        assert_eq!(rekey_resend_action(used_up, last), GiveUp);
        assert_eq!(rekey_resend_action(used_up + 3, u64::MAX), GiveUp);
    }

    #[test]
    fn retry_schedule_backs_off_then_holds_the_last_delay() {
        assert_eq!(retry_delay_secs(0), RETRY_DELAYS_SECS[0]);
        let last = RETRY_DELAYS_SECS[RETRY_DELAYS_SECS.len() - 1];
        assert_eq!(retry_delay_secs(RETRY_DELAYS_SECS.len() - 1), last);
        // Past the last retry the give-up wait reuses the last delay.
        assert_eq!(retry_delay_secs(RETRY_DELAYS_SECS.len()), last);
        assert_eq!(retry_delay_secs(99), last);
        assert!(RETRY_DELAYS_SECS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn wipe_profile_removes_every_history_blob() {
        let path = std::env::temp_dir().join(format!("am-wipe-test-{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let store = EncryptedStore::open(&path, b"test-passphrase").expect("open");
            // A contacts blob of the CURRENT version: the previous wipe
            // parsed contact ids out of it and found none once the version
            // byte changed, leaving every history behind.
            store
                .put(KEY_CONTACTS, &[BLOB_VERSION_5, 0, 0, 0, 0])
                .expect("put contacts");
            store.put(&history_key(1), b"one").expect("put history");
            store.put(&history_key(42), b"two").expect("put history");

            wipe_profile(&store).expect("wipe");

            assert!(store.get(&history_key(1)).expect("get").is_none());
            assert!(store.get(&history_key(42)).expect("get").is_none());
            assert!(store.get(KEY_CONTACTS).expect("get").is_none());
        }
        let _ = std::fs::remove_file(&path);
    }

    /// Appends a valid `card_sig` by `identity` to arbitrary card bytes.
    fn sign_card(identity: &Identity, mut body: Vec<u8>) -> Vec<u8> {
        let signature = identity.sign(&card_signed_message(&body));
        body.extend_from_slice(&signature.to_bytes());
        body
    }

    /// The card `identity` hands out when reachable at `address`.
    fn card_of(identity: &mut Identity, address: &str) -> Vec<u8> {
        let bundle = identity.bundle().expect("bundle");
        ContactCard::issue(identity, &bundle, address).expect("card")
    }

    /// A version 1 card: `1 ‖ bundle ‖ address`.
    fn v1_card_of(identity: &mut Identity, address: &str) -> Vec<u8> {
        let mut card = vec![CARD_VERSION_1];
        card.extend_from_slice(&identity.bundle().expect("bundle").to_bytes());
        card.extend_from_slice(address.as_bytes());
        card
    }

    fn card_error(card: &[u8]) -> Option<CardError> {
        ContactCard::from_bytes(card).err()
    }

    #[test]
    fn contact_card_round_trips() {
        let mut id = Identity::generate().expect("generate");
        let bytes = card_of(&mut id, "mem:addr");
        assert_eq!(bytes.len(), 1 + BUNDLE_LEN + 2 + 8 + SIGNATURE_LEN);

        let card = ContactCard::from_base64(&vodozemac::base64_encode(&bytes)).expect("parse");
        assert_eq!(card.address, "mem:addr");
        assert_eq!(
            card.bundle.identity_ed25519.as_bytes(),
            &id.ed25519_identity()
        );
        assert_eq!(card.bytes, bytes);
    }

    #[test]
    fn card_issuance_needs_an_address_that_fits() {
        let mut id = Identity::generate().expect("generate");
        let bundle = id.bundle().expect("bundle");
        assert!(ContactCard::issue(&id, &bundle, "").is_none());
        let longest = "a".repeat(usize::from(u16::MAX));
        let card = ContactCard::issue(&id, &bundle, &longest).expect("fits");
        assert_eq!(card_error(&card), None);
        assert!(ContactCard::issue(&id, &bundle, &format!("{longest}a")).is_none());
    }

    #[test]
    fn card_versions_other_than_the_current_one_are_rejected() {
        let mut id = Identity::generate().expect("generate");
        let v1 = v1_card_of(&mut id, "mem:addr");
        assert_eq!(card_error(&v1), Some(CardError::OldVersion));

        // Signed over the unknown version byte, so only the version is wrong.
        let bundle = id.bundle().expect("bundle").to_bytes();
        let mut body = vec![CARD_VERSION + 1];
        body.extend_from_slice(&bundle);
        body.extend_from_slice(&[0, 1, b'a']);
        assert_eq!(
            card_error(&sign_card(&id, body)),
            Some(CardError::Malformed)
        );
        assert_eq!(card_error(&[]), Some(CardError::Malformed));
    }

    #[test]
    fn structurally_invalid_cards_are_rejected_even_when_signed() {
        let mut id = Identity::generate().expect("generate");
        let bundle = id.bundle().expect("bundle").to_bytes();
        let cases: [(&str, u16, &[u8]); 7] = [
            ("empty address", 0, b""),
            ("length too small", 3, b"addr"),
            ("length zero with an address", 0, b"addr"),
            ("length too large", 5, b"addr"),
            ("largest length", u16::MAX, b"addr"),
            ("trailing byte", 4, b"addr\0"),
            ("invalid UTF-8", 4, b"add\xFF"),
        ];
        for (what, address_len, tail) in cases {
            let mut body = vec![CARD_VERSION];
            body.extend_from_slice(&bundle);
            body.extend_from_slice(&address_len.to_be_bytes());
            body.extend_from_slice(tail);
            let card = sign_card(&id, body);
            assert_eq!(card_error(&card), Some(CardError::Malformed), "{what}");
        }
    }

    #[test]
    fn tampered_cards_fail_verification() {
        let mut id = Identity::generate().expect("generate");
        let card = card_of(&mut id, "mem:addr");
        let last = card.len() - 1;
        // Bundle (Curve25519 key), last address byte, card signature.
        for position in [40, last - SIGNATURE_LEN, last] {
            let mut tampered = card.clone();
            tampered[position] ^= 0x01;
            assert_eq!(
                card_error(&tampered),
                Some(CardError::Verification),
                "byte {position}"
            );
        }

        // A signature by anyone but the bundle's own identity.
        let other = Identity::generate().expect("generate");
        let body = card[..card.len() - SIGNATURE_LEN].to_vec();
        assert_eq!(
            card_error(&sign_card(&other, body)),
            Some(CardError::Verification)
        );
    }

    #[test]
    fn card_parser_never_panics() {
        let mut id = Identity::generate().expect("generate");
        let card = card_of(&mut id, "mem:addr");
        for len in 0..card.len() {
            assert!(card_error(&card[..len]).is_some(), "truncated to {len}");
        }
        let mut noise = vec![0u8; card.len()];
        for _ in 0..200 {
            getrandom::fill(&mut noise).expect("randomness");
            noise[0] = CARD_VERSION;
            assert!(card_error(&noise).is_some());
        }
    }

    struct NoTransport;

    impl MixnetTransport for NoTransport {
        fn local_address(&self) -> MixnetAddress {
            MixnetAddress::from_raw("mem:own".to_owned())
        }
        async fn send(&mut self, _: &MixnetAddress, _: Vec<u8>) -> Result<(), TransportError> {
            Ok(())
        }
        async fn reply(&mut self, _: &ReplyTag, _: Vec<u8>) -> Result<(), TransportError> {
            Ok(())
        }
        async fn recv(&mut self) -> Result<Incoming, TransportError> {
            Err(TransportError::Disconnected)
        }
    }

    #[derive(Default)]
    struct ErrorLog(Mutex<Vec<String>>);

    impl ErrorLog {
        fn count(&self) -> usize {
            self.0.lock().expect("lock").len()
        }
    }

    impl MessengerEvents for ErrorLog {
        fn on_ready(&self, _: String) {}
        fn on_new_contact(&self, _: u64, _: String) {}
        fn on_message(&self, _: u64, _: String, _: String, _: u64) {}
        fn on_error(&self, context: String) {
            self.0.lock().expect("lock").push(context);
        }
    }

    /// A store file with persistence switched on, removed on drop.
    struct TempProfile(PathBuf);

    impl TempProfile {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("am-card-{}-{name}.redb", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let profile = Self(path);
            profile.store().put(KEY_PERSIST, &[1]).expect("put flag");
            profile
        }

        fn store(&self) -> EncryptedStore {
            EncryptedStore::open(&self.0, b"test-passphrase").expect("open")
        }

        /// Runs the real startup path on whatever the store holds.
        fn engine(&self, events: &Arc<ErrorLog>) -> Engine<NoTransport> {
            let nym_dir = self.0.with_extension("nym");
            Engine::init(self.store(), nym_dir, events.clone(), NoTransport).expect("init")
        }
    }

    impl Drop for TempProfile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Profiles written by v0.1.0 hold version 1 cards. Loading one drops
    /// the card and nothing else.
    #[test]
    fn stored_v1_card_is_dropped_and_the_conversation_kept() {
        let profile = TempProfile::new("stored-v1");
        let events = Arc::new(ErrorLog::default());
        let mut bob = Identity::generate().expect("bob");
        let mut carol = Identity::generate().expect("carol");
        let bob_card = card_of(&mut bob, "mem:bob");
        let carol_card = card_of(&mut carol, "mem:carol");
        let v1_card = v1_card_of(&mut bob, "mem:bob");

        let (bob_id, session_id, mut bob_session) = {
            let mut engine = profile.engine(&events);
            engine.handle_add_contact(&vodozemac::base64_encode(&bob_card), "bob".to_owned());
            engine.handle_add_contact(&vodozemac::base64_encode(&carol_card), "carol".to_owned());

            let intro = encode_intro("mem:own", &engine.identity.ed25519_identity(), "m1");
            let bundle = bob.bundle().expect("bundle");
            let (session, record) =
                handshake::initiate(&mut engine.identity, &bundle, &intro).expect("initiate");
            let outcome = handshake::respond(&mut bob, &record).expect("respond");

            let session_id = session.session_id();
            let contact = &mut engine.contacts[0];
            contact.session = Some(session);
            contact.verified = true;
            contact.full_card = Some(v1_card.clone());
            let bob_id = contact.id;
            engine.record_history(
                bob_id,
                HistoryEntry {
                    id: [1u8; MSG_ID_LEN],
                    mine: true,
                    delivered: true,
                    timestamp: 1,
                    ttl: 0,
                    kind: HISTORY_KIND_TEXT,
                    text: "m1".to_owned(),
                },
            );
            engine.persist_state().expect("persist");
            let blob = engine.store.get(KEY_CONTACTS).expect("get").expect("blob");
            assert!(
                blob.windows(v1_card.len()).any(|w| w == v1_card),
                "the stored profile must really contain the v1 card"
            );
            (bob_id, session_id, outcome.session)
        };

        let mut engine = profile.engine(&events);
        assert_eq!(engine.contacts.len(), 2);
        assert_eq!(engine.contacts[1].full_card, Some(carol_card));

        let history = engine.history.get(&bob_id).expect("history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].text, "m1");

        let contact = &mut engine.contacts[0];
        assert_eq!(contact.id, bob_id);
        assert_eq!(contact.full_card, None, "the v1 card is dropped");
        assert_eq!(contact.alias, "bob");
        assert_eq!(contact.address, "mem:bob");
        assert_eq!(contact.ed_identity, Some(bob.ed25519_identity()));
        assert!(contact.verified);

        // The restored session still works against bob's side.
        let session = contact.session.as_mut().expect("session");
        assert_eq!(session.session_id(), session_id);
        let record = session.seal_record(b"m2").expect("seal");
        assert_eq!(bob_session.open_record(&record).expect("open"), b"m2");
        assert_eq!(events.count(), 0);
    }

    #[test]
    fn card_for_a_known_contact_is_checked_against_the_stored_identity() {
        let profile = TempProfile::new("stored-identity");
        let events = Arc::new(ErrorLog::default());
        let mut engine = profile.engine(&events);
        let mut bob = Identity::generate().expect("bob");
        let old_card = card_of(&mut bob, "mem:old");
        let new_card = card_of(&mut bob, "mem:new");
        engine.handle_add_contact(&vodozemac::base64_encode(&old_card), "bob".to_owned());

        // Another identity on record: rejected, nothing changed or stored.
        engine.contacts[0].ed_identity = Some([7u8; IDENTITY_LEN]);
        engine.contacts[0].verified = true;
        let before = engine.store.get(KEY_CONTACTS).expect("get");
        engine.handle_add_contact(&vodozemac::base64_encode(&new_card), "bob".to_owned());
        assert_eq!(events.count(), 1);
        assert_eq!(engine.contacts.len(), 1);
        assert_eq!(engine.contacts[0].ed_identity, Some([7u8; IDENTITY_LEN]));
        assert_eq!(engine.contacts[0].address, "mem:old");
        assert_eq!(engine.contacts[0].full_card, Some(old_card));
        assert!(engine.contacts[0].verified);
        assert_eq!(engine.store.get(KEY_CONTACTS).expect("get"), before);

        // No identity on record: accepted, and no longer verified.
        engine.contacts[0].ed_identity = None;
        engine.handle_add_contact(&vodozemac::base64_encode(&new_card), "bob".to_owned());
        assert_eq!(events.count(), 1);
        assert_eq!(engine.contacts[0].ed_identity, Some(bob.ed25519_identity()));
        assert_eq!(engine.contacts[0].address, "mem:new");
        assert_eq!(engine.contacts[0].full_card, Some(new_card));
        assert!(!engine.contacts[0].verified);
    }
}
