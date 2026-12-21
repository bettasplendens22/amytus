//! am-mobile: the UniFFI surface for Android/iOS embedders (ADR D5b made
//! this a thin adapter by design — every type here is FFI-clean already).
//!
//! Kotlin/Swift consumers get: `MobileMessenger` (start / add_contact /
//! send_text / set_persistence / shutdown) plus the `MobileEvents` callback
//! interface mirroring `MessengerEvents`. Storage directory is injected by
//! the host app (Android: `context.filesDir`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use am_core::messenger::{Messenger, MessengerConfig, MessengerEvents};
use am_core::transport::nym::NetworkSelection;

uniffi::setup_scaffolding!();

#[cfg(target_os = "android")]
mod android {
    use jni::EnvUnowned;
    use jni::objects::{JClass, JObject};

    /// Called from Kotlin (`RustInit.init(context)`) exactly once at app
    /// startup, BEFORE any networking: installs the logcat logger (tag
    /// `amytus`) and initializes the rustls platform verifier with the
    /// Android context. Without the verifier init, every TLS connection
    /// the nym client makes fails silently on Android — the app hangs on
    /// "connecting".
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_amytus_app_RustInit_init<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        context: JObject<'local>,
    ) {
        // Debug level on purpose while the APK is a debug artifact: rustls
        // and the HTTP stack only explain TLS/DNS failures below Info.
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Debug)
                .with_tag("amytus"),
        );
        log::info!("rust init: logcat logger installed");

        // jni 0.22: native methods receive an FFI-safe `EnvUnowned`; the
        // real `Env` is only lent inside `with_env`. A failure is logged
        // (LogErrorAndDefault) rather than aborting the app.
        let outcome = unowned_env
            .with_env(|env| rustls_platform_verifier::android::init_with_env(env, context));
        outcome.resolve::<jni::errors::LogErrorAndDefault>();
        log::info!("rust init: TLS platform verifier initialized");
    }
}

/// Errors surfaced across the FFI boundary.
#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum MobileError {
    /// The messenger could not be started.
    Start,
    /// The messenger is already shut down.
    Closed,
    /// The text exceeds the per-message byte limit.
    TextTooLong,
}

impl std::fmt::Display for MobileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start => f.write_str("failed to start the messenger"),
            Self::Closed => f.write_str("messenger is shut down"),
            Self::TextTooLong => f.write_str("message exceeds the per-message byte limit"),
        }
    }
}

impl std::error::Error for MobileError {}

/// Callback interface implemented on the Kotlin/Swift side. Mirrors
/// `MessengerEvents`; called from the messenger runtime thread — hand off
/// to your UI dispatcher.
#[uniffi::export(callback_interface)]
pub trait MobileEvents: Send + Sync {
    fn on_ready(&self, own_card: String);
    fn on_new_contact(&self, contact_id: u64, alias: String);
    fn on_message(&self, contact_id: u64, text: String, message_id: String, timestamp: u64);
    fn on_history_message(
        &self,
        contact_id: u64,
        mine: bool,
        text: String,
        message_id: String,
        delivered: bool,
        timestamp: u64,
    );
    fn on_message_state(&self, contact_id: u64, message_id: String, state: String);
    fn on_safety_number(&self, contact_id: u64, digits: String, verified: bool, epoch: u64);
    fn on_contact_removed(&self, contact_id: u64);
    fn on_ttl_changed(&self, contact_id: u64, seconds: u32);
    fn on_message_expired(&self, contact_id: u64, message_id: String);
    fn on_persistence_changed(&self, enabled: bool);
    fn on_startup_failed(&self, reason: String);
    fn on_error(&self, context: String);
}

/// Bridges the foreign callback object into the core events trait.
struct EventBridge(Box<dyn MobileEvents>);

impl MessengerEvents for EventBridge {
    fn on_ready(&self, own_card: String) {
        log::info!("event: ready (card {} chars)", own_card.len());
        self.0.on_ready(own_card);
    }
    fn on_new_contact(&self, contact_id: u64, alias: String) {
        self.0.on_new_contact(contact_id, alias);
    }
    fn on_message(&self, contact_id: u64, text: String, message_id: String, timestamp: u64) {
        self.0.on_message(contact_id, text, message_id, timestamp);
    }
    fn on_history_message(
        &self,
        contact_id: u64,
        mine: bool,
        text: String,
        message_id: String,
        delivered: bool,
        timestamp: u64,
    ) {
        self.0
            .on_history_message(contact_id, mine, text, message_id, delivered, timestamp);
    }
    fn on_message_state(&self, contact_id: u64, message_id: String, state: String) {
        self.0.on_message_state(contact_id, message_id, state);
    }
    fn on_safety_number(&self, contact_id: u64, digits: String, verified: bool, epoch: u64) {
        self.0.on_safety_number(contact_id, digits, verified, epoch);
    }
    fn on_contact_removed(&self, contact_id: u64) {
        self.0.on_contact_removed(contact_id);
    }
    fn on_ttl_changed(&self, contact_id: u64, seconds: u32) {
        self.0.on_ttl_changed(contact_id, seconds);
    }
    fn on_message_expired(&self, contact_id: u64, message_id: String) {
        self.0.on_message_expired(contact_id, message_id);
    }
    fn on_persistence_changed(&self, enabled: bool) {
        self.0.on_persistence_changed(enabled);
    }
    fn on_startup_failed(&self, reason: String) {
        log::error!("event: startup failed: {reason}");
        self.0.on_startup_failed(reason);
    }
    fn on_error(&self, context: String) {
        log::warn!("event: error: {context}");
        self.0.on_error(context);
    }
}

/// The mobile messenger handle. All methods are fire-and-forget; results
/// and failures arrive via [`MobileEvents`].
#[derive(uniffi::Object)]
pub struct MobileMessenger {
    inner: Mutex<Option<Messenger>>,
}

#[uniffi::export]
impl MobileMessenger {
    /// Starts the messenger over the Nym mainnet. `storage_dir` is a
    /// host-app-private directory (the encrypted store and, in persistent
    /// mode, the transport keys live inside it).
    #[uniffi::constructor]
    pub fn start(
        storage_dir: String,
        passphrase: String,
        events: Box<dyn MobileEvents>,
    ) -> Result<Arc<Self>, MobileError> {
        log::info!("messenger starting");
        let dir = PathBuf::from(storage_dir);
        let _ = std::fs::create_dir_all(&dir);
        let config = MessengerConfig {
            storage_path: dir.join("store.redb"),
            passphrase: passphrase.into_bytes(),
            network: NetworkSelection::Mainnet,
        };
        let messenger = Messenger::start(config, Arc::new(EventBridge(events)))
            .map_err(|_| MobileError::Start)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(messenger)),
        }))
    }

    /// Registers a contact from a pasted base64 card.
    pub fn add_contact(&self, card: String, alias: String) -> Result<(), MobileError> {
        self.with_messenger(|m| m.add_contact(card, alias).map_err(|_| MobileError::Closed))
    }

    /// Sends a text message; the first message carries the handshake.
    /// Returns the message id (16 hex chars) that `on_message_state`
    /// events reference.
    pub fn send_text(&self, contact_id: u64, text: String) -> Result<String, MobileError> {
        let guard = self.inner.lock().map_err(|_| MobileError::Closed)?;
        match guard.as_ref() {
            Some(messenger) => messenger.send_text(contact_id, text).map_err(|e| match e {
                am_core::messenger::MessengerError::TextTooLong => MobileError::TextTooLong,
                _ => MobileError::Closed,
            }),
            None => Err(MobileError::Closed),
        }
    }

    /// Switches the profile-persistence mode (ADR D8 semantics).
    pub fn set_persistence(&self, enabled: bool) -> Result<(), MobileError> {
        self.with_messenger(|m| m.set_persistence(enabled).map_err(|_| MobileError::Closed))
    }

    /// Requests the safety number (answer via `on_safety_number`).
    pub fn get_safety_number(&self, contact_id: u64) -> Result<(), MobileError> {
        self.with_messenger(|m| {
            m.get_safety_number(contact_id)
                .map_err(|_| MobileError::Closed)
        })
    }

    /// Marks the contact's safety number as user-verified (or not).
    pub fn set_verified(&self, contact_id: u64, verified: bool) -> Result<(), MobileError> {
        self.with_messenger(|m| {
            m.set_verified(contact_id, verified)
                .map_err(|_| MobileError::Closed)
        })
    }

    /// Renames a contact (upsert arrives via `on_new_contact`).
    pub fn rename_contact(&self, contact_id: u64, alias: String) -> Result<(), MobileError> {
        self.with_messenger(|m| {
            m.rename_contact(contact_id, alias)
                .map_err(|_| MobileError::Closed)
        })
    }

    /// Deletes a contact (optionally blocking its identity for good).
    pub fn delete_contact(&self, contact_id: u64, block: bool) -> Result<(), MobileError> {
        self.with_messenger(|m| {
            m.delete_contact(contact_id, block)
                .map_err(|_| MobileError::Closed)
        })
    }

    /// Sets the conversation's disappearing-messages TTL (0 = off).
    pub fn set_ttl(&self, contact_id: u64, seconds: u32) -> Result<(), MobileError> {
        self.with_messenger(|m| {
            m.set_ttl(contact_id, seconds)
                .map_err(|_| MobileError::Closed)
        })
    }

    /// Drains outbound traffic, disconnects and joins the runtime. The
    /// object is unusable afterwards.
    pub fn shutdown(&self) {
        let taken = self.inner.lock().ok().and_then(|mut slot| slot.take());
        if let Some(messenger) = taken {
            messenger.shutdown();
        }
    }
}

impl MobileMessenger {
    fn with_messenger(
        &self,
        f: impl FnOnce(&Messenger) -> Result<(), MobileError>,
    ) -> Result<(), MobileError> {
        let guard = self.inner.lock().map_err(|_| MobileError::Closed)?;
        match guard.as_ref() {
            Some(messenger) => f(messenger),
            None => Err(MobileError::Closed),
        }
    }
}
