//! am-gui: Slint desktop client over the `Messenger` facade (D5/D5b).
//!
//! The UI thread never touches crypto or the network: it forwards commands
//! to the facade and repaints from `MessengerEvents` callbacks marshalled
//! through `slint::invoke_from_event_loop`.

// GUI subsystem on Windows: no console window opens (or lingers) behind
// the app. Terminal output disappears with it — logs were never part of
// the GUI surface anyway.
#![windows_subsystem = "windows"]

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use am_core::messenger::{Messenger, MessengerConfig, MessengerEvents};
use am_core::transport::nym::NetworkSelection;
use slint::{ComponentHandle, ModelRc, VecModel, Weak};

slint::include_modules!();

/// One rendered message; `delivered` drives the delivery state shown under
/// own bubbles.
struct UiMessage {
    mine: bool,
    text: String,
    id: String,
    delivered: bool,
    timestamp: u64,
}

/// Locks the shared state, recovering from a poisoned mutex. A panic on any
/// thread holding this lock must degrade that one update — not make every
/// later `lock()` bail out silently, which froze all repaints and message
/// delivery until restart.
fn lock_state(state: &Shared) -> std::sync::MutexGuard<'_, AppState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Timezone-free relative age ("now", "5m", "3h", "2d"); empty for
/// timestamp-less legacy entries.
fn rel_time(timestamp: u64) -> String {
    if timestamp == 0 {
        return String::new();
    }
    let now = now_secs();
    let age = now.saturating_sub(timestamp);
    match age {
        0..=59 => "now".to_owned(),
        60..=3599 => format!("{}m", age / 60),
        3600..=86399 => format!("{}h", age / 3600),
        _ => format!("{}d", age / 86400),
    }
}

/// UI-side conversation state, shared between the messenger callbacks
/// (runtime thread) and the UI callbacks (main thread).
#[derive(Default)]
struct AppState {
    contacts: Vec<(u64, String)>,
    messages: HashMap<u64, Vec<UiMessage>>,
    selected: Option<u64>,
    /// Unread counters per contact (reset when the conversation opens).
    unread: HashMap<u64, i32>,
    /// Disappearing-messages TTL per contact (mirrors on_ttl_changed).
    ttls: HashMap<u64, u32>,
    /// Message ids whose send FAILED — rendered as "not delivered".
    failed: std::collections::HashSet<String>,
}

fn ttl_label(seconds: u32) -> &'static str {
    match seconds {
        0 => "off",
        3600 => "1h",
        86400 => "24h",
        604800 => "7d",
        _ => "custom",
    }
}

fn next_ttl(seconds: u32) -> u32 {
    match seconds {
        0 => 3600,
        3600 => 86400,
        86400 => 604800,
        _ => 0,
    }
}

type Shared = Arc<Mutex<AppState>>;

/// First character of `alias`, uppercased, for the avatar; "?" when empty.
fn initial_of(alias: &str) -> String {
    alias
        .trim()
        .chars()
        .next()
        .map_or_else(|| "?".to_owned(), |c| c.to_uppercase().collect())
}

fn contact_model(state: &AppState) -> ModelRc<ContactItem> {
    let items: Vec<ContactItem> = state
        .contacts
        .iter()
        .map(|(id, alias)| {
            let last = state.messages.get(id).and_then(|msgs| msgs.last());
            let preview = last.map_or_else(
                || "No messages yet".to_owned(),
                |last| {
                    if last.mine {
                        format!("You: {}", last.text)
                    } else {
                        last.text.clone()
                    }
                },
            );
            let time = last
                .map(|last| rel_time(last.timestamp))
                .unwrap_or_default();
            ContactItem {
                id: *id as i32,
                alias: alias.clone().into(),
                unread: state.unread.get(id).copied().unwrap_or(0),
                preview: preview.into(),
                initial: initial_of(alias).into(),
                // Avatar colour, stable per contact (six tones in the UI).
                tone: i32::try_from(*id % 6).unwrap_or(0),
                time: time.into(),
            }
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

fn message_model(state: &AppState) -> ModelRc<MessageItem> {
    let items: Vec<MessageItem> = state
        .selected
        .and_then(|id| state.messages.get(&id))
        .map(|msgs| {
            msgs.iter()
                .map(|msg| {
                    let failed = msg.mine && state.failed.contains(&msg.id);
                    // Tri-state mark: a failed send must not look like
                    // "sent, waiting for the acknowledgement".
                    let mark = if !msg.mine {
                        ""
                    } else if failed {
                        "not delivered"
                    } else if msg.delivered {
                        "delivered"
                    } else {
                        "sent"
                    };
                    let age = rel_time(msg.timestamp);
                    let meta = match (age.is_empty(), mark.is_empty()) {
                        (true, _) => mark.to_owned(),
                        (false, true) => age,
                        (false, false) => format!("{age} · {mark}"),
                    };
                    MessageItem {
                        mine: msg.mine,
                        text: msg.text.clone().into(),
                        meta: meta.into(),
                        failed,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    ModelRc::new(VecModel::from(items))
}

struct UiEvents {
    window: Weak<MainWindow>,
    state: Shared,
}

impl UiEvents {
    fn on_ui(&self, apply: impl FnOnce(&MainWindow, &mut AppState) + Send + 'static) {
        let window = self.window.clone();
        let state = self.state.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(window) = window.upgrade() else {
                return;
            };
            let mut state = lock_state(&state);
            apply(&window, &mut state);
        });
    }
}

impl MessengerEvents for UiEvents {
    fn on_ready(&self, own_card: String) {
        self.on_ui(move |window, _state| {
            window.set_own_card(own_card.into());
            window.set_app_state("ready".into());
            window.set_status_text("connected — share your card to start".into());
        });
    }

    fn on_new_contact(&self, contact_id: u64, alias: String) {
        self.on_ui(move |window, state| {
            // Upsert: the engine reuses this event for renames.
            match state.contacts.iter_mut().find(|(id, _)| *id == contact_id) {
                Some(entry) => entry.1 = alias.clone(),
                None => state.contacts.push((contact_id, alias.clone())),
            }
            if state.selected == Some(contact_id) {
                window.set_current_alias(alias.into());
            }
            window.set_contacts(contact_model(state));
        });
    }

    fn on_message(&self, contact_id: u64, text: String, message_id: String, timestamp: u64) {
        self.on_ui(move |window, state| {
            state
                .messages
                .entry(contact_id)
                .or_default()
                .push(UiMessage {
                    mine: false,
                    text,
                    id: message_id,
                    delivered: true,
                    timestamp,
                });
            if state.selected == Some(contact_id) {
                window.set_messages(message_model(state));
            } else {
                *state.unread.entry(contact_id).or_insert(0) += 1;
            }
            window.set_contacts(contact_model(state));
        });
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
        self.on_ui(move |window, state| {
            state
                .messages
                .entry(contact_id)
                .or_default()
                .push(UiMessage {
                    mine,
                    text,
                    id: message_id,
                    delivered,
                    timestamp,
                });
            if state.selected == Some(contact_id) {
                window.set_messages(message_model(state));
            }
            window.set_contacts(contact_model(state));
        });
    }

    fn on_message_state(&self, contact_id: u64, message_id: String, state_name: String) {
        self.on_ui(move |window, state| {
            if state_name == "failed" {
                state.failed.insert(message_id.clone());
            } else if state_name == "delivered" {
                // A late ack can still arrive after the retries ran out.
                state.failed.remove(&message_id);
            }
            if let Some(messages) = state.messages.get_mut(&contact_id)
                && let Some(message) = messages.iter_mut().find(|m| m.id == message_id)
            {
                message.delivered = state_name == "delivered";
                if state.selected == Some(contact_id) {
                    window.set_messages(message_model(state));
                }
            }
        });
    }

    fn on_persistence_changed(&self, enabled: bool) {
        self.on_ui(move |window, _state| {
            window.set_persist_enabled(enabled);
        });
    }

    fn on_error(&self, context: String) {
        self.on_ui(move |window, _state| {
            window.set_status_text(context.into());
        });
    }

    fn on_startup_failed(&self, reason: String) {
        // The messenger thread has exited — return to the unlock screen so
        // the user can retry or reset the store.
        self.on_ui(move |window, _state| {
            window.set_app_state("locked".into());
            window.set_status_text(reason.into());
        });
    }

    fn on_safety_number(&self, contact_id: u64, digits: String, verified: bool, epoch: u64) {
        self.on_ui(move |window, state| {
            if state.selected == Some(contact_id) {
                window.set_safety_digits(digits.into());
                window.set_safety_verified(verified);
                window.set_safety_epoch(i32::try_from(epoch).unwrap_or(i32::MAX));
                window.set_show_safety(true);
            }
        });
    }

    fn on_contact_removed(&self, contact_id: u64) {
        self.on_ui(move |window, state| {
            state.contacts.retain(|(id, _)| *id != contact_id);
            state.messages.remove(&contact_id);
            state.unread.remove(&contact_id);
            state.ttls.remove(&contact_id);
            if state.selected == Some(contact_id) {
                state.selected = None;
                window.set_current_alias("".into());
                window.set_selected_index(-1);
                window.set_messages(message_model(state));
            }
            window.set_contacts(contact_model(state));
        });
    }

    fn on_ttl_changed(&self, contact_id: u64, seconds: u32) {
        self.on_ui(move |window, state| {
            state.ttls.insert(contact_id, seconds);
            if state.selected == Some(contact_id) {
                window.set_ttl_label(ttl_label(seconds).into());
            }
        });
    }

    fn on_message_expired(&self, contact_id: u64, message_id: String) {
        self.on_ui(move |window, state| {
            if let Some(messages) = state.messages.get_mut(&contact_id) {
                messages.retain(|m| m.id != message_id);
                if state.selected == Some(contact_id) {
                    window.set_messages(message_model(state));
                }
            }
        });
    }
}

fn nym_keys_dir() -> PathBuf {
    storage_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("nym-keys")
}

fn storage_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let dir = base.join("am");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("store.redb")
}

fn network_from_env() -> NetworkSelection {
    match std::env::var("NYM_NETWORK").as_deref() {
        Ok("sandbox") => NetworkSelection::FromNymEnvVars,
        _ => NetworkSelection::Mainnet,
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let window = MainWindow::new()?;
    let state: Shared = Shared::default();
    let messenger: Rc<Mutex<Option<Messenger>>> = Rc::new(Mutex::new(None));

    window.on_unlock({
        let weak = window.as_weak();
        let state = state.clone();
        let messenger = messenger.clone();
        move |passphrase| {
            if passphrase.is_empty() {
                if let Some(window) = weak.upgrade() {
                    window.set_status_text("passphrase must not be empty".into());
                }
                return;
            }
            // Double-unlock guard: a second click while a start is
            // in flight would spawn a second engine. A leftover instance whose
            // startup FAILED (we are back on the lock screen) is dropped so
            // retrying works.
            if let Ok(mut slot) = messenger.lock()
                && slot.is_some()
            {
                let locked = weak
                    .upgrade()
                    .is_some_and(|w| w.get_app_state() == "locked");
                if locked {
                    slot.take();
                } else {
                    return;
                }
            }
            let events = Arc::new(UiEvents {
                window: weak.clone(),
                state: state.clone(),
            });
            let config = MessengerConfig {
                storage_path: storage_path(),
                passphrase: passphrase.as_bytes().to_vec(),
                network: network_from_env(),
            };
            match Messenger::start(config, events) {
                Ok(started) => {
                    if let Ok(mut slot) = messenger.lock() {
                        *slot = Some(started);
                    }
                    if let Some(window) = weak.upgrade() {
                        window.set_app_state("connecting".into());
                        window.set_status_text("connecting to the mixnet…".into());
                    }
                }
                Err(e) => {
                    if let Some(window) = weak.upgrade() {
                        window.set_status_text(format!("start failed: {e}").into());
                    }
                }
            }
        }
    });

    window.on_reset_store({
        let weak = window.as_weak();
        move || {
            let store = storage_path();
            let file_result = std::fs::remove_file(&store);
            let _ = std::fs::remove_dir_all(nym_keys_dir());
            if let Some(window) = weak.upgrade() {
                match file_result {
                    Ok(()) => window
                        .set_status_text("store reset — choose a new passphrase and unlock".into()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => window.set_status_text(
                        "nothing to reset — choose a passphrase and unlock".into(),
                    ),
                    Err(e) => window.set_status_text(format!("reset failed: {e}").into()),
                }
            }
        }
    });

    window.on_add_contact({
        let weak = window.as_weak();
        let messenger = messenger.clone();
        move |alias, card| {
            let alias = if alias.is_empty() {
                "unnamed".to_owned()
            } else {
                alias.to_string()
            };
            let card = card.trim().to_owned();
            if card.is_empty() {
                if let Some(window) = weak.upgrade() {
                    window.set_status_text("paste a contact card first".into());
                }
                return;
            }
            if let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
                && m.add_contact(card, alias).is_err()
                && let Some(window) = weak.upgrade()
            {
                window.set_status_text("messenger is shut down".into());
            }
        }
    });

    window.on_toggle_persistence({
        let weak = window.as_weak();
        let messenger = messenger.clone();
        move |enabled| {
            if let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
                && m.set_persistence(enabled).is_err()
                && let Some(window) = weak.upgrade()
            {
                window.set_status_text("messenger is shut down".into());
            }
        }
    });

    window.on_select_contact({
        let weak = window.as_weak();
        let state = state.clone();
        move |index| {
            let Some(window) = weak.upgrade() else {
                return;
            };
            let mut state = lock_state(&state);
            let Some((id, alias)) = state.contacts.get(index as usize).cloned() else {
                return;
            };
            state.selected = Some(id);
            state.unread.remove(&id);
            window.set_selected_index(index);
            window.set_current_alias(alias.into());
            window.set_ttl_label(ttl_label(state.ttls.get(&id).copied().unwrap_or(0)).into());
            window.set_confirm_delete(false);
            window.set_messages(message_model(&state));
            window.set_contacts(contact_model(&state));
        }
    });

    window.on_get_safety_number({
        let state = state.clone();
        let messenger = messenger.clone();
        move || {
            let state = lock_state(&state);
            if let Some(contact_id) = state.selected
                && let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
            {
                let _ = m.get_safety_number(contact_id);
            }
        }
    });

    window.on_set_verified({
        let state = state.clone();
        let messenger = messenger.clone();
        move |verified| {
            let state = lock_state(&state);
            if let Some(contact_id) = state.selected
                && let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
            {
                let _ = m.set_verified(contact_id, verified);
            }
        }
    });

    window.on_rename_contact({
        let state = state.clone();
        let messenger = messenger.clone();
        move |alias| {
            let state = lock_state(&state);
            if let Some(contact_id) = state.selected
                && let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
            {
                let _ = m.rename_contact(contact_id, alias.to_string());
            }
        }
    });

    window.on_delete_contact({
        let state = state.clone();
        let messenger = messenger.clone();
        move || {
            let state = lock_state(&state);
            if let Some(contact_id) = state.selected
                && let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
            {
                // Delete + block: a deleted contact holding our card must
                // not silently reappear.
                let _ = m.delete_contact(contact_id, true);
            }
        }
    });

    window.on_cycle_ttl({
        let state = state.clone();
        let messenger = messenger.clone();
        move || {
            let state = lock_state(&state);
            if let Some(contact_id) = state.selected
                && let Ok(slot) = messenger.lock()
                && let Some(m) = slot.as_ref()
            {
                let current = state.ttls.get(&contact_id).copied().unwrap_or(0);
                let _ = m.set_ttl(contact_id, next_ttl(current));
            }
        }
    });

    window.on_send_message({
        let weak = window.as_weak();
        let state = state.clone();
        let messenger = messenger.clone();
        move |text| {
            let Some(window) = weak.upgrade() else {
                return;
            };
            let mut state = lock_state(&state);
            let Some(contact_id) = state.selected else {
                return;
            };
            let text = text.to_string();
            let sent_id = messenger
                .lock()
                .ok()
                .and_then(|slot| {
                    slot.as_ref()
                        .and_then(|m| m.send_text(contact_id, text.clone()).ok())
                })
                .unwrap_or_default();
            if !sent_id.is_empty() {
                state
                    .messages
                    .entry(contact_id)
                    .or_default()
                    .push(UiMessage {
                        mine: true,
                        text,
                        id: sent_id,
                        delivered: false,
                        timestamp: now_secs(),
                    });
                window.set_messages(message_model(&state));
            } else {
                window.set_status_text("send failed — messenger not running".into());
            }
        }
    });

    window.run()
}
