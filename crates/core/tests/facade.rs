//! Facade integration: two full `Messenger` instances exchanging messages
//! over an in-memory transport pair — exercising the exact code path that
//! runs over Nym (D5b invariant: transport is swappable behind the trait).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use am_core::crypto::bundle::{BUNDLE_LEN, BUNDLE_VERSION, ContactBundle, SIGNATURE_LEN};
use am_core::messenger::{Messenger, MessengerConfig, MessengerEvents};
use am_core::transport::nym::NetworkSelection;
use am_core::transport::{Incoming, MixnetAddress, MixnetTransport, TransportError};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use vodozemac::olm::Account;

struct ChannelTransport {
    address: String,
    inbound: UnboundedReceiver<Incoming>,
    routes: HashMap<String, UnboundedSender<Incoming>>,
    /// Keeps our own inbound channel open even after the peer drops its
    /// sender — a peer leaving the mixnet does not close OUR gateway.
    _keepalive: UnboundedSender<Incoming>,
    /// When set, every sent payload is also copied here — the test's
    /// wire-capturing adversary (replay tests).
    tap: Option<Arc<Mutex<Vec<Vec<u8>>>>>,
    /// When > 0, every Nth send is silently dropped (mixnet loss model);
    /// the send still reports success, exactly like real packet loss.
    lossy_every: usize,
    /// The first N sends vanish — e.g. exactly the handshake init record.
    drop_first: usize,
    /// When set, every delivery is delayed by a deterministic pseudo-random
    /// amount (0–1.8 s) — records arrive SHUFFLED, like on the real mixnet.
    /// This is what reproduces vodozemac's 40-skipped-keys wall
    /// that a FIFO channel can never show.
    reorder: bool,
    sent_count: usize,
}

impl MixnetTransport for ChannelTransport {
    fn local_address(&self) -> MixnetAddress {
        MixnetAddress::from_raw(self.address.clone())
    }

    async fn send(
        &mut self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        if let Some(tap) = &self.tap {
            tap.lock().expect("lock").push(payload.clone());
        }
        self.sent_count += 1;
        if self.lossy_every > 0 && self.sent_count.is_multiple_of(self.lossy_every) {
            return Ok(()); // dropped on the wire — sender never knows
        }
        if self.sent_count <= self.drop_first {
            return Ok(()); // same: lost, and the sender cannot tell
        }
        if self.reorder {
            let tx = self
                .routes
                .get(recipient.as_str())
                .cloned()
                .ok_or_else(|| TransportError::Send("unknown recipient".to_owned()))?;
            let delay = ((self.sent_count * 7) % 13) as u64 * 150;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let _ = tx.send(Incoming {
                    payload,
                    reply_tag: None,
                });
            });
            return Ok(());
        }
        self.routes
            .get(recipient.as_str())
            .ok_or_else(|| TransportError::Send("unknown recipient".to_owned()))?
            .send(Incoming {
                payload,
                reply_tag: None,
            })
            .map_err(|_| TransportError::Send("peer closed".to_owned()))
    }

    async fn reply(
        &mut self,
        _tag: &am_core::transport::ReplyTag,
        _payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        Err(TransportError::Send(
            "in-memory transport has no SURBs".to_owned(),
        ))
    }

    async fn recv(&mut self) -> Result<Incoming, TransportError> {
        self.inbound
            .recv()
            .await
            .ok_or(TransportError::Disconnected)
    }
}

fn transport_pair() -> (ChannelTransport, ChannelTransport) {
    let (tx_a, rx_a) = unbounded_channel();
    let (tx_b, rx_b) = unbounded_channel();
    let a = ChannelTransport {
        address: "mem:a".to_owned(),
        inbound: rx_a,
        routes: HashMap::from([("mem:b".to_owned(), tx_b.clone())]),
        _keepalive: tx_a.clone(),
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    let b = ChannelTransport {
        address: "mem:b".to_owned(),
        inbound: rx_b,
        routes: HashMap::from([("mem:a".to_owned(), tx_a)]),
        _keepalive: tx_b,
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    (a, b)
}

#[derive(Default)]
struct Recorder {
    ready: Mutex<Option<String>>,
    contacts: Mutex<Vec<(u64, String)>>,
    messages: Mutex<Vec<(u64, String)>>,
    history: Mutex<Vec<(u64, bool, String)>>,
    /// (contact_id, message_id_hex, state) from on_message_state.
    states: Mutex<Vec<(u64, String, String)>>,
    /// (contact_id, digits, verified, epoch) from on_safety_number.
    safety: Mutex<Vec<(u64, String, bool, u64)>>,
    /// contact ids from on_contact_removed.
    removed: Mutex<Vec<u64>>,
    /// (contact_id, seconds) from on_ttl_changed.
    ttls: Mutex<Vec<(u64, u32)>>,
    /// (contact_id, message_id_hex) from on_message_expired.
    expired: Mutex<Vec<(u64, String)>>,
    persist: Mutex<Option<bool>>,
    /// (contact_id, epoch) from on_session_rekeyed.
    epochs: Mutex<Vec<(u64, u64)>>,
    errors: Mutex<Vec<String>>,
}

impl MessengerEvents for Recorder {
    fn on_ready(&self, own_card: String) {
        *self.ready.lock().expect("lock") = Some(own_card);
    }
    fn on_new_contact(&self, contact_id: u64, alias: String) {
        self.contacts
            .lock()
            .expect("lock")
            .push((contact_id, alias));
    }
    fn on_message(&self, contact_id: u64, text: String, _message_id: String, _timestamp: u64) {
        self.messages.lock().expect("lock").push((contact_id, text));
    }
    fn on_history_message(
        &self,
        contact_id: u64,
        mine: bool,
        text: String,
        _message_id: String,
        _delivered: bool,
        _timestamp: u64,
    ) {
        self.history
            .lock()
            .expect("lock")
            .push((contact_id, mine, text));
    }
    fn on_message_state(&self, contact_id: u64, message_id: String, state: String) {
        self.states
            .lock()
            .expect("lock")
            .push((contact_id, message_id, state));
    }
    fn on_safety_number(&self, contact_id: u64, digits: String, verified: bool, epoch: u64) {
        self.safety
            .lock()
            .expect("lock")
            .push((contact_id, digits, verified, epoch));
    }
    fn on_contact_removed(&self, contact_id: u64) {
        self.removed.lock().expect("lock").push(contact_id);
    }
    fn on_ttl_changed(&self, contact_id: u64, seconds: u32) {
        self.ttls.lock().expect("lock").push((contact_id, seconds));
    }
    fn on_message_expired(&self, contact_id: u64, message_id: String) {
        self.expired
            .lock()
            .expect("lock")
            .push((contact_id, message_id));
    }
    fn on_persistence_changed(&self, enabled: bool) {
        *self.persist.lock().expect("lock") = Some(enabled);
    }
    fn on_session_rekeyed(&self, contact_id: u64, epoch: u64) {
        self.epochs.lock().expect("lock").push((contact_id, epoch));
    }
    fn on_error(&self, context: String) {
        self.errors.lock().expect("lock").push(context);
    }
}

/// A transport with no peers: recv pends forever, sends fail. Used to
/// restart a messenger against an existing store.
fn lone_transport(address: &str) -> ChannelTransport {
    let (tx, rx) = unbounded_channel();
    ChannelTransport {
        address: address.to_owned(),
        inbound: rx,
        routes: HashMap::new(),
        _keepalive: tx,
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    }
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for: {what}");
}

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("am-facade-test-{}-{name}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn config(path: &TempDb) -> MessengerConfig {
    MessengerConfig {
        storage_path: path.0.clone(),
        passphrase: b"test-passphrase".to_vec(),
        network: NetworkSelection::Mainnet, // ignored with an injected transport
    }
}

#[test]
fn two_messengers_exchange_messages_end_to_end() {
    let (transport_a, transport_b) = transport_pair();
    let tmp_a = TempDb::new("alice");
    let tmp_b = TempDb::new("bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());

    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");

    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");

    // Alice scans Bob's card and sends the first message (carries the
    // handshake + her own card as intro).
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;

    alice
        .send_text(bob_id, "hola bob".to_owned())
        .expect("send");
    wait_until("bob got the message", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "hola bob")
    });
    // Bob auto-discovered Alice from the intro.
    wait_until("bob has alice", || {
        !rec_b.contacts.lock().expect("lock").is_empty()
    });
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;

    // Bob replies over the established session.
    bob.send_text(alice_id, "hola alice".to_owned())
        .expect("send");
    wait_until("alice got the reply", || {
        rec_a
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "hola alice")
    });

    alice.shutdown();
    bob.shutdown();

    let errors_a = rec_a.errors.lock().expect("lock").clone();
    let errors_b = rec_b.errors.lock().expect("lock").clone();
    assert!(errors_a.is_empty(), "alice errors: {errors_a:?}");
    assert!(errors_b.is_empty(), "bob errors: {errors_b:?}");
}

#[test]
fn persistence_toggle_survives_restart_and_wipes_on_disable() {
    let (transport_a, transport_b) = transport_pair();
    let tmp_a = TempDb::new("p-alice");
    let tmp_b = TempDb::new("p-bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());

    // ── Session 1: exchange, then enable persistence on Bob ─────────────
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");

    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    // Default mode must be RAM-only.
    wait_until("bob got initial mode", || {
        rec_b.persist.lock().expect("lock").is_some()
    });
    assert_eq!(*rec_b.persist.lock().expect("lock"), Some(false));

    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;

    // m1 arrives BEFORE persistence is enabled — enabling must flush it.
    alice.send_text(bob_id, "m1".to_owned()).expect("send");
    wait_until("bob got m1", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m1")
    });

    bob.set_persistence(true).expect("toggle on");
    wait_until("bob persistence on", || {
        *rec_b.persist.lock().expect("lock") == Some(true)
    });

    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    bob.send_text(alice_id, "m2".to_owned()).expect("send");
    wait_until("alice got m2", || {
        rec_a
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m2")
    });

    alice.shutdown();
    bob.shutdown();

    // ── Session 2: Bob restarts — history must replay ────────────────────
    let rec_b2 = Arc::new(Recorder::default());
    let bob2 =
        Messenger::start_with_transport(config(&tmp_b), rec_b2.clone(), lone_transport("mem:b"))
            .expect("bob restart");
    wait_until("bob2 ready", || {
        rec_b2.ready.lock().expect("lock").is_some()
    });
    wait_until("bob2 contacts replayed", || {
        !rec_b2.contacts.lock().expect("lock").is_empty()
    });
    wait_until("bob2 history replayed", || {
        let history = rec_b2.history.lock().expect("lock");
        history.iter().any(|(_, mine, t)| !mine && t == "m1")
            && history.iter().any(|(_, mine, t)| *mine && t == "m2")
    });
    assert_eq!(*rec_b2.persist.lock().expect("lock"), Some(true));

    // Toggle OFF: stored history must be wiped.
    bob2.set_persistence(false).expect("toggle off");
    wait_until("bob2 persistence off", || {
        *rec_b2.persist.lock().expect("lock") == Some(false)
    });
    bob2.shutdown();

    // ── Session 3: nothing must replay ───────────────────────────────────
    let rec_b3 = Arc::new(Recorder::default());
    let bob3 =
        Messenger::start_with_transport(config(&tmp_b), rec_b3.clone(), lone_transport("mem:b"))
            .expect("bob restart 2");
    wait_until("bob3 ready", || {
        rec_b3.ready.lock().expect("lock").is_some()
    });
    wait_until("bob3 got mode", || {
        rec_b3.persist.lock().expect("lock").is_some()
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        rec_b3.history.lock().expect("lock").is_empty(),
        "history must be gone after disabling persistence"
    );
    assert!(
        rec_b3.contacts.lock().expect("lock").is_empty(),
        "contacts must be gone after disabling persistence"
    );
    assert_eq!(*rec_b3.persist.lock().expect("lock"), Some(false));
    bob3.shutdown();
}

/// The persistence-transition bug: enabling persistence
/// changes the mixnet address on the next launch, and peers used to keep
/// sending to the dead address from the originally scanned card. The startup
/// address announcement must heal the peer's contact record.
#[test]
fn changed_address_after_restart_is_announced_and_healed() {
    let (transport_a, transport_b) = transport_pair();
    let tmp_a = TempDb::new("addr-alice");
    let tmp_b = TempDb::new("addr-bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());

    // ── Session 1: both persistent, session established ──────────────────
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");
    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    alice.set_persistence(true).expect("alice persist");
    bob.set_persistence(true).expect("bob persist");

    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;
    alice.send_text(bob_id, "m1".to_owned()).expect("send");
    wait_until("bob got m1", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m1")
    });
    alice.shutdown();
    bob.shutdown();

    // ── Session 2: bob comes back under a NEW address (exactly what the
    // ephemeral→persistent transition does), alice keeps hers ───────────────
    let (tx_a2, rx_a2) = unbounded_channel();
    let (tx_b2, rx_b2) = unbounded_channel();
    let alice2_transport = ChannelTransport {
        address: "mem:a".to_owned(),
        inbound: rx_a2,
        // Bob's OLD address (mem:b) is dead on purpose.
        routes: HashMap::from([("mem:b2".to_owned(), tx_b2.clone())]),
        _keepalive: tx_a2.clone(),
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    let bob2_transport = ChannelTransport {
        address: "mem:b2".to_owned(),
        inbound: rx_b2,
        routes: HashMap::from([("mem:a".to_owned(), tx_a2)]),
        _keepalive: tx_b2,
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    let rec_a2 = Arc::new(Recorder::default());
    let rec_b2 = Arc::new(Recorder::default());
    let alice2 = Messenger::start_with_transport(config(&tmp_a), rec_a2.clone(), alice2_transport)
        .expect("alice restart");
    let bob2 = Messenger::start_with_transport(config(&tmp_b), rec_b2.clone(), bob2_transport)
        .expect("bob restart");
    wait_until("both restored", || {
        !rec_a2.contacts.lock().expect("lock").is_empty()
            && !rec_b2.contacts.lock().expect("lock").is_empty()
    });

    // Bob's startup announcement precedes anything he sends afterwards, so
    // once his ping arrives, alice must already hold his new address.
    let alice_id = rec_b2.contacts.lock().expect("lock")[0].0;
    bob2.send_text(alice_id, "ping".to_owned()).expect("ping");
    wait_until("alice got the ping", || {
        rec_a2
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "ping")
    });

    let bob_id2 = rec_a2.contacts.lock().expect("lock")[0].0;
    alice2.send_text(bob_id2, "m3".to_owned()).expect("send m3");
    wait_until("bob got m3 at his NEW address", || {
        rec_b2
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m3")
    });

    alice2.shutdown();
    bob2.shutdown();
}

/// PROTOCOL.md §6.3 mandatory property: a replayed init record must
/// not create a duplicate session, re-deliver its plaintext, or replace the
/// live session's ratchet state.
#[test]
fn replayed_init_record_is_rejected() {
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (tx_a, rx_a) = unbounded_channel();
    let (tx_b, rx_b) = unbounded_channel();
    let transport_a = ChannelTransport {
        address: "mem:a".to_owned(),
        inbound: rx_a,
        routes: HashMap::from([("mem:b".to_owned(), tx_b.clone())]),
        _keepalive: tx_a.clone(),
        // The wire-capturing adversary sits on alice's uplink.
        tap: Some(captured.clone()),
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    let transport_b = ChannelTransport {
        address: "mem:b".to_owned(),
        inbound: rx_b,
        routes: HashMap::from([("mem:a".to_owned(), tx_a)]),
        _keepalive: tx_b.clone(),
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };

    let tmp_a = TempDb::new("replay-alice");
    let tmp_b = TempDb::new("replay-bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");

    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;

    // The first record on the wire is the handshake init carrying "m1".
    alice.send_text(bob_id, "m1".to_owned()).expect("send");
    wait_until("bob got m1", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m1")
    });

    // ── Attack: replay the captured init record straight into bob ────────
    let init_record = captured.lock().expect("lock")[0].clone();
    tx_b.send(Incoming {
        payload: init_record,
        reply_tag: None,
    })
    .expect("inject");
    std::thread::sleep(Duration::from_millis(400));

    let m1_count = rec_b
        .messages
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, t)| t == "m1")
        .count();
    assert_eq!(m1_count, 1, "replayed init must not re-deliver plaintext");
    assert_eq!(
        rec_b.contacts.lock().expect("lock").len(),
        1,
        "replayed init must not create a duplicate contact"
    );

    // The live session must have survived the replay in both directions.
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    alice.send_text(bob_id, "m2".to_owned()).expect("send");
    wait_until("bob got m2 on the intact session", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m2")
    });
    bob.send_text(alice_id, "m3".to_owned()).expect("send");
    wait_until("alice got m3 on the intact session", || {
        rec_a
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m3")
    });

    alice.shutdown();
    bob.shutdown();
}

/// Acks flip Sent → Delivered, including the FIRST message (whose
/// ack travels under the derived id because the intro carries none).
#[test]
fn acks_flip_sent_to_delivered() {
    let (transport_a, transport_b) = transport_pair();
    let tmp_a = TempDb::new("ack-alice");
    let tmp_b = TempDb::new("ack-bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");
    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;

    // First message: delivered state must arrive via the derived-id ack.
    let m1_id = alice.send_text(bob_id, "m1".to_owned()).expect("send");
    wait_until("m1 sent state", || {
        rec_a
            .states
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, id, s)| *id == m1_id && s == "sent")
    });
    wait_until("m1 delivered via derived-id ack", || {
        rec_a
            .states
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, id, s)| *id == m1_id && s == "delivered")
    });

    // Session message: delivered via its explicit id.
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    let m2_id = bob.send_text(alice_id, "m2".to_owned()).expect("send");
    wait_until("m2 delivered", || {
        rec_b
            .states
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, id, s)| *id == m2_id && s == "delivered")
    });

    // Acks must never surface as messages: each side saw exactly the one
    // real text the peer sent.
    let bob_texts: Vec<String> = rec_b
        .messages
        .lock()
        .expect("lock")
        .iter()
        .map(|(_, t)| t.clone())
        .collect();
    assert_eq!(bob_texts, vec!["m1".to_owned()]);
    let alice_texts: Vec<String> = rec_a
        .messages
        .lock()
        .expect("lock")
        .iter()
        .map(|(_, t)| t.clone())
        .collect();
    assert_eq!(alice_texts, vec!["m2".to_owned()]);
    let errors_a = rec_a.errors.lock().expect("lock").clone();
    let errors_b = rec_b.errors.lock().expect("lock").clone();
    assert!(errors_a.is_empty(), "alice errors: {errors_a:?}");
    assert!(errors_b.is_empty(), "bob errors: {errors_b:?}");

    alice.shutdown();
    bob.shutdown();
}

/// Shared setup: paired messengers with an established session (m1
/// delivered), optional loss or reordering on ALICE's uplink.
fn establish_pair(
    name: &str,
    lossy_every: usize,
    reorder: bool,
) -> (
    Messenger,
    Messenger,
    Arc<Recorder>,
    Arc<Recorder>,
    u64,
    TempDb,
    TempDb,
) {
    let (tx_a, rx_a) = unbounded_channel();
    let (tx_b, rx_b) = unbounded_channel();
    let transport_a = ChannelTransport {
        address: "mem:a".to_owned(),
        inbound: rx_a,
        routes: HashMap::from([("mem:b".to_owned(), tx_b.clone())]),
        _keepalive: tx_a.clone(),
        tap: None,
        lossy_every,
        drop_first: 0,
        reorder,
        sent_count: 0,
    };
    let transport_b = ChannelTransport {
        address: "mem:b".to_owned(),
        inbound: rx_b,
        routes: HashMap::from([("mem:a".to_owned(), tx_a)]),
        _keepalive: tx_b,
        tap: None,
        lossy_every: 0,
        drop_first: 0,
        reorder: false,
        sent_count: 0,
    };
    let tmp_a = TempDb::new(&format!("{name}-alice"));
    let tmp_b = TempDb::new(&format!("{name}-bob"));
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");
    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;
    alice.send_text(bob_id, "m1".to_owned()).expect("send");
    wait_until("bob got m1", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "m1")
    });
    (alice, bob, rec_a, rec_b, bob_id, tmp_a, tmp_b)
}

fn wait_until_for(secs: u64, what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {what}");
}

/// Audit 1.1 regression, text edition: the mixnet delivers records
/// SHUFFLED. A burst of texts reordered in flight must still decrypt
/// (inside vodozemac's 40-skipped-keys window), arrive complete, and be
/// acked.
#[test]
fn text_burst_survives_reordering() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("shuffle", 0, true);

    let ids: Vec<String> = (0..30)
        .map(|i| alice.send_text(bob_id, format!("r{i}")).expect("send"))
        .collect();

    wait_until_for(60, "bob received every text despite reordering", || {
        let got = rec_b.messages.lock().expect("lock");
        let has = |i: usize| got.iter().any(|m| m.1 == format!("r{i}"));
        (0..30).all(has)
    });
    wait_until_for(60, "alice sees every text delivered", || {
        let st = rec_a.states.lock().expect("lock");
        let ok = |id: &String| st.iter().any(|e| e.1 == *id && e.2 == "delivered");
        ids.iter().all(ok)
    });

    alice.shutdown();
    bob.shutdown();
}

/// Both sides derive the SAME 60-digit safety number, and the
/// verified flag round-trips.
#[test]
fn safety_numbers_match_on_both_sides() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("safety", 0, false);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;

    alice.get_safety_number(bob_id).expect("request");
    bob.get_safety_number(alice_id).expect("request");
    wait_until("both derived", || {
        !rec_a.safety.lock().expect("lock").is_empty()
            && !rec_b.safety.lock().expect("lock").is_empty()
    });
    let alice_digits = rec_a.safety.lock().expect("lock")[0].1.clone();
    let bob_digits = rec_b.safety.lock().expect("lock")[0].1.clone();
    assert_eq!(alice_digits, bob_digits, "safety numbers must match");
    assert_eq!(alice_digits.len(), 12 * 5 + 11, "12 groups of 5 digits");
    assert!(
        !rec_a.safety.lock().expect("lock")[0].2,
        "starts unverified"
    );

    alice.set_verified(bob_id, true).expect("verify");
    wait_until("verified confirmed", || {
        rec_a
            .safety
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, _, verified, _)| *verified)
    });

    alice.shutdown();
    bob.shutdown();
}

/// Rename upserts through on_new_contact; delete removes the
/// contact and silently drops the peer's further traffic.
#[test]
fn rename_and_delete_contact() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("manage", 0, false);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;

    alice
        .rename_contact(bob_id, "bobby".to_owned())
        .expect("rename");
    wait_until("rename arrived", || {
        rec_a
            .contacts
            .lock()
            .expect("lock")
            .iter()
            .any(|(id, alias)| *id == bob_id && alias == "bobby")
    });

    bob.delete_contact(alice_id, true).expect("delete");
    wait_until("bob removed alice", || {
        rec_b.removed.lock().expect("lock").contains(&alice_id)
    });

    // Alice keeps sending on her (now one-sided) session: bob must see
    // nothing new arrive.
    let before = rec_b.messages.lock().expect("lock").len();
    alice
        .send_text(bob_id, "into the void".to_owned())
        .expect("send");
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        rec_b.messages.lock().expect("lock").len(),
        before,
        "deleted contact's traffic must be dropped"
    );

    alice.shutdown();
    bob.shutdown();
}

/// A 1-second TTL announced through the session reaps the message
/// on BOTH ends within one maintenance tick.
#[test]
fn disappearing_messages_reap_both_sides() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("ttl", 0, false);

    alice.set_ttl(bob_id, 1).expect("set ttl");
    wait_until("bob mirrors the ttl", || {
        rec_b
            .ttls
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, secs)| *secs == 1)
    });

    let vanish_id = alice.send_text(bob_id, "vanish".to_owned()).expect("send");
    wait_until("bob got it", || {
        rec_b
            .messages
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, t)| t == "vanish")
    });

    // Reaper runs on the 10 s tick; the entry expires after 1 s.
    wait_until_for(25, "alice reaped her copy", || {
        rec_a
            .expired
            .lock()
            .expect("lock")
            .iter()
            .any(|(_, id)| *id == vanish_id)
    });
    wait_until_for(25, "bob reaped his copy", || {
        !rec_b.expired.lock().expect("lock").is_empty()
    });

    alice.shutdown();
    bob.shutdown();
}

#[test]
fn ram_mode_is_an_ephemeral_profile_across_restarts() {
    let tmp = TempDb::new("ephemeral");

    let rec1 = Arc::new(Recorder::default());
    let first =
        Messenger::start_with_transport(config(&tmp), rec1.clone(), lone_transport("mem:x"))
            .expect("start");
    wait_until("ready 1", || rec1.ready.lock().expect("lock").is_some());
    let card1 = rec1.ready.lock().expect("lock").clone().expect("card");
    first.shutdown();

    let rec2 = Arc::new(Recorder::default());
    let second =
        Messenger::start_with_transport(config(&tmp), rec2.clone(), lone_transport("mem:x"))
            .expect("restart");
    wait_until("ready 2", || rec2.ready.lock().expect("lock").is_some());
    let card2 = rec2.ready.lock().expect("lock").clone().expect("card");
    second.shutdown();

    assert_ne!(
        card1, card2,
        "ephemeral mode must mint a fresh, independent identity per launch"
    );
    assert!(rec2.contacts.lock().expect("lock").is_empty());
    assert!(rec2.history.lock().expect("lock").is_empty());
}

/// Starts both messengers over the given transports and registers Bob's
/// card with Alice. Nothing is sent yet.
fn start_pair(
    name: &str,
    transport_a: ChannelTransport,
    transport_b: ChannelTransport,
) -> (
    Messenger,
    Messenger,
    Arc<Recorder>,
    Arc<Recorder>,
    u64,
    TempDb,
    TempDb,
) {
    let tmp_a = TempDb::new(&format!("{name}-alice"));
    let tmp_b = TempDb::new(&format!("{name}-bob"));
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), transport_a).expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), transport_b).expect("bob");
    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    alice.add_contact(bob_card, "bob".to_owned()).expect("add");
    wait_until("alice has bob", || {
        !rec_a.contacts.lock().expect("lock").is_empty()
    });
    let bob_id = rec_a.contacts.lock().expect("lock")[0].0;
    (alice, bob, rec_a, rec_b, bob_id, tmp_a, tmp_b)
}

/// How many times `text` was surfaced through `on_message`.
fn count_of(rec: &Recorder, text: &str) -> usize {
    rec.messages
        .lock()
        .expect("lock")
        .iter()
        .filter(|m| m.1 == text)
        .count()
}

/// Whether the message with this id was reported delivered.
fn is_delivered(rec: &Recorder, id: &str) -> bool {
    rec.states
        .lock()
        .expect("lock")
        .iter()
        .any(|s| s.1 == id && s.2 == "delivered")
}

/// The handshake init record is lost on the wire. Without a re-send Bob
/// never gets a session and can open nothing that follows — the
/// conversation is dead while Alice sees "sent" forever. The init must be
/// re-sent and the text sent in the meantime retransmitted, in order.
#[test]
fn lost_handshake_record_is_resent_and_the_conversation_heals() {
    let (mut transport_a, transport_b) = transport_pair();
    transport_a.drop_first = 1; // exactly the init record carrying m1
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) =
        start_pair("lost-init", transport_a, transport_b);

    let m1 = alice.send_text(bob_id, "m1".to_owned()).expect("send m1");
    let m2 = alice.send_text(bob_id, "m2".to_owned()).expect("send m2");

    // Retransmission is timer-driven (10 s tick, first retry after 20 s).
    wait_until_for(90, "bob received both texts after the init re-send", || {
        count_of(&rec_b, "m1") == 1 && count_of(&rec_b, "m2") == 1
    });
    {
        let got = rec_b.messages.lock().expect("lock");
        let position = |text: &str| got.iter().position(|m| m.1 == text);
        assert!(
            position("m1") < position("m2"),
            "retransmission must keep the sending order"
        );
    }
    wait_until_for(30, "alice sees both delivered", || {
        is_delivered(&rec_a, &m1) && is_delivered(&rec_a, &m2)
    });

    // The healed session works in the other direction too.
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    bob.send_text(alice_id, "m3".to_owned()).expect("send m3");
    wait_until("alice got m3", || count_of(&rec_a, "m3") == 1);

    alice.shutdown();
    bob.shutdown();
}

/// A text lost on the wire is retransmitted and delivered exactly once.
#[test]
fn lost_text_is_retransmitted() {
    // Every 2nd record on alice's uplink vanishes: #1 is the init (m1),
    // #2 is m2 — lost — and #3 its retransmission.
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("lost-text", 2, false);

    let m2 = alice.send_text(bob_id, "m2".to_owned()).expect("send m2");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(count_of(&rec_b, "m2"), 0, "the first copy must be lost");

    wait_until_for(90, "bob received the retransmitted text", || {
        count_of(&rec_b, "m2") == 1
    });
    wait_until_for(30, "alice sees it delivered", || is_delivered(&rec_a, &m2));

    alice.shutdown();
    bob.shutdown();
}

/// Acks lost on the way back: the sender retransmits, and the receiver
/// must acknowledge again WITHOUT showing anything twice. Covers both
/// paths — the duplicate init record (bounded re-ack) and a duplicate text.
#[test]
fn lost_acks_never_duplicate_messages() {
    let (transport_a, mut transport_b) = transport_pair();
    transport_b.drop_first = 2; // bob's acks for m1 and for m2
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) =
        start_pair("lost-acks", transport_a, transport_b);

    let m1 = alice.send_text(bob_id, "m1".to_owned()).expect("send m1");
    wait_until("bob got m1", || count_of(&rec_b, "m1") == 1);
    let m2 = alice.send_text(bob_id, "m2".to_owned()).expect("send m2");
    wait_until("bob got m2", || count_of(&rec_b, "m2") == 1);

    wait_until_for(90, "alice sees both delivered after the re-acks", || {
        is_delivered(&rec_a, &m1) && is_delivered(&rec_a, &m2)
    });
    assert_eq!(count_of(&rec_b, "m1"), 1, "m1 must not be shown twice");
    assert_eq!(count_of(&rec_b, "m2"), 1, "m2 must not be shown twice");

    alice.shutdown();
    bob.shutdown();
}

/// Glare: both sides hold each other's card and send a first message at
/// the same moment, so each initiates its own session. Without a
/// tie-break each adopts the other's session and they never understand
/// each other again. Delayed delivery guarantees both inits are on the
/// wire before either arrives.
#[test]
fn simultaneous_first_messages_converge_on_one_session() {
    let (mut transport_a, mut transport_b) = transport_pair();
    transport_a.reorder = true;
    transport_b.reorder = true;
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) =
        start_pair("glare", transport_a, transport_b);

    let alice_card = rec_a.ready.lock().expect("lock").clone().expect("card");
    bob.add_contact(alice_card, "alice".to_owned())
        .expect("add");
    wait_until("bob has alice", || {
        !rec_b.contacts.lock().expect("lock").is_empty()
    });
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;

    let from_alice = alice
        .send_text(bob_id, "from-alice".to_owned())
        .expect("send");
    let from_bob = bob
        .send_text(alice_id, "from-bob".to_owned())
        .expect("send");

    // The losing side's text is retransmitted on the winning session
    // (10 s tick, first retry after 20 s).
    wait_until_for(120, "both first messages arrive exactly once", || {
        count_of(&rec_b, "from-alice") == 1 && count_of(&rec_a, "from-bob") == 1
    });
    wait_until_for(60, "both first messages are acknowledged", || {
        is_delivered(&rec_a, &from_alice) && is_delivered(&rec_b, &from_bob)
    });

    // One shared session: later messages flow in both directions.
    alice.send_text(bob_id, "after-a".to_owned()).expect("send");
    bob.send_text(alice_id, "after-b".to_owned()).expect("send");
    wait_until_for(60, "the session works both ways afterwards", || {
        count_of(&rec_b, "after-a") == 1 && count_of(&rec_a, "after-b") == 1
    });

    assert_eq!(count_of(&rec_b, "from-alice"), 1);
    assert_eq!(count_of(&rec_a, "from-bob"), 1);
    // No phantom second contact on either side.
    for rec in [&rec_a, &rec_b] {
        let contacts = rec.contacts.lock().expect("lock");
        assert!(
            contacts.iter().all(|c| c.0 == contacts[0].0),
            "glare must not create a duplicate contact"
        );
    }

    alice.shutdown();
    bob.shutdown();
}

/// Whether the recorder saw the conversation move to `epoch`.
fn reached_epoch(rec: &Recorder, epoch: u64) -> bool {
    rec.epochs
        .lock()
        .expect("lock")
        .iter()
        .any(|e| e.1 == epoch)
}

/// Sends one text each way and waits until both arrived exactly once.
fn exchange_texts(
    alice: &Messenger,
    bob: &Messenger,
    rec_a: &Recorder,
    rec_b: &Recorder,
    bob_id: u64,
    alice_id: u64,
    tag: &str,
) {
    let to_bob = format!("{tag}-to-bob");
    let to_alice = format!("{tag}-to-alice");
    alice
        .send_text(bob_id, to_bob.clone())
        .expect("send to bob");
    bob.send_text(alice_id, to_alice.clone())
        .expect("send to alice");
    // Generous: on a lossy link a text may need a retransmission or two.
    wait_until_for(180, "a text arrived each way", || {
        count_of(rec_b, &to_bob) == 1 && count_of(rec_a, &to_alice) == 1
    });
}

/// Outer-layer re-keying on request: only the side whose turn it is acts,
/// both sides move to epoch 1 exactly once, and traffic keeps flowing on
/// the new keys.
#[test]
fn requested_rekey_moves_both_sides_to_epoch_one() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("rekey-request", 0, false);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    exchange_texts(&alice, &bob, &rec_a, &rec_b, bob_id, alice_id, "before");

    alice.request_rekey(bob_id).expect("request");
    bob.request_rekey(alice_id).expect("request");
    wait_until_for(30, "both sides at epoch 1", || {
        reached_epoch(&rec_a, 1) && reached_epoch(&rec_b, 1)
    });
    exchange_texts(&alice, &bob, &rec_a, &rec_b, bob_id, alice_id, "after");

    assert_eq!(
        rec_a.epochs.lock().expect("lock").as_slice(),
        &[(bob_id, 1)]
    );
    assert_eq!(
        rec_b.epochs.lock().expect("lock").as_slice(),
        &[(alice_id, 1)]
    );
    alice.get_safety_number(bob_id).expect("request");
    bob.get_safety_number(alice_id).expect("request");
    wait_until("both safety answers", || {
        !rec_a.safety.lock().expect("lock").is_empty()
            && !rec_b.safety.lock().expect("lock").is_empty()
    });
    assert_eq!(rec_a.safety.lock().expect("lock")[0].3, 1);
    assert_eq!(rec_b.safety.lock().expect("lock")[0].3, 1);
    let errors_a = rec_a.errors.lock().expect("lock").clone();
    let errors_b = rec_b.errors.lock().expect("lock").clone();
    assert!(errors_a.is_empty(), "alice errors: {errors_a:?}");
    assert!(errors_b.is_empty(), "bob errors: {errors_b:?}");

    alice.shutdown();
    bob.shutdown();
}

/// Every 2nd record on alice's uplink vanishes: whichever re-key message
/// is lost (offer, answer or completion notice) is re-sent on the retry
/// schedule, and both sides still reach epoch 1.
#[test]
fn rekey_survives_a_lossy_link() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("rekey-lossy", 2, false);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    // A request is ignored while alice's handshake is unconfirmed: let
    // bob's first ack land.
    std::thread::sleep(Duration::from_secs(1));

    alice.request_rekey(bob_id).expect("request");
    bob.request_rekey(alice_id).expect("request");
    // 10 s tick, re-sends after 20 s and then 60 s.
    wait_until_for(240, "both sides at epoch 1 despite the losses", || {
        reached_epoch(&rec_a, 1) && reached_epoch(&rec_b, 1)
    });
    exchange_texts(&alice, &bob, &rec_a, &rec_b, bob_id, alice_id, "lossy");

    alice.shutdown();
    bob.shutdown();
}

/// The epoch and its keys are persisted: after both sides restart on
/// their stores, the next re-key starts from epoch 1 and reaches epoch 2.
#[test]
fn epoch_survives_restart() {
    let (alice, bob, rec_a, rec_b, bob_id, tmp_a, tmp_b) =
        establish_pair("rekey-restart", 0, false);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    alice.set_persistence(true).expect("alice persist");
    bob.set_persistence(true).expect("bob persist");
    wait_until("both persistent", || {
        *rec_a.persist.lock().expect("lock") == Some(true)
            && *rec_b.persist.lock().expect("lock") == Some(true)
    });

    alice.request_rekey(bob_id).expect("request");
    bob.request_rekey(alice_id).expect("request");
    wait_until_for(30, "both sides at epoch 1", || {
        reached_epoch(&rec_a, 1) && reached_epoch(&rec_b, 1)
    });
    // Both directions on the new keys: the switch is confirmed everywhere.
    exchange_texts(&alice, &bob, &rec_a, &rec_b, bob_id, alice_id, "epoch1");
    alice.shutdown();
    bob.shutdown();

    // ── Restart both on the same stores ───────────────────────────────────
    let (transport_a, transport_b) = transport_pair();
    let rec_a2 = Arc::new(Recorder::default());
    let rec_b2 = Arc::new(Recorder::default());
    let alice2 = Messenger::start_with_transport(config(&tmp_a), rec_a2.clone(), transport_a)
        .expect("alice restart");
    let bob2 = Messenger::start_with_transport(config(&tmp_b), rec_b2.clone(), transport_b)
        .expect("bob restart");
    wait_until("both restored", || {
        !rec_a2.contacts.lock().expect("lock").is_empty()
            && !rec_b2.contacts.lock().expect("lock").is_empty()
    });
    let bob_id2 = rec_a2.contacts.lock().expect("lock")[0].0;
    let alice_id2 = rec_b2.contacts.lock().expect("lock")[0].0;

    // Epoch 2 is the other side's turn; only a persisted epoch 1 gets there.
    alice2.request_rekey(bob_id2).expect("request");
    bob2.request_rekey(alice_id2).expect("request");
    wait_until_for(30, "both sides at epoch 2", || {
        reached_epoch(&rec_a2, 2) && reached_epoch(&rec_b2, 2)
    });
    assert!(!reached_epoch(&rec_a2, 1), "alice must not repeat epoch 1");
    assert!(!reached_epoch(&rec_b2, 1), "bob must not repeat epoch 1");
    exchange_texts(
        &alice2, &bob2, &rec_a2, &rec_b2, bob_id2, alice_id2, "epoch2",
    );

    alice2.shutdown();
    bob2.shutdown();
}

/// A re-key in the middle of a burst whose records arrive shuffled: texts
/// sealed under the old keys and under the new ones interleave in flight,
/// and every one of them still arrives exactly once.
#[test]
fn text_burst_across_a_rekey_survives_reordering() {
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) = establish_pair("rekey-shuffle", 0, true);
    let alice_id = rec_b.contacts.lock().expect("lock")[0].0;
    let texts: Vec<String> = (0..20).map(|i| format!("burst{i}")).collect();
    // A request is ignored while alice's handshake is unconfirmed: let
    // bob's first ack land.
    std::thread::sleep(Duration::from_secs(1));

    for text in &texts[..10] {
        alice.send_text(bob_id, text.clone()).expect("send");
    }
    alice.request_rekey(bob_id).expect("request");
    bob.request_rekey(alice_id).expect("request");
    for text in &texts[10..] {
        alice.send_text(bob_id, text.clone()).expect("send");
    }

    wait_until_for(120, "bob received every text of the burst", || {
        texts.iter().all(|text| count_of(&rec_b, text) >= 1)
    });
    wait_until_for(60, "both sides at epoch 1", || {
        reached_epoch(&rec_a, 1) && reached_epoch(&rec_b, 1)
    });
    // Let any retransmission still in flight land before counting.
    std::thread::sleep(Duration::from_secs(2));
    for text in &texts {
        assert_eq!(count_of(&rec_b, text), 1, "{text} must arrive exactly once");
    }

    alice.shutdown();
    bob.shutdown();
}

/// Contact card version byte (`CARD_VERSION` in `messenger/mod.rs`).
const CARD_VERSION: u8 = 2;
/// Card signature domain (`CARD_SIGNING_CONTEXT` in `messenger/mod.rs`).
const CARD_SIGNING_CONTEXT: &[u8] = b"am-v2/contact-card";
/// Bundle signature domain (`SIGNING_CONTEXT` in `crypto/bundle.rs`).
const BUNDLE_SIGNING_CONTEXT: &[u8] = b"am-v1/bundle";

/// Splits a card into its bundle, address and signature (card layout:
/// `version(1) ‖ bundle(BUNDLE_LEN) ‖ addr_len(2) ‖ address ‖ card_sig(64)`).
fn decode_card(card: &str) -> (Vec<u8>, String, Vec<u8>) {
    let bytes = vodozemac::base64_decode(card).expect("card base64");
    assert_eq!(bytes[0], CARD_VERSION, "card version");
    let (body, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
    let (bundle, address) = body[1..].split_at(BUNDLE_LEN);
    let address = String::from_utf8(address[2..].to_vec()).expect("card address");
    (bundle.to_vec(), address, signature.to_vec())
}

/// Every card byte that precedes the signature.
fn card_body(bundle: &[u8], address: &str) -> Vec<u8> {
    let mut body = vec![CARD_VERSION];
    body.extend_from_slice(bundle);
    let address_len = u16::try_from(address.len()).expect("address length");
    body.extend_from_slice(&address_len.to_be_bytes());
    body.extend_from_slice(address.as_bytes());
    body
}

/// Appends `signer`'s card signature to `body`, whatever it contains.
fn sign_card(body: &[u8], signer: &Account) -> Vec<u8> {
    let signature = signer.sign([CARD_SIGNING_CONTEXT, body].concat());
    [body, signature.to_bytes().as_slice()].concat()
}

/// Adds a card and returns the errors it caused. Commands run in order:
/// once the lookup of a contact that cannot exist is answered, the card has
/// been fully processed.
fn errors_from_adding(messenger: &Messenger, rec: &Recorder, card: &[u8]) -> Vec<String> {
    let before = rec.errors.lock().expect("lock").len();
    messenger
        .add_contact(vodozemac::base64_encode(card), "bob".to_owned())
        .expect("add");
    messenger.get_safety_number(u64::MAX).expect("barrier");
    wait_until("the card was processed", || {
        let errors = rec.errors.lock().expect("lock");
        errors[before..].iter().any(|e| e == "unknown contact")
    });
    let mut errors = rec.errors.lock().expect("lock")[before..].to_vec();
    errors.retain(|e| e != "unknown contact");
    errors
}

/// Takes over a genuine bundle: every key but the Ed25519 identity stays,
/// and `signer` signs the result under its own identity. Offsets follow
/// `ContactBundle::to_bytes`: `version(1) ‖ ed25519(32) ‖ curve25519(32) ‖
/// fallback(32) ‖ pq_key ‖ signature(64)`.
fn resign_bundle(genuine: &[u8], signer: &Account) -> Vec<u8> {
    let mut bundle = genuine.to_vec();
    bundle[1..33].copy_from_slice(signer.ed25519_key().as_bytes());

    let mut signed = BUNDLE_SIGNING_CONTEXT.to_vec();
    signed.push(BUNDLE_VERSION);
    signed.extend_from_slice(&bundle[33..BUNDLE_LEN - SIGNATURE_LEN]);
    let signature = signer.sign(&signed);
    bundle[BUNDLE_LEN - SIGNATURE_LEN..].copy_from_slice(&signature.to_bytes());
    bundle
}

/// The address in a contact card must be authenticated: whoever relays
/// Bob's card can otherwise swap it without holding any key, and receive
/// everything Alice sends him.
#[test]
fn card_with_a_substituted_address_is_rejected() {
    let tmp_a = TempDb::new("swapped-address-alice");
    let tmp_b = TempDb::new("swapped-address-bob");
    let rec_a = Arc::new(Recorder::default());
    let rec_b = Arc::new(Recorder::default());
    let alice =
        Messenger::start_with_transport(config(&tmp_a), rec_a.clone(), lone_transport("mem:a"))
            .expect("alice");
    let bob =
        Messenger::start_with_transport(config(&tmp_b), rec_b.clone(), lone_transport("mem:b"))
            .expect("bob");
    wait_until("both ready", || {
        rec_a.ready.lock().expect("lock").is_some() && rec_b.ready.lock().expect("lock").is_some()
    });

    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    let (bundle, address, signature) = decode_card(&bob_card);
    assert_eq!(address, "mem:b", "the genuine card carries bob's address");
    let swapped = [card_body(&bundle, "mem:m"), signature].concat();

    let errors = errors_from_adding(&alice, &rec_a, &swapped);
    let contacts = rec_a.contacts.lock().expect("lock").clone();
    assert!(
        contacts.is_empty(),
        "a card with a substituted address must not create a contact: {contacts:?}"
    );
    assert_eq!(errors, ["contact card failed verification"]);

    alice.shutdown();
    bob.shutdown();
}

/// A card is matched to an existing contact by its Curve25519 identity,
/// which is public. One that carries Bob's but is signed by another Ed25519
/// identity must not touch the contact Alice verified.
#[test]
fn card_signed_by_another_identity_cannot_replace_a_verified_contact() {
    let (mut transport_a, transport_b) = transport_pair();
    // Mallory's address is reachable from alice; the test holds its inbox.
    let (tx_m, rx_m) = unbounded_channel();
    transport_a.routes.insert("mem:m".to_owned(), tx_m);
    let (alice, bob, rec_a, rec_b, bob_id, _ta, _tb) =
        start_pair("foreign-signer", transport_a, transport_b);

    let m1 = alice.send_text(bob_id, "m1".to_owned()).expect("send m1");
    wait_until("m1 delivered", || is_delivered(&rec_a, &m1));
    alice.set_verified(bob_id, true).expect("verify");
    wait_until("bob verified", || {
        !rec_a.safety.lock().expect("lock").is_empty()
    });
    let (_, digits, verified, _) = rec_a.safety.lock().expect("lock")[0].clone();
    assert!(verified, "bob starts out verified");
    let errors = rec_a.errors.lock().expect("lock").clone();
    assert!(errors.is_empty(), "errors before the attack: {errors:?}");

    // ── Attack: bob's Curve25519 identity under mallory's signature ─────
    let bob_card = rec_b.ready.lock().expect("lock").clone().expect("card");
    let (genuine, _, _) = decode_card(&bob_card);
    let mallory = Account::new();
    let forged = resign_bundle(&genuine, &mallory);
    assert!(
        ContactBundle::from_bytes(&forged).is_ok(),
        "the forged bundle must be valid in itself, so only the identity is wrong"
    );
    // The card is signed by mallory in full as well.
    let forged_card = sign_card(&card_body(&forged, "mem:m"), &mallory);
    alice
        .add_contact(vodozemac::base64_encode(&forged_card), "bob".to_owned())
        .expect("add");

    // Commands run in order: the answer to this request reflects the state
    // after the card was processed.
    alice.get_safety_number(bob_id).expect("request");
    wait_until("safety number after the forged card", || {
        rec_a.safety.lock().expect("lock").len() >= 2
    });
    let (_, digits_after, verified_after, _) = rec_a.safety.lock().expect("lock")[1].clone();
    assert_eq!(
        (digits_after, verified_after),
        (digits, true),
        "(safety number, verified) must survive the forged card"
    );
    let errors = rec_a.errors.lock().expect("lock").clone();
    assert_eq!(
        errors.len(),
        1,
        "the rejection must be reported, once: {errors:?}"
    );
    assert!(
        errors[0].contains("signed by a different identity"),
        "rejected for the identity, not for a signature: {errors:?}"
    );

    alice.send_text(bob_id, "m2".to_owned()).expect("send m2");
    wait_until("m2 still reaches bob", || count_of(&rec_b, "m2") == 1);
    assert!(rx_m.is_empty(), "nothing may be sent to mallory's address");

    alice.shutdown();
    bob.shutdown();
}

/// Bob's own card with a new address updates the contact and keeps it
/// verified. Bob has no route to Alice after moving, so his in-band address
/// announcement cannot be what told her.
#[test]
fn genuine_card_with_a_new_address_updates_a_verified_contact() {
    let (mut transport_a, transport_b) = transport_pair();
    let moved_transport = lone_transport("mem:b2");
    transport_a
        .routes
        .insert("mem:b2".to_owned(), moved_transport._keepalive.clone());
    let (alice, bob, rec_a, rec_b, bob_id, _ta, tmp_b) =
        start_pair("moved-card", transport_a, transport_b);

    let m1 = alice.send_text(bob_id, "m1".to_owned()).expect("send m1");
    wait_until("m1 delivered", || is_delivered(&rec_a, &m1));
    alice.set_verified(bob_id, true).expect("verify");
    wait_until("bob verified", || {
        !rec_a.safety.lock().expect("lock").is_empty()
    });
    let (_, digits, verified, _) = rec_a.safety.lock().expect("lock")[0].clone();
    assert!(verified, "bob starts out verified");

    // Bob moves: same profile, new address.
    bob.set_persistence(true).expect("bob persist");
    wait_until("bob persistence on", || {
        *rec_b.persist.lock().expect("lock") == Some(true)
    });
    bob.shutdown();
    let rec_b2 = Arc::new(Recorder::default());
    let bob2 = Messenger::start_with_transport(config(&tmp_b), rec_b2.clone(), moved_transport)
        .expect("bob restart");
    wait_until("bob2 ready", || {
        rec_b2.ready.lock().expect("lock").is_some()
    });
    let new_card = rec_b2.ready.lock().expect("lock").clone().expect("card");
    assert_eq!(decode_card(&new_card).1, "mem:b2");

    alice.add_contact(new_card, "bob".to_owned()).expect("add");
    alice.get_safety_number(bob_id).expect("request");
    wait_until("safety number after the new card", || {
        rec_a.safety.lock().expect("lock").len() >= 2
    });
    let (_, digits_after, verified_after, _) = rec_a.safety.lock().expect("lock")[1].clone();
    assert_eq!((digits_after, verified_after), (digits, true));

    alice.send_text(bob_id, "m2".to_owned()).expect("send m2");
    wait_until("m2 reaches bob's new address", || {
        count_of(&rec_b2, "m2") == 1
    });
    let errors = rec_a.errors.lock().expect("lock").clone();
    assert!(errors.is_empty(), "alice errors: {errors:?}");

    alice.shutdown();
    bob2.shutdown();
}

/// Cards from v0.1.0 (`1 ‖ bundle ‖ address`) and structurally broken ones
/// are rejected. The broken ones are correctly signed wherever the defect
/// allows it, so it is the structure checks that must catch them.
#[test]
fn old_and_malformed_cards_are_rejected() {
    let tmp = TempDb::new("bad-cards");
    let rec = Arc::new(Recorder::default());
    let alice = Messenger::start_with_transport(config(&tmp), rec.clone(), lone_transport("mem:a"))
        .expect("alice");
    wait_until("ready", || rec.ready.lock().expect("lock").is_some());
    let own_card = rec.ready.lock().expect("lock").clone().expect("card");
    let (own_bundle, _, _) = decode_card(&own_card);
    let signer = Account::new();
    let bundle = resign_bundle(&own_bundle, &signer);

    let v1 = [&[1u8][..], &bundle, b"mem:b"].concat();
    let errors = errors_from_adding(&alice, &rec, &v1);
    assert_eq!(errors.len(), 1, "v1 card: {errors:?}");
    assert!(
        errors[0].contains("old format") && errors[0].contains("ask your contact for a new one"),
        "v1 card: {errors:?}"
    );

    let body = card_body(&bundle, "mem:b");
    let good = sign_card(&body, &signer);
    let with_address_len = |len: u16| {
        let mut body = body.clone();
        body[1 + BUNDLE_LEN..3 + BUNDLE_LEN].copy_from_slice(&len.to_be_bytes());
        sign_card(&body, &signer)
    };
    let malformed = [
        ("cut by one byte", good[..good.len() - 1].to_vec()),
        ("cut inside the bundle", good[..BUNDLE_LEN / 2].to_vec()),
        (
            "address cut, then signed",
            sign_card(&body[..body.len() - 1], &signer),
        ),
        ("addr_len too small", with_address_len(4)),
        ("addr_len too large", with_address_len(6)),
        ("addr_len at its maximum", with_address_len(u16::MAX)),
        ("byte after the signature", [&good[..], &[0]].concat()),
        (
            "byte after the address, then signed",
            sign_card(&[&body[..], &[0]].concat(), &signer),
        ),
        ("empty address", sign_card(&card_body(&bundle, ""), &signer)),
    ];
    for (what, card) in &malformed {
        let errors = errors_from_adding(&alice, &rec, card);
        assert_eq!(errors, ["invalid contact card"], "{what}");
    }
    assert!(rec.contacts.lock().expect("lock").is_empty());

    // Control: the card all of them derive from is a valid one.
    let errors = errors_from_adding(&alice, &rec, &good);
    assert!(errors.is_empty(), "valid card: {errors:?}");
    assert_eq!(rec.contacts.lock().expect("lock").len(), 1);

    alice.shutdown();
}
