//! Integration tests: the complete crypto pipeline over public API only —
//! bundle → handshake → session records → trial dispatch
//! (PROTOCOL.md §6.3 property tests).

use am_core::crypto::bundle::MLKEM768_PUBLIC_KEY_LEN;
use am_core::crypto::identity::Identity;
use am_core::crypto::{bundle::ContactBundle, handshake, session::SessionError};
use am_core::protocol::envelope::{KEM_CIPHERTEXT_LEN, RECORD_LEN};
use am_core::protocol::{Inbound, dispatch};

fn establish() -> (
    Identity,
    Identity,
    am_core::crypto::session::EstablishedSession,
    am_core::crypto::session::EstablishedSession,
) {
    let mut alice = Identity::generate().expect("alice identity");
    let mut bob = Identity::generate().expect("bob identity");

    let bundle_bytes = bob.bundle().expect("bob bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse bundle");

    let (alice_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"hello bob").expect("initiate");
    assert_eq!(
        init_record.len(),
        RECORD_LEN,
        "init record must be fixed-size"
    );

    let outcome = handshake::respond(&mut bob, &init_record).expect("respond");
    assert_eq!(outcome.first_plaintext, b"hello bob");
    assert_eq!(
        outcome.peer_identity,
        alice.curve25519_identity(),
        "responder must learn the authenticated initiator identity"
    );

    (alice, bob, alice_session, outcome.session)
}

/// Foundation of the facade's replay guard (§6.3): responding to
/// the SAME init record twice deterministically reproduces the same Olm
/// session id (`respond` itself is stateless by design), while distinct
/// handshakes always yield distinct ids.
#[test]
fn replayed_init_record_reproduces_the_session_id() {
    let mut alice = Identity::generate().expect("alice identity");
    let mut bob = Identity::generate().expect("bob identity");
    let bundle_bytes = bob.bundle().expect("bob bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse bundle");

    let (_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"hello").expect("initiate");

    let first = handshake::respond(&mut bob, &init_record).expect("first respond");
    let replayed = handshake::respond(&mut bob, &init_record).expect("replayed respond");
    assert_eq!(
        first.session.session_id(),
        replayed.session.session_id(),
        "a replay must be recognizable by its session id"
    );

    let (_session2, fresh_record) =
        handshake::initiate(&mut alice, &bundle, b"hello again").expect("re-initiate");
    let fresh = handshake::respond(&mut bob, &fresh_record).expect("fresh respond");
    assert_ne!(
        first.session.session_id(),
        fresh.session.session_id(),
        "a legitimate re-establishment must carry a new session id"
    );
}

#[test]
fn full_establishment_and_bidirectional_messaging() {
    let (_alice, _bob, mut alice_session, mut bob_session) = establish();

    // Bob replies (this also completes the ratchet round trip).
    let reply = bob_session.seal_record(b"hello alice").expect("seal reply");
    assert_eq!(reply.len(), RECORD_LEN);
    let plaintext = alice_session.open_record(&reply).expect("open reply");
    assert_eq!(plaintext, b"hello alice");

    // Alice sends a follow-up (now a Normal message under the hood —
    // still the same fixed-size record on the outside).
    let followup = alice_session.seal_record(b"how are you?").expect("seal");
    assert_eq!(followup.len(), RECORD_LEN);
    assert_eq!(
        bob_session.open_record(&followup).expect("open"),
        b"how are you?"
    );
}

/// A re-key payload is `kind (1) ‖ epoch (8) ‖ ek or ct`. Both sizes must
/// fit a single fixed-size record through the full session path (outer
/// layer, Olm, padding) in both directions.
#[test]
fn rekey_payloads_fit_in_one_record() {
    let (_alice, _bob, mut alice_session, mut bob_session) = establish();

    // Bob replies first so Alice's records are Normal Olm messages.
    let reply = bob_session.seal_record(b"hello alice").expect("seal reply");
    assert_eq!(
        alice_session.open_record(&reply).expect("open reply"),
        b"hello alice"
    );

    for body_len in [MLKEM768_PUBLIC_KEY_LEN, KEM_CIPHERTEXT_LEN] {
        let mut payload = vec![0x5A; 1 + 8 + body_len];
        payload[0] = 0x01;
        payload[1..9].copy_from_slice(&7u64.to_be_bytes());

        let to_bob = alice_session.seal_record(&payload).expect("seal a->b");
        assert_eq!(to_bob.len(), RECORD_LEN);
        assert_eq!(
            bob_session.open_record(&to_bob).expect("open at b"),
            payload
        );

        let to_alice = bob_session.seal_record(&payload).expect("seal b->a");
        assert_eq!(to_alice.len(), RECORD_LEN);
        assert_eq!(
            alice_session.open_record(&to_alice).expect("open at a"),
            payload
        );
    }
}

#[test]
fn out_of_order_delivery_within_skip_bound() {
    let (_alice, _bob, mut alice_session, mut bob_session) = establish();

    let r1 = alice_session.seal_record(b"msg-1").expect("seal");
    let r2 = alice_session.seal_record(b"msg-2").expect("seal");
    let r3 = alice_session.seal_record(b"msg-3").expect("seal");

    // Mixnet delivery is unordered by design — Olm's skipped-key store
    // must absorb it.
    assert_eq!(bob_session.open_record(&r3).expect("open r3"), b"msg-3");
    assert_eq!(bob_session.open_record(&r1).expect("open r1"), b"msg-1");
    assert_eq!(bob_session.open_record(&r2).expect("open r2"), b"msg-2");
}

#[test]
fn consumed_message_keys_are_gone_forward_secrecy() {
    let (_alice, _bob, mut alice_session, mut bob_session) = establish();

    let record = alice_session
        .seal_record(b"burn after reading")
        .expect("seal");
    assert!(bob_session.open_record(&record).is_ok());

    // Replaying the same record against the advanced ratchet must fail:
    // the message key was consumed and erased.
    assert!(matches!(
        bob_session.open_record(&record),
        Err(SessionError::Olm) | Err(SessionError::Malformed)
    ));
}

#[test]
fn records_are_indistinguishable_in_size() {
    let (_alice, _bob, mut alice_session, _bob_session) = establish();

    let tiny = alice_session.seal_record(b"x").expect("seal");
    let big_payload = vec![0xAB; 1500];
    let big = alice_session.seal_record(&big_payload).expect("seal");
    assert_eq!(
        tiny.len(),
        big.len(),
        "message size is metadata — must not leak"
    );
}

#[test]
fn dispatch_routes_init_and_session_records() {
    let mut alice = Identity::generate().expect("alice");
    let mut bob = Identity::generate().expect("bob");

    let bundle_bytes = bob.bundle().expect("bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse");

    let (mut alice_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"first contact").expect("initiate");

    // Bob has no sessions yet: dispatch must recognize the init record.
    let mut bob_sessions = Vec::new();
    match dispatch(&mut bob, &mut bob_sessions, &init_record).expect("dispatch init") {
        Inbound::NewSession {
            session,
            first_plaintext,
            ..
        } => {
            assert_eq!(first_plaintext, b"first contact");
            bob_sessions.push(*session);
        }
        Inbound::Message { .. } => panic!("init record misrouted as session message"),
    }

    // Bob replies; Alice's record then routes to the existing session.
    let reply = bob_sessions[0].seal_record(b"ack").expect("seal");
    assert_eq!(alice_session.open_record(&reply).expect("open"), b"ack");

    let second = alice_session.seal_record(b"second").expect("seal");
    match dispatch(&mut bob, &mut bob_sessions, &second).expect("dispatch msg") {
        Inbound::Message {
            session_index,
            plaintext,
        } => {
            assert_eq!(session_index, 0);
            assert_eq!(plaintext, b"second");
        }
        Inbound::NewSession { .. } => panic!("session record misrouted as init"),
    }
}

#[test]
fn dispatch_rejects_garbage_without_panicking() {
    let mut bob = Identity::generate().expect("bob");
    let mut sessions = Vec::new();

    // Wrong length.
    assert!(dispatch(&mut bob, &mut sessions, &[0u8; 100]).is_err());

    // Right length, garbage content — must fail cleanly, never panic.
    let mut noise = vec![0u8; RECORD_LEN];
    for _ in 0..50 {
        getrandom::fill(&mut noise).expect("randomness");
        assert!(dispatch(&mut bob, &mut sessions, &noise).is_err());
    }
}
