//! Integration tests: outer-layer re-keying of an established session over
//! the public API only — the offer / respond / finish exchange, the switch
//! on both sides, old keys for records in flight, and persistence of every
//! intermediate state.

use am_core::crypto::bundle::ContactBundle;
use am_core::crypto::handshake;
use am_core::crypto::identity::Identity;
use am_core::crypto::outer::OuterError;
use am_core::crypto::session::{
    EstablishedSession, OpenedUnder, RekeyOffer, SessionError, initiates_epoch,
};
use am_core::protocol::envelope::KEM_CIPHERTEXT_LEN;

const PICKLE_KEY: [u8; 32] = [0x42; 32];

/// One endpoint: its Curve25519 identity key and its session.
struct Party {
    ik: [u8; 32],
    session: EstablishedSession,
}

fn establish() -> (Identity, Identity, EstablishedSession, EstablishedSession) {
    let mut alice = Identity::generate().expect("alice identity");
    let mut bob = Identity::generate().expect("bob identity");

    let bundle_bytes = bob.bundle().expect("bob bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse bundle");

    let (alice_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"hello bob").expect("initiate");
    let outcome = handshake::respond(&mut bob, &init_record).expect("respond");
    assert_eq!(outcome.first_plaintext, b"hello bob");

    (alice, bob, alice_session, outcome.session)
}

/// Seals `text` at `from`, opens it at `to`, and reports which keys opened it.
fn send(from: &mut Party, to: &mut Party, text: &[u8]) -> OpenedUnder {
    let record = from.session.seal_record(text).expect("seal");
    let (plaintext, under) = to.session.open_record_traced(&record).expect("open");
    assert_eq!(plaintext, text);
    under
}

/// An established pair with both ratchets fully running, ordered as
/// (initiator of epoch 1, responder of epoch 1).
fn pair() -> (Party, Party) {
    let (alice_id, bob_id, alice_session, bob_session) = establish();
    let mut alice = Party {
        ik: alice_id.curve25519_identity(),
        session: alice_session,
    };
    let mut bob = Party {
        ik: bob_id.curve25519_identity(),
        session: bob_session,
    };
    exchange(&mut bob, &mut alice, OpenedUnder::Current);
    exchange(&mut alice, &mut bob, OpenedUnder::Current);

    if initiates_epoch(1, &alice.ik, &bob.ik) {
        assert!(!initiates_epoch(1, &bob.ik, &alice.ik));
        (alice, bob)
    } else {
        assert!(initiates_epoch(1, &bob.ik, &alice.ik));
        (bob, alice)
    }
}

fn make_offer(initiator: &mut Party, peer: &Party) -> RekeyOffer {
    initiator
        .session
        .rekey_offer(&initiator.ik, &peer.ik)
        .expect("offer")
        .expect("initiator's turn")
}

fn respond(responder: &mut Party, peer: &Party, offer: &RekeyOffer) -> [u8; KEM_CIPHERTEXT_LEN] {
    responder
        .session
        .rekey_respond(&responder.ik, &peer.ik, offer.epoch, &offer.ek)
        .expect("respond")
        .expect("answer accepted")
}

fn finish(initiator: &mut Party, peer: &Party, epoch: u64, ct: &[u8; KEM_CIPHERTEXT_LEN]) {
    let switched = initiator
        .session
        .rekey_finish(&initiator.ik, &peer.ik, epoch, ct)
        .expect("finish");
    assert!(switched, "a matching answer must complete the offer");
}

fn reload(party: &mut Party) {
    let blob = party.session.export(&PICKLE_KEY);
    party.session = EstablishedSession::import(&blob, &PICKLE_KEY).expect("import");
}

/// Sends one record from `from` to `to` and checks which keys opened it.
fn exchange(from: &mut Party, to: &mut Party, expected: OpenedUnder) {
    assert_eq!(send(from, to, b"payload"), expected);
}

fn assert_traffic_flows(a: &mut Party, b: &mut Party) {
    exchange(a, b, OpenedUnder::Current);
    exchange(b, a, OpenedUnder::Current);
}

fn assert_at_most_two_keys(a: &Party, b: &Party) {
    assert!(a.session.opening_key_count() <= 2);
    assert!(b.session.opening_key_count() <= 2);
}

#[test]
fn full_epoch_switches_both_sides() {
    let (mut init, mut resp) = pair();
    assert_eq!(init.session.epoch(), 0);
    assert_eq!(resp.session.epoch(), 0);

    let offer = make_offer(&mut init, &resp);
    assert_eq!(offer.epoch, 1);
    assert!(init.session.rekey_in_progress());

    let ct = respond(&mut resp, &init, &offer);
    assert!(resp.session.rekey_in_progress());
    assert_eq!(resp.session.epoch(), 0, "responder not switched yet");

    finish(&mut init, &resp, offer.epoch, &ct);
    assert_eq!(init.session.epoch(), 1);
    assert!(init.session.awaiting_confirmation());
    assert!(init.session.has_previous_keys());
    assert!(!init.session.rekey_in_progress());

    exchange(&mut init, &mut resp, OpenedUnder::Promoted);
    assert_eq!(resp.session.epoch(), 1);
    assert!(!resp.session.rekey_in_progress());
    assert!(!resp.session.awaiting_confirmation());
    assert!(resp.session.has_previous_keys());

    exchange(&mut resp, &mut init, OpenedUnder::Confirmed);
    assert!(!init.session.awaiting_confirmation());

    assert_eq!(init.session.epoch(), 1);
    assert_eq!(resp.session.epoch(), 1);
    assert_traffic_flows(&mut init, &mut resp);
}

#[test]
fn responder_keeps_sealing_with_old_keys_until_confirmed() {
    let (mut init, mut resp) = pair();
    let offer = make_offer(&mut init, &resp);
    let ct = respond(&mut resp, &init, &offer);

    // The initiator has not finished: it can only open the old keys, so the
    // responder must still seal with them.
    exchange(&mut resp, &mut init, OpenedUnder::Current);
    exchange(&mut init, &mut resp, OpenedUnder::Current);
    assert_eq!(resp.session.epoch(), 0);
    assert!(resp.session.rekey_in_progress());

    finish(&mut init, &resp, offer.epoch, &ct);
    exchange(&mut init, &mut resp, OpenedUnder::Promoted);
    exchange(&mut resp, &mut init, OpenedUnder::Confirmed);
    assert_traffic_flows(&mut init, &mut resp);
}

#[test]
fn offer_is_stable_and_first_answer_is_final() {
    let (mut init, mut resp) = pair();

    let first = make_offer(&mut init, &resp);
    let again = make_offer(&mut init, &resp);
    assert_eq!(first, again, "exactly one encapsulation key per epoch");

    let ct = respond(&mut resp, &init, &first);
    let ct_again = respond(&mut resp, &init, &first);
    assert_eq!(ct, ct_again, "a repeated offer gets the stored answer");

    // A different (valid) encapsulation key for the same epoch.
    let (mut other_init, other_resp) = pair();
    let other = make_offer(&mut other_init, &other_resp);
    assert_ne!(other.ek, first.ek);
    let answer = resp
        .session
        .rekey_respond(&resp.ik, &init.ik, first.epoch, &other.ek)
        .expect("respond");
    assert!(answer.is_none(), "the first answer for an epoch is final");

    assert_eq!(make_offer(&mut init, &resp), first);
    finish(&mut init, &resp, first.epoch, &ct);
    exchange(&mut init, &mut resp, OpenedUnder::Promoted);
    exchange(&mut resp, &mut init, OpenedUnder::Confirmed);
}

#[test]
fn stale_or_out_of_turn_messages_are_ignored() {
    let (mut init, mut resp) = pair();
    let ct = [0u8; KEM_CIPHERTEXT_LEN];

    // Equal identities never initiate.
    assert!(!initiates_epoch(1, &init.ik, &init.ik));
    assert!(!initiates_epoch(2, &init.ik, &init.ik));

    // Not the responder's turn for epoch 1.
    let resp_offer = resp.session.rekey_offer(&resp.ik, &init.ik).expect("offer");
    assert!(resp_offer.is_none());

    let offer = make_offer(&mut init, &resp);

    // Wrong epochs.
    for epoch in [0, 2, u64::MAX] {
        let answer = resp
            .session
            .rekey_respond(&resp.ik, &init.ik, epoch, &offer.ek)
            .expect("respond");
        assert!(answer.is_none(), "epoch {epoch} must be ignored");
    }

    // The initiator answering its own turn.
    let answer = init
        .session
        .rekey_respond(&init.ik, &resp.ik, offer.epoch, &offer.ek)
        .expect("respond");
    assert!(answer.is_none());

    // Finishing without an offer, and with the wrong epoch.
    let finished = resp
        .session
        .rekey_finish(&resp.ik, &init.ik, offer.epoch, &ct)
        .expect("finish");
    assert!(!finished);
    let finished = init
        .session
        .rekey_finish(&init.ik, &resp.ik, offer.epoch + 1, &ct)
        .expect("finish");
    assert!(!finished);

    assert_eq!(init.session.epoch(), 0);
    assert_eq!(resp.session.epoch(), 0);
    assert!(!resp.session.rekey_in_progress());
    assert_eq!(init.session.opening_key_count(), 1);
    assert_eq!(resp.session.opening_key_count(), 1);
    assert!(!init.session.awaiting_confirmation());
    assert_traffic_flows(&mut init, &mut resp);
    assert_eq!(
        make_offer(&mut init, &resp),
        offer,
        "the offer is still pending"
    );
}

#[test]
fn records_in_flight_under_old_keys_survive_until_dropped() {
    let (mut init, mut resp) = pair();
    let offer = make_offer(&mut init, &resp);
    let ct = respond(&mut resp, &init, &offer);

    // Sealed by the responder under the old keys, delivered late.
    let late = resp.session.seal_record(b"late").expect("seal");
    let later = resp.session.seal_record(b"later").expect("seal");

    finish(&mut init, &resp, offer.epoch, &ct);
    let (plaintext, under) = init.session.open_record_traced(&late).expect("open");
    assert_eq!(plaintext, b"late");
    assert_eq!(under, OpenedUnder::Previous);
    assert!(
        init.session.awaiting_confirmation(),
        "old-key records do not confirm the switch"
    );

    exchange(&mut init, &mut resp, OpenedUnder::Promoted);
    exchange(&mut resp, &mut init, OpenedUnder::Confirmed);

    assert!(init.session.has_previous_keys());
    init.session.drop_previous_keys();
    assert!(!init.session.has_previous_keys());
    assert_eq!(init.session.opening_key_count(), 1);

    let err = init
        .session
        .open_record_traced(&later)
        .expect_err("previous keys are gone");
    assert!(matches!(err, SessionError::Outer(OuterError::Open)));

    resp.session.drop_previous_keys();
    assert_traffic_flows(&mut init, &mut resp);
}

#[test]
fn two_epochs_alternate_initiator_and_never_hold_three_keys() {
    let (mut a, mut b) = pair();
    assert_at_most_two_keys(&a, &b);

    // Epoch 1, initiated by `a`.
    let offer1 = make_offer(&mut a, &b);
    assert_at_most_two_keys(&a, &b);
    let ct1 = respond(&mut b, &a, &offer1);
    assert_at_most_two_keys(&a, &b);
    finish(&mut a, &b, offer1.epoch, &ct1);
    assert_at_most_two_keys(&a, &b);
    exchange(&mut a, &mut b, OpenedUnder::Promoted);
    assert_at_most_two_keys(&a, &b);
    exchange(&mut b, &mut a, OpenedUnder::Confirmed);
    assert_at_most_two_keys(&a, &b);

    // Epoch 2 belongs to `b`.
    let a_offer = a.session.rekey_offer(&a.ik, &b.ik).expect("offer");
    assert!(a_offer.is_none(), "epoch 2 is not the epoch-1 initiator's");
    assert!(initiates_epoch(2, &b.ik, &a.ik));
    let offer2 = make_offer(&mut b, &a);
    assert_eq!(offer2.epoch, 2);
    assert_at_most_two_keys(&a, &b);
    let ct2 = respond(&mut a, &b, &offer2);
    assert_at_most_two_keys(&a, &b);
    finish(&mut b, &a, offer2.epoch, &ct2);
    assert_at_most_two_keys(&a, &b);
    exchange(&mut b, &mut a, OpenedUnder::Promoted);
    assert_at_most_two_keys(&a, &b);
    exchange(&mut a, &mut b, OpenedUnder::Confirmed);
    assert_at_most_two_keys(&a, &b);

    assert_eq!(a.session.epoch(), 2);
    assert_eq!(b.session.epoch(), 2);
    assert_traffic_flows(&mut a, &mut b);
    assert_at_most_two_keys(&a, &b);
}

#[test]
fn state_survives_export_import_at_every_stage() {
    let (mut init, mut resp) = pair();

    let offer = make_offer(&mut init, &resp);
    reload(&mut init);
    reload(&mut resp);
    assert_eq!(make_offer(&mut init, &resp), offer, "offer survives");

    let ct = respond(&mut resp, &init, &offer);
    reload(&mut init);
    reload(&mut resp);
    assert_eq!(respond(&mut resp, &init, &offer), ct, "answer survives");
    assert!(resp.session.rekey_in_progress());

    finish(&mut init, &resp, offer.epoch, &ct);
    reload(&mut init);
    reload(&mut resp);
    assert_eq!(init.session.epoch(), 1);
    assert!(init.session.awaiting_confirmation());
    assert!(init.session.has_previous_keys());
    assert_eq!(resp.session.epoch(), 0);

    exchange(&mut init, &mut resp, OpenedUnder::Promoted);
    reload(&mut init);
    reload(&mut resp);
    assert_eq!(resp.session.epoch(), 1);
    exchange(&mut resp, &mut init, OpenedUnder::Confirmed);
    reload(&mut init);
    reload(&mut resp);
    assert_traffic_flows(&mut init, &mut resp);
}

#[test]
fn legacy_export_imports_at_epoch_zero() {
    let (mut a, mut b) = pair();
    let blob = a.session.export(&PICKLE_KEY);
    // Fresh session: epoch 0, confirmed, no slot, no offer.
    assert_eq!(blob[..8], [0u8; 8]);
    assert_eq!(blob[72..75], [1, 0, 0]);

    let mut legacy = Vec::with_capacity(blob.len() - 11);
    legacy.extend_from_slice(&blob[8..72]);
    legacy.extend_from_slice(&blob[75..]);
    let restored = EstablishedSession::import_legacy(&legacy, &PICKLE_KEY);
    a.session = restored.expect("import legacy");

    assert_eq!(a.session.epoch(), 0);
    assert_eq!(a.session.opening_key_count(), 1);
    assert!(!a.session.rekey_in_progress());
    assert!(!a.session.awaiting_confirmation());
    assert_traffic_flows(&mut a, &mut b);
}

#[test]
fn import_rejects_truncated_and_garbage_input() {
    let (mut init, mut resp) = pair();
    let fresh = init.session.export(&PICKLE_KEY);
    for cut in [0, 1, 7, 8, 40, 71, 72, 73, 74, 75, fresh.len() - 1] {
        assert!(
            EstablishedSession::import(&fresh[..cut], &PICKLE_KEY).is_err(),
            "truncation at {cut} must be rejected"
        );
    }
    let short = EstablishedSession::import_legacy(&fresh[..10], &PICKLE_KEY);
    assert!(short.is_err());
    assert!(EstablishedSession::import_legacy(&[], &PICKLE_KEY).is_err());

    for (offset, value) in [(72, 2), (73, 3), (74, 2)] {
        let mut bad = fresh.clone();
        bad[offset] = value;
        assert!(
            EstablishedSession::import(&bad, &PICKLE_KEY).is_err(),
            "byte {value} at {offset} must be rejected"
        );
    }

    // A responder holding a pending next layer: slot tag 2 at offset 73,
    // then `layer (74..138) ‖ epoch (138..146) ‖ digest (146..178) ‖
    // ct (178..1266)` and the offer flag at 1266.
    let offer = make_offer(&mut init, &resp);
    let _ct = respond(&mut resp, &init, &offer);
    let pending = resp.session.export(&PICKLE_KEY);
    assert_eq!(pending[73], 2);
    for cut in [74, 138, 162, 678, 1266] {
        assert!(
            EstablishedSession::import(&pending[..cut], &PICKLE_KEY).is_err(),
            "truncation at {cut} must be rejected"
        );
    }
    // The pending epoch must be the one right after the current epoch.
    let mut wrong_epoch = pending.clone();
    wrong_epoch[138..146].copy_from_slice(&5u64.to_be_bytes());
    let inconsistent = EstablishedSession::import(&wrong_epoch, &PICKLE_KEY);
    assert!(inconsistent.is_err());

    // The untouched blob still imports.
    assert!(EstablishedSession::import(&pending, &PICKLE_KEY).is_ok());
}
