//! Persistence integration: identity and sessions survive a store reopen
//! and continue ratcheting afterwards.

use std::path::PathBuf;

use am_core::crypto::bundle::ContactBundle;
use am_core::crypto::handshake;
use am_core::crypto::identity::Identity;
use am_core::crypto::session::EstablishedSession;
use am_core::storage::EncryptedStore;

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "am-persist-test-{}-{name}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn identity_survives_store_reopen() {
    let tmp = TempDb::new("identity");
    let original = {
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
        let identity = Identity::load_or_generate(&store).expect("generate");
        identity.curve25519_identity()
    };
    let store = EncryptedStore::open(&tmp.0, b"pw").expect("reopen");
    let restored = Identity::load_or_generate(&store).expect("load");
    assert_eq!(
        restored.curve25519_identity(),
        original,
        "identity must be stable across restarts"
    );
}

#[test]
fn restored_identity_can_still_respond_to_handshakes() {
    let tmp = TempDb::new("respond");
    {
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
        let _ = Identity::load_or_generate(&store).expect("generate");
    }
    let store = EncryptedStore::open(&tmp.0, b"pw").expect("reopen");
    let mut bob = Identity::load_or_generate(&store).expect("load");
    // The restored account must still hold the fallback key the bundle
    // advertises — otherwise cards already handed out would silently break.
    let bundle_bytes = bob.bundle().expect("bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse");

    let mut alice = Identity::generate().expect("alice");
    let (_alice_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"hola").expect("initiate");
    let outcome = handshake::respond(&mut bob, &init_record).expect("respond");
    assert_eq!(outcome.first_plaintext, b"hola");
}

#[test]
fn sessions_survive_export_import_and_keep_ratcheting() {
    let mut alice = Identity::generate().expect("alice");
    let mut bob = Identity::generate().expect("bob");
    let bundle_bytes = bob.bundle().expect("bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse");

    let (mut alice_session, init_record) =
        handshake::initiate(&mut alice, &bundle, b"m1").expect("initiate");
    let mut bob_session = handshake::respond(&mut bob, &init_record)
        .expect("respond")
        .session;

    // Complete a full round trip before persisting.
    let r = bob_session.seal_record(b"m2").expect("seal");
    assert_eq!(alice_session.open_record(&r).expect("open"), b"m2");

    // Persist BOTH sides and restore.
    let key = [7u8; 32];
    let alice_blob = alice_session.export(&key);
    let bob_blob = bob_session.export(&key);
    let mut alice_restored = EstablishedSession::import(&alice_blob, &key).expect("import");
    let mut bob_restored = EstablishedSession::import(&bob_blob, &key).expect("import");

    // The restored sessions must keep ratcheting in both directions.
    let r = alice_restored.seal_record(b"m3").expect("seal");
    assert_eq!(bob_restored.open_record(&r).expect("open"), b"m3");
    let r = bob_restored.seal_record(b"m4").expect("seal");
    assert_eq!(alice_restored.open_record(&r).expect("open"), b"m4");
}

#[test]
fn session_import_with_wrong_key_fails() {
    let mut alice = Identity::generate().expect("alice");
    let mut bob = Identity::generate().expect("bob");
    let bundle_bytes = bob.bundle().expect("bundle").to_bytes();
    let bundle = ContactBundle::from_bytes(&bundle_bytes).expect("parse");
    let (alice_session, _) = handshake::initiate(&mut alice, &bundle, b"x").expect("initiate");

    let blob = alice_session.export(&[7u8; 32]);
    assert!(EstablishedSession::import(&blob, &[8u8; 32]).is_err());
}
