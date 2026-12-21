//! Encrypted at-rest storage: `redb` with app-level
//! XChaCha20-Poly1305, key derived from the user's passphrase via Argon2id.
//!
//! The store never sees plaintext values: every value is sealed before it
//! touches the database file. The storage path is always injected by the
//! embedder (D5b) — this module assumes no platform directory layout.

use std::error::Error;
use std::fmt;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::outer::{OUTER_KEY_LEN, open_with, seal_with};

const DATA: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("data");
const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const SALT_KEY: &str = "kdf-salt";
const KDF_PARAMS_KEY: &str = "kdf-params";
const CHECK_KEY: &str = "check";
const SALT_LEN: usize = 16;

/// Argon2id cost parameters of one store. Recorded (in the clear, next to
/// the salt) when a store is created, so the cost can be raised for new
/// stores without locking anyone out of an existing one. They are not
/// secret, and tampering with them only makes the derived key wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KdfParams {
    /// Memory in KiB.
    m_kib: u32,
    /// Passes over the memory.
    t: u32,
    /// Lanes.
    p: u32,
}

impl KdfParams {
    /// New stores: 64 MiB, 3 passes. The store key is the only thing
    /// between a lost device and the profile, so offline guessing must
    /// be expensive — while still opening in about a second on a phone.
    const CURRENT: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    /// Stores created before the parameters were recorded: the `argon2`
    /// crate defaults (19 MiB, 2 passes). They keep opening with these;
    /// resetting the store is the way onto the current cost.
    const LEGACY: Self = Self {
        m_kib: 19_456,
        t: 2,
        p: 1,
    };
    /// Upper bounds accepted from disk: a tampered record must not be able
    /// to make `open` allocate gigabytes or spin for minutes.
    const MAX_M_KIB: u32 = 1024 * 1024;
    const MAX_T: u32 = 16;
    const MAX_P: u32 = 8;

    fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[..4].copy_from_slice(&self.m_kib.to_be_bytes());
        out[4..8].copy_from_slice(&self.t.to_be_bytes());
        out[8..].copy_from_slice(&self.p.to_be_bytes());
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 12] = bytes.try_into().ok()?;
        let word =
            |i: usize| u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        let params = Self {
            m_kib: word(0),
            t: word(4),
            p: word(8),
        };
        let sane = params.m_kib >= Self::LEGACY.m_kib
            && params.m_kib <= Self::MAX_M_KIB
            && (1..=Self::MAX_T).contains(&params.t)
            && (1..=Self::MAX_P).contains(&params.p);
        sane.then_some(params)
    }
}

/// Derives the store key from the passphrase with Argon2id.
fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<StoreKey, StorageError> {
    let argon_params =
        Params::new(params.m_kib, params.t, params.p, None).map_err(|_| StorageError::Kdf)?;
    let mut key = StoreKey([0u8; OUTER_KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(passphrase, salt, &mut key.0)
        .map_err(|_| StorageError::Kdf)?;
    Ok(key)
}
/// Sealed at store creation; failing to open it on a later open means the
/// passphrase is wrong (or the file is corrupt) BEFORE any data access.
const CHECK_PLAINTEXT: &[u8] = b"am-v1/storage-check";

/// Storage failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum StorageError {
    /// Database I/O or transaction failure.
    Io,
    /// The OS randomness source failed.
    Randomness,
    /// Key derivation failed.
    Kdf,
    /// The passphrase does not open this store.
    WrongPassphrase,
    /// A stored value failed authentication (tampering or corruption).
    Corrupt,
    /// Sealing a value failed.
    Seal,
    /// A stored record uses a format version this build does not know
    /// (written by a newer version).
    UnsupportedVersion,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io => f.write_str("storage I/O failure"),
            Self::Randomness => f.write_str("OS randomness source failed"),
            Self::Kdf => f.write_str("key derivation failed"),
            Self::WrongPassphrase => f.write_str("wrong passphrase for this store"),
            Self::Corrupt => f.write_str("stored value failed authentication"),
            Self::Seal => f.write_str("sealing a value failed"),
            Self::UnsupportedVersion => f.write_str("stored record is from a newer version"),
        }
    }
}

impl Error for StorageError {}

/// The store's AEAD key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct StoreKey([u8; OUTER_KEY_LEN]);

/// An encrypted key-value store backed by a single `redb` file.
pub struct EncryptedStore {
    db: Database,
    key: StoreKey,
}

impl EncryptedStore {
    /// Opens (or creates) the store at `path` with `passphrase`.
    ///
    /// Argon2id turns the passphrase and a per-store random salt into the
    /// AEAD key, at the cost recorded in the store ([`KdfParams`]). A sealed
    /// check value written at creation detects a wrong passphrase at open
    /// time, before any data is touched.
    pub fn open(path: &Path, passphrase: &[u8]) -> Result<Self, StorageError> {
        let db = Database::create(path).map_err(|_| StorageError::Io)?;

        let write_txn = db.begin_write().map_err(|_| StorageError::Io)?;

        let (salt, params): ([u8; SALT_LEN], KdfParams) = {
            let mut meta = write_txn.open_table(META).map_err(|_| StorageError::Io)?;
            let existing: Option<[u8; SALT_LEN]> = match meta.get(SALT_KEY) {
                Ok(Some(guard)) => Some(
                    guard
                        .value()
                        .try_into()
                        .map_err(|_| StorageError::Corrupt)?,
                ),
                Ok(None) => None,
                Err(_) => return Err(StorageError::Io),
            };
            let recorded: Option<Vec<u8>> = match meta.get(KDF_PARAMS_KEY) {
                Ok(Some(guard)) => Some(guard.value().to_vec()),
                Ok(None) => None,
                Err(_) => return Err(StorageError::Io),
            };
            match (existing, recorded) {
                // An existing store with its recorded cost.
                (Some(salt), Some(bytes)) => (
                    salt,
                    KdfParams::from_bytes(&bytes).ok_or(StorageError::Corrupt)?,
                ),
                // An existing store from before the cost was recorded.
                (Some(salt), None) => (salt, KdfParams::LEGACY),
                // A brand-new store: fresh salt, current cost.
                (None, _) => {
                    let mut salt = [0u8; SALT_LEN];
                    getrandom::fill(&mut salt).map_err(|_| StorageError::Randomness)?;
                    meta.insert(SALT_KEY, salt.as_slice())
                        .map_err(|_| StorageError::Io)?;
                    let params = KdfParams::CURRENT;
                    meta.insert(KDF_PARAMS_KEY, params.to_bytes().as_slice())
                        .map_err(|_| StorageError::Io)?;
                    (salt, params)
                }
            }
        };

        let key = derive_key(passphrase, &salt, params)?;

        {
            let mut meta = write_txn.open_table(META).map_err(|_| StorageError::Io)?;
            let existing_check: Option<Vec<u8>> = match meta.get(CHECK_KEY) {
                Ok(Some(guard)) => Some(guard.value().to_vec()),
                Ok(None) => None,
                Err(_) => return Err(StorageError::Io),
            };
            match existing_check {
                Some(sealed) => {
                    // Empty AAD on purpose: pre-AAD stores sealed the check
                    // value this way, and its fixed plaintext is compared
                    // below — AAD adds nothing here.
                    let opened = open_with(&key.0, b"", &sealed)
                        .map_err(|_| StorageError::WrongPassphrase)?;
                    if opened != CHECK_PLAINTEXT {
                        return Err(StorageError::Corrupt);
                    }
                }
                None => {
                    let sealed =
                        seal_with(&key.0, b"", CHECK_PLAINTEXT).map_err(|_| StorageError::Seal)?;
                    meta.insert(CHECK_KEY, sealed.as_slice())
                        .map_err(|_| StorageError::Io)?;
                }
            }
            // Ensure the data table exists so reads never race its creation.
            write_txn.open_table(DATA).map_err(|_| StorageError::Io)?;
        }

        write_txn.commit().map_err(|_| StorageError::Io)?;
        Ok(Self { db, key })
    }

    /// Seals `value` and stores it under `key`. The key doubles as the
    /// AEAD's associated data, so a sealed value moved to a different key
    /// fails authentication (no cross-record swaps).
    pub fn put(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let sealed =
            seal_with(&self.key.0, key.as_bytes(), value).map_err(|_| StorageError::Seal)?;
        let txn = self.db.begin_write().map_err(|_| StorageError::Io)?;
        {
            let mut table = txn.open_table(DATA).map_err(|_| StorageError::Io)?;
            table
                .insert(key, sealed.as_slice())
                .map_err(|_| StorageError::Io)?;
        }
        txn.commit().map_err(|_| StorageError::Io)
    }

    /// Retrieves and opens the value under `key`, if present.
    ///
    /// Values sealed before the AAD binding existed (empty AAD) still open:
    /// they are transparently re-sealed with the binding on first read, so
    /// stores upgrade themselves record by record.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let sealed: Vec<u8> = {
            let txn = self.db.begin_read().map_err(|_| StorageError::Io)?;
            let table = txn.open_table(DATA).map_err(|_| StorageError::Io)?;
            match table.get(key) {
                Ok(Some(guard)) => guard.value().to_vec(),
                Ok(None) => return Ok(None),
                Err(_) => return Err(StorageError::Io),
            }
        };
        if let Ok(value) = open_with(&self.key.0, key.as_bytes(), &sealed) {
            return Ok(Some(value));
        }
        // Legacy record (pre-AAD store): accept and upgrade in place.
        let value = open_with(&self.key.0, b"", &sealed).map_err(|_| StorageError::Corrupt)?;
        self.put(key, &value)?;
        Ok(Some(value))
    }

    /// Derives a labeled 32-byte subkey from the store key (HKDF-SHA-256).
    /// Used as the vodozemac pickle key so pickled state is useless without
    /// the store passphrase. Zeroized on drop.
    pub(crate) fn subkey(
        &self,
        label: &[u8],
    ) -> Result<Zeroizing<[u8; OUTER_KEY_LEN]>, StorageError> {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, &self.key.0);
        let mut out = Zeroizing::new([0u8; OUTER_KEY_LEN]);
        hk.expand(label, &mut *out).map_err(|_| StorageError::Kdf)?;
        Ok(out)
    }

    /// Removes every value whose key starts with `prefix` (no-op if none).
    pub fn delete_prefix(&self, prefix: &str) -> Result<(), StorageError> {
        let txn = self.db.begin_write().map_err(|_| StorageError::Io)?;
        {
            let mut table = txn.open_table(DATA).map_err(|_| StorageError::Io)?;
            let keys: Vec<String> = {
                let range = table.range(prefix..).map_err(|_| StorageError::Io)?;
                let mut keys = Vec::new();
                for item in range {
                    let (key, _) = item.map_err(|_| StorageError::Io)?;
                    let key = key.value().to_owned();
                    if !key.starts_with(prefix) {
                        break; // keys are ordered — past the prefix block
                    }
                    keys.push(key);
                }
                keys
            };
            for key in keys {
                table.remove(key.as_str()).map_err(|_| StorageError::Io)?;
            }
        }
        txn.commit().map_err(|_| StorageError::Io)
    }

    /// Removes the value under `key` (no-op if absent).
    pub fn delete(&self, key: &str) -> Result<(), StorageError> {
        let txn = self.db.begin_write().map_err(|_| StorageError::Io)?;
        {
            let mut table = txn.open_table(DATA).map_err(|_| StorageError::Io)?;
            table.remove(key).map_err(|_| StorageError::Io)?;
        }
        txn.commit().map_err(|_| StorageError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDb(PathBuf);

    impl TempDb {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("am-store-test-{}-{name}.redb", std::process::id()));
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
    fn round_trips_across_reopen() {
        let tmp = TempDb::new("reopen");
        {
            let store = EncryptedStore::open(&tmp.0, b"correct horse").expect("open");
            store.put("identity", b"pickle-bytes").expect("put");
            assert_eq!(
                store.get("identity").expect("get").expect("present"),
                b"pickle-bytes"
            );
        }
        // Reopen with the same passphrase: data must survive.
        let store = EncryptedStore::open(&tmp.0, b"correct horse").expect("reopen");
        assert_eq!(
            store.get("identity").expect("get").expect("present"),
            b"pickle-bytes"
        );
    }

    #[test]
    fn wrong_passphrase_is_rejected_at_open() {
        let tmp = TempDb::new("wrongpass");
        {
            let _store = EncryptedStore::open(&tmp.0, b"correct horse").expect("open");
        }
        assert!(matches!(
            EncryptedStore::open(&tmp.0, b"battery staple"),
            Err(StorageError::WrongPassphrase)
        ));
    }

    /// Stores created before the KDF cost was recorded must keep opening:
    /// no params record means the `argon2` crate defaults they were made
    /// with.
    #[test]
    fn legacy_store_without_recorded_params_still_opens() {
        let tmp = TempDb::new("legacy-kdf");
        let salt = [7u8; SALT_LEN];
        {
            let db = Database::create(&tmp.0).expect("create");
            let txn = db.begin_write().expect("txn");
            {
                let mut meta = txn.open_table(META).expect("meta");
                meta.insert(SALT_KEY, salt.as_slice()).expect("salt");
                let mut key = [0u8; OUTER_KEY_LEN];
                Argon2::default()
                    .hash_password_into(b"old passphrase", &salt, &mut key)
                    .expect("legacy kdf");
                let sealed = seal_with(&key, b"", CHECK_PLAINTEXT).expect("seal");
                meta.insert(CHECK_KEY, sealed.as_slice()).expect("check");
            }
            txn.commit().expect("commit");
        }

        let store = EncryptedStore::open(&tmp.0, b"old passphrase").expect("legacy store opens");
        store.put("k", b"v").expect("put");
        assert_eq!(store.get("k").expect("get"), Some(b"v".to_vec()));
        drop(store);

        // Still a legacy store afterwards, and still passphrase-checked.
        let reopened = EncryptedStore::open(&tmp.0, b"old passphrase").expect("reopen");
        drop(reopened);
        assert!(matches!(
            EncryptedStore::open(&tmp.0, b"wrong"),
            Err(StorageError::WrongPassphrase)
        ));
    }

    #[test]
    fn new_stores_record_the_current_kdf_cost() {
        let tmp = TempDb::new("kdf-record");
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
        let recorded = {
            let txn = store.db.begin_read().expect("txn");
            let meta = txn.open_table(META).expect("meta");
            meta.get(KDF_PARAMS_KEY)
                .expect("get")
                .expect("recorded")
                .value()
                .to_vec()
        };
        assert_eq!(KdfParams::from_bytes(&recorded), Some(KdfParams::CURRENT));
        // Checked at compile time: the current cost must exceed the legacy one.
        const { assert!(KdfParams::CURRENT.m_kib > KdfParams::LEGACY.m_kib) };
    }

    #[test]
    fn kdf_params_round_trip_and_reject_absurd_values() {
        for params in [KdfParams::CURRENT, KdfParams::LEGACY] {
            assert_eq!(KdfParams::from_bytes(&params.to_bytes()), Some(params));
        }
        let absurd = KdfParams {
            m_kib: u32::MAX,
            t: 3,
            p: 1,
        };
        assert_eq!(KdfParams::from_bytes(&absurd.to_bytes()), None);
        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        assert_eq!(KdfParams::from_bytes(&weak.to_bytes()), None);
        assert_eq!(KdfParams::from_bytes(&[0u8; 11]), None);
    }

    #[test]
    fn missing_key_is_none_and_delete_is_idempotent() {
        let tmp = TempDb::new("missing");
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
        assert!(store.get("nope").expect("get").is_none());
        store.delete("nope").expect("delete absent");
        store.put("k", b"v").expect("put");
        store.delete("k").expect("delete");
        assert!(store.get("k").expect("get").is_none());
    }

    /// A sealed value moved to a different key must not
    /// authenticate — the record key is bound as AEAD associated data.
    #[test]
    fn swapped_values_fail_authentication() {
        let tmp = TempDb::new("swap");
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
        store.put("messages/1", b"alice history").expect("put");
        store.put("messages/2", b"bob history").expect("put");

        // Swap the two sealed blobs behind the store's back.
        let (sealed_1, sealed_2) = {
            let txn = store.db.begin_read().expect("txn");
            let table = txn.open_table(DATA).expect("table");
            (
                table
                    .get("messages/1")
                    .expect("get")
                    .expect("v")
                    .value()
                    .to_vec(),
                table
                    .get("messages/2")
                    .expect("get")
                    .expect("v")
                    .value()
                    .to_vec(),
            )
        };
        let txn = store.db.begin_write().expect("txn");
        {
            let mut table = txn.open_table(DATA).expect("table");
            table
                .insert("messages/1", sealed_2.as_slice())
                .expect("swap");
            table
                .insert("messages/2", sealed_1.as_slice())
                .expect("swap");
        }
        txn.commit().expect("commit");

        assert!(matches!(
            store.get("messages/1"),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            store.get("messages/2"),
            Err(StorageError::Corrupt)
        ));
    }

    /// Values sealed by pre-AAD versions must keep opening — and upgrade to
    /// the bound format on first read.
    #[test]
    fn legacy_pre_aad_values_open_and_upgrade() {
        let tmp = TempDb::new("legacy");
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");

        // Craft a legacy record exactly as the old code sealed it.
        let legacy = seal_with(&store.key.0, b"", b"old-value").expect("seal");
        let txn = store.db.begin_write().expect("txn");
        {
            let mut table = txn.open_table(DATA).expect("table");
            table.insert("relic", legacy.as_slice()).expect("insert");
        }
        txn.commit().expect("commit");

        assert_eq!(
            store.get("relic").expect("get").expect("present"),
            b"old-value"
        );
        // The upgrade rewrote it bound to its key: the raw bytes changed and
        // a second read still works.
        let upgraded = {
            let txn = store.db.begin_read().expect("txn");
            let table = txn.open_table(DATA).expect("table");
            table
                .get("relic")
                .expect("get")
                .expect("v")
                .value()
                .to_vec()
        };
        assert_ne!(upgraded, legacy, "record must be re-sealed with AAD");
        assert_eq!(
            store.get("relic").expect("get").expect("present"),
            b"old-value"
        );
    }

    #[test]
    fn tampered_value_fails_authentication() {
        let tmp = TempDb::new("tamper");
        {
            let store = EncryptedStore::open(&tmp.0, b"pw").expect("open");
            store.put("record", b"secret").expect("put");
        }
        // Simulate on-disk tampering through a raw redb handle.
        {
            let db = Database::create(&tmp.0).expect("raw open");
            let txn = db.begin_write().expect("txn");
            {
                let mut table = txn.open_table(DATA).expect("table");
                table
                    .insert("record", [0u8; 64].as_slice())
                    .expect("tamper");
            }
            txn.commit().expect("commit");
        }
        let store = EncryptedStore::open(&tmp.0, b"pw").expect("reopen");
        assert!(matches!(store.get("record"), Err(StorageError::Corrupt)));
    }
}
