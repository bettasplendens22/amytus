//! Long-term identity: the vodozemac Olm account plus the ML-KEM-768
//! keypair (PROTOCOL.md §2). One identity = one device (v1 scope).

use ml_kem::KeyExport;
use ml_kem::ml_kem_768::DecapsulationKey;
use vodozemac::Ed25519Signature;
use vodozemac::olm::Account;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use std::error::Error;
use std::fmt;

use super::bundle::{BundleError, ContactBundle, MLKEM768_PUBLIC_KEY_LEN};
use super::outer::IDENTITY_KEY_LEN;
use crate::storage::{EncryptedStore, StorageError};

/// ML-KEM seed length (FIPS 203): the preferred private-key serialization,
/// identical across security levels.
pub const MLKEM_SEED_LEN: usize = 64;

const KEY_ACCOUNT: &str = "identity/account";
const KEY_PQ_SECRET: &str = "identity/pq-secret";
const PICKLE_LABEL: &[u8] = b"am-v1/pickle/account";

/// Identity-level failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum IdentityError {
    /// The OS randomness source failed.
    Randomness,
    /// Bundle issuance failed.
    Bundle(BundleError),
    /// Persistence failed.
    Storage(StorageError),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Randomness => f.write_str("OS randomness source failed"),
            Self::Bundle(e) => write!(f, "bundle issuance failed: {e}"),
            Self::Storage(e) => write!(f, "identity persistence failed: {e}"),
        }
    }
}

impl Error for IdentityError {}

/// ML-KEM private seed bytes (FIPS 203 `d ‖ z`). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct PqSecret(pub(crate) [u8; MLKEM_SEED_LEN]);

/// A device identity: Olm account (Ed25519 + Curve25519 + fallback key)
/// plus the ML-KEM-768 keypair for the post-quantum outer layer.
pub struct Identity {
    pub(crate) account: Account,
    pub(crate) pq_secret: PqSecret,
    pub(crate) pq_public: [u8; MLKEM768_PUBLIC_KEY_LEN],
}

/// Expands the encapsulation key bytes from a stored seed.
pub(crate) fn public_from_seed(seed: &[u8; MLKEM_SEED_LEN]) -> [u8; MLKEM768_PUBLIC_KEY_LEN] {
    let dk = DecapsulationKey::from_seed((*seed).into());
    let mut public = [0u8; MLKEM768_PUBLIC_KEY_LEN];
    public.copy_from_slice(dk.encapsulation_key().to_bytes().as_slice());
    public
}

impl Identity {
    /// Generates a fresh identity.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0u8; MLKEM_SEED_LEN];
        getrandom::fill(&mut seed).map_err(|_| IdentityError::Randomness)?;

        let pq_public = public_from_seed(&seed);
        let mut pq_secret = PqSecret([0u8; MLKEM_SEED_LEN]);
        pq_secret.0.copy_from_slice(&seed);
        seed.zeroize();

        Ok(Self {
            account: Account::new(),
            pq_secret,
            pq_public,
        })
    }

    /// Issues the contact bundle (PROTOCOL.md §2). The fallback key is
    /// generated on first call and reused afterwards, so a shared card stays
    /// valid until the key is rotated.
    pub fn bundle(&mut self) -> Result<ContactBundle, IdentityError> {
        ContactBundle::issue(&mut self.account, &self.pq_public).map_err(IdentityError::Bundle)
    }

    /// Our Curve25519 identity key bytes (outer-layer identity binding).
    pub fn curve25519_identity(&self) -> [u8; IDENTITY_KEY_LEN] {
        self.account.identity_keys().curve25519.to_bytes()
    }

    /// Our Ed25519 identity key bytes (safety-number root of trust).
    pub fn ed25519_identity(&self) -> [u8; IDENTITY_KEY_LEN] {
        *self.account.identity_keys().ed25519.as_bytes()
    }

    /// Signs `message` with the Ed25519 identity key. Callers prefix a
    /// domain-separation context.
    pub(crate) fn sign(&self, message: &[u8]) -> Ed25519Signature {
        self.account.sign(message)
    }

    /// Persists the identity into the encrypted store. The ML-KEM key is
    /// stored as its 64-byte seed (the FIPS 203 preferred serialization);
    /// the public key is re-expanded on load.
    pub fn save(&self, store: &EncryptedStore) -> Result<(), StorageError> {
        let pickle_key = store.subkey(PICKLE_LABEL)?;
        let pickled = self.account.pickle().encrypt(&pickle_key);
        store.put(KEY_ACCOUNT, pickled.as_bytes())?;
        store.put(KEY_PQ_SECRET, &self.pq_secret.0)
    }

    /// Loads the identity from the store, if one was saved.
    pub fn load(store: &EncryptedStore) -> Result<Option<Self>, StorageError> {
        let Some(pickled) = store.get(KEY_ACCOUNT)? else {
            return Ok(None);
        };
        let pickle_key = store.subkey(PICKLE_LABEL)?;
        let pickled = String::from_utf8(pickled).map_err(|_| StorageError::Corrupt)?;
        let pickle = vodozemac::olm::AccountPickle::from_encrypted(&pickled, &pickle_key)
            .map_err(|_| StorageError::Corrupt)?;
        let account = Account::from(pickle);

        let secret_bytes = Zeroizing::new(store.get(KEY_PQ_SECRET)?.ok_or(StorageError::Corrupt)?);
        if secret_bytes.len() != MLKEM_SEED_LEN {
            return Err(StorageError::Corrupt);
        }
        let mut pq_secret = PqSecret([0u8; MLKEM_SEED_LEN]);
        pq_secret.0.copy_from_slice(&secret_bytes);
        let pq_public = public_from_seed(&pq_secret.0);

        Ok(Some(Self {
            account,
            pq_secret,
            pq_public,
        }))
    }

    /// Whether a stored identity exists, without deserializing it.
    pub(crate) fn is_stored(store: &EncryptedStore) -> Result<bool, StorageError> {
        Ok(store.get(KEY_ACCOUNT)?.is_some())
    }

    /// Deletes all persisted identity material (D8 ephemeral mode).
    pub(crate) fn wipe(store: &EncryptedStore) -> Result<(), StorageError> {
        store.delete(KEY_ACCOUNT)?;
        store.delete(KEY_PQ_SECRET)?;
        // Legacy key from the expanded-key format; harmless if absent.
        store.delete("identity/pq-public")
    }

    /// Loads the saved identity or generates and saves a fresh one.
    pub fn load_or_generate(store: &EncryptedStore) -> Result<Self, IdentityError> {
        match Self::load(store).map_err(IdentityError::Storage)? {
            Some(identity) => Ok(identity),
            None => {
                let identity = Self::generate()?;
                identity.save(store).map_err(IdentityError::Storage)?;
                Ok(identity)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_identities() {
        let a = Identity::generate().expect("generate");
        let b = Identity::generate().expect("generate");
        assert_ne!(a.curve25519_identity(), b.curve25519_identity());
        assert_ne!(a.pq_public, b.pq_public);
    }

    #[test]
    fn bundle_reuses_fallback_key() {
        let mut id = Identity::generate().expect("generate");
        let b1 = id.bundle().expect("bundle");
        let b2 = id.bundle().expect("bundle");
        assert_eq!(
            b1.fallback_key.to_bytes(),
            b2.fallback_key.to_bytes(),
            "a shared card must stay valid across issuances"
        );
    }
}
