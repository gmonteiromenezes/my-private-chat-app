//! Olm v1 via vodozemac, exposed to Swift/Kotlin through UniFFI.
//!
//! Private keys, pickles and plaintext stay on the native side. Error variants
//! are opaque codes; they never include keys, pickles or message content.

uniffi::setup_scaffolding!();

use std::sync::{Arc, Mutex};
use std::time::Instant;

use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use zeroize::Zeroize;

const PICKLE_KEY_LEN: usize = 32;
const OTK_COUNT: u32 = 5;

const STORE_PICKLE_KEY: &str = "olm.probe.pickle_key";
const STORE_ALICE_ACCOUNT: &str = "olm.probe.alice.account";
const STORE_BOB_ACCOUNT: &str = "olm.probe.bob.account";
const STORE_ALICE_SESSION: &str = "olm.probe.alice.session";
const STORE_BOB_SESSION: &str = "olm.probe.bob.session";

const STORE_KEYS: [&str; 5] = [
    STORE_PICKLE_KEY,
    STORE_ALICE_ACCOUNT,
    STORE_BOB_ACCOUNT,
    STORE_ALICE_SESSION,
    STORE_BOB_SESSION,
];

const PROBE_A1: &[u8] = b"mpc.probe.a1";
const PROBE_B1: &[u8] = b"mpc.probe.b1";
const PROBE_A2: &[u8] = b"mpc.probe.a2";
const PROBE_B2: &[u8] = b"mpc.probe.b2";
const PROBE_AF: &[u8] = b"mpc.probe.af";
const PROBE_BF: &[u8] = b"mpc.probe.bf";

/// Opaque failure codes returned across UniFFI. Display text is the code only.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OlmError {
    #[error("account_setup")]
    AccountSetup,
    #[error("session_create")]
    SessionCreate,
    #[error("encrypt")]
    Encrypt,
    #[error("decrypt")]
    Decrypt,
    #[error("plaintext_mismatch")]
    PlaintextMismatch,
    #[error("unexpected_message_type")]
    UnexpectedMessageType,
    #[error("pickle")]
    Pickle,
    #[error("unpickle")]
    Unpickle,
    #[error("store")]
    Store,
    #[error("invalid_pickle_key")]
    InvalidPickleKey,
    #[error("rng")]
    Rng,
    #[error("missing_one_time_key")]
    MissingOneTimeKey,
    #[error("missing_fallback_key")]
    MissingFallbackKey,
}

/// Opaque store failure. Never include the key name's value payload.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum StoreError {
    #[error("store_write_failed")]
    WriteFailed,
    #[error("store_read_failed")]
    ReadFailed,
    #[error("store_delete_failed")]
    DeleteFailed,
}

/// Persistence backend implemented in Swift (Keychain) and Kotlin (Keystore).
/// Also implemented in Rust for tests (`MemorySecureStore`).
#[uniffi::export(rust, foreign)]
pub trait SecureStore: Send + Sync {
    fn put(&self, key: String, value: String) -> Result<(), StoreError>;
    fn get(&self, key: String) -> Result<Option<String>, StoreError>;
    fn delete(&self, key: String) -> Result<(), StoreError>;
}

/// In-memory store for unit tests and as a UniFFI object if a native host
/// wants a throwaway backend. Never used by the Capacitor plugin on device.
#[derive(uniffi::Object)]
pub struct MemorySecureStore {
    inner: Mutex<std::collections::HashMap<String, String>>,
}

#[uniffi::export]
impl MemorySecureStore {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(std::collections::HashMap::new()),
        })
    }
}

#[uniffi::export]
impl SecureStore for MemorySecureStore {
    fn put(&self, key: String, value: String) -> Result<(), StoreError> {
        let mut map = self.inner.lock().map_err(|_| StoreError::WriteFailed)?;
        map.insert(key, value);
        Ok(())
    }

    fn get(&self, key: String) -> Result<Option<String>, StoreError> {
        let map = self.inner.lock().map_err(|_| StoreError::ReadFailed)?;
        Ok(map.get(&key).cloned())
    }

    fn delete(&self, key: String) -> Result<(), StoreError> {
        let mut map = self.inner.lock().map_err(|_| StoreError::DeleteFailed)?;
        map.remove(&key);
        Ok(())
    }
}

/// Public stats for the debug UI. No keys, pickles or plaintext.
#[derive(uniffi::Record)]
pub struct RoundtripResult {
    pub ok: bool,
    pub duration_ms: u64,
    pub messages_roundtripped: u32,
    pub accounts_created: u32,
    pub one_time_keys: u32,
    pub fallback_keys: u32,
    pub persisted: bool,
    pub error_code: Option<String>,
}

struct ProbeCleanup<'a> {
    store: &'a dyn SecureStore,
}

impl Drop for ProbeCleanup<'_> {
    fn drop(&mut self) {
        for key in STORE_KEYS {
            let _ = self.store.delete(key.to_string());
        }
    }
}

fn generate_pickle_key() -> Result<[u8; PICKLE_KEY_LEN], OlmError> {
    let mut key = [0u8; PICKLE_KEY_LEN];
    getrandom::fill(&mut key).map_err(|_| OlmError::Rng)?;
    Ok(key)
}

fn pickle_key_to_hex(key: &[u8; PICKLE_KEY_LEN]) -> String {
    let mut hex = String::with_capacity(PICKLE_KEY_LEN * 2);
    for byte in key {
        hex.push(HEX_LOWER[(byte >> 4) as usize]);
        hex.push(HEX_LOWER[(byte & 0x0f) as usize]);
    }
    hex
}

const HEX_LOWER: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn parse_pickle_key_hex(hex: &str) -> Result<[u8; PICKLE_KEY_LEN], OlmError> {
    if hex.len() != PICKLE_KEY_LEN * 2 {
        return Err(OlmError::InvalidPickleKey);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; PICKLE_KEY_LEN];
    for i in 0..PICKLE_KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, OlmError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(OlmError::InvalidPickleKey),
    }
}

fn setup_account() -> Result<(Account, u32, u32), OlmError> {
    let mut account = Account::new();
    account.generate_one_time_keys(OTK_COUNT as usize);
    let otk_count = u32::try_from(account.one_time_keys().len()).unwrap_or(0);
    if otk_count == 0 {
        return Err(OlmError::MissingOneTimeKey);
    }
    account.generate_fallback_key();
    let fallback_count = u32::try_from(account.fallback_key().len()).unwrap_or(0);
    if fallback_count == 0 {
        return Err(OlmError::MissingFallbackKey);
    }
    Ok((account, otk_count, fallback_count))
}

fn first_public_otk(account: &Account) -> Result<vodozemac::Curve25519PublicKey, OlmError> {
    account
        .one_time_keys()
        .into_values()
        .next()
        .ok_or(OlmError::MissingOneTimeKey)
}

fn first_public_fallback(account: &Account) -> Result<vodozemac::Curve25519PublicKey, OlmError> {
    account
        .fallback_key()
        .into_values()
        .next()
        .ok_or(OlmError::MissingFallbackKey)
}

fn eq_plain(got: &[u8], expected: &[u8]) -> Result<(), OlmError> {
    if got == expected {
        Ok(())
    } else {
        Err(OlmError::PlaintextMismatch)
    }
}

fn encrypt(session: &mut Session, plaintext: &[u8]) -> Result<OlmMessage, OlmError> {
    session.encrypt(plaintext).map_err(|_| OlmError::Encrypt)
}

fn decrypt(session: &mut Session, message: &OlmMessage) -> Result<Vec<u8>, OlmError> {
    session.decrypt(message).map_err(|_| OlmError::Decrypt)
}

fn inbound_from_prekey(
    account: &mut Account,
    their_identity: vodozemac::Curve25519PublicKey,
    message: &OlmMessage,
) -> Result<(Session, Vec<u8>), OlmError> {
    let OlmMessage::PreKey(prekey) = message else {
        return Err(OlmError::UnexpectedMessageType);
    };
    let created = account
        .create_inbound_session(SessionConfig::version_1(), their_identity, prekey)
        .map_err(|_| OlmError::SessionCreate)?;
    Ok((created.session, created.plaintext))
}

fn persist_account(account: &Account, pickle_key: &[u8; 32]) -> String {
    account.pickle().encrypt(pickle_key)
}

fn persist_session(session: &Session, pickle_key: &[u8; 32]) -> String {
    session.pickle().encrypt(pickle_key)
}

fn restore_account(pickle: &str, pickle_key: &[u8; 32]) -> Result<Account, OlmError> {
    let decrypted =
        AccountPickle::from_encrypted(pickle, pickle_key).map_err(|_| OlmError::Unpickle)?;
    Ok(Account::from_pickle(decrypted))
}

fn restore_session(pickle: &str, pickle_key: &[u8; 32]) -> Result<Session, OlmError> {
    let decrypted =
        SessionPickle::from_encrypted(pickle, pickle_key).map_err(|_| OlmError::Unpickle)?;
    Ok(Session::from_pickle(decrypted))
}

fn store_put(store: &dyn SecureStore, key: &str, value: String) -> Result<(), OlmError> {
    store
        .put(key.to_string(), value)
        .map_err(|_| OlmError::Store)
}

fn store_get(store: &dyn SecureStore, key: &str) -> Result<String, OlmError> {
    store
        .get(key.to_string())
        .map_err(|_| OlmError::Store)?
        .ok_or(OlmError::Store)
}

/// Create two Olm accounts, exchange messages both ways (OTK and fallback),
/// pickle into `store`, restore, and exchange again. Cleans probe entries on
/// the way out. Never logs or returns secrets.
#[uniffi::export]
pub fn run_local_roundtrip(store: Arc<dyn SecureStore>) -> Result<RoundtripResult, OlmError> {
    let started = Instant::now();
    match run_local_roundtrip_inner(store.as_ref()) {
        Ok(mut result) => {
            result.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(result)
        }
        Err(err) => Err(err),
    }
}

fn run_local_roundtrip_inner(store: &dyn SecureStore) -> Result<RoundtripResult, OlmError> {
    let _cleanup = ProbeCleanup { store };

    let (alice, alice_otks, alice_fallbacks) = setup_account()?;
    let (mut bob, bob_otks, bob_fallbacks) = setup_account()?;
    let one_time_keys = alice_otks.saturating_add(bob_otks);
    let fallback_keys = alice_fallbacks.saturating_add(bob_fallbacks);

    let bob_identity = bob.curve25519_key();
    let alice_identity = alice.curve25519_key();
    let bob_otk = first_public_otk(&bob)?;
    let bob_fallback = first_public_fallback(&bob)?;

    let mut alice_session = alice
        .create_outbound_session(SessionConfig::version_1(), bob_identity, bob_otk)
        .map_err(|_| OlmError::SessionCreate)?;

    let a1 = encrypt(&mut alice_session, PROBE_A1)?;
    let (mut bob_session, bob_got_a1) = inbound_from_prekey(&mut bob, alice_identity, &a1)?;
    eq_plain(&bob_got_a1, PROBE_A1)?;

    let b1 = encrypt(&mut bob_session, PROBE_B1)?;
    let alice_got_b1 = decrypt(&mut alice_session, &b1)?;
    eq_plain(&alice_got_b1, PROBE_B1)?;

    let mut alice_fallback_session = alice
        .create_outbound_session(SessionConfig::version_1(), bob_identity, bob_fallback)
        .map_err(|_| OlmError::SessionCreate)?;
    let af = encrypt(&mut alice_fallback_session, PROBE_AF)?;
    let (mut bob_fallback_session, bob_got_af) =
        inbound_from_prekey(&mut bob, alice_identity, &af)?;
    eq_plain(&bob_got_af, PROBE_AF)?;
    let bf = encrypt(&mut bob_fallback_session, PROBE_BF)?;
    let alice_got_bf = decrypt(&mut alice_fallback_session, &bf)?;
    eq_plain(&alice_got_bf, PROBE_BF)?;

    let mut pickle_key = generate_pickle_key()?;
    store_put(store, STORE_PICKLE_KEY, pickle_key_to_hex(&pickle_key))?;
    store_put(
        store,
        STORE_ALICE_ACCOUNT,
        persist_account(&alice, &pickle_key),
    )?;
    store_put(store, STORE_BOB_ACCOUNT, persist_account(&bob, &pickle_key))?;
    store_put(
        store,
        STORE_ALICE_SESSION,
        persist_session(&alice_session, &pickle_key),
    )?;
    store_put(
        store,
        STORE_BOB_SESSION,
        persist_session(&bob_session, &pickle_key),
    )?;
    pickle_key.zeroize();

    drop(alice);
    drop(bob);
    drop(alice_session);
    drop(bob_session);
    drop(alice_fallback_session);
    drop(bob_fallback_session);

    let stored_key = store_get(store, STORE_PICKLE_KEY)?;
    let mut restored_key = parse_pickle_key_hex(&stored_key)?;
    let alice_pickle = store_get(store, STORE_ALICE_ACCOUNT)?;
    let bob_pickle = store_get(store, STORE_BOB_ACCOUNT)?;
    let alice_session_pickle = store_get(store, STORE_ALICE_SESSION)?;
    let bob_session_pickle = store_get(store, STORE_BOB_SESSION)?;

    let _alice_restored = restore_account(&alice_pickle, &restored_key)?;
    let _bob_restored = restore_account(&bob_pickle, &restored_key)?;
    let mut alice_session = restore_session(&alice_session_pickle, &restored_key)?;
    let mut bob_session = restore_session(&bob_session_pickle, &restored_key)?;

    let a2 = encrypt(&mut alice_session, PROBE_A2)?;
    let bob_got_a2 = decrypt(&mut bob_session, &a2)?;
    eq_plain(&bob_got_a2, PROBE_A2)?;
    let b2 = encrypt(&mut bob_session, PROBE_B2)?;
    let alice_got_b2 = decrypt(&mut alice_session, &b2)?;
    eq_plain(&alice_got_b2, PROBE_B2)?;

    restored_key.zeroize();

    Ok(RoundtripResult {
        ok: true,
        duration_ms: 0,
        messages_roundtripped: 6,
        accounts_created: 2,
        one_time_keys,
        fallback_keys,
        persisted: true,
        error_code: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_store() -> Arc<MemorySecureStore> {
        MemorySecureStore::new()
    }

    #[test]
    fn creates_account_with_identity_otk_and_fallback() {
        let (account, otks, fallbacks) = setup_account().expect("account setup");
        assert!(otks >= 1);
        assert_eq!(fallbacks, 1);
        let keys = account.identity_keys();
        assert_eq!(keys.curve25519.to_bytes().len(), 32);
        assert_eq!(keys.ed25519.as_bytes().len(), 32);
        assert_eq!(account.one_time_keys().len(), OTK_COUNT as usize);
        assert_eq!(account.fallback_key().len(), 1);
    }

    #[test]
    fn roundtrip_both_directions_and_pickle() {
        let store = memory_store();
        let result = run_local_roundtrip(store.clone()).expect("roundtrip");
        assert!(result.ok);
        assert_eq!(result.messages_roundtripped, 6);
        assert_eq!(result.accounts_created, 2);
        assert!(result.one_time_keys >= 2);
        assert_eq!(result.fallback_keys, 2);
        assert!(result.persisted);
        assert!(result.error_code.is_none());
        assert!(result.duration_ms < 60_000);
        for key in STORE_KEYS {
            let leftover = store.get(key.to_string()).expect("store get");
            assert!(leftover.is_none());
        }
    }

    #[test]
    fn session_alice_to_bob_then_bob_to_alice() {
        let (alice, _, _) = setup_account().expect("alice");
        let (mut bob, _, _) = setup_account().expect("bob");
        let bob_otk = first_public_otk(&bob).expect("otk");
        let mut alice_session = alice
            .create_outbound_session(SessionConfig::version_1(), bob.curve25519_key(), bob_otk)
            .expect("outbound");
        let prekey = encrypt(&mut alice_session, PROBE_A1).expect("encrypt a");
        assert!(matches!(prekey, OlmMessage::PreKey(_)));
        let (mut bob_session, plaintext) =
            inbound_from_prekey(&mut bob, alice.curve25519_key(), &prekey).expect("inbound");
        assert!(eq_plain(&plaintext, PROBE_A1).is_ok());
        let reply = encrypt(&mut bob_session, PROBE_B1).expect("encrypt b");
        assert!(matches!(reply, OlmMessage::Normal(_)));
        let got = decrypt(&mut alice_session, &reply).expect("decrypt b");
        assert!(eq_plain(&got, PROBE_B1).is_ok());
    }

    #[test]
    fn wrong_pickle_key_fails_closed() {
        let (account, _, _) = setup_account().expect("account");
        let mut key = generate_pickle_key().expect("key");
        let pickle = persist_account(&account, &key);
        let mut other = generate_pickle_key().expect("other");
        let restored = restore_account(&pickle, &other);
        assert!(matches!(restored, Err(OlmError::Unpickle)));
        key.zeroize();
        other.zeroize();
    }
}
