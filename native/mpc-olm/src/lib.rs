//! Olm v1 via vodozemac, exposed to Swift/Kotlin through UniFFI.
//!
//! Private keys, pickles and plaintext stay on the native side. Error variants
//! are opaque codes; they never include keys, pickles or message content.

uniffi::setup_scaffolding!();

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use serde_json::{Map, Value};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};
use zeroize::{Zeroize, Zeroizing};

const PICKLE_KEY_LEN: usize = 32;
const OTK_COUNT: u32 = 5;

const PROTOCOL_VERSION: &str = "olm.v1";
const TYPE_IDENTITY: &str = "mpc.identity.v1";
const TYPE_OTK: &str = "mpc.otk.v1";
const TYPE_FALLBACK: &str = "mpc.fallback.v1";
const VALID_UNTIL_NONE: &str = "0";

const ACCOUNT_ALICE: &str = "alice";
const ACCOUNT_BOB: &str = "bob";

const STORE_PICKLE_KEY: &str = "olm.probe.pickle_key";
const STORE_ALICE_ACCOUNT: &str = "olm.probe.alice.account";
const STORE_BOB_ACCOUNT: &str = "olm.probe.bob.account";
const STORE_ALICE_SESSION: &str = "olm.probe.alice.session";
const STORE_BOB_SESSION: &str = "olm.probe.bob.session";
const STORE_SEEN_SESSIONS: &str = "olm.probe.seen_sessions";

const STORE_KEYS: [&str; 6] = [
    STORE_PICKLE_KEY,
    STORE_ALICE_ACCOUNT,
    STORE_BOB_ACCOUNT,
    STORE_ALICE_SESSION,
    STORE_BOB_SESSION,
    STORE_SEEN_SESSIONS,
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
    #[error("invalid_signature")]
    InvalidSignature,
    #[error("identity_mismatch")]
    IdentityMismatch,
    #[error("replay")]
    Replay,
    #[error("malformed_key")]
    MalformedKey,
    #[error("busy")]
    Busy,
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
    /// Wipe this backend (probe entries and, on Android, the wrapping key).
    fn reset(&self) -> Result<(), StoreError>;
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

    fn reset(&self) -> Result<(), StoreError> {
        let mut map = self.inner.lock().map_err(|_| StoreError::DeleteFailed)?;
        map.clear();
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

#[derive(Clone)]
struct PinnedIdentity {
    account_id: String,
    ed25519: Ed25519PublicKey,
    curve25519: Curve25519PublicKey,
}

struct SignedPreKey {
    key: Curve25519PublicKey,
}

fn roundtrip_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn wipe_probe_keys(store: &dyn SecureStore) -> Result<(), OlmError> {
    let mut failed = false;
    for key in STORE_KEYS {
        if store.delete(key.to_string()).is_err() {
            failed = true;
        }
    }
    if store.reset().is_err() {
        failed = true;
    }
    if failed {
        Err(OlmError::Store)
    } else {
        Ok(())
    }
}

fn generate_pickle_key() -> Result<Zeroizing<[u8; PICKLE_KEY_LEN]>, OlmError> {
    let mut key = Zeroizing::new([0u8; PICKLE_KEY_LEN]);
    getrandom::fill(&mut *key).map_err(|_| OlmError::Rng)?;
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

fn parse_pickle_key_hex(hex: &str) -> Result<Zeroizing<[u8; PICKLE_KEY_LEN]>, OlmError> {
    if hex.len() != PICKLE_KEY_LEN * 2 {
        return Err(OlmError::InvalidPickleKey);
    }
    let bytes = hex.as_bytes();
    let mut out = Zeroizing::new([0u8; PICKLE_KEY_LEN]);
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

type JsonObject = Map<String, Value>;

fn json_string(s: &str) -> Value {
    Value::String(s.to_string())
}

fn field_str<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a str, OlmError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(OlmError::InvalidSignature)
}

fn parse_ed25519(encoded: &str) -> Result<Ed25519PublicKey, OlmError> {
    Ed25519PublicKey::from_base64(encoded).map_err(|_| OlmError::MalformedKey)
}

fn parse_curve25519(encoded: &str) -> Result<Curve25519PublicKey, OlmError> {
    Curve25519PublicKey::from_base64(encoded).map_err(|_| OlmError::MalformedKey)
}

fn canonical_json(obj: &JsonObject) -> Result<String, OlmError> {
    serde_json::to_string(&Value::Object(obj.clone())).map_err(|_| OlmError::AccountSetup)
}

fn sign_record(account: &Account, mut obj: JsonObject) -> Result<String, OlmError> {
    obj.remove("signatures");
    let canonical = canonical_json(&obj)?;
    let signature = account.sign(canonical.as_bytes());
    let account_id = field_str(&obj, "account_id")?.to_string();
    let sig_key = format!("ed25519:{}", account.ed25519_key().to_base64());
    let mut inner = JsonObject::new();
    inner.insert(sig_key, Value::String(signature.to_base64()));
    let mut signatures = JsonObject::new();
    signatures.insert(account_id, Value::Object(inner));
    obj.insert("signatures".to_string(), Value::Object(signatures));
    serde_json::to_string(&Value::Object(obj)).map_err(|_| OlmError::AccountSetup)
}

fn strip_signatures(record: &str) -> Result<(JsonObject, JsonObject), OlmError> {
    let value: Value = serde_json::from_str(record).map_err(|_| OlmError::InvalidSignature)?;
    let mut obj = match value {
        Value::Object(map) => map,
        _ => return Err(OlmError::InvalidSignature),
    };
    let signatures = match obj.remove("signatures") {
        Some(Value::Object(map)) => map,
        _ => return Err(OlmError::InvalidSignature),
    };
    Ok((obj, signatures))
}

fn verify_record_signature(
    obj: &JsonObject,
    signatures: &JsonObject,
    ed25519: Ed25519PublicKey,
) -> Result<(), OlmError> {
    let account_id = field_str(obj, "account_id")?;
    let by_account = signatures
        .get(account_id)
        .and_then(Value::as_object)
        .ok_or(OlmError::InvalidSignature)?;
    let sig_key = format!("ed25519:{}", ed25519.to_base64());
    let sig_b64 = by_account
        .get(&sig_key)
        .and_then(Value::as_str)
        .ok_or(OlmError::InvalidSignature)?;
    let signature =
        Ed25519Signature::from_base64(sig_b64).map_err(|_| OlmError::InvalidSignature)?;
    let canonical = canonical_json(obj).map_err(|_| OlmError::InvalidSignature)?;
    ed25519
        .verify(canonical.as_bytes(), &signature)
        .map_err(|_| OlmError::InvalidSignature)
}

fn publish_identity(account: &Account, account_id: &str) -> Result<String, OlmError> {
    let mut obj = Map::new();
    obj.insert("account_id".to_string(), json_string(account_id));
    obj.insert(
        "curve25519".to_string(),
        json_string(&account.curve25519_key().to_base64()),
    );
    obj.insert(
        "ed25519".to_string(),
        json_string(&account.ed25519_key().to_base64()),
    );
    obj.insert(
        "protocol_version".to_string(),
        json_string(PROTOCOL_VERSION),
    );
    obj.insert("type".to_string(), json_string(TYPE_IDENTITY));
    sign_record(account, obj)
}

fn publish_prekey(
    account: &Account,
    account_id: &str,
    key_id: &str,
    key: Curve25519PublicKey,
    record_type: &str,
) -> Result<String, OlmError> {
    let mut obj = Map::new();
    obj.insert("account_id".to_string(), json_string(account_id));
    obj.insert(
        "curve25519".to_string(),
        json_string(&account.curve25519_key().to_base64()),
    );
    obj.insert(
        "ed25519".to_string(),
        json_string(&account.ed25519_key().to_base64()),
    );
    obj.insert("key".to_string(), json_string(&key.to_base64()));
    obj.insert("key_id".to_string(), json_string(key_id));
    obj.insert(
        "protocol_version".to_string(),
        json_string(PROTOCOL_VERSION),
    );
    obj.insert("type".to_string(), json_string(record_type));
    obj.insert("valid_until".to_string(), json_string(VALID_UNTIL_NONE));
    sign_record(account, obj)
}

fn verify_identity(record: &str, expected_account_id: &str) -> Result<PinnedIdentity, OlmError> {
    let (obj, signatures) = strip_signatures(record)?;
    if field_str(&obj, "type")? != TYPE_IDENTITY {
        return Err(OlmError::IdentityMismatch);
    }
    if field_str(&obj, "protocol_version")? != PROTOCOL_VERSION {
        return Err(OlmError::IdentityMismatch);
    }
    let account_id = field_str(&obj, "account_id")?;
    if account_id != expected_account_id {
        return Err(OlmError::IdentityMismatch);
    }
    let ed25519 = parse_ed25519(field_str(&obj, "ed25519")?)?;
    let curve25519 = parse_curve25519(field_str(&obj, "curve25519")?)?;
    verify_record_signature(&obj, &signatures, ed25519)?;
    Ok(PinnedIdentity {
        account_id: account_id.to_string(),
        ed25519,
        curve25519,
    })
}

fn verify_prekey(
    record: &str,
    pin: &PinnedIdentity,
    expected_type: &str,
) -> Result<SignedPreKey, OlmError> {
    let (obj, signatures) = strip_signatures(record)?;
    if field_str(&obj, "type")? != expected_type {
        return Err(OlmError::IdentityMismatch);
    }
    if field_str(&obj, "protocol_version")? != PROTOCOL_VERSION {
        return Err(OlmError::IdentityMismatch);
    }
    let account_id = field_str(&obj, "account_id")?;
    if account_id != pin.account_id {
        return Err(OlmError::IdentityMismatch);
    }
    let ed25519 = parse_ed25519(field_str(&obj, "ed25519")?)?;
    let curve25519 = parse_curve25519(field_str(&obj, "curve25519")?)?;
    if ed25519 != pin.ed25519 || curve25519 != pin.curve25519 {
        return Err(OlmError::IdentityMismatch);
    }
    verify_record_signature(&obj, &signatures, ed25519)?;
    let key = parse_curve25519(field_str(&obj, "key")?)?;
    let _key_id = field_str(&obj, "key_id")?;
    let _valid_until = field_str(&obj, "valid_until")?;
    Ok(SignedPreKey { key })
}

fn bind_plaintext(
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    body: &[u8],
) -> Result<Vec<u8>, OlmError> {
    let body = std::str::from_utf8(body).map_err(|_| OlmError::Encrypt)?;
    let mut obj = Map::new();
    obj.insert("body".to_string(), json_string(body));
    obj.insert("recipient".to_string(), json_string(&recipient.account_id));
    obj.insert(
        "recipient_ed25519".to_string(),
        json_string(&recipient.ed25519.to_base64()),
    );
    obj.insert("sender".to_string(), json_string(&sender.account_id));
    obj.insert(
        "sender_ed25519".to_string(),
        json_string(&sender.ed25519.to_base64()),
    );
    serde_json::to_vec(&Value::Object(obj)).map_err(|_| OlmError::Encrypt)
}

fn check_bound_plaintext(
    got: &[u8],
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    expected_body: &[u8],
) -> Result<(), OlmError> {
    let value: Value = serde_json::from_slice(got).map_err(|_| OlmError::PlaintextMismatch)?;
    let obj = value.as_object().ok_or(OlmError::PlaintextMismatch)?;
    let expected_body =
        std::str::from_utf8(expected_body).map_err(|_| OlmError::PlaintextMismatch)?;
    if field_str(obj, "sender")? != sender.account_id
        || field_str(obj, "recipient")? != recipient.account_id
        || field_str(obj, "sender_ed25519")? != sender.ed25519.to_base64()
        || field_str(obj, "recipient_ed25519")? != recipient.ed25519.to_base64()
    {
        return Err(OlmError::IdentityMismatch);
    }
    if field_str(obj, "body")? != expected_body {
        return Err(OlmError::PlaintextMismatch);
    }
    Ok(())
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

fn first_public_otk(account: &Account) -> Result<(String, Curve25519PublicKey), OlmError> {
    account
        .one_time_keys()
        .into_iter()
        .next()
        .map(|(id, key)| (id.to_base64(), key))
        .ok_or(OlmError::MissingOneTimeKey)
}

fn first_public_fallback(account: &Account) -> Result<(String, Curve25519PublicKey), OlmError> {
    account
        .fallback_key()
        .into_iter()
        .next()
        .map(|(id, key)| (id.to_base64(), key))
        .ok_or(OlmError::MissingFallbackKey)
}

fn encrypt(session: &mut Session, plaintext: &[u8]) -> Result<OlmMessage, OlmError> {
    session.encrypt(plaintext).map_err(|_| OlmError::Encrypt)
}

fn decrypt(session: &mut Session, message: &OlmMessage) -> Result<Vec<u8>, OlmError> {
    session.decrypt(message).map_err(|_| OlmError::Decrypt)
}

fn encrypt_bound(
    session: &mut Session,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    body: &[u8],
) -> Result<OlmMessage, OlmError> {
    let payload = bind_plaintext(sender, recipient, body)?;
    encrypt(session, &payload)
}

fn decrypt_bound(
    session: &mut Session,
    message: &OlmMessage,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    expected_body: &[u8],
) -> Result<(), OlmError> {
    let got = decrypt(session, message)?;
    check_bound_plaintext(&got, sender, recipient, expected_body)
}

fn seen_session_ids(store: &dyn SecureStore) -> Result<Vec<String>, OlmError> {
    match store
        .get(STORE_SEEN_SESSIONS.to_string())
        .map_err(|_| OlmError::Store)?
    {
        None => Ok(Vec::new()),
        Some(raw) => Ok(raw
            .split('\n')
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .collect()),
    }
}

fn session_already_seen(store: &dyn SecureStore, session_id: &str) -> Result<bool, OlmError> {
    Ok(seen_session_ids(store)?.iter().any(|id| id == session_id))
}

fn remember_session_id(store: &dyn SecureStore, session_id: &str) -> Result<(), OlmError> {
    let mut ids = seen_session_ids(store)?;
    if !ids.iter().any(|id| id == session_id) {
        ids.push(session_id.to_string());
        store_put(store, STORE_SEEN_SESSIONS, ids.join("\n"))?;
    }
    Ok(())
}

fn inbound_from_prekey_expect(
    account: &mut Account,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    message: &OlmMessage,
    store: &dyn SecureStore,
    expected_body: &[u8],
) -> Result<Session, OlmError> {
    let OlmMessage::PreKey(prekey) = message else {
        return Err(OlmError::UnexpectedMessageType);
    };
    if prekey.identity_key() != sender.curve25519 {
        return Err(OlmError::IdentityMismatch);
    }
    let session_id = prekey.session_id();
    if session_already_seen(store, &session_id)? {
        return Err(OlmError::Replay);
    }
    let created = account
        .create_inbound_session(SessionConfig::version_1(), sender.curve25519, prekey)
        .map_err(|_| OlmError::SessionCreate)?;
    remember_session_id(store, &session_id)?;
    check_bound_plaintext(&created.plaintext, sender, recipient, expected_body)?;
    Ok(created.session)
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
    let _guard = roundtrip_lock().lock().map_err(|_| OlmError::Busy)?;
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
    wipe_probe_keys(store)?;
    let result = run_local_roundtrip_work(store);
    let cleanup = wipe_probe_keys(store);
    match result {
        Ok(ok) => {
            cleanup?;
            Ok(ok)
        }
        Err(err) => Err(err),
    }
}

fn run_local_roundtrip_work(store: &dyn SecureStore) -> Result<RoundtripResult, OlmError> {
    let (alice, alice_otks, alice_fallbacks) = setup_account()?;
    let (mut bob, bob_otks, bob_fallbacks) = setup_account()?;
    let one_time_keys = alice_otks.saturating_add(bob_otks);
    let fallback_keys = alice_fallbacks.saturating_add(bob_fallbacks);

    let alice_pin = verify_identity(&publish_identity(&alice, ACCOUNT_ALICE)?, ACCOUNT_ALICE)?;
    let bob_pin = verify_identity(&publish_identity(&bob, ACCOUNT_BOB)?, ACCOUNT_BOB)?;

    let (bob_otk_id, bob_otk_key) = first_public_otk(&bob)?;
    let bob_otk = verify_prekey(
        &publish_prekey(&bob, ACCOUNT_BOB, &bob_otk_id, bob_otk_key, TYPE_OTK)?,
        &bob_pin,
        TYPE_OTK,
    )?;
    let (bob_fallback_id, bob_fallback_key) = first_public_fallback(&bob)?;
    let bob_fallback = verify_prekey(
        &publish_prekey(
            &bob,
            ACCOUNT_BOB,
            &bob_fallback_id,
            bob_fallback_key,
            TYPE_FALLBACK,
        )?,
        &bob_pin,
        TYPE_FALLBACK,
    )?;

    let mut alice_session = alice
        .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, bob_otk.key)
        .map_err(|_| OlmError::SessionCreate)?;

    let a1 = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1)?;
    let mut bob_session =
        inbound_from_prekey_expect(&mut bob, &alice_pin, &bob_pin, &a1, store, PROBE_A1)?;

    let b1 = encrypt_bound(&mut bob_session, &bob_pin, &alice_pin, PROBE_B1)?;
    decrypt_bound(&mut alice_session, &b1, &bob_pin, &alice_pin, PROBE_B1)?;

    let mut alice_fallback_session = alice
        .create_outbound_session(
            SessionConfig::version_1(),
            bob_pin.curve25519,
            bob_fallback.key,
        )
        .map_err(|_| OlmError::SessionCreate)?;
    let af = encrypt_bound(&mut alice_fallback_session, &alice_pin, &bob_pin, PROBE_AF)?;
    let mut bob_fallback_session =
        inbound_from_prekey_expect(&mut bob, &alice_pin, &bob_pin, &af, store, PROBE_AF)?;
    let bf = encrypt_bound(&mut bob_fallback_session, &bob_pin, &alice_pin, PROBE_BF)?;
    decrypt_bound(
        &mut alice_fallback_session,
        &bf,
        &bob_pin,
        &alice_pin,
        PROBE_BF,
    )?;

    let pickle_key = generate_pickle_key()?;
    let mut pickle_key_hex = pickle_key_to_hex(&pickle_key);
    store_put(store, STORE_PICKLE_KEY, pickle_key_hex.clone())?;
    pickle_key_hex.zeroize();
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
    drop(pickle_key);

    drop(alice);
    drop(bob);
    drop(alice_session);
    drop(bob_session);
    drop(alice_fallback_session);
    drop(bob_fallback_session);

    let mut stored_key = store_get(store, STORE_PICKLE_KEY)?;
    let restored_key = parse_pickle_key_hex(&stored_key);
    stored_key.zeroize();
    let restored_key = restored_key?;
    let alice_pickle = store_get(store, STORE_ALICE_ACCOUNT)?;
    let bob_pickle = store_get(store, STORE_BOB_ACCOUNT)?;
    let alice_session_pickle = store_get(store, STORE_ALICE_SESSION)?;
    let bob_session_pickle = store_get(store, STORE_BOB_SESSION)?;

    let _alice_restored = restore_account(&alice_pickle, &restored_key)?;
    let _bob_restored = restore_account(&bob_pickle, &restored_key)?;
    let mut alice_session = restore_session(&alice_session_pickle, &restored_key)?;
    let mut bob_session = restore_session(&bob_session_pickle, &restored_key)?;
    drop(restored_key);

    let a2 = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A2)?;
    decrypt_bound(&mut bob_session, &a2, &alice_pin, &bob_pin, PROBE_A2)?;
    let b2 = encrypt_bound(&mut bob_session, &bob_pin, &alice_pin, PROBE_B2)?;
    decrypt_bound(&mut alice_session, &b2, &bob_pin, &alice_pin, PROBE_B2)?;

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

    fn unpadded_b64(bytes: &[u8]) -> String {
        const TBL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let remaining = bytes.len() - i;
            let b0 = bytes[i];
            let b1 = if remaining > 1 { bytes[i + 1] } else { 0 };
            let b2 = if remaining > 2 { bytes[i + 2] } else { 0 };
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
            if remaining > 1 {
                out.push(TBL[(((b1 & 15) << 2) | (b2 >> 6)) as usize] as char);
            }
            if remaining > 2 {
                out.push(TBL[(b2 & 63) as usize] as char);
            }
            i += 3;
        }
        out
    }

    fn alice_and_bob() -> (Account, Account, PinnedIdentity, PinnedIdentity) {
        let (alice, _, _) = setup_account().expect("alice");
        let (bob, _, _) = setup_account().expect("bob");
        let alice_pin = verify_identity(
            &publish_identity(&alice, ACCOUNT_ALICE).unwrap(),
            ACCOUNT_ALICE,
        )
        .unwrap();
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        (alice, bob, alice_pin, bob_pin)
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
        let identity = publish_identity(&account, ACCOUNT_ALICE).expect("identity");
        assert!(verify_identity(&identity, ACCOUNT_ALICE).is_ok());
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
        let store = memory_store();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (otk_id, otk_key) = first_public_otk(&bob).expect("otk");
        let otk = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &otk_id, otk_key, TYPE_OTK).unwrap(),
            &bob_pin,
            TYPE_OTK,
        )
        .unwrap();
        let mut alice_session = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk.key)
            .expect("outbound");
        let prekey = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        assert!(matches!(prekey, OlmMessage::PreKey(_)));
        let mut bob_session = inbound_from_prekey_expect(
            &mut bob,
            &alice_pin,
            &bob_pin,
            &prekey,
            store.as_ref(),
            PROBE_A1,
        )
        .expect("inbound");
        let reply = encrypt_bound(&mut bob_session, &bob_pin, &alice_pin, PROBE_B1).expect("b1");
        assert!(matches!(reply, OlmMessage::Normal(_)));
        decrypt_bound(&mut alice_session, &reply, &bob_pin, &alice_pin, PROBE_B1)
            .expect("decrypt b");
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let store = memory_store();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (otk_id, otk_key) = first_public_otk(&bob).expect("otk");
        let otk = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &otk_id, otk_key, TYPE_OTK).unwrap(),
            &bob_pin,
            TYPE_OTK,
        )
        .unwrap();
        let mut alice_session = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk.key)
            .expect("outbound");
        let prekey = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        let mut bob_session = inbound_from_prekey_expect(
            &mut bob,
            &alice_pin,
            &bob_pin,
            &prekey,
            store.as_ref(),
            PROBE_A1,
        )
        .expect("inbound");
        let reply = encrypt_bound(&mut bob_session, &bob_pin, &alice_pin, PROBE_B1).expect("b1");
        let (msg_type, mut ciphertext) = reply.to_parts();
        let idx = ciphertext.len() / 2;
        ciphertext[idx] ^= 0xff;
        let rejected = match OlmMessage::from_parts(msg_type, &ciphertext) {
            Err(_) => true,
            Ok(tampered) => matches!(
                decrypt_bound(
                    &mut alice_session,
                    &tampered,
                    &bob_pin,
                    &alice_pin,
                    PROBE_B1
                ),
                Err(OlmError::Decrypt)
            ),
        };
        assert!(rejected, "tampered Olm ciphertext must be rejected");
    }

    #[test]
    fn wrong_pickle_key_fails_closed() {
        let (account, _, _) = setup_account().expect("account");
        let key = generate_pickle_key().expect("key");
        let pickle = persist_account(&account, &key);
        let other = generate_pickle_key().expect("other");
        let restored = restore_account(&pickle, &other);
        assert!(matches!(restored, Err(OlmError::Unpickle)));
    }

    #[test]
    fn rejects_invalid_prekey_signature() {
        let (bob, _, _) = setup_account().expect("bob");
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        let (otk_id, otk_key) = first_public_otk(&bob).expect("otk");
        let record = publish_prekey(&bob, ACCOUNT_BOB, &otk_id, otk_key, TYPE_OTK).unwrap();
        let mut value: Value = serde_json::from_str(&record).unwrap();
        let sigs = value["signatures"][ACCOUNT_BOB]
            .as_object_mut()
            .expect("sigs");
        let sig_key = sigs.keys().next().expect("sig key").clone();
        let original = sigs[&sig_key].as_str().expect("sig").to_string();
        let mutated = format!(
            "{}{}",
            &original[..original.len() - 1],
            if original.ends_with('A') { 'B' } else { 'A' }
        );
        sigs.insert(sig_key, Value::String(mutated));
        let tampered = serde_json::to_string(&value).unwrap();
        assert!(matches!(
            verify_prekey(&tampered, &bob_pin, TYPE_OTK),
            Err(OlmError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_identity_swap_on_prekey() {
        let (bob, _, _) = setup_account().expect("bob");
        let (eve, _, _) = setup_account().expect("eve");
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        let (eve_otk_id, eve_otk_key) = first_public_otk(&eve).expect("eve otk");
        let eve_as_bob =
            publish_prekey(&eve, ACCOUNT_BOB, &eve_otk_id, eve_otk_key, TYPE_OTK).unwrap();
        assert!(matches!(
            verify_prekey(&eve_as_bob, &bob_pin, TYPE_OTK),
            Err(OlmError::IdentityMismatch)
        ));
        let eve_as_eve = publish_prekey(&eve, "eve", &eve_otk_id, eve_otk_key, TYPE_OTK).unwrap();
        assert!(matches!(
            verify_prekey(&eve_as_eve, &bob_pin, TYPE_OTK),
            Err(OlmError::IdentityMismatch)
        ));
    }

    #[test]
    fn rejects_malformed_ed25519_key() {
        for len in [31_usize, 33] {
            let encoded = unpadded_b64(&vec![0u8; len]);
            let caught = std::panic::catch_unwind(|| Ed25519PublicKey::from_base64(&encoded));
            assert!(
                caught.is_ok(),
                "RUSTSEC-2026-0510: from_base64 must not panic on {len} bytes"
            );
            assert!(
                caught.unwrap().is_err(),
                "from_base64 must reject {len}-byte keys"
            );
            assert!(matches!(
                parse_ed25519(&encoded),
                Err(OlmError::MalformedKey)
            ));
        }
    }

    #[test]
    fn rejects_fallback_prekey_replay_after_session_removed() {
        let store = memory_store();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (fallback_id, fallback_key) = first_public_fallback(&bob).expect("fallback");
        let fallback = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &fallback_id, fallback_key, TYPE_FALLBACK).unwrap(),
            &bob_pin,
            TYPE_FALLBACK,
        )
        .unwrap();
        let mut alice_session = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, fallback.key)
            .expect("outbound fallback");
        let prekey =
            encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_AF).expect("encrypt");
        let bob_session = inbound_from_prekey_expect(
            &mut bob,
            &alice_pin,
            &bob_pin,
            &prekey,
            store.as_ref(),
            PROBE_AF,
        )
        .expect("first inbound");
        drop(bob_session);
        let _ = store.delete(STORE_BOB_SESSION.to_string());
        let replayed = inbound_from_prekey_expect(
            &mut bob,
            &alice_pin,
            &bob_pin,
            &prekey,
            store.as_ref(),
            PROBE_AF,
        );
        assert!(matches!(replayed, Err(OlmError::Replay)));
    }
}
