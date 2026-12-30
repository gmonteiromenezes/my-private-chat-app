//! Olm v1 via vodozemac, exposed to Swift/Kotlin through UniFFI.
//!
//! Private keys, pickles and plaintext stay on the native side. Encrypted
//! pickles and protocol state live in SQLCipher; Keychain/Keystore hold only
//! the database key and the pickle key. Error variants are opaque codes.

uniffi::setup_scaffolding!();

mod store;

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use serde_json::{Map, Value};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};
use zeroize::{Zeroize, Zeroizing};

use store::{
    db_file_exists, persist_in_tx, require_anti_replay, unix_now, CipherStore, PersistOp,
    StoredPin, StoredSession,
};

const PICKLE_KEY_LEN: usize = 32;
const OTK_COUNT: u32 = 5;

const PROTOCOL_VERSION: &str = "olm.v1";
const TYPE_IDENTITY: &str = "mpc.identity.v1";
const TYPE_OTK: &str = "mpc.otk.v1";
const TYPE_FALLBACK: &str = "mpc.fallback.v1";
const VALID_UNTIL_NONE: &str = "0";
/// Prototype OTK lifetime until the pre-key ADR. Signed into the record.
const OTK_VALID_SECS: u64 = 24 * 60 * 60;
/// Fallback `valid_until`: ADR 0001 keeps the previous fallback private key
/// for 7 days after the server confirms the replacement.
const FALLBACK_VALID_SECS: u64 = 7 * 24 * 60 * 60;

const ACCOUNT_ALICE: &str = "alice";
const ACCOUNT_BOB: &str = "bob";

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
    #[error("expired")]
    Expired,
    #[error("missing_db_key")]
    MissingDbKey,
    #[error("cipher_version")]
    CipherVersion,
    #[error("wrong_db_key")]
    WrongDbKey,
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

/// Native vault: only the SQLCipher key and the pickle key.
/// Implemented in Swift (Keychain) and Kotlin (Keystore wrap).
#[uniffi::export(rust, foreign)]
pub trait KeyVault: Send + Sync {
    /// Read the existing key. Returns `None` if it was never created.
    /// Must not generate a key.
    fn peek_db_key(&self) -> Result<Option<Vec<u8>>, StoreError>;
    fn peek_pickle_key(&self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Create on first use only. Callers must not invoke this when a database
    /// already exists without a key (fail closed).
    fn get_or_create_db_key(&self) -> Result<Vec<u8>, StoreError>;
    fn get_or_create_pickle_key(&self) -> Result<Vec<u8>, StoreError>;
    fn wipe(&self) -> Result<(), StoreError>;
}

/// In-memory vault for unit tests. Never used by the Capacitor plugin.
#[derive(uniffi::Object)]
pub struct MemoryKeyVault {
    db_key: Mutex<Option<Vec<u8>>>,
    pickle_key: Mutex<Option<Vec<u8>>>,
}

#[uniffi::export]
impl MemoryKeyVault {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            db_key: Mutex::new(None),
            pickle_key: Mutex::new(None),
        })
    }
}

#[uniffi::export]
impl KeyVault for MemoryKeyVault {
    fn peek_db_key(&self) -> Result<Option<Vec<u8>>, StoreError> {
        peek_slot(&self.db_key)
    }

    fn peek_pickle_key(&self) -> Result<Option<Vec<u8>>, StoreError> {
        peek_slot(&self.pickle_key)
    }

    fn get_or_create_db_key(&self) -> Result<Vec<u8>, StoreError> {
        get_or_create_slot(&self.db_key)
    }

    fn get_or_create_pickle_key(&self) -> Result<Vec<u8>, StoreError> {
        get_or_create_slot(&self.pickle_key)
    }

    fn wipe(&self) -> Result<(), StoreError> {
        wipe_slot(&self.db_key)?;
        wipe_slot(&self.pickle_key)?;
        Ok(())
    }
}

fn peek_slot(slot: &Mutex<Option<Vec<u8>>>) -> Result<Option<Vec<u8>>, StoreError> {
    let guard = slot.lock().map_err(|_| StoreError::ReadFailed)?;
    Ok(guard.as_ref().cloned())
}

fn get_or_create_slot(slot: &Mutex<Option<Vec<u8>>>) -> Result<Vec<u8>, StoreError> {
    let mut guard = slot.lock().map_err(|_| StoreError::ReadFailed)?;
    if let Some(existing) = guard.as_ref() {
        return Ok(existing.clone());
    }
    let generated = generate_pickle_key().map_err(|_| StoreError::WriteFailed)?;
    let bytes = generated.to_vec();
    *guard = Some(bytes.clone());
    Ok(bytes)
}

fn wipe_slot(slot: &Mutex<Option<Vec<u8>>>) -> Result<(), StoreError> {
    let mut guard = slot.lock().map_err(|_| StoreError::DeleteFailed)?;
    if let Some(mut key) = guard.take() {
        key.zeroize();
    }
    Ok(())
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

fn generate_pickle_key() -> Result<Zeroizing<[u8; PICKLE_KEY_LEN]>, OlmError> {
    let mut key = Zeroizing::new([0u8; PICKLE_KEY_LEN]);
    getrandom::fill(&mut *key).map_err(|_| OlmError::Rng)?;
    Ok(key)
}

fn key32(
    mut bytes: Vec<u8>,
    on_bad: OlmError,
) -> Result<Zeroizing<[u8; PICKLE_KEY_LEN]>, OlmError> {
    if bytes.len() != PICKLE_KEY_LEN {
        bytes.zeroize();
        return Err(on_bad);
    }
    let mut out = Zeroizing::new([0u8; PICKLE_KEY_LEN]);
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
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
    let ttl = if record_type == TYPE_FALLBACK {
        FALLBACK_VALID_SECS
    } else {
        OTK_VALID_SECS
    };
    let until = unix_now().saturating_add(ttl).to_string();
    publish_prekey_until(account, account_id, key_id, key, record_type, &until)
}

fn publish_prekey_until(
    account: &Account,
    account_id: &str,
    key_id: &str,
    key: Curve25519PublicKey,
    record_type: &str,
    valid_until: &str,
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
    obj.insert("valid_until".to_string(), json_string(valid_until));
    sign_record(account, obj)
}

fn check_valid_until(raw: &str, now_unix: u64) -> Result<(), OlmError> {
    if raw == VALID_UNTIL_NONE {
        return Ok(());
    }
    let until = raw.parse::<u64>().map_err(|_| OlmError::Expired)?;
    if until <= now_unix {
        Err(OlmError::Expired)
    } else {
        Ok(())
    }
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
    verify_prekey_at(record, pin, expected_type, unix_now())
}

fn verify_prekey_at(
    record: &str,
    pin: &PinnedIdentity,
    expected_type: &str,
    now_unix: u64,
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
    check_valid_until(field_str(&obj, "valid_until")?, now_unix)?;
    let key = parse_curve25519(field_str(&obj, "key")?)?;
    let _key_id = field_str(&obj, "key_id")?;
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

struct PersistFlags {
    mark_seen: bool,
    inbound_receipt: bool,
    enforce_session_limit: bool,
}

const PERSIST_INBOUND_REUSE: PersistFlags = PersistFlags {
    mark_seen: true,
    inbound_receipt: true,
    enforce_session_limit: false,
};
const PERSIST_INBOUND_CREATE: PersistFlags = PersistFlags {
    mark_seen: true,
    inbound_receipt: true,
    enforce_session_limit: true,
};
const PERSIST_OUTBOUND_NEW: PersistFlags = PersistFlags {
    mark_seen: false,
    inbound_receipt: false,
    enforce_session_limit: true,
};
const PERSIST_AFTER_REPLY: PersistFlags = PersistFlags {
    mark_seen: false,
    inbound_receipt: false,
    enforce_session_limit: false,
};
const PERSIST_AFTER_DECRYPT: PersistFlags = PersistFlags {
    mark_seen: false,
    inbound_receipt: true,
    enforce_session_limit: false,
};
const PERSIST_RESTORED_PEER: PersistFlags = PersistFlags {
    mark_seen: false,
    inbound_receipt: true,
    enforce_session_limit: false,
};

/// Unpublished pubs still sitting on the Account. vodozemac 0.12.0 returns
/// nothing here after `mark_keys_as_published`; durable tracking lives in
/// `prekeys`, not this snapshot.
fn unpublished_prekeys(account: &Account) -> (Vec<String>, Vec<String>) {
    let otks = account
        .one_time_keys()
        .into_values()
        .map(|k| k.to_base64())
        .collect();
    let fallbacks = account
        .fallback_key()
        .into_values()
        .map(|k| k.to_base64())
        .collect();
    (otks, fallbacks)
}

fn account_from_tx(
    stored: Option<String>,
    pickle_key: &[u8; 32],
    seed: &Account,
) -> Result<Account, OlmError> {
    match stored {
        Some(pickle) => restore_account(&pickle, pickle_key),
        None => restore_account(&persist_account(seed, pickle_key), pickle_key),
    }
}

/// Encrypt inside the same `BEGIN IMMEDIATE` that loads and persists state.
#[allow(clippy::too_many_arguments)]
fn encrypt_persist(
    store: &mut CipherStore,
    seed_account: &Account,
    account_id: &str,
    session: &mut Session,
    peer: &PinnedIdentity,
    pickle_key: &[u8; 32],
    flags: PersistFlags,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    body: &[u8],
) -> Result<OlmMessage, OlmError> {
    let session_id = session.session_id();
    let seed_session = persist_session(session, pickle_key);
    let result = store.with_immediate(|tx| {
        let account = account_from_tx(
            store::load_account_on(tx, account_id)?,
            pickle_key,
            seed_account,
        )?;
        let mut sess = match store::load_session_on(tx, account_id, &session_id)? {
            Some(row) => restore_session(&row.pickle, pickle_key)?,
            None if flags.enforce_session_limit => restore_session(&seed_session, pickle_key)?,
            None => return Err(OlmError::Store),
        };
        let msg = encrypt_bound(&mut sess, sender, recipient, body)?;
        let (otks, fallbacks) = unpublished_prekeys(&account);
        let ed = peer.ed25519.to_base64();
        let curve = peer.curve25519.to_base64();
        persist_in_tx(
            tx,
            &PersistOp {
                account_id,
                account_pickle: &persist_account(&account, pickle_key),
                session_id: &sess.session_id(),
                peer_account_id: &peer.account_id,
                peer_curve25519: &curve,
                peer_ed25519: &ed,
                session_pickle: &persist_session(&sess, pickle_key),
                pin: Some((&peer.account_id, &ed, &curve)),
                mark_seen: flags.mark_seen,
                inbound_receipt: flags.inbound_receipt,
                enforce_session_limit: flags.enforce_session_limit,
                seen_prekey_id: None,
                live_otk_pubs: &otks,
                live_fallback_pubs: &fallbacks,
                consume_otk: false,
            },
        )?;
        Ok((msg, persist_session(&sess, pickle_key)))
    })?;
    *session = restore_session(&result.1, pickle_key)?;
    Ok(result.0)
}

/// Decrypt inside the same `BEGIN IMMEDIATE` that loads and persists state.
#[allow(clippy::too_many_arguments)]
fn decrypt_persist(
    store: &mut CipherStore,
    seed_account: &Account,
    account_id: &str,
    session: &mut Session,
    peer: &PinnedIdentity,
    pickle_key: &[u8; 32],
    flags: PersistFlags,
    message: &OlmMessage,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    expected_body: &[u8],
) -> Result<(), OlmError> {
    let session_id = session.session_id();
    let result = store.with_immediate(|tx| {
        let account = account_from_tx(
            store::load_account_on(tx, account_id)?,
            pickle_key,
            seed_account,
        )?;
        let mut sess = match store::load_session_on(tx, account_id, &session_id)? {
            Some(row) => restore_session(&row.pickle, pickle_key)?,
            None => return Err(OlmError::Store),
        };
        decrypt_bound(&mut sess, message, sender, recipient, expected_body)?;
        let (otks, fallbacks) = unpublished_prekeys(&account);
        let ed = peer.ed25519.to_base64();
        let curve = peer.curve25519.to_base64();
        persist_in_tx(
            tx,
            &PersistOp {
                account_id,
                account_pickle: &persist_account(&account, pickle_key),
                session_id: &sess.session_id(),
                peer_account_id: &peer.account_id,
                peer_curve25519: &curve,
                peer_ed25519: &ed,
                session_pickle: &persist_session(&sess, pickle_key),
                pin: Some((&peer.account_id, &ed, &curve)),
                mark_seen: flags.mark_seen,
                inbound_receipt: flags.inbound_receipt,
                enforce_session_limit: flags.enforce_session_limit,
                seen_prekey_id: None,
                live_otk_pubs: &otks,
                live_fallback_pubs: &fallbacks,
                consume_otk: false,
            },
        )?;
        Ok(persist_session(&sess, pickle_key))
    })?;
    *session = restore_session(&result, pickle_key)?;
    Ok(())
}

fn stored_matches_sender(stored: &StoredSession, sender: &PinnedIdentity, owner_id: &str) -> bool {
    stored.owner_account_id == owner_id
        && stored.peer_account_id == sender.account_id
        && stored.peer_curve25519 == sender.curve25519.to_base64()
        && stored.peer_ed25519 == sender.ed25519.to_base64()
}

fn pin_matches_sender(pin: &StoredPin, sender: &PinnedIdentity) -> bool {
    pin.account_id == sender.account_id
        && pin.ed25519 == sender.ed25519.to_base64()
        && pin.curve25519 == sender.curve25519.to_base64()
}

#[allow(clippy::too_many_arguments)]
fn inbound_persist_op<'a>(
    account_id: &'a str,
    account_pickle: &'a str,
    session_id: &'a str,
    session_pickle: &'a str,
    peer: &'a PinnedIdentity,
    ed: &'a str,
    curve: &'a str,
    flags: PersistFlags,
    seen_prekey_id: Option<&'a str>,
    live_otk_pubs: &'a [String],
    live_fallback_pubs: &'a [String],
    consume_otk: bool,
) -> PersistOp<'a> {
    PersistOp {
        account_id,
        account_pickle,
        session_id,
        peer_account_id: &peer.account_id,
        peer_curve25519: curve,
        peer_ed25519: ed,
        session_pickle,
        pin: Some((&peer.account_id, ed, curve)),
        mark_seen: flags.mark_seen,
        inbound_receipt: flags.inbound_receipt,
        enforce_session_limit: flags.enforce_session_limit,
        seen_prekey_id,
        live_otk_pubs,
        live_fallback_pubs,
        consume_otk,
    }
}

fn inbound_prekey(
    account: &mut Account,
    store: &mut CipherStore,
    sender: &PinnedIdentity,
    recipient: &PinnedIdentity,
    message: &OlmMessage,
    expected_body: &[u8],
    pickle_key: &[u8; 32],
) -> Result<Session, OlmError> {
    let OlmMessage::PreKey(prekey) = message else {
        return Err(OlmError::UnexpectedMessageType);
    };
    if prekey.identity_key() != sender.curve25519 {
        return Err(OlmError::IdentityMismatch);
    }
    let owner_id = recipient.account_id.as_str();
    let session_id = prekey.session_id();
    let prekey_id = prekey.one_time_key().to_base64();
    let ed = sender.ed25519.to_base64();
    let curve = sender.curve25519.to_base64();
    let seed_pickle = persist_account(account, pickle_key);

    let result = store.with_immediate(|tx| {
        if let Some(pin) = store::load_pin_on(tx, &sender.account_id)? {
            if !pin_matches_sender(&pin, sender) {
                return Err(OlmError::IdentityMismatch);
            }
        }
        let mut working =
            account_from_tx(store::load_account_on(tx, owner_id)?, pickle_key, account)?;
        let (otks, fallbacks) = unpublished_prekeys(&working);
        if let Some(stored) = store::load_session_on(tx, owner_id, &session_id)? {
            if !stored_matches_sender(&stored, sender, owner_id) {
                return Err(OlmError::IdentityMismatch);
            }
            let mut session = restore_session(&stored.pickle, pickle_key)?;
            let plaintext = decrypt(&mut session, message)?;
            check_bound_plaintext(&plaintext, sender, recipient, expected_body)?;
            let account_pickle = persist_account(&working, pickle_key);
            let session_pickle = persist_session(&session, pickle_key);
            let sid = session.session_id();
            persist_in_tx(
                tx,
                &inbound_persist_op(
                    owner_id,
                    &account_pickle,
                    &sid,
                    &session_pickle,
                    sender,
                    &ed,
                    &curve,
                    PERSIST_INBOUND_REUSE,
                    Some(&prekey_id),
                    &otks,
                    &fallbacks,
                    false,
                ),
            )?;
            return Ok((session, persist_account(&working, pickle_key)));
        }

        require_anti_replay(tx, owner_id)?;
        if store::is_seen_on(tx, &session_id)? {
            return Err(OlmError::Replay);
        }

        let created = match working.create_inbound_session(
            SessionConfig::version_1(),
            sender.curve25519,
            prekey,
        ) {
            Ok(created) => created,
            Err(_) => return Err(OlmError::SessionCreate),
        };
        check_bound_plaintext(&created.plaintext, sender, recipient, expected_body)?;
        let session = created.session;
        let account_pickle = persist_account(&working, pickle_key);
        let session_pickle = persist_session(&session, pickle_key);
        let sid = session.session_id();
        persist_in_tx(
            tx,
            &inbound_persist_op(
                owner_id,
                &account_pickle,
                &sid,
                &session_pickle,
                sender,
                &ed,
                &curve,
                PERSIST_INBOUND_CREATE,
                Some(&prekey_id),
                &otks,
                &fallbacks,
                true,
            ),
        )?;
        Ok((session, persist_account(&working, pickle_key)))
    });
    match result {
        Ok((session, pickle)) => {
            *account = restore_account(&pickle, pickle_key)?;
            Ok(session)
        }
        Err(err) => {
            if let Ok(Some(pickle)) = store.load_account(owner_id) {
                if let Ok(restored) = restore_account(&pickle, pickle_key) {
                    *account = restored;
                } else {
                    *account = restore_account(&seed_pickle, pickle_key)?;
                }
            } else {
                *account = restore_account(&seed_pickle, pickle_key)?;
            }
            Err(err)
        }
    }
}

fn wipe_probe(vault: &dyn KeyVault, db_dir: &Path) -> Result<(), OlmError> {
    let db_failed = store::remove_db_files(db_dir).is_err();
    let vault_failed = vault.wipe().is_err();
    if db_failed || vault_failed {
        Err(OlmError::Store)
    } else {
        Ok(())
    }
}

/// Create two Olm accounts, exchange messages both ways (OTK and fallback),
/// persist into SQLCipher, restore, and exchange again. Cleans probe state on
/// the way out. Never logs or returns secrets.
#[uniffi::export]
pub fn run_local_roundtrip(
    vault: Arc<dyn KeyVault>,
    db_dir: String,
) -> Result<RoundtripResult, OlmError> {
    let _guard = roundtrip_lock().lock().map_err(|_| OlmError::Busy)?;
    let started = Instant::now();
    match run_local_roundtrip_inner(vault.as_ref(), Path::new(&db_dir)) {
        Ok(mut result) => {
            result.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok(result)
        }
        Err(err) => Err(err),
    }
}

fn run_local_roundtrip_inner(
    vault: &dyn KeyVault,
    db_dir: &Path,
) -> Result<RoundtripResult, OlmError> {
    if db_dir.as_os_str().is_empty() || !db_dir.is_dir() {
        return Err(OlmError::Store);
    }
    wipe_probe(vault, db_dir)?;
    let result = run_local_roundtrip_work(vault, db_dir);
    let cleanup = wipe_probe(vault, db_dir);
    match result {
        Ok(ok) => {
            cleanup?;
            Ok(ok)
        }
        Err(err) => Err(err),
    }
}

type OpenedStore = (
    CipherStore,
    Zeroizing<[u8; PICKLE_KEY_LEN]>,
    Zeroizing<[u8; PICKLE_KEY_LEN]>,
);

/// Open the SQLCipher store with the vault keys. First use (no DB, no keys)
/// creates both. An existing DB without a key, or a key without a DB, fails
/// closed: the missing side is not created and anti-replay is not wiped.
fn open_store(vault: &dyn KeyVault, db_dir: &Path) -> Result<OpenedStore, OlmError> {
    let db_exists = db_file_exists(db_dir);
    let peeked_db = vault.peek_db_key().map_err(|_| OlmError::MissingDbKey)?;
    let peeked_pickle = vault
        .peek_pickle_key()
        .map_err(|_| OlmError::InvalidPickleKey)?;
    match (db_exists, peeked_db.is_some(), peeked_pickle.is_some()) {
        (false, false, false) => {
            let db_key = key32(
                vault
                    .get_or_create_db_key()
                    .map_err(|_| OlmError::MissingDbKey)?,
                OlmError::MissingDbKey,
            )?;
            let pickle_key = key32(
                vault
                    .get_or_create_pickle_key()
                    .map_err(|_| OlmError::InvalidPickleKey)?,
                OlmError::InvalidPickleKey,
            )?;
            let store = CipherStore::open(&store::db_path(db_dir), db_key.as_ref())?;
            Ok((store, db_key, pickle_key))
        }
        (true, true, true) => {
            let db_key = key32(peeked_db.unwrap(), OlmError::MissingDbKey)?;
            let pickle_key = key32(peeked_pickle.unwrap(), OlmError::InvalidPickleKey)?;
            let store = CipherStore::open(&store::db_path(db_dir), db_key.as_ref())?;
            Ok((store, db_key, pickle_key))
        }
        (true, _, _) => Err(OlmError::MissingDbKey),
        (false, _, _) => Err(OlmError::Store),
    }
}

fn run_local_roundtrip_work(
    vault: &dyn KeyVault,
    db_dir: &Path,
) -> Result<RoundtripResult, OlmError> {
    let db_path = store::db_path(db_dir);
    let (mut store, db_key, pickle_key) = open_store(vault, db_dir)?;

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

    let a1 = encrypt_persist(
        &mut store,
        &alice,
        ACCOUNT_ALICE,
        &mut alice_session,
        &bob_pin,
        &pickle_key,
        PERSIST_OUTBOUND_NEW,
        &alice_pin,
        &bob_pin,
        PROBE_A1,
    )?;
    let alice_otk_session_id = alice_session.session_id();
    let mut bob_session = inbound_prekey(
        &mut bob,
        &mut store,
        &alice_pin,
        &bob_pin,
        &a1,
        PROBE_A1,
        &pickle_key,
    )?;
    let bob_otk_session_id = bob_session.session_id();

    let b1 = encrypt_persist(
        &mut store,
        &bob,
        ACCOUNT_BOB,
        &mut bob_session,
        &alice_pin,
        &pickle_key,
        PERSIST_AFTER_REPLY,
        &bob_pin,
        &alice_pin,
        PROBE_B1,
    )?;
    decrypt_persist(
        &mut store,
        &alice,
        ACCOUNT_ALICE,
        &mut alice_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &b1,
        &bob_pin,
        &alice_pin,
        PROBE_B1,
    )?;

    let mut alice_fallback_session = alice
        .create_outbound_session(
            SessionConfig::version_1(),
            bob_pin.curve25519,
            bob_fallback.key,
        )
        .map_err(|_| OlmError::SessionCreate)?;
    let af = encrypt_persist(
        &mut store,
        &alice,
        ACCOUNT_ALICE,
        &mut alice_fallback_session,
        &bob_pin,
        &pickle_key,
        PERSIST_OUTBOUND_NEW,
        &alice_pin,
        &bob_pin,
        PROBE_AF,
    )?;
    let mut bob_fallback_session = inbound_prekey(
        &mut bob,
        &mut store,
        &alice_pin,
        &bob_pin,
        &af,
        PROBE_AF,
        &pickle_key,
    )?;
    let alice_fallback_session_id = alice_fallback_session.session_id();
    let bob_fallback_session_id = bob_fallback_session.session_id();
    let bf = encrypt_persist(
        &mut store,
        &bob,
        ACCOUNT_BOB,
        &mut bob_fallback_session,
        &alice_pin,
        &pickle_key,
        PERSIST_AFTER_REPLY,
        &bob_pin,
        &alice_pin,
        PROBE_BF,
    )?;
    decrypt_persist(
        &mut store,
        &alice,
        ACCOUNT_ALICE,
        &mut alice_fallback_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &bf,
        &bob_pin,
        &alice_pin,
        PROBE_BF,
    )?;

    drop(alice);
    drop(bob);
    drop(alice_session);
    drop(bob_session);
    drop(alice_fallback_session);
    drop(bob_fallback_session);
    drop(store);

    let mut store = CipherStore::open(&db_path, db_key.as_ref())?;
    let alice_pickle = store.load_account(ACCOUNT_ALICE)?.ok_or(OlmError::Store)?;
    let bob_pickle = store.load_account(ACCOUNT_BOB)?.ok_or(OlmError::Store)?;
    let alice_restored = restore_account(&alice_pickle, &pickle_key)?;
    let bob_restored = restore_account(&bob_pickle, &pickle_key)?;
    let alice_session_pickle = store
        .load_session(ACCOUNT_ALICE, &alice_otk_session_id)?
        .ok_or(OlmError::Store)?
        .pickle;
    let bob_session_pickle = store
        .load_session(ACCOUNT_BOB, &bob_otk_session_id)?
        .ok_or(OlmError::Store)?
        .pickle;

    let mut alice_session = restore_session(&alice_session_pickle, &pickle_key)?;
    let mut bob_session = restore_session(&bob_session_pickle, &pickle_key)?;
    let alice_fallback_pickle = store
        .load_session(ACCOUNT_ALICE, &alice_fallback_session_id)?
        .ok_or(OlmError::Store)?
        .pickle;
    let bob_fallback_pickle = store
        .load_session(ACCOUNT_BOB, &bob_fallback_session_id)?
        .ok_or(OlmError::Store)?
        .pickle;
    let mut alice_fallback_session = restore_session(&alice_fallback_pickle, &pickle_key)?;
    let mut bob_fallback_session = restore_session(&bob_fallback_pickle, &pickle_key)?;

    let a2 = encrypt_persist(
        &mut store,
        &alice_restored,
        ACCOUNT_ALICE,
        &mut alice_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &alice_pin,
        &bob_pin,
        PROBE_A2,
    )?;
    decrypt_persist(
        &mut store,
        &bob_restored,
        ACCOUNT_BOB,
        &mut bob_session,
        &alice_pin,
        &pickle_key,
        PERSIST_RESTORED_PEER,
        &a2,
        &alice_pin,
        &bob_pin,
        PROBE_A2,
    )?;
    let b2 = encrypt_persist(
        &mut store,
        &bob_restored,
        ACCOUNT_BOB,
        &mut bob_session,
        &alice_pin,
        &pickle_key,
        PERSIST_RESTORED_PEER,
        &bob_pin,
        &alice_pin,
        PROBE_B2,
    )?;
    decrypt_persist(
        &mut store,
        &alice_restored,
        ACCOUNT_ALICE,
        &mut alice_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &b2,
        &bob_pin,
        &alice_pin,
        PROBE_B2,
    )?;
    let af2 = encrypt_persist(
        &mut store,
        &alice_restored,
        ACCOUNT_ALICE,
        &mut alice_fallback_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &alice_pin,
        &bob_pin,
        PROBE_A2,
    )?;
    decrypt_persist(
        &mut store,
        &bob_restored,
        ACCOUNT_BOB,
        &mut bob_fallback_session,
        &alice_pin,
        &pickle_key,
        PERSIST_RESTORED_PEER,
        &af2,
        &alice_pin,
        &bob_pin,
        PROBE_A2,
    )?;
    let bf2 = encrypt_persist(
        &mut store,
        &bob_restored,
        ACCOUNT_BOB,
        &mut bob_fallback_session,
        &alice_pin,
        &pickle_key,
        PERSIST_RESTORED_PEER,
        &bob_pin,
        &alice_pin,
        PROBE_B2,
    )?;
    decrypt_persist(
        &mut store,
        &alice_restored,
        ACCOUNT_ALICE,
        &mut alice_fallback_session,
        &bob_pin,
        &pickle_key,
        PERSIST_AFTER_DECRYPT,
        &bf2,
        &bob_pin,
        &alice_pin,
        PROBE_B2,
    )?;

    Ok(RoundtripResult {
        ok: true,
        duration_ms: 0,
        messages_roundtripped: 8,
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
    use std::sync::atomic::{AtomicU64, Ordering};
    use store::MAX_SESSIONS_PER_CONTACT;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "mpc-olm-lib-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct TestEnv {
        _dir: TempDir,
        store: CipherStore,
        pickle_key: Zeroizing<[u8; PICKLE_KEY_LEN]>,
        db_key: Zeroizing<[u8; PICKLE_KEY_LEN]>,
        db_path: std::path::PathBuf,
    }

    impl TestEnv {
        fn new() -> Self {
            store::test_set_clock_skew(0);
            let dir = TempDir::new();
            let db_key = generate_pickle_key().expect("db key");
            let pickle_key = generate_pickle_key().expect("pickle key");
            let db_path = store::db_path(dir.path());
            let store = CipherStore::open(&db_path, db_key.as_ref()).expect("open");
            Self {
                _dir: dir,
                store,
                pickle_key,
                db_key,
                db_path,
            }
        }

        fn reopen(&mut self) {
            self.store = CipherStore::open(&self.db_path, self.db_key.as_ref()).expect("reopen");
        }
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

    fn tamper_signed_content(record: &str) -> String {
        let (mut obj, signatures) = strip_signatures(record).unwrap();
        obj.insert("key_id".to_string(), json_string("tampered-id"));
        obj.insert("signatures".to_string(), Value::Object(signatures));
        serde_json::to_string(&Value::Object(obj)).unwrap()
    }

    fn inbound(
        env: &mut TestEnv,
        bob: &mut Account,
        alice_pin: &PinnedIdentity,
        bob_pin: &PinnedIdentity,
        message: &OlmMessage,
        body: &[u8],
    ) -> Result<Session, OlmError> {
        inbound_prekey(
            bob,
            &mut env.store,
            alice_pin,
            bob_pin,
            message,
            body,
            &env.pickle_key,
        )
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
        let dir = TempDir::new();
        let vault = MemoryKeyVault::new();
        let result = run_local_roundtrip(vault.clone(), dir.path().to_string_lossy().into_owned())
            .expect("roundtrip");
        assert!(result.ok);
        assert_eq!(result.messages_roundtripped, 8);
        assert_eq!(result.accounts_created, 2);
        assert!(result.one_time_keys >= 2);
        assert_eq!(result.fallback_keys, 2);
        assert!(result.persisted);
        assert!(result.error_code.is_none());
        assert!(result.duration_ms < 60_000);
        assert!(!store::db_path(dir.path()).exists());
    }

    #[test]
    fn session_alice_to_bob_then_bob_to_alice() {
        let mut env = TestEnv::new();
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
        let mut bob_session =
            inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("inbound");
        let reply = encrypt_bound(&mut bob_session, &bob_pin, &alice_pin, PROBE_B1).expect("b1");
        assert!(matches!(reply, OlmMessage::Normal(_)));
        decrypt_bound(&mut alice_session, &reply, &bob_pin, &alice_pin, PROBE_B1)
            .expect("decrypt b");
    }

    #[test]
    fn subsequent_prekey_reuses_existing_session() {
        let mut env = TestEnv::new();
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
        let first = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        let session_id = match &first {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("expected prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &first, PROBE_A1).expect("first");
        let otks_after_first = bob.one_time_keys().len();
        let second = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A2).expect("a2");
        assert!(matches!(second, OlmMessage::PreKey(_)));
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &second, PROBE_A2).expect("reuse");
        assert_eq!(bob.one_time_keys().len(), otks_after_first);
        assert_eq!(env.store.receipt_count(&session_id).expect("receipts"), 2);
        assert_eq!(
            env.store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            1
        );
    }

    #[test]
    fn subsequent_prekey_rejects_wrong_sender() {
        let mut env = TestEnv::new();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (eve, _, _, _) = alice_and_bob();
        let eve_pin = verify_identity(&publish_identity(&eve, "eve").unwrap(), "eve").unwrap();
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
        let first = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &first, PROBE_A1).expect("first");
        let second = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A2).expect("a2");
        let rejected = inbound_prekey(
            &mut bob,
            &mut env.store,
            &eve_pin,
            &bob_pin,
            &second,
            PROBE_A2,
            &env.pickle_key,
        );
        assert!(matches!(rejected, Err(OlmError::IdentityMismatch)));

        let session_id = match &first {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        env.store
            .set_session_peer_curve(ACCOUNT_BOB, &session_id, &eve_pin.curve25519.to_base64())
            .expect("corrupt peer");
        let third = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_AF).expect("a3");
        let rejected_stored = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &third, PROBE_AF);
        assert!(matches!(rejected_stored, Err(OlmError::IdentityMismatch)));
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let mut env = TestEnv::new();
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
        let mut bob_session =
            inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("inbound");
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
        let tampered = tamper_signed_content(&record);
        assert!(matches!(
            verify_prekey(&tampered, &bob_pin, TYPE_OTK),
            Err(OlmError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_invalid_fallback_signature() {
        let (bob, _, _) = setup_account().expect("bob");
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        let (fallback_id, fallback_key) = first_public_fallback(&bob).expect("fallback");
        let record =
            publish_prekey(&bob, ACCOUNT_BOB, &fallback_id, fallback_key, TYPE_FALLBACK).unwrap();
        let tampered = tamper_signed_content(&record);
        assert!(matches!(
            verify_prekey(&tampered, &bob_pin, TYPE_FALLBACK),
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
    fn rejects_wrong_identity_on_received_prekey() {
        let mut env = TestEnv::new();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (eve, _, _, _) = alice_and_bob();
        let eve_pin = verify_identity(&publish_identity(&eve, "eve").unwrap(), "eve").unwrap();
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
        let before = bob.one_time_keys().len();
        let rejected = inbound_prekey(
            &mut bob,
            &mut env.store,
            &eve_pin,
            &bob_pin,
            &prekey,
            PROBE_A1,
            &env.pickle_key,
        );
        assert!(matches!(rejected, Err(OlmError::IdentityMismatch)));
        assert_eq!(bob.one_time_keys().len(), before);
    }

    #[test]
    fn rejects_wrong_sender_recipient_binding() {
        let mut env = TestEnv::new();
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
        let payload = bind_plaintext(&bob_pin, &alice_pin, PROBE_A1).expect("swapped bind");
        let prekey = encrypt(&mut alice_session, &payload).expect("encrypt");
        let before = bob.one_time_keys().len();
        let rejected = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1);
        assert!(matches!(rejected, Err(OlmError::IdentityMismatch)));
        assert_eq!(bob.one_time_keys().len(), before);
        assert!(!env
            .store
            .is_seen(&match &prekey {
                OlmMessage::PreKey(p) => p.session_id(),
                OlmMessage::Normal(_) => panic!("prekey"),
            })
            .expect("seen"));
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

    fn signed_valid_until(record: &str) -> u64 {
        let (obj, _) = strip_signatures(record).unwrap();
        field_str(&obj, "valid_until")
            .unwrap()
            .parse()
            .expect("valid_until")
    }

    #[test]
    fn rejects_expired_valid_until() {
        let (bob, _, _) = setup_account().expect("bob");
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        let (otk_id, otk_key) = first_public_otk(&bob).expect("otk");
        let record = publish_prekey(&bob, ACCOUNT_BOB, &otk_id, otk_key, TYPE_OTK).unwrap();
        let until = signed_valid_until(&record);
        assert!(
            until > unix_now(),
            "OTK valid_until must be a real timestamp"
        );
        assert!(until - unix_now() <= OTK_VALID_SECS + 5, "OTK TTL is 24h");
        assert!(verify_prekey_at(&record, &bob_pin, TYPE_OTK, until - 1).is_ok());
        assert!(matches!(
            verify_prekey_at(&record, &bob_pin, TYPE_OTK, until),
            Err(OlmError::Expired)
        ));
        assert!(matches!(
            verify_prekey_at(&record, &bob_pin, TYPE_OTK, until + 1),
            Err(OlmError::Expired)
        ));
        let (fallback_id, fallback_key) = first_public_fallback(&bob).expect("fallback");
        let fallback =
            publish_prekey(&bob, ACCOUNT_BOB, &fallback_id, fallback_key, TYPE_FALLBACK).unwrap();
        let fallback_until = signed_valid_until(&fallback);
        assert!(fallback_until > unix_now());
        assert!(
            fallback_until - unix_now() >= FALLBACK_VALID_SECS - 5,
            "fallback TTL is 7 days"
        );
        let none = publish_prekey_until(
            &bob,
            ACCOUNT_BOB,
            &otk_id,
            otk_key,
            TYPE_OTK,
            VALID_UNTIL_NONE,
        )
        .unwrap();
        assert!(verify_prekey_at(&none, &bob_pin, TYPE_OTK, until + 1).is_ok());
    }

    #[test]
    fn rejects_fallback_prekey_replay_after_session_removed() {
        let mut env = TestEnv::new();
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
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        let bob_session = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF)
            .expect("first inbound");
        drop(bob_session);
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop session");
        let replayed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF);
        assert!(matches!(replayed, Err(OlmError::Replay)));
    }

    #[test]
    fn replay_rejected_after_reopen() {
        let mut env = TestEnv::new();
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
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("first");
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop");
        env.reopen();
        let mut bob_restored = restore_account(
            &env.store
                .load_account(ACCOUNT_BOB)
                .unwrap()
                .expect("bob pickle"),
            &env.pickle_key,
        )
        .expect("restore bob");
        let replayed = inbound(
            &mut env,
            &mut bob_restored,
            &alice_pin,
            &bob_pin,
            &prekey,
            PROBE_A1,
        );
        assert!(matches!(replayed, Err(OlmError::Replay)));
    }

    #[test]
    fn failed_initial_decrypt_does_not_consume_otk() {
        let mut env = TestEnv::new();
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
        let (msg_type, mut ciphertext) = prekey.to_parts();
        let idx = ciphertext.len() / 2;
        ciphertext[idx] ^= 0xff;
        let before = bob.one_time_keys().len();
        let rejected = match OlmMessage::from_parts(msg_type, &ciphertext) {
            Err(_) => true,
            Ok(tampered) => inbound(
                &mut env, &mut bob, &alice_pin, &bob_pin, &tampered, PROBE_A1,
            )
            .is_err(),
        };
        assert!(rejected);
        assert_eq!(bob.one_time_keys().len(), before);
        assert_eq!(env.store.seen_count().expect("seen"), 0);
    }

    #[test]
    fn fail_mid_write_does_not_leave_inconsistent_state_or_consume_otk() {
        let mut env = TestEnv::new();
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
        let first = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &first, PROBE_A1).expect("first");
        let otks_after_first = bob.one_time_keys().len();

        let (otk2_id, otk2_key) = first_public_otk(&bob).expect("otk2");
        let otk2 = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &otk2_id, otk2_key, TYPE_OTK).unwrap(),
            &bob_pin,
            TYPE_OTK,
        )
        .unwrap();
        let mut alice_session2 = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk2.key)
            .expect("outbound2");
        let second =
            encrypt_bound(&mut alice_session2, &alice_pin, &bob_pin, PROBE_A2).expect("a2");
        let second_id = match &second {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        env.store.fail_next_commit();
        let failed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &second, PROBE_A2);
        assert!(matches!(failed, Err(OlmError::Store)));
        assert_eq!(bob.one_time_keys().len(), otks_after_first);
        assert!(!env.store.is_seen(&second_id).expect("not seen"));

        env.reopen();
        let bob_restored = restore_account(
            &env.store.load_account(ACCOUNT_BOB).unwrap().expect("bob"),
            &env.pickle_key,
        )
        .expect("restore");
        assert_eq!(bob_restored.one_time_keys().len(), otks_after_first);
        assert!(!env
            .store
            .is_seen(&second_id)
            .expect("not seen after reopen"));
        assert_eq!(
            env.store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            1
        );
    }

    #[test]
    fn session_limit_drops_oldest_keeps_replay_ids() {
        let mut env = TestEnv::new();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let mut first_id = String::new();
        let mut first_prekey: Option<OlmMessage> = None;
        for i in 0..MAX_SESSIONS_PER_CONTACT + 1 {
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
            let prekey =
                encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("enc");
            if i == 0 {
                first_id = match &prekey {
                    OlmMessage::PreKey(p) => p.session_id(),
                    OlmMessage::Normal(_) => panic!("prekey"),
                };
            }
            inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("inbound");
            if i == 0 {
                first_prekey = Some(prekey);
            }
        }
        assert_eq!(
            env.store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            MAX_SESSIONS_PER_CONTACT
        );
        assert_eq!(
            env.store.seen_count().expect("seen"),
            MAX_SESSIONS_PER_CONTACT + 1
        );
        assert!(env
            .store
            .load_session(ACCOUNT_BOB, &first_id)
            .expect("load")
            .is_none());
        let replayed = inbound(
            &mut env,
            &mut bob,
            &alice_pin,
            &bob_pin,
            first_prekey.as_ref().unwrap(),
            PROBE_A1,
        );
        assert!(matches!(replayed, Err(OlmError::Replay)));
    }

    #[test]
    fn pin_survives_reopen_and_blocks_identity_swap() {
        let mut env = TestEnv::new();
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
        let first = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &first, PROBE_A1).expect("first");
        env.reopen();
        let loaded = env
            .store
            .load_pin(ACCOUNT_ALICE)
            .expect("load pin")
            .expect("pin present");
        assert_eq!(loaded.ed25519, alice_pin.ed25519.to_base64());
        assert_eq!(loaded.curve25519, alice_pin.curve25519.to_base64());

        let (eve, _, _, _) = alice_and_bob();
        let eve_as_alice = PinnedIdentity {
            account_id: ACCOUNT_ALICE.to_string(),
            ed25519: eve.ed25519_key(),
            curve25519: eve.curve25519_key(),
        };
        let (otk2_id, otk2_key) = first_public_otk(&bob).expect("otk2");
        let otk2 = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &otk2_id, otk2_key, TYPE_OTK).unwrap(),
            &bob_pin,
            TYPE_OTK,
        )
        .unwrap();
        let mut eve_session = eve
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk2.key)
            .expect("eve outbound");
        let swapped =
            encrypt_bound(&mut eve_session, &eve_as_alice, &bob_pin, PROBE_A2).expect("eve");
        let before = bob.one_time_keys().len();
        let rejected = inbound(
            &mut env,
            &mut bob,
            &eve_as_alice,
            &bob_pin,
            &swapped,
            PROBE_A2,
        );
        assert!(matches!(rejected, Err(OlmError::IdentityMismatch)));
        assert_eq!(bob.one_time_keys().len(), before);
    }

    #[test]
    fn deleting_seen_record_does_not_reopen_replay() {
        let mut env = TestEnv::new();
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
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("first");
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop session");
        env.store.delete_seen(&session_id).expect("drop seen");
        let replayed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1);
        assert!(matches!(replayed, Err(OlmError::Store)));
        assert!(env
            .store
            .load_session(ACCOUNT_BOB, &session_id)
            .expect("load")
            .is_none());

        env.store.drop_seen_table().expect("drop table");
        let replayed_table = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1);
        assert!(matches!(replayed_table, Err(OlmError::Store)));
    }

    #[test]
    fn rejects_identity_swap_on_fallback() {
        let (bob, _, _) = setup_account().expect("bob");
        let (eve, _, _) = setup_account().expect("eve");
        let bob_pin =
            verify_identity(&publish_identity(&bob, ACCOUNT_BOB).unwrap(), ACCOUNT_BOB).unwrap();
        let (eve_fb_id, eve_fb_key) = first_public_fallback(&eve).expect("eve fallback");
        let eve_as_bob =
            publish_prekey(&eve, ACCOUNT_BOB, &eve_fb_id, eve_fb_key, TYPE_FALLBACK).unwrap();
        assert!(matches!(
            verify_prekey(&eve_as_bob, &bob_pin, TYPE_FALLBACK),
            Err(OlmError::IdentityMismatch)
        ));
        let eve_as_eve =
            publish_prekey(&eve, "eve", &eve_fb_id, eve_fb_key, TYPE_FALLBACK).unwrap();
        assert!(matches!(
            verify_prekey(&eve_as_eve, &bob_pin, TYPE_FALLBACK),
            Err(OlmError::IdentityMismatch)
        ));
    }

    #[test]
    fn replay_of_existing_session_reuses_and_does_not_create_another() {
        let mut env = TestEnv::new();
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
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("first");
        let otks = bob.one_time_keys().len();
        let replayed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1);
        assert!(
            matches!(replayed, Err(OlmError::Decrypt) | Err(OlmError::Replay)),
            "duplicate PreKey with the session still present must not open a second session"
        );
        assert_eq!(bob.one_time_keys().len(), otks);
        assert_eq!(
            env.store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            1
        );
    }

    #[test]
    fn fallback_replay_rejected_after_reopen() {
        let mut env = TestEnv::new();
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
            .expect("outbound");
        let prekey = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_AF).expect("af");
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF).expect("first");
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop");
        env.reopen();
        let mut bob_restored = restore_account(
            &env.store
                .load_account(ACCOUNT_BOB)
                .unwrap()
                .expect("bob pickle"),
            &env.pickle_key,
        )
        .expect("restore bob");
        let replayed = inbound(
            &mut env,
            &mut bob_restored,
            &alice_pin,
            &bob_pin,
            &prekey,
            PROBE_AF,
        );
        assert!(matches!(replayed, Err(OlmError::Replay)));
    }

    #[test]
    fn fail_closed_when_database_exists_without_key() {
        let dir = TempDir::new();
        let vault = MemoryKeyVault::new();
        let (store, _, _) = open_store(vault.as_ref(), dir.path()).expect("first use");
        drop(store);
        assert!(store::db_file_exists(dir.path()));
        vault.wipe().expect("wipe keys");
        assert!(matches!(
            open_store(vault.as_ref(), dir.path()),
            Err(OlmError::MissingDbKey)
        ));
        assert!(store::db_file_exists(dir.path()));
        assert!(vault.peek_db_key().unwrap().is_none());
    }

    #[test]
    fn fail_closed_when_key_exists_without_database() {
        let dir = TempDir::new();
        let vault = MemoryKeyVault::new();
        let _ = vault.get_or_create_db_key().expect("db key");
        let _ = vault.get_or_create_pickle_key().expect("pickle key");
        assert!(!store::db_file_exists(dir.path()));
        assert!(matches!(
            open_store(vault.as_ref(), dir.path()),
            Err(OlmError::Store)
        ));
        assert!(!store::db_file_exists(dir.path()));
        assert!(vault.peek_db_key().unwrap().is_some());
        assert!(vault.peek_pickle_key().unwrap().is_some());
    }

    #[test]
    fn trigger_between_writes_does_not_leave_partial_inbound_state() {
        let mut env = TestEnv::new();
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
        let first = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("a1");
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &first, PROBE_A1).expect("first");
        let otks_after_first = bob.one_time_keys().len();
        let pin_after_first = env.store.pin_count().expect("pins");

        let (otk2_id, otk2_key) = first_public_otk(&bob).expect("otk2");
        let otk2 = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &otk2_id, otk2_key, TYPE_OTK).unwrap(),
            &bob_pin,
            TYPE_OTK,
        )
        .unwrap();
        let mut alice_session2 = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk2.key)
            .expect("outbound2");
        let second =
            encrypt_bound(&mut alice_session2, &alice_pin, &bob_pin, PROBE_A2).expect("a2");
        let second_id = match &second {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        env.store
            .inject_abort_after_insert("seen_sessions")
            .expect("trigger");
        let failed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &second, PROBE_A2);
        env.store.clear_injected_abort().expect("clear");
        assert!(matches!(failed, Err(OlmError::Store)));
        assert_eq!(bob.one_time_keys().len(), otks_after_first);
        assert!(!env.store.is_seen(&second_id).expect("not seen"));
        assert_eq!(env.store.receipt_count(&second_id).expect("receipts"), 0);
        assert_eq!(env.store.pin_count().expect("pins"), pin_after_first);
        assert_eq!(
            env.store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            1
        );
    }

    #[test]
    fn concurrent_prekeys_leave_consistent_state() {
        let env = TestEnv::new();
        let (alice, bob, alice_pin, bob_pin) = alice_and_bob();
        let mut messages = Vec::new();
        let otks: Vec<_> = bob.one_time_keys().into_iter().take(2).collect();
        assert_eq!(otks.len(), 2);
        for (otk_id, otk_key) in otks {
            let otk = verify_prekey(
                &publish_prekey(&bob, ACCOUNT_BOB, &otk_id.to_base64(), otk_key, TYPE_OTK).unwrap(),
                &bob_pin,
                TYPE_OTK,
            )
            .unwrap();
            let mut alice_session = alice
                .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, otk.key)
                .expect("outbound");
            let prekey =
                encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_A1).expect("enc");
            messages.push(prekey);
        }
        let (live_otks, live_fbs) = unpublished_prekeys(&bob);
        let mut store = env.store;
        store
            .persist_account_keys(
                ACCOUNT_BOB,
                &persist_account(&bob, &env.pickle_key),
                &live_otks,
                &live_fbs,
            )
            .expect("persist bob");
        drop(store);
        let path = env.db_path.clone();
        let db_key = env.db_key.clone();
        let pickle_key = env.pickle_key.clone();
        std::thread::scope(|scope| {
            for message in &messages {
                let path = path.clone();
                let db_key = db_key.clone();
                let pickle_key = pickle_key.clone();
                let alice_pin = alice_pin.clone();
                let bob_pin = bob_pin.clone();
                scope.spawn(move || {
                    let mut store = CipherStore::open(&path, db_key.as_ref()).expect("open");
                    let mut scratch = Account::new();
                    inbound_prekey(
                        &mut scratch,
                        &mut store,
                        &alice_pin,
                        &bob_pin,
                        message,
                        PROBE_A1,
                        &pickle_key,
                    )
                    .expect("inbound");
                });
            }
        });
        let store = CipherStore::open(&env.db_path, env.db_key.as_ref()).expect("reopen");
        assert_eq!(
            store
                .session_count(ACCOUNT_BOB, ACCOUNT_ALICE)
                .expect("sessions"),
            2
        );
        assert_eq!(store.seen_count().expect("seen"), 2);
        assert_eq!(store.pin_count().expect("pins"), 1);
        let bob_db = restore_account(
            &store.load_account(ACCOUNT_BOB).unwrap().expect("bob"),
            &env.pickle_key,
        )
        .expect("restore");
        assert_eq!(
            bob_db.one_time_keys().len(),
            OTK_COUNT as usize - 2,
            "two connections must each consume one OTK against the database, not a stale in-memory copy"
        );
    }

    #[test]
    fn fallback_replay_rejected_after_retention_window_while_fallback_held() {
        let mut env = TestEnv::new();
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
            .expect("outbound");
        let prekey = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_AF).expect("af");
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF).expect("first");
        assert!(env.store.held_prekey_count(ACCOUNT_BOB).expect("held") >= 1);
        store::test_set_clock_skew(store::SEEN_RETENTION_SECS as i64 + 60);
        env.store.prune_now().expect("prune");
        assert!(
            env.store.is_seen(&session_id).expect("kept"),
            "anti-replay must survive the 7-day window while the fallback key is still held"
        );
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop session");
        let replayed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF);
        assert!(matches!(replayed, Err(OlmError::Replay)));
        store::test_set_clock_skew(0);
    }

    #[test]
    fn fallback_replay_rejected_after_keys_published_and_retention_window() {
        let mut env = TestEnv::new();
        let (alice, mut bob, alice_pin, bob_pin) = alice_and_bob();
        let (fallback_id, fallback_key) = first_public_fallback(&bob).expect("fallback");
        let fallback = verify_prekey(
            &publish_prekey(&bob, ACCOUNT_BOB, &fallback_id, fallback_key, TYPE_FALLBACK).unwrap(),
            &bob_pin,
            TYPE_FALLBACK,
        )
        .unwrap();
        let (otks, fbs) = unpublished_prekeys(&bob);
        env.store
            .persist_account_keys(
                ACCOUNT_BOB,
                &persist_account(&bob, &env.pickle_key),
                &otks,
                &fbs,
            )
            .expect("register prekeys");
        bob.mark_keys_as_published();
        assert!(bob.one_time_keys().is_empty());
        assert!(bob.fallback_key().is_empty());
        let (empty_otks, empty_fbs) = unpublished_prekeys(&bob);
        env.store
            .persist_account_keys(
                ACCOUNT_BOB,
                &persist_account(&bob, &env.pickle_key),
                &empty_otks,
                &empty_fbs,
            )
            .expect("persist published pickle");
        assert!(
            env.store.held_prekey_count(ACCOUNT_BOB).expect("held") >= 1,
            "published keys must stay in prekeys"
        );
        let mut alice_session = alice
            .create_outbound_session(SessionConfig::version_1(), bob_pin.curve25519, fallback.key)
            .expect("outbound");
        let prekey = encrypt_bound(&mut alice_session, &alice_pin, &bob_pin, PROBE_AF).expect("af");
        let session_id = match &prekey {
            OlmMessage::PreKey(p) => p.session_id(),
            OlmMessage::Normal(_) => panic!("prekey"),
        };
        inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF).expect("first");
        store::test_set_clock_skew(store::SEEN_RETENTION_SECS as i64 + 60);
        env.store.prune_now().expect("prune");
        assert!(
            env.store.is_seen(&session_id).expect("kept"),
            "anti-replay must survive publish + 7-day window while the fallback is still held"
        );
        env.store
            .delete_session(ACCOUNT_BOB, &session_id)
            .expect("drop session");
        let replayed = inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_AF);
        assert!(matches!(replayed, Err(OlmError::Replay)));
        store::test_set_clock_skew(0);
    }

    #[test]
    fn encrypt_decrypt_fail_when_session_missing_from_store() {
        let mut env = TestEnv::new();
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
        let mut bob_session =
            inbound(&mut env, &mut bob, &alice_pin, &bob_pin, &prekey, PROBE_A1).expect("inbound");
        let sid = bob_session.session_id();
        env.store
            .delete_session(ACCOUNT_BOB, &sid)
            .expect("drop session");
        let encrypt_err = encrypt_persist(
            &mut env.store,
            &bob,
            ACCOUNT_BOB,
            &mut bob_session,
            &alice_pin,
            &env.pickle_key,
            PERSIST_AFTER_REPLY,
            &bob_pin,
            &alice_pin,
            PROBE_B1,
        );
        assert!(matches!(encrypt_err, Err(OlmError::Store)));
        assert!(env
            .store
            .load_session(ACCOUNT_BOB, &sid)
            .expect("load")
            .is_none());
        let decrypt_err = decrypt_persist(
            &mut env.store,
            &bob,
            ACCOUNT_BOB,
            &mut bob_session,
            &alice_pin,
            &env.pickle_key,
            PERSIST_AFTER_DECRYPT,
            &prekey,
            &alice_pin,
            &bob_pin,
            PROBE_A1,
        );
        assert!(matches!(decrypt_err, Err(OlmError::Store)));
        assert!(env
            .store
            .load_session(ACCOUNT_BOB, &sid)
            .expect("load")
            .is_none());
    }
}
