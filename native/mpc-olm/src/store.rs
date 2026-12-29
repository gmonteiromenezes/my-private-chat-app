//! SQLCipher store for encrypted Olm pickles and protocol state.
//!
//! The database key never appears in errors or logs. Pickles stored here are
//! already encrypted with `AccountPickle.encrypt` / `SessionPickle.encrypt`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use zeroize::Zeroize;

use crate::OlmError;

/// Probe database file name inside the native no-backup directory.
pub const DB_FILENAME: &str = "mpc-olm-probe.sqlite";

/// Prototype cap until the pre-key ADR. Matrix recommends at least four
/// sessions per contact; extra sessions are dropped oldest-first. Anti-replay
/// `session_id` rows are never deleted with them.
pub const MAX_SESSIONS_PER_CONTACT: usize = 4;

/// SQLCipher 4.20 shipped by `sqlcipher-src` 420 via rusqlite 0.42
/// (RUSTSEC-2026-0502; the ADR named rusqlite 0.41 / SQLCipher 4.19).
pub const EXPECTED_CIPHER_VERSION_PREFIX: &str = "4.20.";

/// Crypto provider compiled into this SQLCipher (`bundled-sqlcipher-vendored-openssl`).
pub const EXPECTED_CIPHER_PROVIDER: &str = "openssl";

const KEY_LEN: usize = 32;

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// One atomic persist of account (OTK consumption), session, optional pin,
/// anti-replay id and inbound receipt.
pub struct PersistOp<'a> {
    pub account_id: &'a str,
    pub account_pickle: &'a str,
    pub session_id: &'a str,
    pub peer_account_id: &'a str,
    pub peer_curve25519: &'a str,
    pub peer_ed25519: &'a str,
    pub session_pickle: &'a str,
    pub pin: Option<(&'a str, &'a str, &'a str)>,
    pub mark_seen: bool,
    pub inbound_receipt: bool,
    pub enforce_session_limit: bool,
}

#[derive(Clone, Debug)]
pub struct StoredSession {
    #[allow(dead_code)]
    pub session_id: String,
    pub owner_account_id: String,
    pub peer_account_id: String,
    pub peer_curve25519: String,
    pub peer_ed25519: String,
    pub pickle: String,
}

pub struct CipherStore {
    conn: Connection,
    #[cfg(test)]
    fail_before_commit: bool,
}

impl CipherStore {
    /// Open an encrypted database. Refuses to proceed without a 32-byte key,
    /// without SQLCipher, or with the wrong key. Reads before any write.
    pub fn open(path: &Path, key: &[u8]) -> Result<Self, OlmError> {
        if key.len() != KEY_LEN {
            return Err(OlmError::MissingDbKey);
        }
        let mut key_arr = [0u8; KEY_LEN];
        key_arr.copy_from_slice(key);

        let conn = Connection::open(path).map_err(|_| OlmError::Store)?;
        apply_sqlcipher_key(&conn, &key_arr)?;
        key_arr.zeroize();

        let version = pragma_string(&conn, "cipher_version");
        if !cipher_version_is_expected(&version) {
            return Err(OlmError::CipherVersion);
        }
        let provider = pragma_string(&conn, "cipher_provider");
        if !cipher_provider_is_expected(&provider) {
            return Err(OlmError::CipherVersion);
        }

        conn.execute_batch("PRAGMA cipher_plaintext_header_size = 0;")
            .map_err(|_| OlmError::Store)?;

        conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| OlmError::WrongDbKey)?;

        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| OlmError::Store)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = DELETE;")
            .map_err(|_| OlmError::Store)?;

        migrate(&conn)?;

        Ok(Self {
            conn,
            #[cfg(test)]
            fail_before_commit: false,
        })
    }

    #[cfg(test)]
    pub fn cipher_version(&self) -> Result<String, OlmError> {
        Ok(pragma_string(&self.conn, "cipher_version"))
    }

    #[cfg(test)]
    pub fn cipher_provider(&self) -> Result<String, OlmError> {
        Ok(pragma_string(&self.conn, "cipher_provider"))
    }

    #[cfg(test)]
    pub fn fail_next_commit(&mut self) {
        self.fail_before_commit = true;
    }

    fn take_fail_flag(&mut self) -> bool {
        #[cfg(test)]
        {
            let flag = self.fail_before_commit;
            self.fail_before_commit = false;
            flag
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    pub fn persist(&mut self, op: PersistOp<'_>) -> Result<(), OlmError> {
        let fail = self.take_fail_flag();
        let tx = self.conn.transaction().map_err(|_| OlmError::Store)?;
        persist_in_tx(&tx, &op)?;
        if fail {
            return Err(OlmError::Store);
        }
        tx.commit().map_err(|_| OlmError::Store)?;
        Ok(())
    }

    pub fn load_account(&self, account_id: &str) -> Result<Option<String>, OlmError> {
        self.conn
            .query_row(
                "SELECT pickle FROM accounts WHERE account_id = ?1",
                params![account_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| OlmError::Store)
    }

    pub fn load_session(
        &self,
        owner_id: &str,
        session_id: &str,
    ) -> Result<Option<StoredSession>, OlmError> {
        self.conn
            .query_row(
                "SELECT session_id, owner_account_id, peer_account_id, peer_curve25519, peer_ed25519, pickle
                 FROM sessions WHERE owner_account_id = ?1 AND session_id = ?2",
                params![owner_id, session_id],
                |row| {
                    Ok(StoredSession {
                        session_id: row.get(0)?,
                        owner_account_id: row.get(1)?,
                        peer_account_id: row.get(2)?,
                        peer_curve25519: row.get(3)?,
                        peer_ed25519: row.get(4)?,
                        pickle: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|_| OlmError::Store)
    }

    pub fn is_seen(&self, session_id: &str) -> Result<bool, OlmError> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM seen_sessions WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .map_err(|_| OlmError::Store)?;
        Ok(n > 0)
    }

    #[cfg(test)]
    pub fn delete_session(&mut self, owner_id: &str, session_id: &str) -> Result<(), OlmError> {
        self.conn
            .execute(
                "DELETE FROM sessions WHERE owner_account_id = ?1 AND session_id = ?2",
                params![owner_id, session_id],
            )
            .map_err(|_| OlmError::Store)?;
        Ok(())
    }

    #[cfg(test)]
    pub fn session_count(&self, owner: &str, peer: &str) -> Result<usize, OlmError> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE owner_account_id = ?1 AND peer_account_id = ?2",
                params![owner, peer],
                |row| row.get(0),
            )
            .map_err(|_| OlmError::Store)?;
        usize::try_from(n).map_err(|_| OlmError::Store)
    }

    #[cfg(test)]
    pub fn seen_count(&self) -> Result<usize, OlmError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM seen_sessions", [], |row| row.get(0))
            .map_err(|_| OlmError::Store)?;
        usize::try_from(n).map_err(|_| OlmError::Store)
    }

    #[cfg(test)]
    pub fn receipt_count(&self, session_id: &str) -> Result<usize, OlmError> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM inbound_receipts WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .map_err(|_| OlmError::Store)?;
        usize::try_from(n).map_err(|_| OlmError::Store)
    }

    #[cfg(test)]
    pub fn set_session_peer_curve(
        &mut self,
        owner_id: &str,
        session_id: &str,
        curve: &str,
    ) -> Result<(), OlmError> {
        let n = self
            .conn
            .execute(
                "UPDATE sessions SET peer_curve25519 = ?1
                 WHERE owner_account_id = ?2 AND session_id = ?3",
                params![curve, owner_id, session_id],
            )
            .map_err(|_| OlmError::Store)?;
        if n == 0 {
            Err(OlmError::Store)
        } else {
            Ok(())
        }
    }
}

pub fn db_path(dir: &Path) -> PathBuf {
    dir.join(DB_FILENAME)
}

pub fn remove_db_files(dir: &Path) -> Result<(), OlmError> {
    let names = [
        DB_FILENAME.to_string(),
        format!("{DB_FILENAME}-wal"),
        format!("{DB_FILENAME}-shm"),
        format!("{DB_FILENAME}-journal"),
    ];
    let mut failed = false;
    for name in names {
        let path = dir.join(name);
        if path.exists() && std::fs::remove_file(&path).is_err() {
            failed = true;
        }
    }
    if failed {
        Err(OlmError::Store)
    } else {
        Ok(())
    }
}

pub fn cipher_version_is_expected(version: &str) -> bool {
    let version = version.trim();
    !version.is_empty() && version.starts_with(EXPECTED_CIPHER_VERSION_PREFIX)
}

pub fn cipher_provider_is_expected(provider: &str) -> bool {
    provider
        .trim()
        .eq_ignore_ascii_case(EXPECTED_CIPHER_PROVIDER)
}

fn pragma_string(conn: &Connection, name: &str) -> String {
    conn.pragma_query_value(None, name, |row| row.get::<_, Option<String>>(0))
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn apply_sqlcipher_key(conn: &Connection, key: &[u8; KEY_LEN]) -> Result<(), OlmError> {
    let mut hex = String::with_capacity(KEY_LEN * 2);
    for byte in key {
        hex.push(HEX[(byte >> 4) as usize]);
        hex.push(HEX[(byte & 0x0f) as usize]);
    }
    let mut pragma = String::from("PRAGMA key = \"x'");
    pragma.push_str(&hex);
    pragma.push_str("'\";");
    hex.zeroize();
    let result = conn.execute_batch(&pragma);
    pragma.zeroize();
    result.map_err(|_| OlmError::WrongDbKey)
}

fn migrate(conn: &Connection) -> Result<(), OlmError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_meta (
            k TEXT PRIMARY KEY NOT NULL,
            v TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS accounts (
            account_id TEXT PRIMARY KEY NOT NULL,
            pickle TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            owner_account_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            peer_account_id TEXT NOT NULL,
            peer_curve25519 TEXT NOT NULL,
            peer_ed25519 TEXT NOT NULL,
            pickle TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (owner_account_id, session_id)
        );
        CREATE TABLE IF NOT EXISTS seen_sessions (
            session_id TEXT PRIMARY KEY NOT NULL,
            peer_account_id TEXT NOT NULL,
            seen_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pinned_identities (
            account_id TEXT PRIMARY KEY NOT NULL,
            ed25519 TEXT NOT NULL,
            curve25519 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS inbound_receipts (
            session_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            PRIMARY KEY (session_id, seq)
        );
        INSERT OR IGNORE INTO schema_meta (k, v) VALUES ('version', '1');
        ",
    )
    .map_err(|_| OlmError::Store)
}

fn persist_in_tx(tx: &Transaction<'_>, op: &PersistOp<'_>) -> Result<(), OlmError> {
    tx.execute(
        "INSERT INTO accounts (account_id, pickle) VALUES (?1, ?2)
         ON CONFLICT(account_id) DO UPDATE SET pickle = excluded.pickle",
        params![op.account_id, op.account_pickle],
    )
    .map_err(|_| OlmError::Store)?;

    let exists: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE owner_account_id = ?1 AND session_id = ?2",
            params![op.account_id, op.session_id],
            |row| row.get(0),
        )
        .map_err(|_| OlmError::Store)?;
    if exists == 0 && op.enforce_session_limit {
        enforce_session_limit(tx, op.account_id, op.peer_account_id)?;
    }

    let now = unix_now() as i64;
    tx.execute(
        "INSERT INTO sessions (
            owner_account_id, session_id, peer_account_id,
            peer_curve25519, peer_ed25519, pickle, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(owner_account_id, session_id) DO UPDATE SET
            pickle = excluded.pickle,
            peer_account_id = excluded.peer_account_id,
            peer_curve25519 = excluded.peer_curve25519,
            peer_ed25519 = excluded.peer_ed25519",
        params![
            op.account_id,
            op.session_id,
            op.peer_account_id,
            op.peer_curve25519,
            op.peer_ed25519,
            op.session_pickle,
            now
        ],
    )
    .map_err(|_| OlmError::Store)?;

    if op.mark_seen {
        tx.execute(
            "INSERT OR IGNORE INTO seen_sessions (session_id, peer_account_id, seen_at)
             VALUES (?1, ?2, ?3)",
            params![op.session_id, op.peer_account_id, now],
        )
        .map_err(|_| OlmError::Store)?;
    }

    if let Some((account_id, ed25519, curve25519)) = op.pin {
        pin_identity(tx, account_id, ed25519, curve25519)?;
    }

    if op.inbound_receipt {
        let next_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM inbound_receipts WHERE session_id = ?1",
                params![op.session_id],
                |row| row.get(0),
            )
            .map_err(|_| OlmError::Store)?;
        tx.execute(
            "INSERT INTO inbound_receipts (session_id, seq) VALUES (?1, ?2)",
            params![op.session_id, next_seq],
        )
        .map_err(|_| OlmError::Store)?;
    }
    Ok(())
}

fn pin_identity(
    tx: &Transaction<'_>,
    account_id: &str,
    ed25519: &str,
    curve25519: &str,
) -> Result<(), OlmError> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT ed25519, curve25519 FROM pinned_identities WHERE account_id = ?1",
            params![account_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| OlmError::Store)?;
    match existing {
        None => {
            tx.execute(
                "INSERT INTO pinned_identities (account_id, ed25519, curve25519)
                 VALUES (?1, ?2, ?3)",
                params![account_id, ed25519, curve25519],
            )
            .map_err(|_| OlmError::Store)?;
            Ok(())
        }
        Some((ed, curve)) if ed == ed25519 && curve == curve25519 => Ok(()),
        Some(_) => Err(OlmError::IdentityMismatch),
    }
}

fn enforce_session_limit(tx: &Transaction<'_>, owner: &str, peer: &str) -> Result<(), OlmError> {
    loop {
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM sessions
                 WHERE owner_account_id = ?1 AND peer_account_id = ?2",
                params![owner, peer],
                |row| row.get(0),
            )
            .map_err(|_| OlmError::Store)?;
        if count < MAX_SESSIONS_PER_CONTACT as i64 {
            break;
        }
        tx.execute(
            "DELETE FROM sessions WHERE rowid = (
                SELECT MIN(rowid) FROM sessions
                WHERE owner_account_id = ?1 AND peer_account_id = ?2
            )",
            params![owner, peer],
        )
        .map_err(|_| OlmError::Store)?;
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "mpc-olm-store-{}-{}",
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

    fn key(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    fn dummy_op<'a>(account: &'a str, session: &'a str, pickle: &'a str) -> PersistOp<'a> {
        PersistOp {
            account_id: account,
            account_pickle: pickle,
            session_id: session,
            peer_account_id: "peer",
            peer_curve25519: "curve",
            peer_ed25519: "ed",
            session_pickle: pickle,
            pin: None,
            mark_seen: true,
            inbound_receipt: true,
            enforce_session_limit: true,
        }
    }

    #[test]
    fn open_without_key_fails() {
        let dir = TempDir::new();
        let path = db_path(dir.path());
        assert!(matches!(
            CipherStore::open(&path, &[]),
            Err(OlmError::MissingDbKey)
        ));
        assert!(matches!(
            CipherStore::open(&path, &[1, 2, 3]),
            Err(OlmError::MissingDbKey)
        ));
        assert!(!path.exists());
    }

    #[test]
    fn open_with_wrong_key_fails() {
        let dir = TempDir::new();
        let path = db_path(dir.path());
        let store = CipherStore::open(&path, &key(1)).expect("open");
        drop(store);
        assert!(matches!(
            CipherStore::open(&path, &key(2)),
            Err(OlmError::WrongDbKey)
        ));
    }

    #[test]
    fn unencrypted_sqlite_file_fails_with_key() {
        let dir = TempDir::new();
        let path = db_path(dir.path());
        {
            let conn = Connection::open(&path).expect("plain open");
            conn.execute("CREATE TABLE t (id INTEGER)", [])
                .expect("plain write");
        }
        assert!(matches!(
            CipherStore::open(&path, &key(1)),
            Err(OlmError::WrongDbKey | OlmError::CipherVersion | OlmError::Store)
        ));
    }

    #[test]
    fn cipher_version_rejects_empty_and_unexpected() {
        assert!(!cipher_version_is_expected(""));
        assert!(!cipher_version_is_expected("   "));
        assert!(!cipher_version_is_expected("3.4.1"));
        assert!(!cipher_version_is_expected("4.18.0"));
        assert!(!cipher_version_is_expected("4.19.0"));
        assert!(cipher_version_is_expected("4.20.0"));
        assert!(cipher_version_is_expected("4.20.0 community"));
        assert!(!cipher_provider_is_expected(""));
        assert!(!cipher_provider_is_expected("libtomcrypt"));
        assert!(cipher_provider_is_expected("openssl"));
        assert!(cipher_provider_is_expected("OpenSSL"));
    }

    #[test]
    fn open_reports_sqlcipher_and_openssl() {
        let dir = TempDir::new();
        let store = CipherStore::open(&db_path(dir.path()), &key(3)).expect("open");
        let version = store.cipher_version().expect("version");
        assert!(
            cipher_version_is_expected(&version),
            "unexpected cipher_version"
        );
        let provider = store.cipher_provider().expect("provider");
        assert!(
            cipher_provider_is_expected(&provider),
            "unexpected cipher_provider"
        );
    }

    #[test]
    fn fail_before_commit_rolls_back() {
        let dir = TempDir::new();
        let path = db_path(dir.path());
        let mut store = CipherStore::open(&path, &key(4)).expect("open");
        store.fail_next_commit();
        let pickle = "ciphertext-pickle";
        assert!(matches!(
            store.persist(dummy_op("bob", "sid-1", pickle)),
            Err(OlmError::Store)
        ));
        assert!(store.load_account("bob").expect("load").is_none());
        assert!(store.load_session("bob", "sid-1").expect("sess").is_none());
        assert!(!store.is_seen("sid-1").expect("seen"));
        store
            .persist(dummy_op("bob", "sid-1", pickle))
            .expect("second persist");
        assert!(store.load_account("bob").expect("load").is_some());
        assert!(store.is_seen("sid-1").expect("seen"));
    }
}
