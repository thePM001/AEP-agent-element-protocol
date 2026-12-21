//! Unpruned STRICT SQLite tables `x402_nonce_locks` and `x402_buyer_spend_rolling`
//! inside the Base Node forensic lattice database.
//!
//! Both tables are strictly exempt from `prune_action_lattice_events` (the 200,000-row
//! `action_lattice_events` cap). Active or unexpired payment nonce locks survive indefinitely
//! until `valid_before_unix + 300 s` strictly after reaching a closing state.

use aep_economics::{MicroUsd, ROLLING_24H_WINDOW_SECS};
use aep_x402_airlock::{
    AirlockError, NonceLockAcquisition, NonceLockRecord, NonceLockState, NonceLockStore,
};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Expiry grace period past `valid_before_unix` before a closed nonce lock may be pruned (300 s).
pub const X402_NONCE_PRUNE_GRACE_SECS: i64 = 300;

/// Apply the STRICT SQLite migration for `x402_nonce_locks` and `x402_buyer_spend_rolling`.
pub fn migrate_x402_tables(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS x402_nonce_locks (
            chain_id TEXT NOT NULL,
            auth_nonce TEXT NOT NULL,
            direction TEXT NOT NULL CHECK (direction IN ('buyer', 'seller')),
            capsule_digest TEXT NOT NULL,
            payer_wallet TEXT NOT NULL,
            pay_to TEXT NOT NULL,
            amount_atomic TEXT NOT NULL,
            state TEXT NOT NULL CHECK (
                state IN (
                    'locked',
                    'signed_retrying',
                    'settled',
                    'released_denied',
                    'uncertain_reconcile',
                    'refund_claim'
                )
            ),
            valid_before_unix INTEGER NOT NULL,
            tx_hash TEXT,
            voucher_id TEXT,
            created_at_unix INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            PRIMARY KEY (chain_id, auth_nonce)
        ) STRICT;

        CREATE UNIQUE INDEX IF NOT EXISTS idx_x402_nonce_locks_chain_tx
            ON x402_nonce_locks (chain_id, tx_hash)
            WHERE tx_hash IS NOT NULL;

        CREATE TABLE IF NOT EXISTS x402_buyer_spend_rolling (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            host TEXT NOT NULL,
            chain_id TEXT NOT NULL,
            auth_nonce TEXT NOT NULL,
            reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
            settled_micro_usd INTEGER CHECK (settled_micro_usd >= 0),
            status TEXT NOT NULL CHECK (status IN ('reserved', 'settled', 'released', 'uncertain')),
            admit_event_id INTEGER NOT NULL,
            evidence_verif_id TEXT,
            recorded_at_unix INTEGER NOT NULL,
            FOREIGN KEY (chain_id, auth_nonce) REFERENCES x402_nonce_locks (chain_id, auth_nonce)
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_x402_buyer_spend_agent_ts
            ON x402_buyer_spend_rolling (agent_id, recorded_at_unix);",
    )?;
    Ok(())
}

fn parse_nonce_state(raw: &str) -> NonceLockState {
    match raw {
        "locked" => NonceLockState::Locked,
        "signed_retrying" => NonceLockState::SignedRetrying,
        "settled" => NonceLockState::Settled,
        "released_denied" => NonceLockState::ReleasedDenied,
        "uncertain_reconcile" => NonceLockState::UncertainReconcile,
        _ => NonceLockState::RefundClaim,
    }
}

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if inner.code == ErrorCode::DatabaseBusy || inner.code == ErrorCode::DatabaseLocked
    )
}

fn run_immediate_tx<T, F>(conn: &Connection, mut op: F) -> rusqlite::Result<T>
where
    F: FnMut(&Connection) -> rusqlite::Result<T>,
{
    for attempt in 0..128u32 {
        match conn.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => {
                let res = op(conn);
                match res {
                    Ok(val) => {
                        conn.execute_batch("COMMIT")?;
                        return Ok(val);
                    }
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        if is_sqlite_busy(&e) && attempt < 127 {
                            std::thread::sleep(Duration::from_millis(2 + u64::from(attempt % 8)));
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) if is_sqlite_busy(&e) && attempt < 127 => {
                std::thread::sleep(Duration::from_millis(2 + u64::from(attempt % 8)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        Some(String::from("BEGIN IMMEDIATE retry budget exhausted")),
    ))
}

/// Query active rolling 86,400 s buyer spend (`reserved`, `settled` and `uncertain` rows).
pub fn query_x402_buyer_rolling_24h_spend(
    conn: &Connection,
    agent_id: &str,
    now_unix: i64,
) -> rusqlite::Result<MicroUsd> {
    let cutoff = now_unix.saturating_sub(ROLLING_24H_WINDOW_SECS);
    let mut stmt = conn.prepare_cached(
        "SELECT COALESCE(SUM(COALESCE(settled_micro_usd, reserved_micro_usd)), 0)
         FROM x402_buyer_spend_rolling
         WHERE agent_id = ?1
           AND recorded_at_unix >= ?2
           AND recorded_at_unix <= ?3
           AND status IN ('reserved', 'settled', 'uncertain')",
    )?;
    let sum: i64 = stmt.query_row(params![agent_id, cutoff, now_unix], |row| row.get(0))?;
    Ok(MicroUsd::new(u128::try_from(sum.max(0)).unwrap_or(0)))
}

/// Atomically lock `(chain_id, auth_nonce)` and reserve buyer spend inside `BEGIN IMMEDIATE`
/// strictly BEFORE invoking `IsolatedPaymentSigner::sign_payment`.
pub fn acquire_x402_buyer_nonce_lock(
    conn: &Connection,
    record: &NonceLockRecord,
    rolling_24h_cap: MicroUsd,
) -> rusqlite::Result<NonceLockAcquisition> {
    let chain = record.chain_id.trim().to_ascii_lowercase();
    let nonce = record.auth_nonce.trim().to_ascii_lowercase();
    let reserved_i64 = i64::try_from(record.reserved_micro_usd.raw()).map_err(|_| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_RANGE),
            Some(String::from("reserved_micro_usd exceeds SQLite i64")),
        )
    })?;

    run_immediate_tx(conn, |tx| {
        let current = query_x402_buyer_rolling_24h_spend(tx, &record.agent_id, record.now_unix)?;
        let projected = current.saturating_add(record.reserved_micro_usd);
        if projected > rolling_24h_cap {
            return Ok(NonceLockAcquisition::RollingCapExceeded {
                projected_micro_usd: projected,
                cap_micro_usd: rolling_24h_cap,
            });
        }

        let mut insert_lock = tx.prepare_cached(
            "INSERT OR IGNORE INTO x402_nonce_locks (
                chain_id, auth_nonce, direction, capsule_digest, payer_wallet, pay_to,
                amount_atomic, state, valid_before_unix, tx_hash, voucher_id,
                created_at_unix, updated_at_unix
             ) VALUES (?1, ?2, 'buyer', ?3, ?4, ?5, ?6, 'locked', ?7, NULL, NULL, ?8, ?8)",
        )?;
        let inserted = insert_lock.execute(params![
            chain,
            nonce,
            record.capsule_digest,
            record.payer_wallet,
            record.pay_to,
            record.amount_atomic,
            record.valid_before_unix,
            record.now_unix,
        ])?;
        if inserted == 0 {
            let mut sel = tx.prepare_cached(
                "SELECT state, tx_hash FROM x402_nonce_locks
                 WHERE chain_id = ?1 AND auth_nonce = ?2",
            )?;
            let existing: Option<(String, Option<String>)> = sel
                .query_row(params![chain, nonce], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let (st, tx_hash) = match existing {
                Some((s, h)) => (parse_nonce_state(&s), h),
                None => (NonceLockState::Locked, None),
            };
            return Ok(NonceLockAcquisition::AlreadyLocked {
                existing_state: st,
                tx_hash,
            });
        }

        let mut insert_spend = tx.prepare_cached(
            "INSERT INTO x402_buyer_spend_rolling (
                agent_id, session_id, host, chain_id, auth_nonce,
                reserved_micro_usd, settled_micro_usd, status,
                admit_event_id, evidence_verif_id, recorded_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 'reserved', ?7, NULL, ?8)",
        )?;
        insert_spend.execute(params![
            record.agent_id,
            record.session_id,
            record.host,
            chain,
            nonce,
            reserved_i64,
            record.admit_event_id,
            record.now_unix,
        ])?;
        let spend_event_id = tx.last_insert_rowid();
        Ok(NonceLockAcquisition::Acquired { spend_event_id })
    })
}

/// Transition an acquired lock to `signed_retrying` once the isolated host signer returns.
pub fn mark_x402_nonce_signed_retrying(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    payer_wallet: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'signed_retrying', payer_wallet = ?3, updated_at_unix = ?4
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce, payer_wallet, now_unix],
        )?;
        Ok(())
    })
}

/// Transition a lock to `settled` and reconcile exact settled micro-USD plus optional witness ID.
pub fn mark_x402_nonce_settled(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    tx_hash: Option<&str>,
    settled_micro_usd: MicroUsd,
    evidence_verif_id: Option<&str>,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    let settled_i64 = i64::try_from(settled_micro_usd.raw()).map_err(|_| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_RANGE),
            Some(String::from("settled_micro_usd exceeds SQLite i64")),
        )
    })?;
    run_immediate_tx(conn, |tx| {
        let mut s1 = tx.prepare_cached(
            "UPDATE x402_nonce_locks
             SET state = 'settled', tx_hash = ?3, updated_at_unix = ?4
             WHERE chain_id = ?1 AND auth_nonce = ?2",
        )?;
        s1.execute(params![chain, nonce, tx_hash, now_unix])?;
        let mut s2 = tx.prepare_cached(
            "UPDATE x402_buyer_spend_rolling
             SET status = 'settled', settled_micro_usd = ?3, evidence_verif_id = ?4
             WHERE chain_id = ?1 AND auth_nonce = ?2",
        )?;
        s2.execute(params![chain, nonce, settled_i64, evidence_verif_id])?;
        Ok(())
    })
}

/// Transition a lock to `released_denied` and update rolling spend row to `released`.
pub fn mark_x402_nonce_released_denied(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'released_denied', updated_at_unix = ?3
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce, now_unix],
        )?;
        tx.execute(
            "UPDATE x402_buyer_spend_rolling
             SET status = 'released', settled_micro_usd = 0
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce],
        )?;
        Ok(())
    })
}

/// Transition a lock to `uncertain_reconcile` when upstream reply is 5xx, timed out or missing receipt.
pub fn mark_x402_nonce_uncertain_reconcile(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'uncertain_reconcile', updated_at_unix = ?3
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce, now_unix],
        )?;
        tx.execute(
            "UPDATE x402_buyer_spend_rolling
             SET status = 'uncertain'
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce],
        )?;
        Ok(())
    })
}

/// Atomically lock `(chain_id, auth_nonce)` with `direction = 'seller'` inside `BEGIN IMMEDIATE`
/// strictly BEFORE settling or executing a self-hosted UCB endpoint.
pub fn acquire_x402_seller_nonce_lock(
    conn: &Connection,
    record: &NonceLockRecord,
) -> rusqlite::Result<NonceLockAcquisition> {
    let chain = record.chain_id.trim().to_ascii_lowercase();
    let nonce = record.auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        let mut insert_lock = tx.prepare_cached(
            "INSERT OR IGNORE INTO x402_nonce_locks (
                chain_id, auth_nonce, direction, capsule_digest, payer_wallet, pay_to,
                amount_atomic, state, valid_before_unix, tx_hash, voucher_id,
                created_at_unix, updated_at_unix
             ) VALUES (?1, ?2, 'seller', ?3, ?4, ?5, ?6, 'locked', ?7, NULL, NULL, ?8, ?8)",
        )?;
        let inserted = insert_lock.execute(params![
            chain,
            nonce,
            record.capsule_digest,
            record.payer_wallet,
            record.pay_to,
            record.amount_atomic,
            record.valid_before_unix,
            record.now_unix,
        ])?;
        if inserted == 0 {
            let mut sel = tx.prepare_cached(
                "SELECT state, tx_hash FROM x402_nonce_locks
                 WHERE chain_id = ?1 AND auth_nonce = ?2",
            )?;
            let existing: Option<(String, Option<String>)> = sel
                .query_row(params![chain, nonce], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let (st, tx_hash) = match existing {
                Some((s, h)) => (parse_nonce_state(&s), h),
                None => (NonceLockState::Locked, None),
            };
            return Ok(NonceLockAcquisition::AlreadyLocked {
                existing_state: st,
                tx_hash,
            });
        }
        Ok(NonceLockAcquisition::Acquired { spend_event_id: 0 })
    })
}

/// Transition an acquired seller lock to `settled` with settlement `tx_hash`.
pub fn mark_x402_seller_nonce_settled(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    tx_hash: Option<&str>,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'settled', tx_hash = ?3, updated_at_unix = ?4
             WHERE chain_id = ?1 AND auth_nonce = ?2 AND direction = 'seller'",
            params![chain, nonce, tx_hash, now_unix],
        )?;
        Ok(())
    })
}

/// Transition a seller lock to `refund_claim` and record the ML-DSA-65 recovery `voucher_id`.
pub fn mark_x402_nonce_refund_claim(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    voucher_id: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'refund_claim', voucher_id = ?3, updated_at_unix = ?4
             WHERE chain_id = ?1 AND auth_nonce = ?2",
            params![chain, nonce, voucher_id, now_unix],
        )?;
        Ok(())
    })
}

/// Transition a denied seller lock to `released_denied`.
pub fn mark_x402_seller_nonce_released_denied(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
    now_unix: i64,
) -> rusqlite::Result<()> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "UPDATE x402_nonce_locks
             SET state = 'released_denied', updated_at_unix = ?3
             WHERE chain_id = ?1 AND auth_nonce = ?2 AND direction = 'seller'",
            params![chain, nonce, now_unix],
        )?;
        Ok(())
    })
}

/// Look up any persisted recovery `voucher_id` for `(chain_id, auth_nonce)`.
pub fn query_x402_nonce_voucher_id(
    conn: &Connection,
    chain_id: &str,
    auth_nonce: &str,
) -> rusqlite::Result<Option<String>> {
    let chain = chain_id.trim().to_ascii_lowercase();
    let nonce = auth_nonce.trim().to_ascii_lowercase();
    let mut stmt = conn.prepare_cached(
        "SELECT voucher_id FROM x402_nonce_locks WHERE chain_id = ?1 AND auth_nonce = ?2",
    )?;
    let row: Option<Option<String>> = stmt
        .query_row(params![chain, nonce], |r| r.get(0))
        .optional()?;
    Ok(row.flatten())
}

/// Prune ONLY expired closing-state rows strictly past `valid_before_unix + 300 s`
/// AND past the rolling 86,400 s spend window. Active or unexpired locks are NEVER deleted.
pub fn prune_expired_x402_nonce_locks(conn: &Connection, now_unix: i64) -> rusqlite::Result<usize> {
    let lock_cutoff = now_unix.saturating_sub(X402_NONCE_PRUNE_GRACE_SECS);
    let spend_cutoff = now_unix.saturating_sub(ROLLING_24H_WINDOW_SECS);
    run_immediate_tx(conn, |tx| {
        tx.execute(
            "DELETE FROM x402_buyer_spend_rolling
             WHERE recorded_at_unix < ?1
               AND EXISTS (
                   SELECT 1 FROM x402_nonce_locks l
                   WHERE l.chain_id = x402_buyer_spend_rolling.chain_id
                     AND l.auth_nonce = x402_buyer_spend_rolling.auth_nonce
                     AND l.state IN ('settled', 'released_denied', 'refund_claim')
                     AND l.valid_before_unix < ?2
               )",
            params![spend_cutoff, lock_cutoff],
        )?;
        let deleted = tx.execute(
            "DELETE FROM x402_nonce_locks
             WHERE state IN ('settled', 'released_denied', 'refund_claim')
               AND valid_before_unix < ?1
               AND NOT EXISTS (
                   SELECT 1 FROM x402_buyer_spend_rolling s
                   WHERE s.chain_id = x402_nonce_locks.chain_id
                     AND s.auth_nonce = x402_nonce_locks.auth_nonce
               )",
            params![lock_cutoff],
        )?;
        Ok(deleted)
    })
}

/// Multi-thread safe Base Node SQLite implementation of `aep_x402_airlock::NonceLockStore`
/// backed by a bounded pool of already-migrated WAL connections with cached prepared statements.
#[derive(Debug, Clone)]
pub struct SqliteX402NonceStore {
    db_path: PathBuf,
    pool: Arc<Mutex<Vec<Connection>>>,
}

struct PooledSqliteConn<'a> {
    pool: &'a Mutex<Vec<Connection>>,
    conn: Option<Connection>,
}

impl std::ops::Deref for PooledSqliteConn<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        // `conn` is always `Some` until `Drop` takes it back to the pool.
        match &self.conn {
            Some(c) => c,
            None => unreachable!("PooledSqliteConn dereferenced after drop"),
        }
    }
}

impl Drop for PooledSqliteConn<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if let Ok(mut guard) = self.pool.lock() {
                if guard.len() < 16 {
                    guard.push(conn);
                }
            }
        }
    }
}

fn open_fast_x402_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(conn)
}

impl SqliteX402NonceStore {
    pub fn open(db_path: &Path) -> rusqlite::Result<Self> {
        let initial = crate::lattice_log::open_lattice_db(db_path)?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
            pool: Arc::new(Mutex::new(vec![initial])),
        })
    }

    fn connect(&self) -> Result<PooledSqliteConn<'_>, AirlockError> {
        let popped = self.pool.lock().ok().and_then(|mut g| g.pop());
        let conn = match popped {
            Some(c) => c,
            None => open_fast_x402_conn(&self.db_path)
                .map_err(|e| AirlockError::NonceLockDenied(format!("open sqlite db: {e}")))?,
        };
        Ok(PooledSqliteConn {
            pool: &self.pool,
            conn: Some(conn),
        })
    }
}

impl NonceLockStore for SqliteX402NonceStore {
    fn rolling_24h_spent_micro_usd(
        &self,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<MicroUsd, AirlockError> {
        let conn = self.connect()?;
        query_x402_buyer_rolling_24h_spend(&conn, agent_id, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn acquire_buyer_lock(
        &self,
        record: &NonceLockRecord,
        rolling_24h_cap: MicroUsd,
    ) -> Result<NonceLockAcquisition, AirlockError> {
        let conn = self.connect()?;
        acquire_x402_buyer_nonce_lock(&conn, record, rolling_24h_cap)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_signed_retrying(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        payer_wallet: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_nonce_signed_retrying(&conn, chain_id, auth_nonce, payer_wallet, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_settled(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: Option<&str>,
        settled_micro_usd: MicroUsd,
        evidence_verif_id: Option<&str>,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_nonce_settled(
            &conn,
            chain_id,
            auth_nonce,
            tx_hash,
            settled_micro_usd,
            evidence_verif_id,
            now_unix,
        )
        .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_released_denied(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_nonce_released_denied(&conn, chain_id, auth_nonce, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_uncertain_reconcile(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_nonce_uncertain_reconcile(&conn, chain_id, auth_nonce, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn acquire_seller_lock(
        &self,
        record: &NonceLockRecord,
    ) -> Result<NonceLockAcquisition, AirlockError> {
        let conn = self.connect()?;
        acquire_x402_seller_nonce_lock(&conn, record)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_seller_settled(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: Option<&str>,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_seller_nonce_settled(&conn, chain_id, auth_nonce, tx_hash, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_refund_claim(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        voucher_id: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_nonce_refund_claim(&conn, chain_id, auth_nonce, voucher_id, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn mark_seller_released_denied(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError> {
        let conn = self.connect()?;
        mark_x402_seller_nonce_released_denied(&conn, chain_id, auth_nonce, now_unix)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }

    fn lookup_voucher_id(
        &self,
        chain_id: &str,
        auth_nonce: &str,
    ) -> Result<Option<String>, AirlockError> {
        let conn = self.connect()?;
        query_x402_nonce_voucher_id(&conn, chain_id, auth_nonce)
            .map_err(|e| AirlockError::NonceLockDenied(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice_log::{open_lattice_db, prune_action_lattice_events};
    use std::sync::{Arc, Barrier};

    #[test]
    fn t05_16_concurrent_threads_acquire_exactly_one_nonce_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("lattice-x402-race.db");
        let store = Arc::new(SqliteX402NonceStore::open(&db_path).expect("open store"));
        let barrier = Arc::new(Barrier::new(16));
        let cap = MicroUsd::new(10_000_000);
        let now = 1_797_700_000i64;

        let mut handles = Vec::with_capacity(16);
        for tid in 0..16usize {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                let rec = NonceLockRecord {
                    chain_id: String::from("eip155:8453"),
                    auth_nonce: String::from("race-nonce-shared-001"),
                    agent_id: String::from("agent-race"),
                    session_id: format!("sess-{tid}"),
                    host: String::from("api.fa.newlisbon.agency"),
                    capsule_digest: format!("cap-{tid:060}"),
                    payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
                    pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                    amount_atomic: String::from("10000"),
                    reserved_micro_usd: MicroUsd::new(10_000),
                    valid_before_unix: now + 300,
                    admit_event_id: i64::try_from(tid + 1).expect("tid"),
                    now_unix: now,
                };
                st.acquire_buyer_lock(&rec, cap).expect("acquire call")
            }));
        }

        let mut acquired = 0usize;
        let mut already_locked = 0usize;
        for h in handles {
            match h.join().expect("thread join") {
                NonceLockAcquisition::Acquired { .. } => acquired += 1,
                NonceLockAcquisition::AlreadyLocked { .. } => already_locked += 1,
                other => panic!("unexpected acquisition outcome: {other:?}"),
            }
        }
        assert_eq!(acquired, 1, "exactly 1 writer must acquire the lock");
        assert_eq!(already_locked, 15, "remaining 15 retries must be refused");

        let conn = open_lattice_db(&db_path).expect("reopen");
        let lock_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM x402_nonce_locks", [], |r| r.get(0))
            .expect("count locks");
        let spend_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM x402_buyer_spend_rolling", [], |r| {
                r.get(0)
            })
            .expect("count spend");
        assert_eq!(lock_rows, 1);
        assert_eq!(spend_rows, 1);
    }

    #[test]
    fn t06_unpruned_x402_nonce_locks_survive_200500_action_lattice_events_prune() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("lattice-x402-prune.db");
        let conn = open_lattice_db(&db_path).expect("open db");
        let now = 1_797_700_000i64;

        let rec = NonceLockRecord {
            chain_id: String::from("eip155:8453"),
            auth_nonce: String::from("unpruned-nonce-200k"),
            agent_id: String::from("agent-prune"),
            session_id: String::from("sess-prune"),
            host: String::from("api.fa.newlisbon.agency"),
            capsule_digest: "f".repeat(64),
            payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
            pay_to: String::from("0x111122223333444455556666777788889999aabb"),
            amount_atomic: String::from("10000"),
            reserved_micro_usd: MicroUsd::new(10_000),
            valid_before_unix: now + 300,
            admit_event_id: 1,
            now_unix: now,
        };
        let acq =
            acquire_x402_buyer_nonce_lock(&conn, &rec, MicroUsd::new(10_000_000)).expect("acquire");
        assert!(matches!(acq, NonceLockAcquisition::Acquired { .. }));

        // Bulk-insert 200,500 rows into action_lattice_events inside one transaction.
        conn.execute_batch("BEGIN IMMEDIATE").expect("begin bulk");
        {
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO action_lattice_events
                     (agent_id, channel_id, contract_id, event_type, frame_digest, recorded_at_unix, payload_json, agentmesh_json)
                     VALUES ('ag', 'ch', 'ctr', 'STATE_DELTA', ?1, ?2, '{}', '{}')",
                )
                .expect("prepare bulk");
            for i in 1..=200_500i64 {
                let dig = format!("ev-{i:08}");
                stmt.execute(params![dig, now + i]).expect("insert row");
            }
        }
        conn.execute_batch("COMMIT").expect("commit bulk");

        let removed = prune_action_lattice_events(&conn, 200_000).expect("prune");
        assert_eq!(removed, 500);

        // Unexpired x402_nonce_locks row MUST survive 200,000-row lattice pruning.
        let survived: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM x402_nonce_locks WHERE chain_id = 'eip155:8453' AND auth_nonce = 'unpruned-nonce-200k'",
                [],
                |r| r.get(0),
            )
            .expect("count survived");
        assert_eq!(survived, 1);

        // Replay MUST still be refused!
        let replay = acquire_x402_buyer_nonce_lock(&conn, &rec, MicroUsd::new(10_000_000))
            .expect("replay check");
        assert!(matches!(replay, NonceLockAcquisition::AlreadyLocked { .. }));
    }

    #[test]
    fn measure_sqlite_nonce_lock_50_roundtrips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("lattice-x402-perf.db");
        let store = SqliteX402NonceStore::open(&db_path).expect("open store");
        let cap = MicroUsd::new(100_000_000);
        let now = 1_797_700_000i64;
        let t0 = std::time::Instant::now();
        for idx in 0..50i64 {
            let rec = NonceLockRecord {
                chain_id: String::from("eip155:8453"),
                auth_nonce: format!("perf-nonce-{idx:04}"),
                agent_id: String::from("agent-perf"),
                session_id: String::from("sess-perf"),
                host: String::from("api.fa.newlisbon.agency"),
                capsule_digest: format!("{idx:064x}"),
                payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
                pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                amount_atomic: String::from("1000"),
                reserved_micro_usd: MicroUsd::new(1_000),
                valid_before_unix: now + 300,
                admit_event_id: idx + 1,
                now_unix: now,
            };
            let acq = store.acquire_buyer_lock(&rec, cap).expect("acquire");
            assert!(matches!(acq, NonceLockAcquisition::Acquired { .. }));
            store
                .mark_settled(
                    "eip155:8453",
                    &rec.auth_nonce,
                    Some(&format!("0xtx{idx:060x}")),
                    MicroUsd::new(1_000),
                    None,
                    now + 1,
                )
                .expect("settle");
        }
        let elapsed_us = t0.elapsed().as_micros();
        eprintln!("SQLITE_LOCK_50_US={elapsed_us}");
        assert!(elapsed_us < 30_000_000);
    }

    #[test]
    fn seller_ucb_sqlite_16_thread_replay_and_refund_claim_survive_200k_prune() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("lattice-x402-seller.db");
        let store = Arc::new(SqliteX402NonceStore::open(&db_path).expect("open store"));
        let barrier = Arc::new(Barrier::new(16));
        let now = 1_797_800_000i64;

        let mut handles = Vec::with_capacity(16);
        for tid in 0..16usize {
            let st = Arc::clone(&store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                let rec = NonceLockRecord {
                    chain_id: String::from("eip155:8453"),
                    auth_nonce: String::from("seller-sqlite-race-16"),
                    agent_id: String::from("payer-1"),
                    session_id: String::from("seller-ucb"),
                    host: String::from("selfhost.example"),
                    capsule_digest: format!("dig-{tid:060}"),
                    payer_wallet: String::from("0x222233334444555566667777888899990000ccdd"),
                    pay_to: String::from("0x111122223333444455556666777788889999aabb"),
                    amount_atomic: String::from("25000"),
                    reserved_micro_usd: MicroUsd::ZERO,
                    valid_before_unix: now + 300,
                    admit_event_id: 0,
                    now_unix: now,
                };
                st.acquire_seller_lock(&rec).expect("seller lock")
            }));
        }

        let mut acquired = 0usize;
        let mut locked = 0usize;
        for h in handles {
            match h.join().expect("join") {
                NonceLockAcquisition::Acquired { .. } => acquired += 1,
                NonceLockAcquisition::AlreadyLocked { .. } => locked += 1,
                other => panic!("unexpected seller outcome: {other:?}"),
            }
        }
        assert_eq!(acquired, 1);
        assert_eq!(locked, 15);

        store
            .mark_seller_settled(
                "eip155:8453",
                "seller-sqlite-race-16",
                Some("0xtxs1"),
                now + 1,
            )
            .expect("settle");
        store
            .mark_refund_claim(
                "eip155:8453",
                "seller-sqlite-race-16",
                "rc_sqlite_001",
                now + 2,
            )
            .expect("refund claim");
        assert_eq!(
            store
                .lookup_voucher_id("eip155:8453", "seller-sqlite-race-16")
                .expect("lookup"),
            Some(String::from("rc_sqlite_001"))
        );

        let conn = open_lattice_db(&db_path).expect("reopen");
        let (dir_col, state_col, voucher_col): (String, String, Option<String>) = conn
            .query_row(
                "SELECT direction, state, voucher_id FROM x402_nonce_locks WHERE chain_id = 'eip155:8453' AND auth_nonce = 'seller-sqlite-race-16'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query seller row");
        assert_eq!(dir_col, "seller");
        assert_eq!(state_col, "refund_claim");
        assert_eq!(voucher_col.as_deref(), Some("rc_sqlite_001"));
    }
}
