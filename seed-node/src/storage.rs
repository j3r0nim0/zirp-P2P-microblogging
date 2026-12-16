use crate::NostrEvent;
use rusqlite::{params, Connection};
use std::{path::Path, sync::Mutex};

pub const DEFAULT_MAX_DB_BYTES: u64 = 256 * 1024 * 1024;

/// Thread-safe SQLite persistence layer for `seed-node` cached events and follow lists.
pub struct SeedStorage {
    conn: Mutex<Connection>,
}

impl SeedStorage {
    /// Opens (or creates) a SQLite database at `path` and initializes the schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("Failed to create database directory {}: {e}", parent.display())
            })?;
        }

        let conn = Connection::open(path)
            .map_err(|e| format!("Failed to open SQLite database {}: {e}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("Failed to enable WAL mode: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("Failed to set synchronous mode: {e}"))?;

        Self::from_connection(conn)
    }

    /// Opens an ephemeral in-memory SQLite database (used in unit tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed to open in-memory SQLite database: {e}"))?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, String> {
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| format!("Failed to set SQLite busy_timeout: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                kind INTEGER NOT NULL,
                tags_json TEXT NOT NULL,
                content TEXT NOT NULL,
                sig TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS follows (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                pubkey TEXT NOT NULL UNIQUE,
                marker TEXT
            );",
        )
        .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Loads up to `limit` most recent events, preserving their original insertion order.
    pub fn load_events(&self, limit: usize) -> Result<Vec<NostrEvent>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection mutex poisoned".to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT id, pubkey, created_at, kind, tags_json, content, sig
                 FROM (
                     SELECT seq, id, pubkey, created_at, kind, tags_json, content, sig
                     FROM events
                     ORDER BY seq DESC
                     LIMIT ?1
                 )
                 ORDER BY seq ASC",
            )
            .map_err(|e| format!("Failed to prepare load_events query: {e}"))?;

        let rows = stmt
            .query_map(params![limit_i64], |row| {
                let id: String = row.get(0)?;
                let pubkey: String = row.get(1)?;
                let created_at_raw: i64 = row.get(2)?;
                let kind_raw: i64 = row.get(3)?;
                let tags_json: String = row.get(4)?;
                let content: String = row.get(5)?;
                let sig: String = row.get(6)?;
                Ok((id, pubkey, created_at_raw, kind_raw, tags_json, content, sig))
            })
            .map_err(|e| format!("Failed to execute load_events query: {e}"))?;

        let mut events = Vec::new();
        for row in rows {
            let (id, pubkey, created_at_raw, kind_raw, tags_json, content, sig) =
                row.map_err(|e| format!("Failed to read event row: {e}"))?;
            let created_at = u64::try_from(created_at_raw)
                .map_err(|_| format!("Invalid created_at value in DB: {created_at_raw}"))?;
            let kind = u16::try_from(kind_raw)
                .map_err(|_| format!("Invalid kind value in DB: {kind_raw}"))?;
            let tags: Vec<Vec<String>> = serde_json::from_str(&tags_json)
                .map_err(|e| format!("Failed to deserialize event tags JSON: {e}"))?;
            events.push(NostrEvent {
                id,
                pubkey,
                created_at,
                kind,
                tags,
                content,
                sig,
            });
        }
        Ok(events)
    }

    fn used_bytes_in_conn(conn: &Connection) -> Result<u64, String> {
        let page_count: u64 = conn
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .map_err(|e| format!("Failed to read page_count: {e}"))?;
        let freelist_count: u64 = conn
            .pragma_query_value(None, "freelist_count", |row| row.get(0))
            .map_err(|e| format!("Failed to read freelist_count: {e}"))?;
        let page_size: u64 = conn
            .pragma_query_value(None, "page_size", |row| row.get(0))
            .map_err(|e| format!("Failed to read page_size: {e}"))?;
        Ok(page_count.saturating_sub(freelist_count).saturating_mul(page_size))
    }

    /// Returns active SQLite storage bytes (`(page_count - freelist_count) * page_size`).
    pub fn used_size_bytes(&self) -> Result<u64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection mutex poisoned".to_string())?;
        Self::used_bytes_in_conn(&conn)
    }

    /// Persists a single Nostr event enforcing NIP-01 replaceable conflict resolution
    /// (`kind: 0, 3, 10002`) and caps stored rows to `max_events`, evicting non-`self_pubkey`
    /// rows first. Returns `true` if inserted, `false` if ignored as duplicate/stale.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_event_with_rules(
        &self,
        ev: &NostrEvent,
        max_events: usize,
        self_pubkey: &str,
    ) -> Result<bool, String> {
        self.save_event_with_caps(ev, max_events, 0, self_pubkey)
    }

    /// Persists a single Nostr event enforcing NIP-01 replaceable rules, `max_events`, and `max_bytes`
    /// SQLite byte cap while pinning `self_pubkey` rows first.
    pub fn save_event_with_caps(
        &self,
        ev: &NostrEvent,
        max_events: usize,
        max_bytes: u64,
        self_pubkey: &str,
    ) -> Result<bool, String> {
        let created_at = i64::try_from(ev.created_at)
            .map_err(|_| format!("Event created_at overflows i64: {}", ev.created_at))?;
        let kind = i64::from(ev.kind);
        let tags_json = serde_json::to_string(&ev.tags)
            .map_err(|e| format!("Failed to serialize event tags: {e}"))?;

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection mutex poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin save_event transaction: {e}"))?;

        if matches!(ev.kind, 0 | 3 | 10002) {
            let existing: Vec<(String, i64)> = {
                let mut stmt = tx
                    .prepare("SELECT id, created_at FROM events WHERE pubkey = ?1 AND kind = ?2")
                    .map_err(|e| format!("Failed to prepare replaceable check: {e}"))?;
                let rows = stmt
                    .query_map(params![ev.pubkey, kind], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })
                    .map_err(|e| format!("Failed to query replaceable events: {e}"))?;
                let mut items = Vec::new();
                for row in rows {
                    items.push(row.map_err(|e| format!("Failed to read replaceable row: {e}"))?);
                }
                items
            };

            for (old_id, old_created_raw) in existing {
                let old_created = u64::try_from(old_created_raw).unwrap_or(0);
                if old_created > ev.created_at
                    || (old_created == ev.created_at && old_id <= ev.id)
                {
                    return Ok(false);
                }
            }

            tx.execute(
                "DELETE FROM events WHERE pubkey = ?1 AND kind = ?2",
                params![ev.pubkey, kind],
            )
            .map_err(|e| format!("Failed to replace older event for {}: {e}", ev.pubkey))?;
        }

        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags_json, content, sig)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![ev.id, ev.pubkey, created_at, kind, tags_json, ev.content, ev.sig],
            )
            .map_err(|e| format!("Failed to save event {}: {e}", ev.id))?;

        if inserted == 0 {
            return Ok(false);
        }

        if max_events > 0 {
            let total_raw: i64 = tx
                .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
                .map_err(|e| format!("Failed to count SQLite events: {e}"))?;
            let total = usize::try_from(total_raw).unwrap_or(0);
            if total > max_events {
                let overflow = total - max_events;
                let deleted_other = tx
                    .execute(
                        "DELETE FROM events WHERE seq IN (
                             SELECT seq FROM events WHERE pubkey != ?1 ORDER BY seq ASC LIMIT ?2
                         )",
                        params![self_pubkey, i64::try_from(overflow).unwrap_or(i64::MAX)],
                    )
                    .map_err(|e| format!("Failed to prune non-self SQLite events: {e}"))?;
                if deleted_other < overflow {
                    let rem = overflow - deleted_other;
                    tx.execute(
                        "DELETE FROM events WHERE seq IN (
                             SELECT seq FROM events ORDER BY seq ASC LIMIT ?1
                         )",
                        params![i64::try_from(rem).unwrap_or(i64::MAX)],
                    )
                    .map_err(|e| format!("Failed to prune remaining SQLite events: {e}"))?;
                }
            }
        }

        if max_bytes > 0 {
            for _ in 0..32 {
                if Self::used_bytes_in_conn(&tx)? <= max_bytes {
                    break;
                }
                let deleted = tx
                    .execute(
                        "DELETE FROM events WHERE seq IN (
                             SELECT seq FROM events WHERE pubkey != ?1 ORDER BY seq ASC LIMIT 64
                         )",
                        params![self_pubkey],
                    )
                    .map_err(|e| format!("Failed to prune SQLite byte overflow: {e}"))?;
                if deleted == 0 {
                    break;
                }
            }
        }

        tx.commit()
            .map_err(|e| format!("Failed to commit save_event transaction: {e}"))?;
        Ok(true)
    }

    /// Persists a single Nostr event and caps stored rows to `max_events`.
    /// Passing `0` skips pruning. Duplicate event IDs are ignored while preserving order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_event_capped(&self, ev: &NostrEvent, max_events: usize) -> Result<(), String> {
        let _ = self.save_event_with_rules(ev, max_events, "")?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn save_event(&self, ev: &NostrEvent) -> Result<(), String> {
        self.save_event_capped(ev, 0)
    }

    /// Loads the persisted follow list as `(pubkey, marker)` pairs in insertion order.
    pub fn load_follows(&self) -> Result<Vec<(String, Option<String>)>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT pubkey, marker FROM follows ORDER BY seq ASC")
            .map_err(|e| format!("Failed to prepare load_follows query: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                let pubkey: String = row.get(0)?;
                let marker: Option<String> = row.get(1)?;
                Ok((pubkey, marker))
            })
            .map_err(|e| format!("Failed to execute load_follows query: {e}"))?;

        let mut follows = Vec::new();
        for row in rows {
            follows.push(row.map_err(|e| format!("Failed to read follow row: {e}"))?);
        }
        Ok(follows)
    }

    /// Replaces the persisted follow list atomically inside a SQLite transaction.
    pub fn save_follows(&self, follows: &[(String, Option<String>)]) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection mutex poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin SQLite transaction: {e}"))?;

        tx.execute("DELETE FROM follows", [])
            .map_err(|e| format!("Failed to clear follows table: {e}"))?;

        {
            let mut stmt = tx
                .prepare("INSERT OR REPLACE INTO follows (pubkey, marker) VALUES (?1, ?2)")
                .map_err(|e| format!("Failed to prepare follow insert: {e}"))?;
            for (pubkey, marker) in follows {
                stmt.execute(params![pubkey, marker])
                    .map_err(|e| format!("Failed to insert follow {pubkey}: {e}"))?;
            }
        }

        tx.commit()
            .map_err(|e| format!("Failed to commit follows transaction: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use std::path::PathBuf;

    fn make_event(suffix: &str, created_at: u64, kind: u16, content: &str) -> NostrEvent {
        let fill = format!("{suffix:0>64}");
        NostrEvent {
            id: fill[..64].to_string(),
            pubkey: "aa".repeat(32),
            created_at,
            kind,
            tags: vec![
                vec!["bot".to_string(), "true".to_string()],
                vec!["t".to_string(), format!("tag-{suffix}")],
            ],
            content: content.to_string(),
            sig: "bb".repeat(64),
        }
    }

    fn temp_db_path() -> PathBuf {
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        std::env::temp_dir().join(format!("tweeter-seed-dbtest-{}.db", hex::encode(nonce)))
    }

    fn cleanup_db_files(path: &Path) {
        let _ = std::fs::remove_file(path);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let shm = PathBuf::from(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
    }

    #[test]
    fn round_trip_events_and_follows_across_reopen() {
        let db_path = temp_db_path();
        cleanup_db_files(&db_path);

        let ev1 = make_event("1", 1_700_000_001, 0, "{\"name\":\"SeedBot\"}");
        let ev2 = make_event("2", 1_700_000_002, 1, "First persisted note");
        let ev3 = make_event("3", 1_700_000_003, 1, "Second persisted note");
        let follows_v1 = vec![
            ("11".repeat(32), Some("operator-of".to_string())),
            ("22".repeat(32), None),
        ];

        {
            let storage = SeedStorage::open(&db_path).expect("open temp sqlite db");
            storage.save_event(&ev1).unwrap();
            storage.save_event(&ev2).unwrap();
            storage.save_event(&ev3).unwrap();
            storage.save_follows(&follows_v1).unwrap();
        }

        {
            let reopened = SeedStorage::open(&db_path).expect("reopen temp sqlite db");

            let all_events = reopened.load_events(100).unwrap();
            assert_eq!(all_events.len(), 3);
            assert_eq!(all_events[0].id, ev1.id);
            assert_eq!(all_events[0].kind, 0);
            assert_eq!(all_events[0].content, ev1.content);
            assert_eq!(all_events[1].id, ev2.id);
            assert_eq!(all_events[1].tags, ev2.tags);
            assert_eq!(all_events[2].id, ev3.id);
            assert_eq!(all_events[2].created_at, ev3.created_at);

            let capped = reopened.load_events(2).unwrap();
            assert_eq!(capped.len(), 2);
            assert_eq!(capped[0].id, ev2.id);
            assert_eq!(capped[1].id, ev3.id);

            let loaded_follows = reopened.load_follows().unwrap();
            assert_eq!(loaded_follows, follows_v1);

            let follows_v2 = vec![
                ("22".repeat(32), None),
                ("33".repeat(32), Some("operator-of".to_string())),
            ];
            reopened.save_follows(&follows_v2).unwrap();
        }

        {
            let reopened_again = SeedStorage::open(&db_path).expect("reopen after follow update");
            let loaded_follows = reopened_again.load_follows().unwrap();
            assert_eq!(
                loaded_follows,
                vec![
                    ("22".repeat(32), None),
                    ("33".repeat(32), Some("operator-of".to_string())),
                ]
            );
        }

        cleanup_db_files(&db_path);
    }

    #[test]
    fn in_memory_storage_deduplicates_events_and_handles_limits() {
        let storage = SeedStorage::open_in_memory().unwrap();
        let ev1 = make_event("a", 1_700_000_010, 1, "Hello");
        let ev2 = make_event("b", 1_700_000_011, 1, "World");

        storage.save_event(&ev1).unwrap();
        storage.save_event(&ev1).unwrap();
        storage.save_event(&ev2).unwrap();

        assert!(storage.load_events(0).unwrap().is_empty());
        let loaded = storage.load_events(10).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, ev1.id);
        assert_eq!(loaded[1].id, ev2.id);

        storage
            .save_follows(&[("44".repeat(32), Some("operator-of".to_string()))])
            .unwrap();
        assert_eq!(storage.load_follows().unwrap().len(), 1);
        storage.save_follows(&[]).unwrap();
        assert!(storage.load_follows().unwrap().is_empty());
    }

    #[test]
    fn capped_event_storage_prunes_oldest_rows_and_sets_0600_perms() {
        let db_path = temp_db_path();
        cleanup_db_files(&db_path);

        let storage = SeedStorage::open(&db_path).expect("open temp sqlite db");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        for idx in 1..=5u64 {
            let ev = make_event(&idx.to_string(), 1_700_000_000 + idx, 1, &format!("Note {idx}"));
            storage.save_event_capped(&ev, 3).unwrap();
        }

        let remaining = storage.load_events(10).unwrap();
        assert_eq!(remaining.len(), 3);
        assert_eq!(remaining[0].content, "Note 3");
        assert_eq!(remaining[1].content, "Note 4");
        assert_eq!(remaining[2].content, "Note 5");

        cleanup_db_files(&db_path);
    }

    #[test]
    fn save_event_with_rules_enforces_replaceable_and_pins_self_pubkey() {
        let storage = SeedStorage::open_in_memory().unwrap();
        let self_pk = "11".repeat(32);
        let peer_pk = "22".repeat(32);

        let mut self_ev = make_event("1", 1_700_000_001, 1, "Self pinned post");
        self_ev.pubkey = self_pk.clone();
        assert!(storage.save_event_with_rules(&self_ev, 3, &self_pk).unwrap());

        for idx in 2..=5u64 {
            let mut peer_ev = make_event(&idx.to_string(), 1_700_000_000 + idx, 1, &format!("Peer {idx}"));
            peer_ev.pubkey = peer_pk.clone();
            assert!(storage.save_event_with_rules(&peer_ev, 3, &self_pk).unwrap());
        }

        let remaining = storage.load_events(10).unwrap();
        assert_eq!(remaining.len(), 3);
        assert!(remaining.iter().any(|e| e.id == self_ev.id));

        // Replaceable kind: 0 newer replaces older, older does not replace newer
        let mut prof_new = make_event("a", 1_700_000_100, 0, r#"{"name":"New"}"#);
        prof_new.pubkey = peer_pk.clone();
        assert!(storage.save_event_with_rules(&prof_new, 10, &self_pk).unwrap());

        let mut prof_old = make_event("b", 1_700_000_050, 0, r#"{"name":"Old"}"#);
        prof_old.pubkey = peer_pk.clone();
        assert!(!storage.save_event_with_rules(&prof_old, 10, &self_pk).unwrap());

        let mut prof_tie_higher_id = make_event("f", 1_700_000_100, 0, r#"{"name":"Higher"}"#);
        prof_tie_higher_id.pubkey = peer_pk.clone();
        assert!(!storage
            .save_event_with_rules(&prof_tie_higher_id, 10, &self_pk)
            .unwrap());

        let mut prof_tie_lower_id = make_event("0", 1_700_000_100, 0, r#"{"name":"Lower"}"#);
        prof_tie_lower_id.pubkey = peer_pk.clone();
        assert!(storage
            .save_event_with_rules(&prof_tie_lower_id, 10, &self_pk)
            .unwrap());
    }

    #[test]
    fn used_size_bytes_and_byte_cap_pruning_preserve_self_pubkey() {
        let storage = SeedStorage::open_in_memory().unwrap();
        let self_pk = "11".repeat(32);
        let peer_pk = "22".repeat(32);

        let mut self_ev = make_event("self1", 1_700_000_001, 1, "Pinned self event");
        self_ev.pubkey = self_pk.clone();
        assert!(storage.save_event_with_caps(&self_ev, 1000, 16_384, &self_pk).unwrap());

        let big_body = "x".repeat(1200);
        for idx in 1..=30u64 {
            let mut peer_ev = make_event(&format!("p{idx}"), 1_700_000_010 + idx, 1, &big_body);
            peer_ev.pubkey = peer_pk.clone();
            assert!(storage.save_event_with_caps(&peer_ev, 1000, 16_384, &self_pk).unwrap());
        }

        let used = storage.used_size_bytes().unwrap();
        assert!(used > 0);
        let remaining = storage.load_events(1000).unwrap();
        assert!(remaining.iter().any(|e| e.id == self_ev.id));
        assert!(remaining.len() < 31);
    }
}
