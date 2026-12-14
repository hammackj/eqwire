//! What the collector has gathered, kept locally until it is pushed.
//!
//! One SQLite file. Everything collected is a *record*: a kind (`item`
//! today; recipes and NPCs to come), the game it is from (`eq`, `eql`), and
//! a key unique within those (an item's id). A record holds what was decoded,
//! as JSON, and the raw bytes it was decoded from, so a decoder fixed after a
//! patch can read old sightings again instead of needing a new capture.
//!
//! # Pending
//!
//! Nothing here sends anything. A record is *pending* until something pushes
//! it and calls [`Store::mark_pushed`] with the version it pushed; it is
//! pending again as soon as a later sighting changes it. "Changed" is safe to
//! trust because a decoded item describes the item, not the copy: across
//! 21,768 sightings of 3,626 items in one capture, no field differed between
//! two sightings of the same item.
//!
//! # What is never overwritten
//!
//! A record cut off by the end of its packet (`complete: false`) never
//! replaces a complete one: it would throw away the fields it is missing.
//! Every version a complete record replaces goes to `history` first, so a
//! change the game made can be shown, and a bad decode undone.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The schema this code writes. Bumped with a migration in [`Store::open`].
const SCHEMA: i64 = 1;

/// One thing to store, as a decoder produced it.
#[derive(Debug, Clone)]
pub struct Record {
    /// `item`, and later `recipe`, `npc`, ...
    pub kind: String,
    /// `eq` (EverQuest) or `eql` (EverQuest Legends).
    pub game: String,
    /// Unique within kind and game: an item's id, as text.
    pub key: String,
    /// For people reading a list; not part of identity.
    pub name: String,
    pub data: Value,
    /// The bytes `data` was decoded from, when there are any.
    pub raw: Option<Vec<u8>>,
    /// Which decoder produced `data`, so records from an old layout can be
    /// found and read again.
    pub layout: String,
    /// False when the source was cut off before the decoder finished.
    pub complete: bool,
    /// When it was seen, in Unix seconds (the capture's clock, not now).
    pub seen_at: i64,
}

/// What storing one record did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Outcome {
    /// Not stored before.
    New,
    /// Stored before with different data; the old version is in history.
    Changed,
    /// Stored before, same data. Only the sighting is counted.
    Same,
    /// Cut off, and a complete version is already stored, so it is kept.
    KeptComplete,
}

/// Counts from storing many records.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Tally {
    pub new: usize,
    pub changed: usize,
    pub same: usize,
    pub kept_complete: usize,
}

impl Tally {
    fn add(&mut self, o: Outcome) {
        match o {
            Outcome::New => self.new += 1,
            Outcome::Changed => self.changed += 1,
            Outcome::Same => self.same += 1,
            Outcome::KeptComplete => self.kept_complete += 1,
        }
    }
}

/// A record as stored.
#[derive(Debug, Clone, Serialize)]
pub struct Stored {
    pub kind: String,
    pub game: String,
    pub key: String,
    pub name: String,
    pub data: Value,
    /// The hash of `data` this row holds; pass it back to
    /// [`Store::mark_pushed`] to say this version was pushed.
    pub hash: String,
    pub layout: String,
    pub complete: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub seen: i64,
    pub pushed_at: Option<i64>,
    /// Pushed before, and changed since.
    pub changed_since_push: bool,
}

/// One version of a record, as an export that took it names it: enough to
/// mark it exported ("pushed"). `stored --json` rows have these fields, among others.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Pushed {
    pub kind: String,
    pub game: String,
    pub key: String,
    pub hash: String,
}

/// Records by kind, game and state, for a summary.
#[derive(Debug, Clone, Serialize)]
pub struct Count {
    pub kind: String,
    pub game: String,
    pub records: i64,
    pub pending: i64,
    /// Earlier versions kept in history.
    pub revisions: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// `$EQWIRE_DB`, else `collected.sqlite` in the collector's data
    /// directory (`~/.local/share/eqwire` on Linux).
    pub fn default_path() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("EQWIRE_DB").filter(|p| !p.is_empty()) {
            return Some(PathBuf::from(p));
        }
        let abs = |k: &str| {
            std::env::var_os(k)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let base = if cfg!(windows) {
            abs("APPDATA")
        } else if cfg!(target_os = "macos") {
            abs("HOME").map(|h| h.join("Library/Application Support"))
        } else {
            abs("XDG_DATA_HOME").or_else(|| abs("HOME").map(|h| h.join(".local/share")))
        };
        base.map(|b| b.join("eqwire").join("collected.sqlite"))
    }

    /// Open (creating it and its directory if need be) the store at `path`.
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Store::init(conn)
    }

    /// A store that lives only as long as the value, for tests.
    pub fn in_memory() -> Result<Store> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        // The collector writes while `eqwire pushed` marks: wait for
        // the other's transaction rather than fail.
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA {
            anyhow::bail!(
                "the store is schema {version}, newer than this build understands ({SCHEMA}); \
                 update the collector rather than let an old one write to it"
            );
        }
        if version < 1 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS records (
                     kind        TEXT NOT NULL,
                     game        TEXT NOT NULL,
                     key         TEXT NOT NULL,
                     name        TEXT NOT NULL,
                     data        TEXT NOT NULL,
                     hash        TEXT NOT NULL,
                     raw         BLOB,
                     layout      TEXT NOT NULL,
                     complete    INTEGER NOT NULL,
                     first_seen  INTEGER NOT NULL,
                     last_seen   INTEGER NOT NULL,
                     seen        INTEGER NOT NULL,
                     -- The hash of the version last pushed, and when. Pending
                     -- is pushed_hash IS NOT hash.
                     pushed_hash TEXT,
                     pushed_at   INTEGER,
                     PRIMARY KEY (kind, game, key)
                 );
                 -- Every version a newer one replaced.
                 CREATE TABLE IF NOT EXISTS history (
                     kind        TEXT NOT NULL,
                     game        TEXT NOT NULL,
                     key         TEXT NOT NULL,
                     data        TEXT NOT NULL,
                     hash        TEXT NOT NULL,
                     raw         BLOB,
                     layout      TEXT NOT NULL,
                     first_seen  INTEGER NOT NULL,
                     last_seen   INTEGER NOT NULL,
                     replaced_at INTEGER NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS history_key ON history (kind, game, key);
                 PRAGMA user_version = 1;",
            )?;
        }
        Ok(Store { conn })
    }

    /// Store one record.
    pub fn put(&mut self, r: &Record) -> Result<Outcome> {
        let tx = self.conn.transaction()?;
        let o = put(&tx, r)?;
        tx.commit()?;
        Ok(o)
    }

    /// Store many records in one transaction: a capture's worth is
    /// thousands, and a transaction each would be most of the time spent.
    pub fn put_all<'a>(&mut self, records: impl IntoIterator<Item = &'a Record>) -> Result<Tally> {
        let tx = self.conn.transaction()?;
        let mut tally = Tally::default();
        for r in records {
            tally.add(put(&tx, r)?);
        }
        tx.commit()?;
        Ok(tally)
    }

    /// A record's raw copy, the bytes its data was read from.
    pub fn raw(&self, kind: &str, game: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT raw FROM records WHERE kind = ?1 AND game = ?2 AND key = ?3",
                params![kind, game, key],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten())
    }

    /// A record read again from its own raw copy, after its layout was
    /// fixed or extended: its data and layout are replaced (the old version
    /// goes to `history`, so it is pending again) but it is not another
    /// sighting, so the counts and times stay. `Same` when nothing but the
    /// layout name changed, which is updated quietly. Whether it is
    /// complete is the new reading's: a raw copy cut short by the old
    /// layout may not reach the end of the new one. `None` when there is
    /// no such record.
    pub fn reread(&mut self, r: &Record, at: i64) -> Result<Option<Outcome>> {
        let data = canonical(&r.data);
        let hash = hex(&Sha256::digest(data.as_bytes()));
        let tx = self.conn.transaction()?;
        let old: Option<String> = tx
            .query_row(
                "SELECT hash FROM records WHERE kind = ?1 AND game = ?2 AND key = ?3",
                params![r.kind, r.game, r.key],
                |row| row.get(0),
            )
            .optional()?;
        let outcome = match old {
            None => None,
            Some(h) if h == hash => {
                tx.execute(
                    "UPDATE records SET layout = ?4, complete = ?5
                     WHERE kind = ?1 AND game = ?2 AND key = ?3",
                    params![r.kind, r.game, r.key, r.layout, r.complete],
                )?;
                Some(Outcome::Same)
            }
            Some(_) => {
                tx.execute(
                    "INSERT INTO history (kind, game, key, data, hash, raw, layout, first_seen,
                                          last_seen, replaced_at)
                     SELECT kind, game, key, data, hash, raw, layout, first_seen, last_seen, ?4
                     FROM records WHERE kind = ?1 AND game = ?2 AND key = ?3",
                    params![r.kind, r.game, r.key, at],
                )?;
                tx.execute(
                    "UPDATE records SET name = ?4, data = ?5, hash = ?6, layout = ?7,
                                       complete = ?8
                     WHERE kind = ?1 AND game = ?2 AND key = ?3",
                    params![r.kind, r.game, r.key, r.name, data, hash, r.layout, r.complete],
                )?;
                Some(Outcome::Changed)
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Records not pushed, or changed since they were, of `kind` (all kinds
    /// when `None`), oldest sighting first.
    pub fn pending(&self, kind: Option<&str>) -> Result<Vec<Stored>> {
        self.select(
            "WHERE pushed_hash IS NOT hash AND (?1 IS NULL OR kind = ?1)",
            kind,
        )
    }

    /// The (kind, key) of every record of `game`: what is already kept, so
    /// a sighting can be told apart as new.
    pub fn keys(&self, game: &str) -> Result<std::collections::HashSet<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT kind, key FROM records WHERE game = ?1")?;
        let rows = st.query_map(params![game], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The (kind, key) of every record of `game` whose current version has
    /// been exported: what an export already took, as of now.
    pub fn pushed_keys(&self, game: &str) -> Result<std::collections::HashSet<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT kind, key FROM records WHERE game = ?1 AND pushed_hash IS hash")?;
        let rows = st.query_map(params![game], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every record of `kind` (all kinds when `None`).
    pub fn all(&self, kind: Option<&str>) -> Result<Vec<Stored>> {
        self.select("WHERE ?1 IS NULL OR kind = ?1", kind)
    }

    fn select(&self, filter: &str, kind: Option<&str>) -> Result<Vec<Stored>> {
        let sql = format!(
            "SELECT kind, game, key, name, data, hash, layout, complete, first_seen, last_seen,
                    seen, pushed_at, pushed_hash IS NOT NULL AND pushed_hash IS NOT hash
             FROM records {filter} ORDER BY first_seen, kind, game, key"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(params![kind], |r| {
            Ok(Stored {
                kind: r.get(0)?,
                game: r.get(1)?,
                key: r.get(2)?,
                name: r.get(3)?,
                data: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or(Value::Null),
                hash: r.get(5)?,
                layout: r.get(6)?,
                complete: r.get(7)?,
                first_seen: r.get(8)?,
                last_seen: r.get(9)?,
                seen: r.get(10)?,
                pushed_at: r.get(11)?,
                changed_since_push: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Say these versions were pushed at `at`. Each is matched on its hash
    /// as well as its key: a record that changed after it was listed and
    /// before this call was not the one pushed, and stays pending.
    /// Returns how many were marked.
    pub fn mark_pushed(&mut self, pushed: &[Stored], at: i64) -> Result<usize> {
        let ids: Vec<Pushed> = pushed
            .iter()
            .map(|s| Pushed {
                kind: s.kind.clone(),
                game: s.game.clone(),
                key: s.key.clone(),
                hash: s.hash.clone(),
            })
            .collect();
        self.mark(&ids, at)
    }

    /// [`Store::mark_pushed`] from only what identifies each version, as an
    /// export that took them lists them back.
    pub fn mark(&mut self, pushed: &[Pushed], at: i64) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut n = 0;
        {
            let mut st = tx.prepare(
                "UPDATE records SET pushed_hash = hash, pushed_at = ?5
                 WHERE kind = ?1 AND game = ?2 AND key = ?3 AND hash = ?4",
            )?;
            for s in pushed {
                n += st.execute(params![s.kind, s.game, s.key, s.hash, at])?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    /// Records, pending and revisions by kind and game.
    pub fn counts(&self) -> Result<Vec<Count>> {
        let mut st = self.conn.prepare(
            "SELECT r.kind, r.game, count(*), sum(r.pushed_hash IS NOT r.hash),
                    (SELECT count(*) FROM history h WHERE h.kind = r.kind AND h.game = r.game)
             FROM records r GROUP BY r.kind, r.game ORDER BY r.kind, r.game",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Count {
                kind: r.get(0)?,
                game: r.get(1)?,
                records: r.get(2)?,
                pending: r.get(3)?,
                revisions: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Earlier versions of one record, oldest first, as `(data, replaced_at)`.
    pub fn history(&self, kind: &str, game: &str, key: &str) -> Result<Vec<(Value, i64)>> {
        let mut st = self.conn.prepare(
            "SELECT data, replaced_at FROM history WHERE kind = ?1 AND game = ?2 AND key = ?3
             ORDER BY replaced_at, rowid",
        )?;
        let rows = st.query_map(params![kind, game, key], |r| {
            Ok((
                serde_json::from_str(&r.get::<_, String>(0)?).unwrap_or(Value::Null),
                r.get(1)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn put(tx: &rusqlite::Transaction, r: &Record) -> Result<Outcome> {
    let data = canonical(&r.data);
    let hash = hex(&Sha256::digest(data.as_bytes()));
    let old: Option<(String, bool)> = tx
        .query_row(
            "SELECT hash, complete FROM records WHERE kind = ?1 AND game = ?2 AND key = ?3",
            params![r.kind, r.game, r.key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let seen = "UPDATE records SET seen = seen + 1,
                    first_seen = min(first_seen, ?4), last_seen = max(last_seen, ?4)
                WHERE kind = ?1 AND game = ?2 AND key = ?3";
    let outcome = match old {
        None => {
            tx.execute(
                "INSERT INTO records (kind, game, key, name, data, hash, raw, layout, complete,
                                      first_seen, last_seen, seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, 1)",
                params![
                    r.kind, r.game, r.key, r.name, data, hash, r.raw, r.layout, r.complete,
                    r.seen_at
                ],
            )?;
            Outcome::New
        }
        Some((old_hash, _)) if old_hash == hash => {
            tx.execute(seen, params![r.kind, r.game, r.key, r.seen_at])?;
            Outcome::Same
        }
        Some((_, true)) if !r.complete => {
            tx.execute(seen, params![r.kind, r.game, r.key, r.seen_at])?;
            Outcome::KeptComplete
        }
        Some(_) => {
            tx.execute(
                "INSERT INTO history (kind, game, key, data, hash, raw, layout, first_seen,
                                      last_seen, replaced_at)
                 SELECT kind, game, key, data, hash, raw, layout, first_seen, last_seen, ?4
                 FROM records WHERE kind = ?1 AND game = ?2 AND key = ?3",
                params![r.kind, r.game, r.key, r.seen_at],
            )?;
            tx.execute(
                "UPDATE records SET name = ?4, data = ?5, hash = ?6, raw = ?7, layout = ?8,
                     complete = ?9, seen = seen + 1,
                     first_seen = min(first_seen, ?10), last_seen = max(last_seen, ?10)
                 WHERE kind = ?1 AND game = ?2 AND key = ?3",
                params![
                    r.kind, r.game, r.key, r.name, data, hash, r.raw, r.layout, r.complete,
                    r.seen_at
                ],
            )?;
            Outcome::Changed
        }
    };
    Ok(outcome)
}

/// JSON with object keys sorted, so the same data always hashes the same
/// whatever order a decoder or serde_json's features put the keys in.
fn canonical(v: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys {
                    out.insert(k.clone(), sorted(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    // serde_json may keep insertion order (`preserve_order`), so the
    // rebuilt map is in sorted order either way.
    sorted(v).to_string()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(id: u32, data: Value, complete: bool, at: i64) -> Record {
        Record {
            kind: "item".into(),
            game: "eq".into(),
            key: id.to_string(),
            name: data["name"].as_str().unwrap_or("").into(),
            data,
            raw: Some(vec![1, 2, 3]),
            layout: "test".into(),
            complete,
            seen_at: at,
        }
    }

    #[test]
    fn a_new_record_is_pending_and_a_repeat_only_counts_a_sighting() {
        let mut s = Store::in_memory().unwrap();
        let cap = json!({"name": "Cloth Cap", "ac": 2});
        assert_eq!(
            s.put(&item(1001, cap.clone(), true, 100)).unwrap(),
            Outcome::New
        );
        assert_eq!(s.put(&item(1001, cap, true, 50)).unwrap(), Outcome::Same);
        let p = s.pending(None).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].seen, p[0].first_seen, p[0].last_seen), (2, 50, 100));
    }

    #[test]
    fn a_reread_changes_the_data_but_is_not_a_sighting() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(5, json!({"name": "A"}), true, 10)).unwrap();
        let mut again = item(5, json!({"name": "A", "more": 1}), true, 99);
        again.layout = "test2".into();
        assert_eq!(s.reread(&again, 50).unwrap(), Some(Outcome::Changed));
        let r = &s.all(None).unwrap()[0];
        assert_eq!(
            (r.seen, r.first_seen, r.last_seen, r.layout.as_str()),
            (1, 10, 10, "test2")
        );
        assert_eq!(r.data["more"], 1);
        assert_eq!(s.history("item", "eq", "5").unwrap().len(), 1);
        assert_eq!(s.reread(&again, 60).unwrap(), Some(Outcome::Same));
        // A raw copy the new layout runs past the end of.
        again.complete = false;
        assert_eq!(s.reread(&again, 70).unwrap(), Some(Outcome::Same));
        assert!(!s.all(None).unwrap()[0].complete);
        assert_eq!(s.reread(&item(6, json!({}), true, 0), 0).unwrap(), None);
    }

    #[test]
    fn keys_are_per_game() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(7, json!({"name": "A"}), true, 0)).unwrap();
        let mut l = item(8, json!({"name": "B"}), true, 0);
        l.game = "eql".into();
        s.put(&l).unwrap();
        let k = s.keys("eq").unwrap();
        assert!(k.contains(&("item".to_string(), "7".to_string())));
        assert_eq!(k.len(), 1);
    }

    #[test]
    fn key_order_does_not_make_a_change() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(1, json!({"name": "A", "x": 1, "y": 2}), true, 0))
            .unwrap();
        assert_eq!(
            s.put(&item(1, json!({"y": 2, "x": 1, "name": "A"}), true, 0))
                .unwrap(),
            Outcome::Same
        );
    }

    #[test]
    fn pushed_records_leave_pending_until_they_change() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(1001, json!({"name": "Cloth Cap", "ac": 2}), true, 0))
            .unwrap();
        let p = s.pending(Some("item")).unwrap();
        assert_eq!(s.mark_pushed(&p, 10).unwrap(), 1);
        assert!(s.pending(None).unwrap().is_empty());

        // The game changes the item: pending again, flagged as a change,
        // and the pushed version kept in history.
        assert_eq!(
            s.put(&item(1001, json!({"name": "Cloth Cap", "ac": 3}), true, 20))
                .unwrap(),
            Outcome::Changed
        );
        let p = s.pending(None).unwrap();
        assert_eq!(p.len(), 1);
        assert!(p[0].changed_since_push);
        let h = s.history("item", "eq", "1001").unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0["ac"], 2);
    }

    #[test]
    fn a_version_changed_after_listing_stays_pending() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(1, json!({"name": "A", "v": 1}), true, 0))
            .unwrap();
        let listed = s.pending(None).unwrap();
        s.put(&item(1, json!({"name": "A", "v": 2}), true, 1))
            .unwrap();
        assert_eq!(s.mark_pushed(&listed, 2).unwrap(), 0);
        assert_eq!(s.pending(None).unwrap().len(), 1);
    }

    #[test]
    fn an_export_marks_what_it_took_from_the_listing() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(1, json!({"name": "A"}), true, 0)).unwrap();
        s.put(&item(2, json!({"name": "B"}), true, 0)).unwrap();
        // What `stored --json` writes, read back as an export lists it.
        let listed = serde_json::to_string(&s.pending(None).unwrap()).unwrap();
        let took: Vec<Pushed> = serde_json::from_str(&listed).unwrap();
        assert_eq!(s.mark(&took[..1], 5).unwrap(), 1);
        let pushed = s.pushed_keys("eq").unwrap();
        assert_eq!(
            pushed,
            [("item".to_string(), "1".to_string())]
                .into_iter()
                .collect()
        );
        assert!(s.pushed_keys("eql").unwrap().is_empty());
    }

    #[test]
    fn a_cut_off_sighting_never_replaces_a_complete_one() {
        let mut s = Store::in_memory().unwrap();
        s.put(&item(
            7,
            json!({"name": "Rusty Dagger", "damage": 2, "delay": 28}),
            true,
            0,
        ))
        .unwrap();
        let cut = item(7, json!({"name": "Rusty Dagger"}), false, 1);
        assert_eq!(s.put(&cut).unwrap(), Outcome::KeptComplete);
        assert_eq!(s.all(None).unwrap()[0].data["delay"], 28);
        // But a complete one does replace a cut-off one.
        let mut s = Store::in_memory().unwrap();
        s.put(&cut).unwrap();
        assert_eq!(
            s.put(&item(
                7,
                json!({"name": "Rusty Dagger", "delay": 28}),
                true,
                2
            ))
            .unwrap(),
            Outcome::Changed
        );
        assert!(s.all(None).unwrap()[0].complete);
    }

    #[test]
    fn counts_by_kind_and_game() {
        let mut s = Store::in_memory().unwrap();
        let mut r = vec![
            item(1, json!({"name": "A"}), true, 0),
            item(2, json!({"name": "B"}), true, 0),
        ];
        r[1].game = "eql".into();
        let t = s.put_all(&r).unwrap();
        assert_eq!(t.new, 2);
        let c = s.counts().unwrap();
        assert_eq!(
            c.iter()
                .map(|c| (c.game.as_str(), c.records, c.pending))
                .collect::<Vec<_>>(),
            [("eq", 1, 1), ("eql", 1, 1)]
        );
    }

    #[test]
    fn a_store_on_disk_reopens_with_its_records() {
        let dir = std::env::temp_dir().join(format!("eqwire-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub/collected.sqlite");
        Store::open(&path)
            .unwrap()
            .put(&item(1, json!({"name": "A"}), true, 0))
            .unwrap();
        assert_eq!(Store::open(&path).unwrap().all(None).unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
