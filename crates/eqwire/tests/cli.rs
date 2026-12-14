//! The `eqwire` command run on a capture built here: what `collect`
//! keeps, what `stored`, `pushed` and `reread` do with the store, and the
//! read-only commands. Every packet, name and number is made up; every
//! store is a file in a temporary directory, and the variables the default
//! store path is built from point there too.

use eqwire::capture::{self, Datagram};
use eqwire::fields::{Kind, Layout};
use eqwire::live::Frames;
use eqwire::record::Recorder;
use eqwire::stream::crc16;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const KEY: u32 = 0x0bad_cafe;
const OTHER: u16 = 0x1234;
const SPAWN: u16 = 0x111c;
const TASK: u32 = 50123;

/// A directory of its own under the system's temporary one, removed after.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("eqwire-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }

    fn path(&self, f: &str) -> PathBuf {
        self.0.join(f)
    }

    fn s(&self, f: &str) -> String {
        self.path(f).to_string_lossy().into_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Dir, args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_eqwire"))
        .args(args)
        .env("HOME", dir.path("home"))
        .env("XDG_DATA_HOME", dir.path("xdg"))
        .env("EQWIRE_DB", dir.path("default.sqlite"))
        .env_remove("APPDATA")
        .output()
        .unwrap();
    // Whatever a command did, the default store was never it.
    assert!(
        !dir.path("default.sqlite").exists(),
        "{args:?} used the default store"
    );
    out
}

fn ok(dir: &Dir, args: &[&str]) -> String {
    let o = run(dir, args);
    assert!(
        o.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn fails(dir: &Dir, args: &[&str]) -> String {
    let o = run(dir, args);
    assert!(!o.status.success(), "{args:?} succeeded");
    String::from_utf8(o.stderr).unwrap()
}

fn zone_in(short: &str, long: &str, id: u16) -> Vec<u8> {
    let mut b = Vec::new();
    for s in [short, long] {
        b.extend(s.as_bytes());
        b.push(0);
    }
    b.extend([0; 4]);
    b.extend(short.as_bytes());
    b.extend([0; 6]);
    b.extend(id.to_le_bytes());
    b.resize(400, 0);
    b
}

/// An NPC's spawn message, laid out as `spawn.rs` reads one.
fn spawn(name: &str, id: u16, level: u8, title: &str, pos: (f32, f32, f32)) -> Vec<u8> {
    let mut b = name.as_bytes().to_vec();
    b.push(0);
    b.extend((id as u32).to_le_bytes());
    b.push(level);
    b.extend([0; 16]);
    b.push(1); // an NPC
    b.extend([0; 13]);
    b.push(1);
    b.extend(1u32.to_le_bytes());
    b.extend([0; 53]);
    b.push(1); // class
    b.extend([0, 0, 0, 0, 100, 0, 0]);
    b.extend(title.as_bytes());
    b.push(0);
    b.extend([0; 200]);
    let eighths = |v: f32| (v * 8.0).round() as i32 as u32 & 0x7ffff;
    for w in [eighths(pos.2), eighths(pos.1), eighths(pos.0), 256] {
        b.extend(w.to_le_bytes());
    }
    b.extend([0; 13]);
    b.extend(b"0000000000000000");
    b.push(0);
    b.extend([0xff; 49]);
    b
}

fn recipe(id: u32, name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [12u32, 0x0001_0444, 2, id, 120] {
        b.extend(v.to_le_bytes());
    }
    let mut n = name.as_bytes().to_vec();
    n.resize(64, 0);
    b.extend(n);
    b
}

fn recipe_parts(id: u32) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    for (id, name) in [(9001u32, "Sprite Wing"), (9001, "Sprite Wing")] {
        b.extend(id.to_be_bytes());
        b.extend(500u32.to_be_bytes());
        b.extend(name.as_bytes());
        b.push(0);
    }
    b.extend([0; 32]); // eight empty slots
    b.extend(75u32.to_be_bytes());
    b
}

fn counted(b: &mut Vec<u8>, s: &str) {
    b.extend((s.len() as u32).to_le_bytes());
    b.extend(s.as_bytes());
}

fn description(title: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(0u32.to_le_bytes());
    b.extend(TASK.to_le_bytes());
    b.push(0);
    b.extend(2u32.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    counted(&mut b, title);
    b.extend(0u32.to_le_bytes());
    b.extend(1000u32.to_le_bytes());
    counted(&mut b, "Thin out the sprites.");
    b.push(1);
    b.extend(500u32.to_le_bytes());
    b.extend([1, 0, 0, 0]);
    b.extend([0; 13]);
    b.push(1);
    b.extend([1, 0, 0, 0, 1, 0, 0, 0]);
    b.extend(10u32.to_le_bytes());
    b.extend(20u32.to_le_bytes());
    b.extend([0; 4]);
    b
}

fn step() -> Vec<u8> {
    let mut b = Vec::new();
    for v in [3u32, 2, TASK, 0, 0, 2] {
        b.extend(v.to_le_bytes());
    }
    b.push(0);
    b.extend(b"meadow sprites\0");
    counted(&mut b, "");
    b.extend(4u32.to_le_bytes());
    counted(&mut b, "-1");
    counted(&mut b, "0");
    b.extend(0u32.to_le_bytes());
    b.extend(b"777\0");
    b.extend(0u32.to_le_bytes());
    b.extend(b"Hunt meadow sprites\0");
    b.extend(1u32.to_le_bytes());
    b.push(1);
    b.extend(b"777\0");
    b
}

/// An item by EverQuest's table: every field zero or empty but these.
fn item(id: u32, name: &str) -> Vec<u8> {
    let mut b = vec![0xaa; 40];
    for &(field, kind) in Layout::Eq.table() {
        match (field, kind) {
            ("name" | "lore", _) => b.extend(name.as_bytes()),
            ("id", _) => b.extend(id.to_le_bytes()),
            ("idfile", _) => b.extend(63u32.to_le_bytes()),
            ("icon", _) => b.extend(639u32.to_le_bytes()),
            ("weight", _) => b.extend(2u32.to_le_bytes()),
            (_, Kind::Str) => {}
            (_, Kind::U8 | Kind::I8) => b.push(0),
            (_, Kind::Raw(n)) => b.extend(std::iter::repeat_n(0, n)),
            _ => b.extend([0; 4]),
        }
        if kind == Kind::Str {
            b.push(0);
        }
    }
    b
}

/// One game conversation: the session's key, then each message sequenced
/// and checksummed as the server sends them, uncompressed.
fn write_capture(path: &Path, messages: &[(u16, Vec<u8>)]) -> usize {
    let server = "10.1.2.3:7000".parse().unwrap();
    let client = "192.168.7.7:50000".parse().unwrap();
    let mut resp = vec![0, 0x02];
    resp.extend(1u32.to_be_bytes());
    resp.extend(KEY.to_be_bytes());
    resp.extend([2, 0, 0]);
    resp.extend(512u32.to_be_bytes());
    let mut dgrams = vec![Datagram {
        ts: 1000.0,
        src: server,
        dst: client,
        payload: resp,
    }];
    for (i, (op, body)) in messages.iter().enumerate() {
        let mut p = vec![0, 0x09];
        p.extend((i as u16).to_be_bytes());
        p.extend(op.to_le_bytes());
        p.extend(body);
        let crc = crc16(&p, KEY);
        p.extend(crc.to_be_bytes());
        dgrams.push(Datagram {
            ts: 1000.0 + (i + 1) as f64 / 1000.0,
            src: server,
            dst: client,
            payload: p,
        });
    }
    let file = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let mut r = Recorder::new(file).unwrap();
    for d in &dgrams {
        r.offer(d, &capture::to_ip(d), true).unwrap();
    }
    r.flush().unwrap();
    dgrams.len()
}

fn messages() -> Vec<(u16, Vec<u8>)> {
    vec![
        (
            SPAWN,
            spawn("a_meadow_sprite01", 40, 12, "", (100.0, 200.0, 3.0)),
        ),
        (
            SPAWN,
            spawn("Sage_Quillon00", 41, 60, "Lore Keeper", (10.0, 20.0, 0.0)),
        ),
        (OTHER, zone_in("meadowvale", "Meadowvale Glade", 777)),
        (OTHER, recipe(4321, "Sprite Wing Tonic")),
        (OTHER, recipe_parts(4321)),
        (OTHER, description("Sprite Trouble")),
        (OTHER, step()),
        (OTHER, item(9001, "Sprite Wing")),
    ]
}

fn kinds(rows: &Value) -> Vec<(String, String)> {
    let mut k: Vec<_> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["kind"].as_str().unwrap().to_string(),
                r["key"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    k.sort();
    k
}

#[test]
fn collect_keeps_what_the_capture_holds_once() {
    let dir = Dir::new("collect");
    write_capture(&dir.path("cap.pcap"), &messages());
    let (cap, db) = (dir.s("cap.pcap"), dir.s("store.sqlite"));
    let out = ok(&dir, &["collect", &cap, "--db", &db]);
    assert!(out.contains("8 sightings: 8 new, 0 changed"), "{out}");
    let out = ok(&dir, &["collect", &cap, "--db", &db, "--only-new"]);
    assert!(out.contains("0 sightings"), "{out}");
    let out = ok(&dir, &["collect", &cap, "--db", &db]);
    assert!(
        out.contains("8 sightings: 0 new, 0 changed, 8 unchanged"),
        "{out}"
    );

    let json = dir.s("stored.json");
    ok(&dir, &["stored", "--db", &db, "--json", &json]);
    let rows: Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    };
    assert_eq!(
        kinds(&rows),
        pairs(&[
            ("item", "9001"),
            ("npc", "meadowvale/a meadow sprite/100/200"),
            ("npc", "meadowvale/sage quillon/10/20"),
            ("npclevel", "meadowvale/a meadow sprite/12"),
            ("npclevel", "meadowvale/sage quillon/60"),
            ("recipe", "4321"),
            ("task", "50123"),
            ("zone", "777"),
        ])
    );
    for r in rows.as_array().unwrap() {
        assert_eq!(r["game"], "eq");
        assert_eq!(r["seen"], 2, "{}: twice, not three times", r["key"]);
    }
}

#[test]
fn collect_for_legends_and_by_kind() {
    let dir = Dir::new("kinds");
    write_capture(&dir.path("cap.pcap"), &messages());
    let (cap, db) = (dir.s("cap.pcap"), dir.s("store.sqlite"));
    let out = ok(
        &dir,
        &[
            "collect",
            "--game",
            "eql",
            "--kinds",
            "recipe,task,zone",
            &cap,
            "--db",
            &db,
        ],
    );
    // Legends: no tasks or zones are read, so the recipe alone.
    assert!(out.contains("1 sightings: 1 new"), "{out}");
    let out = ok(&dir, &["stored", "--db", &db]);
    assert!(
        out.contains("4321") && out.contains("Sprite Wing Tonic"),
        "{out}"
    );
    assert!(out.contains("pending"), "{out}");
}

#[test]
fn pushed_versions_leave_the_pending_list() {
    let dir = Dir::new("pushed");
    write_capture(&dir.path("cap.pcap"), &messages());
    let (cap, db) = (dir.s("cap.pcap"), dir.s("store.sqlite"));
    ok(
        &dir,
        &["collect", &cap, "--db", &db, "--kinds", "recipe,task"],
    );
    let json = dir.s("pending.json");
    let out = ok(&dir, &["stored", "--pending", "--db", &db, "--json", &json]);
    assert!(out.contains("wrote 2 record(s)"), "{out}");
    let out = ok(&dir, &["pushed", &json, "--db", &db]);
    assert!(out.contains("marked 2 of 2 as pushed"), "{out}");
    let out = ok(&dir, &["stored", "--pending", "--db", &db, "--json", &json]);
    assert!(out.contains("wrote 0 record(s)"), "{out}");
    let out = ok(&dir, &["stored", "--db", &db]);
    assert_eq!(out.matches(" pushed ").count(), 2, "{out}");

    // A hash the store does not hold marks nothing.
    let stale = dir.s("stale.json");
    std::fs::write(
        &stale,
        r#"[{"kind":"recipe","game":"eq","key":"4321","hash":"not-this-one"}]"#,
    )
    .unwrap();
    let out = ok(&dir, &["pushed", &stale, "--db", &db]);
    assert!(out.contains("marked 0 of 1"), "{out}");
    std::fs::write(&stale, "not json").unwrap();
    let err = fails(&dir, &["pushed", &stale, "--db", &db]);
    assert!(
        err.contains("a JSON array of {kind, game, key, hash}"),
        "{err}"
    );
}

#[test]
fn reread_reads_kept_tasks_and_recipes_the_same() {
    let dir = Dir::new("reread");
    write_capture(&dir.path("cap.pcap"), &messages());
    let (cap, db) = (dir.s("cap.pcap"), dir.s("store.sqlite"));
    ok(&dir, &["collect", &cap, "--db", &db]);
    let out = ok(&dir, &["reread", "--db", &db]);
    assert!(
        out.contains("tasks reread: 0 changed, 1 the same, 0 unreadable"),
        "{out}"
    );
    assert!(
        out.contains("recipes reread: 0 changed, 1 the same, 0 unreadable"),
        "{out}"
    );
    // Items already read by their game's layout are left alone.
    assert!(
        out.contains("items reread: 0 changed, 0 the same, 0 unreadable"),
        "{out}"
    );
}

/// An item kept under an older layout is read again from its raw copy by
/// the current one; its data comes back to what the capture says.
#[test]
fn reread_reads_items_kept_under_an_older_layout() {
    let dir = Dir::new("reread-items");
    write_capture(&dir.path("cap.pcap"), &messages());
    let (cap, db) = (dir.s("cap.pcap"), dir.s("store.sqlite"));
    ok(&dir, &["collect", &cap, "--db", &db]);
    {
        let mut store = eqwire_store::Store::open(Path::new(&db)).unwrap();
        let kept = store.all(Some("item")).unwrap().into_iter().next().unwrap();
        let raw = store.raw("item", "eq", &kept.key).unwrap();
        let mut old = kept.data.clone();
        old["weight"] = 99.into();
        store
            .put(&eqwire_store::Record {
                kind: "item".into(),
                game: "eq".into(),
                key: kept.key.clone(),
                name: kept.name.clone(),
                data: old,
                raw,
                layout: "eq-older".into(),
                complete: true,
                seen_at: kept.last_seen,
            })
            .unwrap();
    }
    let out = ok(&dir, &["reread", "--db", &db]);
    assert!(
        out.contains("items reread: 1 changed, 0 the same, 0 unreadable"),
        "{out}"
    );
    let store = eqwire_store::Store::open(Path::new(&db)).unwrap();
    let item = &store.all(Some("item")).unwrap()[0];
    assert_eq!(
        (item.layout.as_str(), &item.data["weight"]),
        (Layout::Eq.name(), &Value::from(2))
    );
}

#[test]
fn bad_arguments_are_refused_before_the_store_is_opened() {
    let dir = Dir::new("args");
    let db = dir.s("store.sqlite");
    let cap = dir.s("cap.pcap");
    for (args, says) in [
        (
            vec!["collect", "--db", &db],
            "collect needs at least one capture",
        ),
        (
            vec!["collect", &cap, "--game", "wow", "--db", &db],
            "--game is eq",
        ),
        (
            vec!["collect", &cap, "--frobnicate"],
            "unknown option --frobnicate",
        ),
        (vec!["collect", &cap, "--kinds"], "--kinds needs a list"),
        (vec!["stored", "--loud"], "unknown option --loud"),
        (vec!["reread", "--loud"], "unknown option --loud"),
        (vec!["pushed", "--db", &db], "usage:"),
        (vec![], "usage:"),
        (vec!["flows"], "usage:"),
        (vec!["nonsense", &cap], "usage:"),
        (vec!["walk", &cap, "not-a-number"], "an item id"),
    ] {
        let err = fails(&dir, &args);
        assert!(err.contains(says), "{args:?}: {err}");
    }
    assert!(!dir.path("store.sqlite").exists());
    // A file that is not a capture.
    std::fs::write(&cap, b"not a capture at all").unwrap();
    fails(&dir, &["collect", &cap, "--db", &db]);
}

#[test]
fn the_read_only_commands_report_what_is_there() {
    let dir = Dir::new("read");
    let sent = write_capture(&dir.path("cap.pcap"), &messages());
    let cap = dir.s("cap.pcap");

    let out = ok(&dir, &["flows", &cap]);
    assert!(out.contains("10.1.2.3:7000 -> 192.168.7.7:50000"), "{out}");
    assert!(out.contains("\"crc_failures\":0"), "{out}");

    let out = ok(&dir, &["recipes", &cap]);
    assert!(
        out.contains("Sprite Wing Tonic") && out.contains("2 × Sprite Wing"),
        "{out}"
    );
    assert!(
        out.contains("1 recipe(s), 1 with their components"),
        "{out}"
    );

    let out = ok(&dir, &["tasks", &cap]);
    assert!(
        out.contains("Sprite Trouble  (levels 10-20, 0.50pp)"),
        "{out}"
    );
    assert!(out.contains("kill 4 meadow sprites in zone 777"), "{out}");

    let out = ok(&dir, &["npcs", &cap]);
    assert!(out.contains("Sage Quillon <Lore Keeper>"), "{out}");
    assert!(out.contains("meadowvale (777): 2 NPC location(s)"), "{out}");

    let out = ok(&dir, &["items", &cap]);
    assert!(out.contains("9001") && out.contains("Sprite Wing"), "{out}");

    for (cmd, file, wrote) in [
        ("recipes", "r.json", "wrote 1 recipe(s)"),
        ("tasks", "t.json", "wrote 1 task(s)"),
        ("npcs", "n.json", "wrote 2 NPC location(s)"),
    ] {
        let out = ok(&dir, &[cmd, &cap, "--json", &dir.s(file)]);
        assert!(out.contains(wrote), "{cmd}: {out}");
        let v: Value = serde_json::from_slice(&std::fs::read(dir.path(file)).unwrap()).unwrap();
        assert!(v.is_array(), "{cmd}");
    }

    let out = ok(&dir, &["grep", &cap, "lore keeper"]);
    assert!(out.contains("1 hit(s)"), "{out}");

    let out = ok(&dir, &["dump", &cap, &dir.s("dump")]);
    assert!(out.contains("wrote 8 packet(s)"), "{out}");
    assert_eq!(std::fs::read_dir(dir.path("dump")).unwrap().count(), 8);

    let out = ok(&dir, &["walk", &cap, "9001"]);
    assert!(out.contains("Sprite Wing"), "{out}");

    // The capture is all the game's: trimming keeps every datagram.
    let out = ok(&dir, &["trim", &cap, &dir.s("trim.pcap")]);
    assert!(
        out.contains(&format!("{sent} of {sent} datagrams, 1 conversation(s)")),
        "{out}"
    );

    // Replayed as eqwire-sniff's frames, the same datagrams.
    let o = run(&dir, &["replay", &cap]);
    assert!(o.status.success());
    let mut frames = Frames::new(o.stdout.as_slice());
    let mut n = 0;
    while frames.next_datagram().unwrap().is_some() {
        n += 1;
    }
    assert_eq!(n, sent);

    for cmd in ["tasklocs", "taskkills", "doors", "aas"] {
        ok(&dir, &[cmd, &cap]);
    }
}

/// `eqwire live`, with a sniffer that replays a capture: what a packet
/// settles is kept as it arrives, and with `--record` the recording is read
/// for the rest once the session ends.
#[cfg(unix)]
#[test]
fn live_keeps_what_arrives_and_reads_its_recording_after() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("live");
    write_capture(&dir.path("cap.pcap"), &messages());
    let sniff = dir.path("sniff.sh");
    std::fs::write(
        &sniff,
        format!(
            "#!/bin/sh\nexec '{}' replay '{}'\n",
            env!("CARGO_BIN_EXE_eqwire"),
            dir.s("cap.pcap")
        ),
    )
    .unwrap();
    std::fs::set_permissions(&sniff, std::fs::Permissions::from_mode(0o755)).unwrap();
    let live = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_eqwire"))
            .arg("live")
            .args(args)
            .env("HOME", dir.path("home"))
            .env("EQWIRE_SNIFF", &sniff)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "live {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    let stored = |db: &str| -> Vec<(String, String)> {
        let json = dir.s("stored.json");
        ok(&dir, &["stored", "--db", db, "--json", &json]);
        kinds(&serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap())
    };

    let db = dir.s("live.sqlite");
    live(&["--db", &db]);
    let got: Vec<String> = stored(&db).into_iter().map(|(k, _)| k).collect();
    assert_eq!(got, ["item", "recipe", "task", "zone"]);

    let db = dir.s("recorded.sqlite");
    live(&["--db", &db, "--record", &dir.s("rec")]);
    assert_eq!(stored(&db).len(), 8, "the recording adds NPCs and levels");
    let files: Vec<_> = std::fs::read_dir(dir.path("rec")).unwrap().collect();
    assert_eq!(files.len(), 1);
}
