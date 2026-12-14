//! eqwire: EverQuest and EverQuest Legends game data out of the game's own
//! network traffic.
//!
//! Reading a capture file (pcap or pcapng):
//!
//!     eqwire flows <capture> [--all]               how the decode went, per conversation
//!     eqwire items <capture> [--json FILE] [--all] items the server sent
//!     eqwire recipes <capture> [--json FILE]       tradeskill recipes the server listed
//!     eqwire tasks <capture> [--json FILE]         tasks in the journal, with their steps
//!     eqwire npcs  <capture> [--json FILE]         where NPCs stand, zone by zone
//!     eqwire replay <capture>                      play a capture as eqwire-sniff would
//!     eqwire trim  <capture> <out.pcap>            only the game's conversations
//!     eqwire grep  <capture> <text> [--hex]        where decoded packets mention text
//!     eqwire dump  <capture> <dir>                 each decoded packet to a file
//!     eqwire walk  <capture> <item id>             one item, field by field, with offsets
//!
//! The store (`~/.local/share/eqwire/collected.sqlite`, or `$EQWIRE_DB`):
//!
//!     eqwire collect <capture>... [--game eq|eql] [--db FILE]  keep what a capture holds
//!     eqwire live [--game eq|eql] [--db FILE] [--record DIR]   keep what arrives, live (Linux)
//!     eqwire stored [--pending] [--json FILE] [--db FILE]      what has been kept
//!     eqwire pushed <FILE> [--db FILE]                         mark records as exported
//!     eqwire reread [--db FILE]                                read kept records again from their raw copies
//!
//! `pushed` reads a JSON array of `{kind, game, key, hash}` (rows written by
//! `stored --json` have these fields) and marks each as exported, if the
//! record still has that hash: one that changed since stays pending, so
//! `stored --pending` lists what has not been exported yet.
//!
//! `replay` writes a capture to stdout in eqwire-sniff's frames, at its
//! recorded pace, so `eqwire live` can be tried without the game: point
//! `EQWIRE_SNIFF` at a script that runs it.
//!
//! `--all` on `items` lists repeats of an item too, not only its first
//! sighting.
//!
//! Capture with, for example, `sudo tcpdump -i any -w eq.pcap udp`,
//! started before logging in so each session's key is in the file.

use anyhow::{bail, Context, Result};
use eqwire::capture;
use eqwire::fields::Layout;
use eqwire::item::{self, Item};
use eqwire::recipe;
use eqwire::spawn;
use eqwire::stream::{AppPacket, Decoder};
use eqwire::task;
use eqwire_store::{Record, Store};
use serde_json::Value as Json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage:
  eqwire flows <capture> [--all]
  eqwire items <capture> [--json FILE] [--all]
  eqwire recipes <capture> [--json FILE]
  eqwire tasks <capture> [--json FILE]
  eqwire npcs  <capture> [--json FILE]
  eqwire replay <capture>
  eqwire trim  <capture> <out.pcap>
  eqwire grep  <capture> <text> [--hex]
  eqwire dump  <capture> <dir>
  eqwire walk  <capture> <item id>
  eqwire taskwhere <capture> <task id> [unix time...]
  eqwire tasklocs <capture>
  eqwire taskkills <capture>
  eqwire doors <capture>
  eqwire aas <capture>
  eqwire collect <capture>... [--game eq|eql] [--kinds task,zone,...] [--only-new] [--db FILE]
  eqwire live [--game eq|eql] [--db FILE] [--record DIR]
  eqwire stored [--pending] [--json FILE] [--db FILE]
  eqwire pushed <FILE> [--db FILE]
  eqwire reread [--db FILE]";

mod live;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("collect") => return collect(&args[1..]),
        Some("live") => return live::live(&args[1..], USAGE),
        Some("stored") => return stored(&args[1..]),
        Some("reread") => return reread(&args[1..]),
        Some("pushed") => return pushed(&args[1..]),
        _ => {}
    }
    let (Some(cmd), Some(path)) = (args.first(), args.get(1)) else {
        bail!("{USAGE}");
    };
    let rest = &args[2..];
    let path = Path::new(path);
    match cmd.as_str() {
        "flows" => flows(path, rest.iter().any(|a| a == "--all")),
        "items" => items(path, rest),
        "replay" => replay(path),
        "recipes" => recipes(
            path,
            rest.iter()
                .position(|a| a == "--json")
                .and_then(|i| rest.get(i + 1)),
        ),
        "tasks" => tasks(
            path,
            rest.iter()
                .position(|a| a == "--json")
                .and_then(|i| rest.get(i + 1)),
        ),
        "npcs" => npcs(
            path,
            rest.iter()
                .position(|a| a == "--json")
                .and_then(|i| rest.get(i + 1)),
        ),
        "trim" => trim(path, Path::new(rest.first().context(USAGE)?)),
        "grep" => grep(
            path,
            rest.first().context(USAGE)?,
            rest.iter().any(|a| a == "--hex"),
        ),
        "dump" => dump(path, Path::new(rest.first().context(USAGE)?)),
        "walk" => walk(
            path,
            rest.first().context(USAGE)?.parse().context("an item id")?,
        ),
        "tasklocs" => {
            let (packets, _, _) = decode(path)?;
            let found = eqwire::taskloc::find(&packets);
            for (loc, ts) in &found {
                println!("{ts:.1} {}", serde_json::to_string(loc)?);
            }
            let done = packets
                .iter()
                .filter(|p| eqwire::taskloc::parse_completed(p).is_some())
                .count();
            eprintln!("{done} step message(s); {} placed", found.len());
            Ok(())
        }
        "aas" => {
            let (packets, _, _) = decode(path)?;
            let (mut read, mut sent) = (0, 0);
            for p in packets.iter().filter(|p| p.opcode == eqwire::aa::AA) {
                sent += 1;
                if let Some(r) = eqwire::aa::parse(p) {
                    read += 1;
                    println!("{}", serde_json::to_string(&r)?);
                }
            }
            eprintln!("{read} of {sent} AA message(s) read");
            Ok(())
        }
        "doors" => {
            let (packets, _, _) = decode(path)?;
            let (doors, points) = eqwire::door::doors_and_points(&packets);
            for (pt, _) in &points {
                println!("point {}", serde_json::to_string(pt)?);
            }
            for (d, _) in &doors {
                println!("door {}", serde_json::to_string(d)?);
            }
            eprintln!("{} door(s); {} zone point(s)", doors.len(), points.len());
            Ok(())
        }
        "taskkills" => {
            let (packets, _, _) = decode(path)?;
            let found = eqwire::taskkill::kills(&packets);
            for (k, ts) in &found {
                println!("{ts:.1} {}", serde_json::to_string(k)?);
            }
            let wanted = found.iter().map(|(k, _)| k.npc_key.clone()).collect();
            let spots = eqwire::taskkill::spots(&packets, &wanted);
            for (s, _) in &spots {
                println!("spot {}", serde_json::to_string(s)?);
            }
            eprintln!("{} counted kill(s); {} spot(s)", found.len(), spots.len());
            Ok(())
        }
        "taskwhere" => taskwhere(
            path,
            rest.first().context(USAGE)?.parse().context("a task id")?,
            &rest[1..]
                .iter()
                .map(|t| t.parse().context("a unix time"))
                .collect::<Result<Vec<f64>>>()?,
        ),
        _ => bail!("{USAGE}"),
    }
}

/// Where each client's own character stood as each step of a task came.
/// A client is never sent its own position, but boxed clients are sent
/// each other's: a player id that the other clients hear of and this one
/// never does is this client's own character. For finding task locations
/// by hand; nothing is stored.
fn taskwhere(path: &Path, id: u32, extra: &[f64]) -> Result<()> {
    use eqwire::movement::{parse_spawn, parse_update, DEATH};
    use std::collections::{HashMap, HashSet};
    let (packets, _, _) = decode(path)?;
    // Spawn ids known to be NPCs, and every update by id.
    let mut npcs: HashMap<u16, String> = HashMap::new();
    // When, heard by which client port, x, y, z.
    type Heard = (f64, u16, f32, f32, f32);
    let mut moves: HashMap<u16, Vec<Heard>> = HashMap::new();
    // Each client's newest step: (when, client port, step from 1, text).
    let mut steps: Vec<(f64, u16, u32, String)> = Vec::new();
    let mut newest: HashMap<u16, u32> = HashMap::new();
    let mut ports: HashSet<u16> = HashSet::new();
    for p in &packets {
        let port = p.flow.dst.port();
        if let Some(s) = parse_spawn(p) {
            if s.player {
                npcs.remove(&s.id);
            } else {
                npcs.insert(s.id, s.name.clone());
            }
            moves
                .entry(s.id)
                .or_default()
                .push((p.ts, port, s.x, s.y, s.z));
        } else if let Some(u) = parse_update(p) {
            moves
                .entry(u.id)
                .or_default()
                .push((p.ts, port, u.x, u.y, u.z));
        } else if p.opcode == DEATH && p.body.len() == 40 {
            let dead = u32::from_le_bytes(p.body[0..4].try_into().unwrap()) as u16;
            if let Some(name) = npcs.get(&dead) {
                if let Some(&(_, _, x, y, z)) = moves.get(&dead).and_then(|m| m.last()) {
                    println!("{:.1} {port} died {name} at {x:.1}, {y:.1}, {z:.1}", p.ts);
                }
            }
        } else if std::env::var("TASKWHERE_AT")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .is_some_and(|t| p.ts >= t && p.ts <= t + 1.5 && p.body.len() < 200)
        {
            let hex: String = p.body.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "{:.2} {port} at op {:#06x} len {} {hex}",
                p.ts,
                p.opcode,
                p.body.len()
            );
        } else if std::env::var_os("TASKWHERE_OTHER").is_some()
            && task::parse_step(&p.body).is_none()
            && task::parse_description(&p.body).is_none()
            && p.body.len() < 400
            && find(&p.body, &id.to_le_bytes()).is_some()
        {
            let hex: String = p.body.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "{:.1} {port} other op {:#06x} len {} {hex}",
                p.ts,
                p.opcode,
                p.body.len()
            );
        } else if let Some(c) = eqwire::taskloc::parse_completed(p) {
            if c.task == id {
                println!("{:.1} {port} done step {}", p.ts, c.step + 1);
            }
        } else if let Some(step) = task::parse_step(&p.body) {
            if step.task == id && step.step.kind.is_some() {
                ports.insert(port);
                let n = step.step.index + 1;
                if newest.get(&port).is_none_or(|&m| n > m) {
                    newest.insert(port, n);
                    steps.push((p.ts, port, n, step.step.text.clone()));
                }
            }
        }
    }
    if steps.is_empty() {
        bail!("task {id} has no steps in the capture");
    }
    // The client's own id near a moment: a player id the other clients
    // heard of then and this one did not.
    let own_near = |port: u16, ts: f64| -> Option<(u16, usize)> {
        let window = |e: &&Heard| (e.0 - ts).abs() <= 30.0;
        let mut best: Option<(u16, usize)> = None;
        for (&sid, m) in &moves {
            if npcs.contains_key(&sid) {
                continue;
            }
            let near: Vec<_> = m.iter().filter(window).collect();
            if near.is_empty() || near.iter().any(|e| e.1 == port) {
                continue;
            }
            if best.is_none_or(|(_, n)| near.len() > n) {
                best = Some((sid, near.len()));
            }
        }
        best
    };
    let report = |ts: f64, port: u16, what: &str| match own_near(port, ts) {
        None => println!("{ts:.1} {port} {what}: own id unknown"),
        Some((sid, n)) => {
            let &(t, by, x, y, z) = moves[&sid]
                .iter()
                .min_by(|a, b| (a.0 - ts).abs().total_cmp(&(b.0 - ts).abs()))
                .unwrap();
            println!(
                "{ts:.1} {port} {what}; id {sid} ({n} updates) at {x:.1}, {y:.1}, {z:.1} ({:+.1}s, seen by {by})",
                t - ts
            );
        }
    };
    for (ts, port, n, text) in &steps {
        report(*ts, *port, &format!("reached step {n} ({text})"));
    }
    for t in extra {
        for port in &ports {
            report(*t, *port, "asked for");
        }
    }
    Ok(())
}

/// The recipes in a capture, one line each, by container and trivial.
fn recipes(path: &Path, json: Option<&String>) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    let mut by_id = BTreeMap::new();
    let mut parts = BTreeMap::new();
    for p in &packets {
        if let Some(r) = recipe::parse(&p.body) {
            by_id.entry(r.id).or_insert(r);
        } else if let Some(found) = recipe::parse_parts(&p.body) {
            parts.insert(found.recipe, found.parts);
        }
    }
    for (id, r) in by_id.iter_mut() {
        if let Some(p) = parts.get(id) {
            r.parts = p.clone();
        }
    }
    let mut list: Vec<_> = by_id.into_values().collect();
    list.sort_by(|a, b| {
        (a.container_type, a.trivial, &a.name).cmp(&(b.container_type, b.trivial, &b.name))
    });
    if let Some(file) = json {
        std::fs::write(file, serde_json::to_string_pretty(&list)?)?;
        println!("wrote {} recipe(s) to {file}", list.len());
        return Ok(());
    }
    for r in &list {
        let skill = r
            .skill
            .map(str::to_string)
            .unwrap_or_else(|| format!("container {}", r.container_type));
        println!(
            "{:>7}  {:<12} trivial {:>3}  {:>2} components  {}",
            r.id, skill, r.trivial, r.components, r.name
        );
        if !r.parts.is_empty() {
            let parts: Vec<String> = r
                .parts
                .iter()
                .map(|p| format!("{} × {}", p.count, p.name))
                .collect();
            println!("{:>7}  {}", "", parts.join(", "));
        }
    }
    let known = list.iter().filter(|r| !r.parts.is_empty()).count();
    println!("{} recipe(s), {known} with their components", list.len());
    Ok(())
}

/// The NPCs in a capture, as they stood when they spawned, each in the
/// zone its session's zone-in named; players and what they own left out.
fn npcs_in(packets: &[AppPacket]) -> Vec<(spawn::Npc, f64)> {
    let mut placer = spawn::Placer::default();
    packets.iter().flat_map(|p| placer.feed(p)).collect()
}

fn npcs(path: &Path, json: Option<&String>) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    let mut by_key = BTreeMap::new();
    for (n, _) in npcs_in(&packets) {
        by_key.insert(n.key(), n);
    }
    let list: Vec<_> = by_key.into_values().collect();
    if let Some(file) = json {
        std::fs::write(file, serde_json::to_string_pretty(&list)?)?;
        println!("wrote {} NPC location(s) to {file}", list.len());
        return Ok(());
    }
    let mut zones = BTreeMap::new();
    for n in &list {
        *zones.entry((n.zone.clone(), n.zone_id)).or_insert(0) += 1;
        println!(
            "{:<18} {:>9.2} {:>9.2} {:>8.2} {:>4}  L{:<3} c{:<3} {}{}",
            n.zone,
            n.x,
            n.y,
            n.z,
            n.heading,
            n.level,
            n.class,
            n.name,
            if n.title.is_empty() {
                String::new()
            } else {
                format!(" <{}>", n.title)
            },
        );
    }
    for ((z, id), c) in zones {
        println!("{z} ({id}): {c} NPC location(s)");
    }
    Ok(())
}

/// The tasks in a capture, each with its steps.
fn tasks(path: &Path, json: Option<&String>) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    let mut building = BTreeMap::new();
    for p in &packets {
        task::feed(&mut building, &p.body);
    }
    let list: Vec<task::Task> = building
        .values()
        .filter_map(|b| b.task().map(|(t, _)| t))
        .collect();
    if let Some(file) = json {
        std::fs::write(file, serde_json::to_string_pretty(&list)?)?;
        println!("wrote {} task(s) to {file}", list.len());
        return Ok(());
    }
    for t in &list {
        let levels = match (t.min_level, t.max_level) {
            (Some(lo), Some(hi)) => format!("levels {lo}-{hi}"),
            _ => "levels ?".into(),
        };
        let coin = t
            .coin
            .map(|c| format!("{:.2}pp", c as f64 / 1000.0))
            .unwrap_or_else(|| "?".into());
        println!("{:>7}  {}  ({levels}, {coin})", t.id, t.title);
        for s in &t.steps {
            let what = match s.kind {
                None => "(not reached)".to_string(),
                Some(k) => {
                    let name = s
                        .kind_name
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("type {k}"));
                    let object = [s.target.as_str(), s.item.as_str()]
                        .into_iter()
                        .filter(|x| !x.is_empty())
                        .collect::<Vec<_>>()
                        .join(" / ");
                    let zones = s
                        .zones
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    format!(
                        "{name} {} {object}{}",
                        s.count,
                        if zones.is_empty() {
                            String::new()
                        } else {
                            format!(" in zone {zones}")
                        }
                    )
                }
            };
            let text: String = s.text.chars().take(70).collect();
            println!("{:>7}  {:>3}. {what}  {text}", "", s.index + 1);
        }
    }
    let unseen = building
        .values()
        .filter(|b| b.description.is_none())
        .count();
    println!(
        "{} task(s){}",
        list.len(),
        if unseen > 0 {
            format!(", and steps of {unseen} whose description was not seen")
        } else {
            String::new()
        }
    );
    Ok(())
}

/// A capture, as eqwire-sniff would have sent it live: each datagram
/// re-wrapped in an IPv4/UDP header, at the pace it was recorded (gaps over
/// a second are cut to one, so a long idle stretch does not stall a test).
fn replay(path: &Path) -> Result<()> {
    use std::io::Write;
    let (datagrams, _) = capture::read(path)?;
    let mut out = std::io::stdout().lock();
    let mut prev: Option<f64> = None;
    for d in &datagrams {
        if let Some(p) = prev {
            let gap = (d.ts - p).clamp(0.0, 1.0);
            if gap > 0.0005 {
                std::thread::sleep(std::time::Duration::from_secs_f64(gap));
            }
        }
        prev = Some(d.ts);
        let ip = capture::to_ip(d);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs_f64();
        if eqwire::live::write_frame(&mut out, now, &ip)
            .and_then(|_| out.flush())
            .is_err()
        {
            return Ok(()); // the reader went away
        }
    }
    Ok(())
}

/// A capture cut down to the game's conversations, as the collector records
/// them (`eqwire::record`): a smaller file without the machine's
/// other traffic.
fn trim(path: &Path, out: &Path) -> Result<()> {
    use eqwire::record::{self, Recorder};
    use eqwire::stream::Flow;
    let (datagrams, _) = capture::read(path)?;
    // First pass: which conversations carried something the collector reads.
    let mut dec = Decoder::new();
    let mut packets = Vec::new();
    let mut carried = std::collections::HashSet::new();
    for d in &datagrams {
        dec.feed(d, &mut packets);
        for p in packets.drain(..) {
            if record::carries(&p.body) {
                carried.insert(p.flow.min(p.flow.reverse()));
            }
        }
    }
    let mut dec = Decoder::new();
    let file = std::io::BufWriter::new(
        std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?,
    );
    let mut r = Recorder::new(file)?;
    for d in &datagrams {
        dec.feed(d, &mut packets);
        packets.clear();
        let f = Flow {
            src: d.src,
            dst: d.dst,
        };
        let game = carried.contains(&f.min(f.reverse())) || record::keyed_and_decoding(&dec, f);
        r.offer(d, &capture::to_ip(d), game)?;
    }
    r.flush()?;
    println!(
        "{}: {} of {} datagrams, {} conversation(s), {} bytes",
        out.display(),
        r.written,
        datagrams.len(),
        r.conversations(),
        r.bytes
    );
    Ok(())
}

/// The store: `--db FILE`, else the collector's default.
fn open_store(db: Option<PathBuf>) -> Result<(Store, PathBuf)> {
    let path = db
        .or_else(Store::default_path)
        .context("no home directory to keep the store in; pass --db FILE")?;
    Ok((Store::open(&path)?, path))
}

/// Decode captures and keep every record found.
fn collect(args: &[String]) -> Result<()> {
    let (mut game, mut db, mut captures) = ("eq".to_string(), None, Vec::new());
    let mut kinds: Option<Vec<String>> = None;
    let mut only_new = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--only-new" => only_new = true,
            "--kinds" => {
                kinds = Some(
                    it.next()
                        .context("--kinds needs a list, e.g. task,zone")?
                        .split(',')
                        .map(str::to_string)
                        .collect(),
                )
            }
            "--game" => game = it.next().context("--game needs eq or eql")?.clone(),
            "--db" => db = Some(PathBuf::from(it.next().context("--db needs a file")?)),
            _ if a.starts_with("--") => bail!("unknown option {a}\n{USAGE}"),
            _ => captures.push(PathBuf::from(a)),
        }
    }
    if !matches!(game.as_str(), "eq" | "eql") {
        bail!("--game is eq (EverQuest) or eql (EverQuest Legends), not {game:?}");
    }
    if captures.is_empty() {
        bail!("collect needs at least one capture\n{USAGE}");
    }
    let (mut store, path) = open_store(db)?;
    for capture in &captures {
        let (packets, _, _) = decode(capture)?;
        let game = game.as_str();
        // Creatures that counted for a task step in captures stored before:
        // where they spawn is kept from this capture too.
        let counted = if game == "eq" {
            eqwire::collect::counted_npcs(store.keys(game)?)
        } else {
            Default::default()
        };
        let mut records: Vec<Record> = eqwire::collect::records(&packets, game, &counted)?;
        if let Some(k) = &kinds {
            records.retain(|r| k.contains(&r.kind));
        }
        // Already kept: its sightings were counted when it was seen.
        if only_new {
            let have = store.keys(game)?;
            records.retain(|r| !have.contains(&(r.kind.clone(), r.key.clone())));
        }
        let t = store.put_all(&records)?;
        println!(
            "{}: {} sightings: {} new, {} changed, {} unchanged, {} cut off (complete copy kept)",
            capture.display(),
            records.len(),
            t.new,
            t.changed,
            t.same,
            t.kept_complete
        );
    }
    print_counts(&store, &path)
}

fn print_counts(store: &Store, path: &Path) -> Result<()> {
    println!("\nstore {}:", path.display());
    for c in store.counts()? {
        println!(
            "  {:<6} {:<4} {:>7} records, {:>7} pending, {:>5} earlier versions",
            c.kind, c.game, c.records, c.pending, c.revisions
        );
    }
    Ok(())
}

/// Read kept records again from their raw copies with this build's
/// layouts, so a fix or a new field reaches what was collected before it.
/// Tasks, whose raw copy is every message they were built from, and
/// recipes, whose raw copy is the listing (their components, which come in
/// a message of their own, are kept as they were).
fn reread(args: &[String]) -> Result<()> {
    let mut db = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--db" => db = Some(PathBuf::from(it.next().context("--db needs a file")?)),
            _ => bail!("unknown option {a}\n{USAGE}"),
        }
    }
    let (mut store, path) = open_store(db)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let (mut changed, mut same, mut unreadable) = (0, 0, 0);
    for r in store.all(Some("task"))? {
        let Some(raw) = store.raw(&r.kind, &r.game, &r.key)? else {
            unreadable += 1;
            continue;
        };
        let mut building = BTreeMap::new();
        let mut at = 0;
        while at + 4 <= raw.len() {
            let n = u32::from_le_bytes(raw[at..at + 4].try_into()?) as usize;
            let Some(m) = raw.get(at + 4..at + 4 + n) else {
                break;
            };
            task::feed(&mut building, m);
            at += 4 + n;
        }
        let Some((t, raw)) = building.values().next().and_then(task::Building::task) else {
            unreadable += 1;
            continue;
        };
        let rec = Record {
            kind: r.kind.clone(),
            game: r.game.clone(),
            key: r.key.clone(),
            name: t.title.clone(),
            data: serde_json::to_value(&t)?,
            raw: Some(raw),
            layout: task::LAYOUT.into(),
            complete: true,
            seen_at: r.last_seen,
        };
        match store.reread(&rec, now)? {
            Some(eqwire_store::Outcome::Changed) => {
                changed += 1;
                println!("  changed: {} {}", r.key, t.title);
            }
            Some(_) => same += 1,
            None => unreadable += 1,
        }
    }
    println!("tasks reread: {changed} changed, {same} the same, {unreadable} unreadable");
    let (mut changed, mut same, mut unreadable) = (0, 0, 0);
    for r in store.all(Some("recipe"))? {
        let raw = store.raw(&r.kind, &r.game, &r.key)?;
        let Some(mut rec) = raw.as_deref().and_then(recipe::parse) else {
            unreadable += 1;
            continue;
        };
        rec.parts = serde_json::from_value(r.data.get("parts").cloned().unwrap_or(Json::Null))
            .unwrap_or_default();
        let new = Record {
            kind: r.kind.clone(),
            game: r.game.clone(),
            key: r.key.clone(),
            name: rec.name.clone(),
            data: serde_json::to_value(&rec)?,
            raw,
            layout: recipe::LAYOUT.into(),
            complete: true,
            seen_at: r.last_seen,
        };
        match store.reread(&new, now)? {
            Some(eqwire_store::Outcome::Changed) => changed += 1,
            Some(_) => same += 1,
            None => unreadable += 1,
        }
    }
    println!("recipes reread: {changed} changed, {same} the same, {unreadable} unreadable");
    // Items read by an older layout than their game's: every field read
    // again, and complete only if the raw copy reaches the new layout's end.
    let (mut changed, mut same, mut unreadable) = (0, 0, 0);
    for r in store.all(Some("item"))? {
        let layout = match r.game.as_str() {
            "eql" => Layout::Legends,
            _ => Layout::Eq,
        };
        if r.layout == layout.name() {
            continue;
        }
        let raw = store.raw(&r.kind, &r.game, &r.key)?;
        let Some(found) = raw.as_deref().and_then(|b| {
            item::find_as(b, layout)
                .into_iter()
                .find(|i| i.id().to_string() == r.key)
        }) else {
            unreadable += 1;
            continue;
        };
        let new = Record {
            kind: r.kind.clone(),
            game: r.game.clone(),
            key: r.key.clone(),
            name: found.name().to_string(),
            data: serde_json::to_value(found.named())?,
            raw,
            layout: layout.name().into(),
            complete: found.complete,
            seen_at: r.last_seen,
        };
        match store.reread(&new, now)? {
            Some(eqwire_store::Outcome::Changed) => changed += 1,
            Some(_) => same += 1,
            None => unreadable += 1,
        }
    }
    println!("items reread: {changed} changed, {same} the same, {unreadable} unreadable");
    print_counts(&store, &path)
}

/// What the store holds.
/// Mark as exported the versions listed in a file, as an export that took
/// them writes it.
fn pushed(args: &[String]) -> Result<()> {
    let (mut file, mut db) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--db" => db = Some(PathBuf::from(it.next().context("--db needs a file")?)),
            f if file.is_none() && !f.starts_with("--") => file = Some(PathBuf::from(f)),
            _ => bail!("unknown option {a}\n{USAGE}"),
        }
    }
    let file = file.context(USAGE)?;
    let took: Vec<eqwire_store::Pushed> = serde_json::from_slice(&std::fs::read(&file)?)
        .with_context(|| {
            format!(
                "{}: a JSON array of {{kind, game, key, hash}}",
                file.display()
            )
        })?;
    let (mut store, path) = open_store(db)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let marked = store.mark(&took, now)?;
    println!(
        "marked {marked} of {} as pushed; {} changed since they were taken (or are not kept) and stay pending",
        took.len(),
        took.len() - marked
    );
    print_counts(&store, &path)
}

fn stored(args: &[String]) -> Result<()> {
    let (mut pending, mut json, mut db) = (false, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pending" => pending = true,
            "--json" => json = Some(PathBuf::from(it.next().context("--json needs a file")?)),
            "--db" => db = Some(PathBuf::from(it.next().context("--db needs a file")?)),
            _ => bail!("unknown option {a}\n{USAGE}"),
        }
    }
    let (store, path) = open_store(db)?;
    let rows = if pending {
        store.pending(None)?
    } else {
        store.all(None)?
    };
    if let Some(file) = json {
        std::fs::write(&file, serde_json::to_string_pretty(&rows)?)?;
        println!("wrote {} record(s) to {}", rows.len(), file.display());
    } else {
        for r in &rows {
            let state = match (r.pushed_at, r.changed_since_push) {
                (None, _) => "pending",
                (Some(_), true) => "changed",
                (Some(_), false) => "pushed",
            };
            println!(
                "{:<5} {:<4} {:>8}  {:<44} seen {:>4}x  {:<8}{}",
                r.kind,
                r.game,
                r.key,
                r.name,
                r.seen,
                state,
                if r.complete { "" } else { " [cut off]" }
            );
        }
    }
    print_counts(&store, &path)
}

/// Read and decode a whole capture.
fn decode(path: &Path) -> Result<(Vec<AppPacket>, Decoder, capture::CaptureStats)> {
    let (datagrams, cstats) = capture::read(path)?;
    let mut dec = Decoder::new();
    let mut out = Vec::new();
    for d in &datagrams {
        dec.feed(d, &mut out);
    }
    Ok((out, dec, cstats))
}

/// `--all` lists every UDP conversation; otherwise only the game's: those
/// with a session key or with items in them. A capture of `udp` also holds
/// DNS, QUIC and the like, which decode to noise.
fn flows(path: &Path, all: bool) -> Result<()> {
    let (packets, dec, cstats) = decode(path)?;
    println!("capture: {}", serde_json::to_string(&cstats)?);
    println!("session layer: {}", serde_json::to_string(&dec.stats)?);
    let mut items: BTreeMap<_, usize> = BTreeMap::new();
    for p in &packets {
        *items.entry(p.flow).or_default() += item::find(&p.body).len();
    }
    println!();
    println!(
        "{:<45} {:>5} {:>8} {:>8} {:>10} {:>7} {:>6}",
        "flow", "keyed", "dgrams", "app", "app bytes", "pending", "items"
    );
    let mut hidden = 0;
    for (flow, info) in dec.flows() {
        let n = items.get(&flow).copied().unwrap_or(0);
        if !all && !info.keyed && n == 0 {
            hidden += 1;
            continue;
        }
        println!(
            "{:<45} {:>5} {:>8} {:>8} {:>10} {:>7} {:>6}",
            flow.to_string(),
            if info.keyed { "yes" } else { "no" },
            info.datagrams,
            info.app_packets,
            info.app_bytes,
            info.pending,
            n
        );
    }
    if hidden > 0 {
        println!("({hidden} other UDP conversation(s) hidden: no session key and no items; --all shows them)");
    }
    if dec.stats.sessions == 0 {
        println!("\nNo SessionResponse in the capture, so no CRC was checked. Start the capture before logging in or zoning.");
    }
    Ok(())
}

fn items(path: &Path, rest: &[String]) -> Result<()> {
    let mut json: Option<PathBuf> = None;
    let mut all = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = Some(it.next().context("--json needs a file")?.into()),
            "--all" => all = true,
            _ => bail!("unknown option {a}\n{USAGE}"),
        }
    }
    let (packets, _, _) = decode(path)?;
    // First sighting of each id, preferring a complete read.
    let mut seen: BTreeMap<u32, (Item, &AppPacket)> = BTreeMap::new();
    let mut sightings = Vec::new();
    for p in &packets {
        for item in item::find(&p.body) {
            if all {
                sightings.push((item.clone(), p));
            }
            match seen.get(&item.id()) {
                Some((old, _)) if old.complete || !item.complete => {}
                _ => {
                    seen.insert(item.id(), (item, p));
                }
            }
        }
    }
    if !all {
        sightings = seen.values().map(|(i, p)| (i.clone(), *p)).collect();
    }
    let mut records = Vec::new();
    for (item, p) in &sightings {
        println!(
            "{:>7}  {:<40} op {:#06x}  {}{}",
            item.id(),
            item.name(),
            p.opcode,
            summary(item),
            if item.complete { "" } else { "  [cut off]" }
        );
        let rec = serde_json::json!({
            // The packet's number in `eqwire dump`'s file names, and the
            // item's offset in it, for going back to the bytes.
            "packet": packets.iter().position(|q| std::ptr::eq(q, *p)),
            "start": item.start,
            "end": item.end,
            "opcode": format!("{:#06x}", p.opcode),
            "flow": p.flow.to_string(),
            "ts": p.ts,
            "complete": item.complete,
            "layout": item.layout.name(),
            "fields": item.named(),
        });
        records.push(rec);
    }
    println!("\n{} item(s), {} distinct", sightings.len(), seen.len());
    if let Some(file) = json {
        std::fs::write(&file, serde_json::to_string_pretty(&records)?)?;
        println!("wrote {}", file.display());
    }
    Ok(())
}

/// The stats worth a glance: the non-zero ones.
fn summary(item: &Item) -> String {
    let mut parts = Vec::new();
    for (field, label) in STATS {
        if let Some(v) = item.int(field).filter(|v| *v != 0) {
            parts.push(format!("{label} {v}"));
        }
    }
    for (field, label) in [
        ("reqlevel", "req"),
        ("reclevel", "rec"),
        ("weight", "wt/10"),
        ("damage", "dmg"),
        ("delay", "dly"),
    ] {
        if let Some(v) = item.int(field).filter(|v| *v != 0) {
            parts.push(format!("{label} {v}"));
        }
    }
    parts.join(", ")
}

/// Item field and the label shown for it.
const STATS: [(&str, &str); 20] = [
    ("ac", "AC"),
    ("hp", "HP"),
    ("mana", "Mana"),
    ("endurance", "Endurance"),
    ("astr", "STR"),
    ("asta", "STA"),
    ("aagi", "AGI"),
    ("adex", "DEX"),
    ("awis", "WIS"),
    ("aint", "INT"),
    ("acha", "CHA"),
    ("mr", "Magic"),
    ("fr", "Fire"),
    ("cr", "Cold"),
    ("dr", "Disease"),
    ("pr", "Poison"),
    ("svcorruption", "Corrupt"),
    ("attack", "Attack"),
    ("regen", "HP regen"),
    ("manaregen", "Mana regen"),
];

fn grep(path: &Path, text: &str, hex: bool) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    let needle = text.to_lowercase().into_bytes();
    let mut hits = 0;
    for (n, p) in packets.iter().enumerate() {
        let hay: Vec<u8> = p.body.iter().map(u8::to_ascii_lowercase).collect();
        let mut from = 0;
        while let Some(off) = find(&hay[from..], &needle) {
            let at = from + off;
            let lo = at.saturating_sub(24);
            let hi = (at + needle.len() + 24).min(p.body.len());
            println!(
                "#{n:<6} {}  op {:#06x}  len {:<6} @{:<6} {}",
                p.flow,
                p.opcode,
                p.body.len(),
                at,
                show(&p.body[lo..hi])
            );
            hits += 1;
            from = at + 1;
        }
        if hex && from > 0 {
            for line in p.body.chunks(32) {
                println!(
                    "    {}",
                    line.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
            }
        }
    }
    println!("{hits} hit(s) in {} decoded packet(s)", packets.len());
    Ok(())
}

fn dump(path: &Path, dir: &Path) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    std::fs::create_dir_all(dir)?;
    for (n, p) in packets.iter().enumerate() {
        let name = format!(
            "{n:06}-{:04x}-{}-{}-{:.3}.bin",
            p.opcode,
            p.flow.src.port(),
            p.flow.dst.port(),
            p.ts
        );
        std::fs::write(dir.join(name), &p.body)?;
    }
    println!("wrote {} packet(s) to {}", packets.len(), dir.display());
    Ok(())
}

/// The first sighting of item `id`, every table entry with where it sat.
fn walk(path: &Path, id: u32) -> Result<()> {
    let (packets, _, _) = decode(path)?;
    for p in &packets {
        let Some(found) = item::find(&p.body).into_iter().find(|i| i.id() == id) else {
            continue;
        };
        println!(
            "{} op {:#06x}, packet length {}, item at {}",
            p.flow,
            p.opcode,
            p.body.len(),
            found.start
        );
        item::walk(
            &p.body,
            found.start,
            found.layout,
            |entry, at, bytes, value| {
                let (name, kind) = found.layout.table()[entry];
                let raw: String = bytes.iter().take(16).map(|b| format!("{b:02x} ")).collect();
                println!(
                    "{entry:>4} {at:>8} +{:<5} {:<8} {name:<20} {raw:<48} {value}",
                    at - found.start,
                    format!("{kind:?}")
                );
            },
        );
        let tail = &p.body[found.end.min(p.body.len())..];
        println!(
            "next bytes: {}",
            tail.iter()
                .take(64)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        return Ok(());
    }
    bail!("item {id} is not in the capture")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn show(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}
