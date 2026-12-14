//! Which creatures count for a task's kill step, where they died, and
//! where they spawn.
//!
//! A kill step names its quarry loosely ("man eating plants", "treants"),
//! so what counts is learned from kills that did. A kill that counts makes
//! the server send the step again (the step message, [`crate::task`]) with
//! its done count one higher, in the same second as the log's "Your task
//! '…' has been updated"; the last kill sends the step-done message
//! ([`crate::taskloc::COMPLETED`]) instead. The creature is the one whose
//! death (opcode [`DEATH`]) that client heard just before.
//!
//! Found on 2026-12-07 with The Hunting Grounds - Flora (task 11712): six
//! updates, each in the second a hungry daisy, hungry flower or ravenous
//! flower died, while the treants killed in between (the next step) sent
//! nothing.
//!
//! Where such a creature spawns ([`Spot`]) is kept for creatures known to
//! count, and only those: where each stood as a zone-in listed it
//! (`seen`), and where one was seen to pop (`pop`), each to a cell
//! [`CELL`] units wide. Nothing here says who killed what.

use crate::movement::{parse_spawn, parse_update, Pops, DEATH};
use crate::spawn::{parse_zone, Npc, Placer};
use crate::stream::AppPacket;
use crate::task;
use crate::taskloc::parse_completed;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The counted-kill records' layout.
pub const KILL_LAYOUT: &str = "taskkill-2026-12-07";
/// The spawn-spot records' layout.
pub const SPOT_LAYOUT: &str = "npcspot-2026-12-07";
/// How wide a spawn spot is, in game units.
pub const CELL: f32 = 20.0;

/// How far before a counted kill (seconds) its death may be heard, and
/// after: the update usually comes in the same tenth of a second.
const BEFORE: f64 = 3.0;
const AFTER: f64 = 1.5;

/// A kill that counted for a task step.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaskKill {
    pub task: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// From 1.
    pub step: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// As the logs write it: "a hungry flower".
    pub npc: String,
    /// `npc` lowercased, as the `npc` and `npcspot` records key it.
    pub npc_key: String,
    /// The one killed, as its spawn message gave it.
    pub level: u8,
    pub zone_id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Where it died; /loc's first number.
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl TaskKill {
    /// One record per task, step, creature and place, to the unit.
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.task,
            self.step,
            self.npc_key,
            self.x.round(),
            self.y.round()
        )
    }

    pub fn name(&self) -> String {
        format!("{}: {}", self.title.as_deref().unwrap_or("task"), self.npc)
    }
}

/// Where a creature spawns, to a cell.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Spot {
    pub npc: String,
    pub npc_key: String,
    pub zone: String,
    pub zone_id: u16,
    /// The cell's middle; /loc's first number.
    pub x: f32,
    pub y: f32,
    /// Where it stood in the cell, to the unit.
    pub z: f32,
    /// `seen`: standing there as a zone-in listed it (it may have walked
    /// there). `pop`: seen to spawn there.
    pub how: &'static str,
}

impl Spot {
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.zone,
            self.npc_key,
            self.how,
            self.x.round(),
            self.y.round()
        )
    }

    pub fn name(&self) -> String {
        format!("{} ({})", self.npc, self.how)
    }

    fn of(n: &Npc, how: &'static str) -> Spot {
        let cell = |v: f32| ((v / CELL).floor() + 0.5) * CELL;
        Spot {
            npc: n.name.clone(),
            npc_key: n.name_key.clone(),
            zone: n.zone.clone(),
            zone_id: n.zone_id,
            x: cell(n.x),
            y: cell(n.y),
            z: n.z.round(),
            how,
        }
    }
}

/// A spawn name as the logs write it: "#a_hungry_flower03" is "a hungry
/// flower".
pub fn display_name(spawn: &str) -> String {
    spawn
        .trim_start_matches('#')
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .replace('_', " ")
        .trim()
        .to_string()
}

/// The kills in `packets` that counted for a task step, each with when.
pub fn kills(packets: &[AppPacket]) -> Vec<(TaskKill, f64)> {
    type Session = (u16, u32);
    // Per client session: spawn id -> name (NPCs only), and the zone.
    let mut names: HashMap<Session, HashMap<u16, (String, u8)>> = HashMap::new();
    let mut zone_of: HashMap<Session, (u16, String)> = HashMap::new();
    let mut zone_names: HashMap<u16, String> = HashMap::new();
    // Where each id was last heard, per client session.
    let mut at: HashMap<(Session, u16), (f32, f32, f32)> = HashMap::new();
    // Deaths each client session heard: when, id, where.
    type Death = (f64, u16, f32, f32, f32);
    let mut deaths: HashMap<Session, Vec<Death>> = HashMap::new();
    // Each client session's done count per task step, and the counted
    // moments.
    let mut counts: HashMap<(Session, u32, u32), u32> = HashMap::new();
    let mut counted: Vec<(f64, Session, u32, u32)> = Vec::new();
    let mut steps: BTreeMap<(u32, u32), task::Step> = BTreeMap::new();
    let mut titles: HashMap<u32, String> = HashMap::new();
    for p in packets {
        let s: Session = (p.flow.dst.port(), p.session);
        if let Some(c) = parse_completed(p) {
            counted.push((p.ts, s, c.task, c.step));
            continue;
        }
        if let Some(sp) = parse_spawn(p) {
            let m = names.entry(s).or_default();
            if sp.player || sp.name.contains('`') {
                m.remove(&sp.id);
            } else {
                m.insert(sp.id, (display_name(&sp.name), sp.level));
            }
            at.insert((s, sp.id), (sp.x, sp.y, sp.z));
            continue;
        }
        if let Some(u) = parse_update(p) {
            at.insert((s, u.id), (u.x, u.y, u.z));
            continue;
        }
        if p.opcode == DEATH && p.body.len() == 40 {
            let id = u32::from_le_bytes(p.body[0..4].try_into().unwrap()) as u16;
            if let Some(&(x, y, z)) = at.get(&(s, id)) {
                deaths.entry(s).or_default().push((p.ts, id, x, y, z));
            }
            continue;
        }
        if let Some(st) = task::parse_step(&p.body) {
            if st.step.kind.is_none() {
                continue;
            }
            let k = (s, st.task, st.step.index);
            // The first count a session hears is where it stands, not a kill.
            if let Some(&was) = counts.get(&k) {
                if st.done > was {
                    counted.push((p.ts, s, st.task, st.step.index));
                }
            }
            counts.insert(k, st.done);
            steps.insert((st.task, st.step.index), st.step);
            continue;
        }
        if let Some(d) = task::parse_description(&p.body) {
            titles.insert(d.id, d.title);
            continue;
        }
        if let Some(z) = parse_zone(&p.body) {
            zone_names.insert(z.id, z.short.clone());
            zone_of.insert(s, (z.id, z.short));
        }
    }
    counted.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut out = Vec::new();
    // A death counts once: the step message and the step-done message for
    // the last kill name the same one.
    let mut used: HashSet<(Session, u16, u64)> = HashSet::new();
    let mut last: HashMap<(Session, u32, u32), f64> = HashMap::new();
    let mut seen: HashMap<(u32, u32, String, i32, i32), f64> = HashMap::new();
    // Each counted moment with the deaths that could be it, nearest first.
    let mut events = Vec::new();
    for (ts, s, task_id, index) in counted {
        let step = steps.get(&(task_id, index));
        // Only kill steps (2); a step not seen yet may be one.
        if step.is_some_and(|st| st.kind != Some(2)) {
            continue;
        }
        if last
            .insert((s, task_id, index), ts)
            .is_some_and(|t| ts - t < 0.5)
        {
            continue;
        }
        let Some(heard) = deaths.get(&s) else {
            continue;
        };
        let named = |id: u16| names.get(&s).and_then(|m| m.get(&id));
        let mut near: Vec<Death> = heard
            .iter()
            .filter(|d| d.0 >= ts - BEFORE && d.0 <= ts + AFTER && named(d.1).is_some())
            .copied()
            .collect();
        near.sort_by(|a, b| (a.0 - ts).abs().total_cmp(&(b.0 - ts).abs()));
        if !near.is_empty() {
            events.push((ts, s, task_id, index, near));
        }
    }
    // What a step's kills are when only one creature died near the update:
    // when several did (two quests' kills at once), the one of a kind
    // already known to count wins.
    let name_of = |s: &Session, id: u16| names.get(s).and_then(|m| m.get(&id)).map(|n| n.0.clone());
    let level_of = |s: &Session, id: u16| names.get(s).and_then(|m| m.get(&id)).map_or(0, |n| n.1);
    let mut known: HashMap<(u32, u32, String), usize> = HashMap::new();
    for (_, s, task_id, index, near) in &events {
        if let [only] = near.as_slice() {
            if let Some(n) = name_of(s, only.1) {
                *known.entry((*task_id, *index, n)).or_default() += 1;
            }
        }
    }
    for (ts, s, task_id, index, near) in events {
        let step = steps.get(&(task_id, index));
        let score = |d: &Death| {
            let n = name_of(&s, d.1).unwrap_or_default();
            known.get(&(task_id, index, n)).copied().unwrap_or(0)
        };
        let Some(&(dt, id, x, y, z)) = near
            .iter()
            .filter(|d| !used.contains(&(s, d.1, d.0.to_bits())))
            .enumerate()
            // Most often known to count, then nearest in time.
            .max_by_key(|(i, d)| (score(d), std::cmp::Reverse(*i)))
            .map(|(_, d)| d)
        else {
            continue;
        };
        used.insert((s, id, dt.to_bits()));
        let Some(npc) = name_of(&s, id) else {
            continue;
        };
        // Boxed clients each hear the same kill: one record.
        let same = (
            task_id,
            index,
            npc.clone(),
            x.round() as i32,
            y.round() as i32,
        );
        if seen.get(&same).is_some_and(|t| (ts - t).abs() < 5.0) {
            continue;
        }
        seen.insert(same, ts);
        let zone = zone_of
            .get(&s)
            .cloned()
            .or_else(|| match step.map(|st| st.zones.as_slice()) {
                Some([z]) => {
                    let zid = *z as u16;
                    Some((zid, zone_names.get(&zid).cloned().unwrap_or_default()))
                }
                _ => None,
            });
        let Some((zone_id, zone_short)) = zone else {
            continue;
        };
        out.push((
            TaskKill {
                task: task_id,
                title: titles.get(&task_id).cloned(),
                step: index + 1,
                text: step.map(|st| st.text.clone()).unwrap_or_default(),
                target: step.map(|st| st.target.clone()).unwrap_or_default(),
                npc_key: npc.to_lowercase(),
                npc,
                level: level_of(&s, id),
                zone_id,
                zone: (!zone_short.is_empty()).then_some(zone_short),
                x,
                y,
                z,
            },
            ts,
        ));
    }
    out
}

/// Where the creatures named in `wanted` (by `npc_key`) stood and popped
/// in `packets`, each spot once, with when it was first seen.
pub fn spots(packets: &[AppPacket], wanted: &HashSet<String>) -> Vec<(Spot, f64)> {
    let mut placer = Placer::default();
    let mut pops = Pops::default();
    let mut out: BTreeMap<String, (Spot, f64)> = BTreeMap::new();
    for p in packets {
        let placed = placer.feed(p).into_iter().map(|n| (n, "seen"));
        let popped = pops.feed(p).into_iter().map(|n| (n, "pop"));
        for ((n, ts), how) in placed.chain(popped) {
            if !wanted.contains(&n.name_key) {
                continue;
            }
            let spot = Spot::of(&n, how);
            out.entry(spot.key()).or_insert((spot, ts));
        }
    }
    out.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::Flow;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn packet(opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        AppPacket {
            flow: Flow {
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9000),
                dst: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001),
            },
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    /// A kill step's message with `done` so far.
    fn step(done: u32) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [19u32, 2, 11712, 0, 0, 2] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(b"man eating plants\0");
        b.extend(0u32.to_le_bytes());
        b.extend(6u32.to_le_bytes());
        b.extend(2u32.to_le_bytes());
        b.extend(b"-1");
        b.extend(1u32.to_le_bytes());
        b.extend(b"0");
        b.extend(0u32.to_le_bytes());
        b.extend(b"888\0");
        b.extend(0u32.to_le_bytes());
        b.extend(b"Hunt and kill 6 man eating plants\0");
        b.extend(done.to_le_bytes());
        b.push(1);
        b.extend(b"888\0");
        b
    }

    /// A spawn message long enough to read: name, id, flag, position.
    fn spawn(name: &str, id: u16, npc: bool, x: f32, y: f32) -> Vec<u8> {
        let mut b = vec![0u8; 260];
        b[..name.len()].copy_from_slice(name.as_bytes());
        let e = name.len() + 1;
        b[e..e + 2].copy_from_slice(&id.to_le_bytes());
        b[e + 4] = 100 + id as u8;
        b[e + 21] = npc as u8;
        let at = b.len() - 95;
        let eighths = |v: f32| ((v * 8.0) as i32 as u32) & 0x7ffff;
        b[at + 4..at + 8].copy_from_slice(&eighths(y).to_le_bytes());
        b[at + 8..at + 12].copy_from_slice(&eighths(x).to_le_bytes());
        b
    }

    fn death(id: u16) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[0..4].copy_from_slice(&(id as u32).to_le_bytes());
        b
    }

    #[test]
    fn spawn_names_read_as_the_logs_write_them() {
        assert_eq!(display_name("#a_hungry_flower03"), "a hungry flower");
        assert_eq!(display_name("a_thornvine_treant01"), "a thornvine treant");
    }

    #[test]
    fn a_kill_counts_when_the_step_count_goes_up() {
        let spawns = crate::movement::SPAWNS[1];
        let ps = vec![
            packet(
                spawns,
                spawn("a_hungry_flower03", 40, true, 510.0, 439.0),
                0.0,
            ),
            packet(
                spawns,
                spawn("a_thornvine_treant05", 41, true, 477.0, 220.0),
                0.0,
            ),
            packet(0x7000, step(0), 1.0),
            // A treant dies: the count stays, so it does not count.
            packet(DEATH, death(41), 5.0),
            packet(0x7000, step(0), 5.1),
            // The flower dies; the count goes up.
            packet(DEATH, death(40), 9.9),
            packet(0x7000, step(1), 10.0),
        ];
        let found = kills(&ps);
        assert_eq!(found.len(), 1, "{found:?}");
        let k = &found[0].0;
        assert_eq!((k.task, k.step, k.zone_id), (11712, 1, 888));
        assert_eq!(k.npc, "a hungry flower");
        assert_eq!(k.level, 140, "the flower's, not the treant's");
        assert_eq!((k.x, k.y), (510.0, 439.0));
        assert_eq!(k.target, "man eating plants");
        assert_eq!(k.key(), "11712/1/a hungry flower/510/439");
    }

    #[test]
    fn a_spot_is_a_cell() {
        let n = Npc {
            spawn_name: "a_hungry_rose01".into(),
            name: "a hungry rose".into(),
            name_key: "a hungry rose".into(),
            title: String::new(),
            class: 1,
            level: 128,
            zone: "polove".into(),
            zone_id: 888,
            x: 301.4,
            y: -45.0,
            z: -20.6,
            heading: 0,
        };
        let s = Spot::of(&n, "seen");
        assert_eq!((s.x, s.y, s.z), (310.0, -50.0, -21.0));
        assert_eq!(s.key(), "polove/a hungry rose/seen/310/-50");
    }

    /// `packet`, to another client (its local port).
    fn to(port: u16, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        let mut p = packet(opcode, body, ts);
        p.flow.dst.set_port(port);
        p
    }

    /// The step message with its kind and zones changed.
    fn step_as(kind: u32, zones: &str, done: u32) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [19u32, 2, 11712, 0, 0, kind] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(b"man eating plants\0");
        b.extend(0u32.to_le_bytes());
        b.extend(6u32.to_le_bytes());
        b.extend(2u32.to_le_bytes());
        b.extend(b"-1");
        b.extend(1u32.to_le_bytes());
        b.extend(b"0");
        b.extend(0u32.to_le_bytes());
        b.extend(zones.as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.extend(b"Hunt and kill 6 man eating plants\0");
        b.extend(done.to_le_bytes());
        b.push(1);
        b.extend(zones.as_bytes());
        b.push(0);
        b
    }

    fn update(id: u16, x: f32, y: f32) -> Vec<u8> {
        let eighths = |v: f32| ((v * 8.0) as i32 as u32) & 0x7ffff;
        let mut b = vec![0u8; 28];
        b[0..2].copy_from_slice(&id.to_le_bytes());
        b[12..16].copy_from_slice(&eighths(y).to_le_bytes());
        b[16..20].copy_from_slice(&eighths(x).to_le_bytes());
        b
    }

    fn flower(id: u16, ts: f64) -> AppPacket {
        let spawns = crate::movement::SPAWNS[0];
        packet(
            spawns,
            spawn("a_hungry_flower03", id, true, 510.0, 439.0),
            ts,
        )
    }

    #[test]
    fn a_creature_dies_where_it_last_moved() {
        let ps = vec![
            flower(40, 0.0),
            packet(crate::movement::UPDATE, update(40, 530.0, 400.0), 4.0),
            packet(0x7000, step(0), 5.0),
            packet(DEATH, death(40), 9.9),
            packet(0x7000, step(1), 10.0),
        ];
        let found = kills(&ps);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].0.x, found[0].0.y), (530.0, 400.0));
    }

    #[test]
    fn a_death_counts_once_however_many_messages_follow_it() {
        let ps = vec![
            flower(40, 0.0),
            packet(0x7000, step(4), 5.0),
            packet(DEATH, death(40), 9.9),
            packet(0x7000, step(5), 10.0),
            // The last kill: the step-done message too, at once.
            packet(
                crate::taskloc::COMPLETED,
                [19u32, 2, 11712, 0, 1, 1, 1]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect(),
                10.1,
            ),
            // A later count with no new death near it names nobody.
            packet(0x7000, step(6), 11.0),
        ];
        assert_eq!(kills(&ps).len(), 1);
    }

    #[test]
    fn boxed_clients_hearing_one_kill_make_one_record() {
        let mut ps = Vec::new();
        for port in [40001, 40002] {
            let spawns = crate::movement::SPAWNS[0];
            ps.extend([
                to(
                    port,
                    spawns,
                    spawn("a_hungry_flower03", 40, true, 510.0, 439.0),
                    0.0,
                ),
                to(port, 0x7000, step(0), 5.0),
                to(port, DEATH, death(40), 9.9),
                to(port, 0x7000, step(1), 10.0),
            ]);
        }
        ps.sort_by(|a, b| a.ts.total_cmp(&b.ts));
        assert_eq!(kills(&ps).len(), 1);
    }

    #[test]
    fn a_hidden_step_is_no_count_to_go_up_from() {
        let mut hidden = Vec::new();
        for v in [19u32, 2, 11712, 0, 0, u32::MAX] {
            hidden.extend(v.to_le_bytes());
        }
        hidden.push(0);
        assert!(task::parse_step(&hidden).is_some_and(|s| s.step.kind.is_none()));
        let ps = vec![
            flower(40, 0.0),
            packet(0x7000, hidden, 5.0),
            packet(DEATH, death(40), 9.9),
            // The first count heard: where the step stands, not a kill.
            packet(0x7000, step(1), 10.0),
        ];
        assert!(kills(&ps).is_empty());
    }

    #[test]
    fn only_kill_steps_and_known_zones_count() {
        let with = |kind: u32, zones: &str| {
            kills(&[
                flower(40, 0.0),
                packet(0x7000, step_as(kind, zones, 0), 5.0),
                packet(DEATH, death(40), 9.9),
                packet(0x7000, step_as(kind, zones, 1), 10.0),
            ])
        };
        assert_eq!(with(2, "888").len(), 1);
        // A loot step counts up as things drop, not as they die.
        assert!(with(3, "888").is_empty());
        // No zone-in, and the step names two zones: no telling which.
        assert!(with(2, "888,889").is_empty());
        assert!(with(2, "").is_empty());
    }

    #[test]
    fn a_players_pet_or_a_player_never_counts() {
        let spawns = crate::movement::SPAWNS[0];
        for (name, npc) in [("Brannoc`s_warder", true), ("Brannoc", false)] {
            let ps = vec![
                packet(spawns, spawn(name, 40, npc, 510.0, 439.0), 0.0),
                packet(0x7000, step(0), 5.0),
                packet(DEATH, death(40), 9.9),
                packet(0x7000, step(1), 10.0),
            ];
            assert!(kills(&ps).is_empty(), "{name}");
        }
    }

    #[test]
    fn of_two_deaths_at_once_the_kind_known_to_count_wins() {
        let spawns = crate::movement::SPAWNS[0];
        let ps = vec![
            flower(40, 0.0),
            packet(
                spawns,
                spawn("a_hungry_flower04", 41, true, 600.0, 400.0),
                0.0,
            ),
            packet(
                spawns,
                spawn("a_thornvine_treant05", 42, true, 477.0, 220.0),
                0.0,
            ),
            packet(0x7000, step(0), 1.0),
            // A flower alone: flowers count.
            packet(DEATH, death(40), 9.9),
            packet(0x7000, step(1), 10.0),
            // A flower and a treant together, the treant nearer the update.
            packet(DEATH, death(41), 18.0),
            packet(DEATH, death(42), 19.9),
            packet(0x7000, step(2), 20.0),
        ];
        let found = kills(&ps);
        let names: Vec<_> = found.iter().map(|(k, _)| k.npc.as_str()).collect();
        assert_eq!(names, ["a hungry flower", "a hungry flower"]);
        assert_eq!((found[1].0.x, found[1].0.y), (600.0, 400.0));
        assert_eq!(found[1].0.name(), "task: a hungry flower");
    }
}
