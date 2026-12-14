//! Where a character stood when a task step was done.
//!
//! The server says a step is done in a message of its own (EverQuest,
//! December 2026: opcode [`COMPLETED`], 28 bytes), sent as the log says
//! "Your task '…' has been updated":
//!
//! | where | what                                                   |
//! |-------|--------------------------------------------------------|
//! | 0     | journal slot (u32)                                     |
//! | 4     | task type (u32)                                        |
//! | 8     | task id (u32)                                          |
//! | 12    | the step done, from 0 (u32)                            |
//! | 16    | 1 (u32)                                                |
//! | 20    | 1 (u32); 0 in a second message when the whole task is done |
//! | 24    | 1 (u32)                                                |
//!
//! Found on 2026-12-07 in a capture of three boxed characters doing
//! Valorous Scouting (task 11715): each of the 41 messages came in the
//! same second as a log line for it, and the step numbers ran 0 to 10 as
//! the eleven steps were done.
//!
//! Where the character stood is read, best first:
//!
//! - **own:** what the client said of its own character
//!   ([`crate::movement::parse_own`]), in captures that keep what the
//!   client sends (from 2026-12-07).
//! - **box:** from another client in the same capture. Boxed characters
//!   are sent each other's updates; a player id the other clients hear of
//!   around the moment and this client does not is this client's own
//!   character.
//! - **npc:** for a step done at an NPC (deliver, speak with), where that
//!   NPC stood, when no other client saw the character.
//!
//! A step done with nothing to place it is left out. What is kept is a
//! place in a zone and the step it belongs to: no character, no client,
//! no time of day beyond the capture's second.

use crate::movement::{parse_own, parse_spawn, parse_update};
use crate::spawn::parse_zone;
use crate::stream::AppPacket;
use crate::task;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// A step is done.
pub const COMPLETED: u16 = 0xd986;
/// The record layout.
pub const LAYOUT: &str = "taskloc-2026-12-07";

/// Seconds either side of a step to look for the character in other
/// clients' updates.
const AROUND: f64 = 20.0;
/// The furthest a position may be from the step, in seconds.
const LATEST: f64 = 15.0;
/// The fewest updates another client must have heard for an id to be
/// taken for this client's character.
const HEARD: usize = 3;

/// A step done: which task, and which step, from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Completed {
    pub task: u32,
    pub step: u32,
}

/// The step done in `p`, if it says one is. The second message that ends
/// a task (its field at 20 is 0) is not one.
pub fn parse_completed(p: &AppPacket) -> Option<Completed> {
    if p.opcode != COMPLETED || p.body.len() != 28 {
        return None;
    }
    let u = |o: usize| u32::from_le_bytes(p.body[o..o + 4].try_into().unwrap());
    if u(0) > 255 || u(4) > 16 || !(1..10_000_000).contains(&u(8)) || u(12) > 255 {
        return None;
    }
    if (u(16), u(20), u(24)) != (1, 1, 1) {
        return None;
    }
    Some(Completed {
        task: u(8),
        step: u(12),
    })
}

/// Where a step was done.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaskLoc {
    pub task: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// From 1, as the task window numbers them.
    pub step: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<u32>,
    #[serde(rename = "type_name", skip_serializing_if = "Option::is_none")]
    pub kind_name: Option<&'static str>,
    pub zone_id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// /loc's first number.
    pub x: f32,
    /// /loc's second number.
    pub y: f32,
    pub z: f32,
    /// 2048 a full turn; 0 faces north. Absent for an NPC's place.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading: Option<u16>,
    /// `own` (the client said where it was), `box` (another client saw the
    /// character) or `npc` (the step's NPC).
    pub from: &'static str,
    /// Seconds between the step and the position read, rounded.
    pub lag: f32,
}

impl TaskLoc {
    /// Unique per task, step, zone and spot (to the nearest unit): the same
    /// place seen again is the same record.
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.task,
            self.step,
            self.zone_id,
            self.x.round(),
            self.y.round()
        )
    }

    /// For people reading a list.
    pub fn name(&self) -> String {
        let title = self.title.as_deref().unwrap_or("task");
        if self.text.is_empty() {
            format!("{title}: step {}", self.step)
        } else {
            format!("{title}: {}", self.text)
        }
    }
}

/// One position heard: when, by which client (its local port), where.
#[derive(Clone, Copy)]
struct Heard {
    ts: f64,
    port: u16,
    x: f32,
    y: f32,
    z: f32,
    heading: u16,
}

/// Every step done in `packets` that can be placed, each with when.
pub fn find(packets: &[AppPacket]) -> Vec<(TaskLoc, f64)> {
    // Each spawn id's kind as its spawn messages said, in order.
    let mut kinds: HashMap<u16, Vec<(f64, bool)>> = HashMap::new();
    let mut heard: HashMap<u16, Vec<Heard>> = HashMap::new();
    // What each client (by its local port) said of its own character.
    let mut own: HashMap<u16, Vec<Heard>> = HashMap::new();
    // NPCs by name, squashed: where each was placed, and in which zone.
    type Placed = (f64, u16, f32, f32, f32);
    let mut npcs: HashMap<String, Vec<Placed>> = HashMap::new();
    let mut zone_of: HashMap<(u16, u32), (u16, String)> = HashMap::new();
    // NPCs a session listed before its zone-in, placed when it comes.
    let mut held: HashMap<(u16, u32), Vec<(String, Placed)>> = HashMap::new();
    // Any zone-in's short name, by zone id.
    let mut zone_names: HashMap<u16, String> = HashMap::new();
    let mut steps: BTreeMap<(u32, u32), task::Step> = BTreeMap::new();
    let mut titles: HashMap<u32, String> = HashMap::new();
    let mut texts: HashMap<(u32, u32), String> = HashMap::new();
    let mut done: Vec<(f64, u16, u32, Completed)> = Vec::new();
    let mut once: HashSet<(u16, u32, Completed)> = HashSet::new();
    for p in packets {
        let port = p.flow.dst.port();
        let session = (port, p.session);
        if let Some(c) = parse_completed(p) {
            // The same step again on the same client is not a new one.
            if once.insert((port, p.session, c)) {
                done.push((p.ts, port, p.session, c));
            }
            continue;
        }
        if let Some(u) = parse_own(p) {
            let port = p.flow.src.port();
            own.entry(port).or_default().push(Heard {
                ts: p.ts,
                port,
                x: u.x,
                y: u.y,
                z: u.z,
                heading: u.heading,
            });
            continue;
        }
        if let Some(s) = parse_spawn(p) {
            kinds.entry(s.id).or_default().push((p.ts, s.player));
            heard.entry(s.id).or_default().push(Heard {
                ts: p.ts,
                port,
                x: s.x,
                y: s.y,
                z: s.z,
                heading: s.heading,
            });
            if !s.player {
                match zone_of.get(&session) {
                    Some((zone, _)) => npcs
                        .entry(squash(&s.name))
                        .or_default()
                        .push((p.ts, *zone, s.x, s.y, s.z)),
                    // A zone's spawns come before its zone-in: held till it.
                    None => held
                        .entry(session)
                        .or_default()
                        .push((squash(&s.name), (p.ts, 0, s.x, s.y, s.z))),
                }
            }
            continue;
        }
        if let Some(u) = parse_update(p) {
            heard.entry(u.id).or_default().push(Heard {
                ts: p.ts,
                port,
                x: u.x,
                y: u.y,
                z: u.z,
                heading: u.heading,
            });
            continue;
        }
        if let Some(s) = task::parse_step(&p.body) {
            if s.step.kind.is_some() {
                steps.insert((s.task, s.step.index), s.step);
            }
            continue;
        }
        if let Some(d) = task::parse_description(&p.body) {
            for (n, t) in &d.step_text {
                texts.insert((d.id, *n), t.clone());
            }
            titles.insert(d.id, d.title);
            continue;
        }
        if let Some(z) = parse_zone(&p.body) {
            for (name, (ts, _, x, y, zz)) in held.remove(&session).unwrap_or_default() {
                npcs.entry(name).or_default().push((ts, z.id, x, y, zz));
            }
            zone_names.insert(z.id, z.short.clone());
            zone_of.insert(session, (z.id, z.short));
        }
    }
    // Which NPC moved: its name by id, for the NPC places' later updates.
    let is_npc_then = |id: u16, ts: f64| {
        kinds.get(&id).is_some_and(|k| {
            k.iter()
                .rev()
                .find(|(t, _)| *t <= ts + AROUND)
                .is_some_and(|(_, player)| !player)
        })
    };
    let mut out = Vec::new();
    for (ts, port, session, c) in done {
        let step = steps.get(&(c.task, c.step));
        let zone = zone_of.get(&(port, session)).cloned().or_else(|| {
            // Before the capture's first zone-in: the step's one zone.
            match step.map(|s| s.zones.as_slice()) {
                Some([z]) => {
                    let id = *z as u16;
                    Some((id, zone_names.get(&id).cloned().unwrap_or_default()))
                }
                _ => None,
            }
        });
        let Some((zone_id, zone_short)) = zone else {
            continue;
        };
        let said = own.get(&port).and_then(|hs| {
            hs.iter()
                .min_by(|a, b| (a.ts - ts).abs().total_cmp(&(b.ts - ts).abs()))
                .filter(|h| (h.ts - ts).abs() <= LATEST)
                .copied()
        });
        let place = said
            .map(|h| (h, "own"))
            .or_else(|| own_place(&heard, port, ts, &is_npc_then).map(|h| (h, "box")))
            .or_else(|| {
                let s = step?;
                if !matches!(s.kind_name, Some("deliver" | "speak with")) && s.kind != Some(14) {
                    return None;
                }
                let at = npcs.get(&squash(&s.target))?;
                let &(t, _, x, y, z) = at
                    .iter()
                    .filter(|e| e.1 == zone_id)
                    .min_by(|a, b| (a.0 - ts).abs().total_cmp(&(b.0 - ts).abs()))?;
                Some((
                    Heard {
                        ts: t,
                        port,
                        x,
                        y,
                        z,
                        heading: u16::MAX,
                    },
                    "npc",
                ))
            });
        let Some((h, from)) = place else {
            continue;
        };
        let text = step
            .map(|s| s.text.clone())
            .filter(|t| !t.is_empty())
            .or_else(|| texts.get(&(c.task, c.step)).cloned())
            .unwrap_or_default();
        out.push((
            TaskLoc {
                task: c.task,
                title: titles.get(&c.task).cloned(),
                step: c.step + 1,
                text,
                target: step.map(|s| s.target.clone()).unwrap_or_default(),
                kind: step.and_then(|s| s.kind),
                kind_name: step.and_then(|s| s.kind_name),
                zone_id,
                zone: (!zone_short.is_empty()).then_some(zone_short),
                x: h.x,
                y: h.y,
                z: h.z,
                heading: (from != "npc").then_some(h.heading),
                from,
                lag: ((h.ts - ts) * 10.0).round() as f32 / 10.0,
            },
            ts,
        ));
    }
    out
}

/// Where the client on `port` had its character near `ts`, as the other
/// clients heard it.
fn own_place(
    heard: &HashMap<u16, Vec<Heard>>,
    port: u16,
    ts: f64,
    is_npc_then: &impl Fn(u16, f64) -> bool,
) -> Option<Heard> {
    let near = |h: &&Heard| (h.ts - ts).abs() <= AROUND;
    // The client must be hearing things then, or its silence says nothing.
    if !heard.values().flatten().any(|h| h.port == port && near(&h)) {
        return None;
    }
    let mut best: Option<(usize, u16)> = None;
    for (&id, hs) in heard {
        let around: Vec<&Heard> = hs.iter().filter(near).collect();
        if around.len() < HEARD || around.iter().any(|h| h.port == port) {
            continue;
        }
        // Heard by this client a little before or after: someone else
        // out of its range, not its own character.
        if hs
            .iter()
            .any(|h| h.port == port && (h.ts - ts).abs() <= 6.0 * AROUND)
        {
            continue;
        }
        if is_npc_then(id, ts) {
            continue;
        }
        if best.is_none_or(|(n, _)| around.len() > n) {
            best = Some((around.len(), id));
        }
    }
    let (_, id) = best?;
    heard[&id]
        .iter()
        .min_by(|a, b| (a.ts - ts).abs().total_cmp(&(b.ts - ts).abs()))
        .filter(|h| (h.ts - ts).abs() <= LATEST)
        .copied()
}

fn squash(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::movement::{SPAWNS, UPDATE};
    use crate::stream::Flow;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn packet(port: u16, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        AppPacket {
            flow: Flow {
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9000),
                dst: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), port),
            },
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    fn completed(task: u32, step: u32, last: u32) -> Vec<u8> {
        [11, 2, task, step, 1, last, 1]
            .iter()
            .flat_map(|v: &u32| v.to_le_bytes())
            .collect()
    }

    fn eighths(v: f32) -> u32 {
        ((v * 8.0) as i32 as u32) & 0x7ffff
    }

    fn update(id: u16, x: f32, y: f32, z: f32) -> Vec<u8> {
        let mut b = vec![0u8; 28];
        b[0..2].copy_from_slice(&id.to_le_bytes());
        b[8..12].copy_from_slice(&eighths(z).to_le_bytes());
        b[12..16].copy_from_slice(&eighths(y).to_le_bytes());
        b[16..20].copy_from_slice(&eighths(x).to_le_bytes());
        b[20..24].copy_from_slice(&512u32.to_le_bytes());
        b
    }

    fn step_fixture() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [11u32, 2, 11715, 0, 0, 5] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(b"Petalwick Inn\0");
        b.extend(0u32.to_le_bytes()); // item: none
        b.extend(1u32.to_le_bytes()); // how many
        b.extend(2u32.to_le_bytes());
        b.extend(b"-1");
        b.extend(1u32.to_le_bytes());
        b.extend(b"0");
        b.extend(0u32.to_le_bytes());
        b.extend(b"888\0");
        b.extend(0u32.to_le_bytes());
        b.extend(b"Investigate Petalwick Inn\0");
        b.extend(0u32.to_le_bytes());
        b.push(1);
        b.extend(b"888\0");
        b
    }

    #[test]
    fn reads_a_step_done() {
        let p = packet(1, COMPLETED, completed(11715, 4, 1), 0.0);
        assert_eq!(
            parse_completed(&p),
            Some(Completed {
                task: 11715,
                step: 4
            })
        );
        // The message that ends the task is not a step.
        let end = packet(1, COMPLETED, completed(11715, 10, 0), 0.0);
        assert_eq!(parse_completed(&end), None);
        let other = packet(1, UPDATE, completed(11715, 4, 1), 0.0);
        assert_eq!(parse_completed(&other), None);
    }

    /// Two boxed clients: each hears the other move, never itself. When
    /// client A's step is done, A's character is where B heard it.
    #[test]
    fn a_step_is_placed_where_the_other_client_saw_the_character() {
        let (a, b) = (40001, 40002);
        let mut ps = Vec::new();
        for i in 0..10 {
            let t = i as f64;
            // B hears A's character (id 7) walk; A hears B's (id 9).
            ps.push(packet(
                b,
                UPDATE,
                update(7, 100.0 + i as f32, -50.0, 2.0),
                t,
            ));
            ps.push(packet(a, UPDATE, update(9, 300.0, 300.0, 0.0), t));
            // Someone else, heard by both: not anyone's own character.
            ps.push(packet(a, UPDATE, update(5, -9.0, -9.0, 0.0), t));
            ps.push(packet(b, UPDATE, update(5, -9.0, -9.0, 0.0), t));
        }
        ps.push(packet(a, COMPLETED, completed(11715, 0, 1), 5.0));
        // Sent again for the same step: one record.
        ps.push(packet(a, COMPLETED, completed(11715, 0, 1), 6.0));
        ps.sort_by(|x, y| x.ts.total_cmp(&y.ts));
        // No zone-in and no step message: nothing says which zone.
        assert!(find(&ps).is_empty());
        let step = step_fixture();
        assert!(task::parse_step(&step).is_some(), "the step fixture reads");
        ps.insert(0, packet(a, 0x1234, step, 0.0));
        let found = find(&ps);
        assert_eq!(found.len(), 1);
        let (loc, ts) = &found[0];
        assert_eq!(*ts, 5.0);
        assert_eq!((loc.task, loc.step, loc.zone_id), (11715, 1, 888));
        assert_eq!((loc.x, loc.y, loc.z), (105.0, -50.0, 2.0));
        assert_eq!((loc.from, loc.lag, loc.heading), ("box", 0.0, Some(512)));
        assert_eq!(loc.text, "Investigate Petalwick Inn");
        assert_eq!(loc.key(), "11715/1/888/105/-50");
        assert!(!SPAWNS.contains(&0x1234));
    }

    /// A client that says where its own character is: that place first,
    /// even when another client saw it too.
    #[test]
    fn the_clients_own_word_comes_first() {
        let (a, b) = (40001, 40002);
        let mut ps = Vec::new();
        for i in 0..10 {
            let t = i as f64;
            ps.push(packet(b, UPDATE, update(7, 100.0, -50.0, 2.0), t));
            let mut own = vec![0u8; crate::movement::OWN_LEN];
            own[2..4].copy_from_slice(&7u16.to_le_bytes());
            own[6..10].copy_from_slice(&(-50.5f32).to_le_bytes());
            own[18..22].copy_from_slice(&100.25f32.to_le_bytes());
            own[26..30].copy_from_slice(&563u32.to_le_bytes());
            own[30..34].copy_from_slice(&2.0f32.to_le_bytes());
            // Sent by client A: its port is the source.
            let mut p = packet(9000, UPDATE, own, t + 0.5);
            std::mem::swap(&mut p.flow.src, &mut p.flow.dst);
            p.flow.src.set_port(a);
            p.flow.dst.set_port(9000);
            ps.push(p);
        }
        ps.push(packet(a, COMPLETED, completed(11715, 0, 1), 5.0));
        // No zone-in: the step's one zone (888) places it.
        ps.push(packet(a, 0x1234, step_fixture(), 0.0));
        ps.sort_by(|x, y| x.ts.total_cmp(&y.ts));
        let found = find(&ps);
        assert_eq!(found.len(), 1);
        let loc = &found[0].0;
        assert_eq!((loc.x, loc.y, loc.z), (100.25, -50.5, 2.0));
        assert_eq!((loc.from, loc.heading, loc.lag), ("own", Some(563), -0.5));
    }

    /// A client alone: nothing hears its character, so a step not done at
    /// an NPC is left out.
    #[test]
    fn a_lone_client_is_not_placed() {
        let a = 40001;
        let mut ps = Vec::new();
        for i in 0..10 {
            ps.push(packet(a, UPDATE, update(5, 1.0, 1.0, 0.0), i as f64));
        }
        ps.push(packet(a, COMPLETED, completed(11715, 0, 1), 5.0));
        assert!(find(&ps).is_empty());
    }

    /// A step of task 50123 with its kind, target and text.
    fn step_of(index: u32, kind: u32, target: &str, text: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [3u32, 2, 50123, index, 0, kind] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(target.as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b.extend(2u32.to_le_bytes());
        b.extend(b"-1");
        b.extend(1u32.to_le_bytes());
        b.extend(b"0");
        b.extend(0u32.to_le_bytes());
        b.extend(b"777\0");
        b.extend(0u32.to_le_bytes());
        b.extend(text.as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.push(1);
        b.extend(b"777\0");
        b
    }

    /// A zone-in (to `npc_zone`), an NPC sent after it, a zone-in to 777,
    /// then a step of `kind` at that NPC done.
    fn at_an_npc(kind: u32, npc_zone: u16) -> Vec<AppPacket> {
        use crate::door::tests::zone_in;
        use crate::spawn::tests::{spawn, SPAWNED};
        let a = 40001;
        vec![
            packet(
                a,
                0x1111,
                zone_in("meadowvale", "Meadowvale Glade", npc_zone),
                1.0,
            ),
            packet(
                a,
                SPAWNS[0],
                spawn(
                    "Sage_Quillon00",
                    1,
                    1,
                    "Lore Keeper",
                    SPAWNED,
                    (10.0, 20.0, 1.0),
                    0,
                ),
                2.0,
            ),
            // Then the client is in zone 777, where the step is done.
            packet(
                a,
                0x1111,
                zone_in("meadowvale", "Meadowvale Glade", 777),
                3.0,
            ),
            packet(
                a,
                0x1234,
                crate::task::tests::description(
                    50123,
                    "Sprite Trouble",
                    "Help the sage.[1,Speak with the sage. ]",
                    0,
                    (1, 5),
                ),
                3.5,
            ),
            packet(a, 0x1234, step_of(0, kind, "Sage Quillon", ""), 4.0),
            packet(a, COMPLETED, completed(50123, 0, 1), 5.0),
        ]
    }

    #[test]
    fn a_step_at_an_npc_is_placed_where_the_npc_stood() {
        let found = find(&at_an_npc(4, 777));
        assert_eq!(found.len(), 1, "{found:?}");
        let loc = &found[0].0;
        assert_eq!((loc.from, loc.heading, loc.lag), ("npc", None, -3.0));
        assert_eq!(
            (loc.x, loc.y, loc.zone.as_deref()),
            (10.0, 20.0, Some("meadowvale"))
        );
        // The step said nothing; the description's markup did.
        assert_eq!(loc.text, "Speak with the sage.");
        assert_eq!(loc.name(), "Sprite Trouble: Speak with the sage.");
        assert_eq!(loc.kind_name, Some("speak with"));
        // Deliver too; an explore step is not done at an NPC.
        assert_eq!(find(&at_an_npc(1, 777)).len(), 1);
        assert!(find(&at_an_npc(5, 777)).is_empty());
    }

    #[test]
    fn an_npc_listed_before_the_zone_in_places_a_step() {
        // As the server sends a zone: its spawns first, then the zone-in.
        let mut ps = at_an_npc(4, 777);
        ps.swap(0, 1);
        ps.remove(2);
        let found = find(&ps);
        assert_eq!(found.len(), 1, "{found:?}");
        let loc = &found[0].0;
        assert_eq!((loc.from, loc.x, loc.y), ("npc", 10.0, 20.0));
        assert_eq!(loc.zone_id, 777);
    }

    #[test]
    fn an_npc_in_another_zone_does_not_place_a_step() {
        // The sage stood in zone 778; the step was done in 777.
        assert!(find(&at_an_npc(4, 778)).is_empty());
    }

    #[test]
    fn odd_step_done_messages_are_refused() {
        let ok = completed(11715, 4, 1);
        for (at, v) in [
            (0, 256u32),
            (4, 17),
            (8, 0),
            (8, 10_000_000),
            (12, 256),
            (16, 2),
            (24, 0),
        ] {
            let mut b = ok.clone();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            assert_eq!(
                parse_completed(&packet(1, COMPLETED, b, 0.0)),
                None,
                "{at}={v}"
            );
        }
        let mut long = ok.clone();
        long.push(0);
        assert_eq!(parse_completed(&packet(1, COMPLETED, long, 0.0)), None);
        assert!(parse_completed(&packet(1, COMPLETED, ok, 0.0)).is_some());
    }

    #[test]
    fn a_step_without_text_or_title_is_still_named() {
        let loc = TaskLoc {
            task: 50123,
            title: None,
            step: 3,
            text: String::new(),
            target: String::new(),
            kind: None,
            kind_name: None,
            zone_id: 777,
            zone: None,
            x: 1.4,
            y: -2.6,
            z: 0.0,
            heading: None,
            from: "own",
            lag: 0.0,
        };
        assert_eq!(loc.name(), "task: step 3");
        assert_eq!(loc.key(), "50123/3/777/1/-3");
    }

    /// An id only the other client hears is not this client's character
    /// when its spawn said it was an NPC.
    #[test]
    fn an_npc_the_other_client_hears_is_not_the_character() {
        use crate::spawn::tests::{spawn, SPAWNED};
        let (a, b) = (40001, 40002);
        let mut ps = vec![packet(
            b,
            SPAWNS[0],
            {
                let mut s = spawn("a_meadow_sprite01", 1, 1, "", SPAWNED, (5.0, 5.0, 0.0), 0);
                s[18..20].copy_from_slice(&7u16.to_le_bytes());
                s
            },
            0.0,
        )];
        for i in 0..10 {
            let t = i as f64;
            ps.push(packet(
                b,
                UPDATE,
                update(7, 100.0 + i as f32, -50.0, 2.0),
                t,
            ));
            ps.push(packet(a, UPDATE, update(9, 300.0, 300.0, 0.0), t));
        }
        ps.push(packet(a, 0x1234, step_fixture(), 0.0));
        ps.push(packet(a, COMPLETED, completed(11715, 0, 1), 5.0));
        ps.sort_by(|x, y| x.ts.total_cmp(&y.ts));
        assert!(
            parse_spawn(&ps[0]).is_some_and(|s| s.id == 7 && !s.player),
            "the fixture's spawn id"
        );
        assert!(find(&ps).is_empty());
    }
}
