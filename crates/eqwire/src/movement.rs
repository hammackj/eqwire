//! Spawn and position messages, read one at a time: the spawns, the
//! position updates the server sends as they move, and the deaths and
//! departures that end them.
//!
//! A position update (EverQuest, December 2026: opcode [`UPDATE`], 28
//! bytes), sent for every spawn that moves, players and NPCs alike:
//!
//! | where | what                                                        |
//! |-------|-------------------------------------------------------------|
//! | 0     | spawn id (u16), as in the spawn message                     |
//! | 2     | 0 (u16)                                                     |
//! | 4     | not read (u32; animation and pitch, by ShowEQ's layout)     |
//! | 8     | z: low 19 bits, signed, in eighths; above, a delta          |
//! | 12    | y: the same                                                 |
//! | 16    | x: the same                                                 |
//! | 20    | heading: low 12 bits; above, a heading delta                |
//! | 24    | not read (u32)                                              |
//!
//! Heading: 2048 is a full turn and 0 faces the way /loc's first number
//! grows (north), turning toward its second; ShowEQ's convention, and
//! the walker's legs agree to a median of 8 degrees. The fields are
//! ShowEQ's (codeberg.org/ShowEQ/ShowEQ, `playerSpawnPosStruct`) in
//! another order: each coordinate shares its word with a 13-bit delta.
//!
//! x, y and z are the spawn message's own (x is /loc's first number), and
//! the encoding is the spawn message's. Found with two characters in one
//! zone, one watching the other walk: each `/loc` the walker typed matched
//! the watcher's updates for it to the eighth (40.38, −428.00, −20.12 read
//! 40.25, −427.6, −20.0 as it set off; 59.06, −468.05, −19.35 read 59,
//! −468, −19.25 where it stopped). In a day's capture, 158,739 of 158,860
//! of these carried the id of a spawn that client had been sent.
//!
//! Nothing here is kept: these are readers for single messages, and
//! [`Pops`], which notes where NPCs are seen to pop so spawn points can be
//! stored. No live picture of the zone is held.
//!
//! The client says where its own character is in a message of its own,
//! with the update's opcode but 42 bytes and plain floats ([`parse_own`];
//! EverQuest, December 2026), several a second while it moves and about
//! one a second while it stands:
//!
//! | where | what                                                        |
//! |-------|-------------------------------------------------------------|
//! | 0     | a sequence number (u16), one up each message                |
//! | 2     | the character's spawn id (u16), as in its spawn message     |
//! | 4     | 0 (u16)                                                     |
//! | 6     | y, /loc's second number (f32)                               |
//! | 10    | not read (u32; animation, by its changes)                   |
//! | 14    | y's change per tick while moving (f32)                      |
//! | 18    | x, /loc's first number (f32)                                |
//! | 22    | x's change per tick (f32)                                   |
//! | 26    | heading: low 12 bits, as in [`Update`]; the rest not read    |
//! | 30    | z (f32)                                                     |
//! | 34    | not read (u32)                                              |
//! | 38    | z's change per tick (f32)                                   |
//!
//! Found on 2026-12-07 once the sniffer kept what the client sends: eight
//! `/loc`s typed walking back and forth each matched the message before
//! them to the hundredth (−3.42, 74.51, 0.12 read −3.42, 74.51, 0.12), and
//! the id was the one the server's spawn message gave the character.
//! Walking toward a growing second number read a heading near 563, and
//! back near 1587: half a turn apart, a quarter turn from north.
//!
//! An NPC goes when the server says it died or went (December 2026; the
//! shapes are ShowEQ's, the numbers this patch's):
//!
//! | opcode     | bytes | what                                              |
//! |------------|-------|---------------------------------------------------|
//! | [`DEATH`]  | 40    | died: its id (u32), then its killer's             |
//! | [`REMOVE`] | 5     | its id (u32), then 1 when it is gone; 0 when it is only out of range, and stays |
//! | [`DELETE`] | 4     | its id (u32): gone                                 |
//!
//! In a day's capture the usual run was death, remove(1), delete, and no
//! spawn moved again after one of these until it spawned anew.

use crate::spawn::{self, parse_zone, Npc, Zone};
use crate::stream::{AppPacket, Flow};
use std::collections::{HashMap, HashSet, VecDeque};

/// The position update's opcode.
pub const UPDATE: u16 = 0x2c7e;
/// The spawn messages' opcodes: the zone-in list's, and a spawn's on its own.
pub const SPAWNS: [u16; 2] = [0x111c, 0x6649];
/// A spawn died.
pub const DEATH: u16 = 0x87b5;
/// A spawn left: gone, or (flag 0) only out of range.
pub const REMOVE: u16 = 0x4dce;
/// A spawn is gone.
pub const DELETE: u16 = 0xea36;
/// One position update.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Update {
    pub id: u16,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    /// 2048 a full turn; 0 faces /loc's first number growing (north).
    pub heading: u16,
}

fn eighths(w: u32) -> f32 {
    (((w & 0x7ffff) as i32) << 13 >> 13) as f32 / 8.0
}

/// The size of the client's message about its own character.
pub const OWN_LEN: usize = 42;

/// Where the client says its own character is, from a message the client
/// sent: the update's opcode, [`OWN_LEN`] bytes.
pub fn parse_own(p: &AppPacket) -> Option<Update> {
    if p.opcode != UPDATE || p.body.len() != OWN_LEN || p.body[4..6] != [0, 0] {
        return None;
    }
    let f = |o: usize| f32::from_le_bytes(p.body[o..o + 4].try_into().unwrap());
    let (y, x, z) = (f(6), f(18), f(30));
    if [x, y, z]
        .iter()
        .any(|v| !v.is_finite() || v.abs() > 30_000.0)
    {
        return None;
    }
    Some(Update {
        id: u16::from_le_bytes([p.body[2], p.body[3]]),
        x,
        y,
        z,
        heading: (u32::from_le_bytes(p.body[26..30].try_into().unwrap()) & 0xfff) as u16,
    })
}

/// The update in `p`, if it is one.
pub fn parse_update(p: &AppPacket) -> Option<Update> {
    if p.opcode != UPDATE || p.body.len() < 24 || p.body.len() == OWN_LEN || p.body[2..4] != [0, 0]
    {
        return None;
    }
    let u = |o: usize| u32::from_le_bytes(p.body[o..o + 4].try_into().unwrap());
    let (z, y, x) = (eighths(u(8)), eighths(u(12)), eighths(u(16)));
    if [x, y, z].iter().any(|v| v.abs() > 30_000.0) {
        return None;
    }
    Some(Update {
        id: u16::from_le_bytes([p.body[0], p.body[1]]),
        x,
        y,
        z,
        heading: (u(20) & 0xfff) as u16,
    })
}

/// What a spawn message is, by its flag (ShowEQ: 0 a player, 1 an NPC, 2
/// and 3 corpses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Player,
    Npc,
    Other,
}

/// A spawn message's id, what it is, its name's length and its position.
fn read_any(body: &[u8]) -> Option<(u16, What, usize, f32, f32, f32, u16)> {
    if body.len() < 200 {
        return None;
    }
    let e = body.iter().take(80).position(|&b| b == 0)? + 1;
    if e < 4 || !body[..e - 1].iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    let id = u16::from_le_bytes([body[e], body[e + 1]]);
    let what = match *body.get(e + 21)? {
        0 => What::Player,
        1 => What::Npc,
        _ => What::Other,
    };
    let at = body.len() - 95;
    let u = |o: usize| u32::from_le_bytes(body[at + o..at + o + 4].try_into().unwrap());
    let (z, y, x) = (eighths(u(0)), eighths(u(4)), eighths(u(8)));
    Some((id, what, e - 1, x, y, z, (u(12) & 0xfff) as u16))
}

/// A spawn message read whole: its id, whether it is a player, its name
/// as sent, and where it stands. For looking through a capture; the live
/// view keeps none of this.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub id: u16,
    pub player: bool,
    pub name: String,
    /// As the spawn message gives it (the con's level, not a guess).
    pub level: u8,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub heading: u16,
}

/// The spawn in `p`, if it is a spawn message.
pub fn parse_spawn(p: &AppPacket) -> Option<Seen> {
    if !SPAWNS.contains(&p.opcode) {
        return None;
    }
    let (id, what, len, x, y, z, heading) = read_any(&p.body)?;
    Some(Seen {
        id,
        player: what == What::Player,
        name: String::from_utf8_lossy(&p.body[..len]).into_owned(),
        // The level follows the name's NUL and the spawn id (u32).
        level: p.body[len + 5],
        x,
        y,
        z,
        heading,
    })
}

/// The most client sessions held: zoning starts a new one, and only the
/// latest few can matter.
const SESSIONS: usize = 8;

/// The client side of a flow: the private address, else the higher port.
fn local_port(f: Flow) -> u16 {
    match (f.src.ip().is_private(), f.dst.ip().is_private()) {
        (true, false) => f.src.port(),
        (false, true) => f.dst.port(),
        _ => f.src.port().max(f.dst.port()),
    }
}

/// Whether `f` runs from the server to the client.
pub(crate) fn from_server(f: Flow) -> bool {
    f.dst.port() == local_port(f) && f.src.port() != local_port(f)
}

/// The layout of the spawn points [`Pops`] gives: [`Npc`] as before, but
/// only where it was seen to pop.
pub const POP_LAYOUT: &str = "npc-pop-2026-12-02";

/// One client's zone, as [`Pops`] sees it.
#[derive(Default)]
struct PopSession {
    /// None until the zone-in; then the zone, or None for one refused
    /// (guild halls and housing: where things stand there is a guild's).
    zone: Option<Option<Zone>>,
    /// Every spawn id the session has been sent, and the highest.
    seen: HashSet<u16>,
    max: u16,
    /// Where each NPC stood when its spawn message came, by id: its name
    /// without the trailing number, and the spot.
    placed: HashMap<u16, (String, [f32; 3])>,
    /// NPCs seen to die, where they had stood, and when: the newest
    /// [`GRAVES`].
    graves: VecDeque<(String, [f32; 3], f64)>,
    last: f64,
}

/// The most deaths a session remembers for [`Pops`].
const GRAVES: usize = 1024;

/// How close (in game units, each axis) a spawn must be to where one of
/// its name died to be its respawn. In polove every respawn of a kill came
/// back exactly where the dead one had stood (0.0 off, 805 s later).
const SAME_SPOT: f32 = 1.0;

/// The least time (seconds) between a death and its respawn.
const RESPAWN_AFTER: f64 = 30.0;

/// An NPC's spawn name without its trailing number: `a_field_rabbit08`
/// and `a_field_rabbit03` are the same kind of creature.
fn kind_of(name: &[u8]) -> String {
    let end = name
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map_or(0, |i| i + 1);
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Where NPCs spawn: only those seen to pop, at the spot they popped.
///
/// What the server sends at a zone-in is where everything stands at that
/// moment, a roamer anywhere along its path, so it is never kept. After the
/// zone-in, a spawn is kept only when its id is new to the session (a
/// spawn coming back into range keeps its old id) and above every id the
/// session has seen (the server hands ids out rising, so an NPC that was up
/// all along but out of range has an older, lower one).
///
/// That last test costs real pops: a pop given an id freed before you
/// arrived is below the highest and is dropped. In polove, which culls by
/// range, every pop is: its zone-in list runs to the top of its ids, and
/// nothing it sends later is above them, so the rule alone kept nothing.
///
/// So a spawn is also kept when it is a respawn: one of its kind died, at
/// that very spot, at least `RESPAWN_AFTER` earlier in the session. In
/// the polove capture of 2026-12-03 all 95 such respawns came back within
/// 0.1 of where the dead one had stood, about 805 s on. An NPC wandering
/// into range is somewhere along its way, never on a grave to the unit.
#[derive(Default)]
pub struct Pops {
    sessions: HashMap<(Flow, u32), PopSession>,
}

impl Pops {
    /// The NPCs `p` shows popping, placed in their zone, with when.
    pub fn feed(&mut self, p: &AppPacket) -> Vec<(Npc, f64)> {
        let at = (p.flow.min(p.flow.reverse()), p.session);
        if let Some(z) = parse_zone(&p.body) {
            let s = self.session(at, p.ts);
            s.zone = Some((!z.is_player_built()).then_some(z));
            return Vec::new();
        }
        if p.opcode == DEATH && p.body.len() == 40 {
            let id = u32::from_le_bytes(p.body[..4].try_into().expect("40 bytes"));
            let s = self.session(at, p.ts);
            if let Some((kind, spot)) = u16::try_from(id).ok().and_then(|i| s.placed.get(&i)) {
                if s.graves.len() == GRAVES {
                    s.graves.pop_front();
                }
                s.graves.push_back((kind.clone(), *spot, p.ts));
            }
            return Vec::new();
        }
        if !SPAWNS.contains(&p.opcode) {
            return Vec::new();
        }
        let Some((id, what, name_len, x, y, z, _)) = read_any(&p.body) else {
            return Vec::new();
        };
        let s = self.session(at, p.ts);
        let fresh = s.seen.insert(id) && id > s.max;
        s.max = s.max.max(id);
        if what != What::Npc {
            s.placed.remove(&id);
            return Vec::new();
        }
        let kind = kind_of(&p.body[..name_len]);
        let spot = [x, y, z];
        s.placed.insert(id, (kind.clone(), spot));
        let Some(Some(zone)) = &s.zone else {
            return Vec::new();
        };
        let grave = s.graves.iter().position(|(k, g, t)| {
            *k == kind
                && p.ts - t >= RESPAWN_AFTER
                && g.iter().zip(spot).all(|(a, b)| (a - b).abs() <= SAME_SPOT)
        });
        let zone = zone.clone();
        if let Some(i) = grave {
            s.graves.remove(i);
        } else if !fresh {
            return Vec::new();
        }
        match spawn::read_npc(&p.body) {
            Some(n) => vec![(n.placed(&zone), p.ts)],
            None => Vec::new(),
        }
    }

    /// The session `at`, made if new; the one least recently heard from
    /// goes to make room.
    fn session(&mut self, at: (Flow, u32), ts: f64) -> &mut PopSession {
        if !self.sessions.contains_key(&at) && self.sessions.len() >= SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by(|a, b| a.1.last.total_cmp(&b.1.last))
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.sessions.remove(&k);
            }
        }
        let s = self.sessions.entry(at).or_default();
        s.last = ts;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spawn::tests::{spawn, SPAWNED};
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn reads_the_clients_own_position() {
        let mut b = vec![0u8; OWN_LEN];
        b[0..2].copy_from_slice(&0x0394u16.to_le_bytes());
        b[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
        b[6..10].copy_from_slice(&74.51f32.to_le_bytes());
        b[18..22].copy_from_slice(&(-3.42f32).to_le_bytes());
        b[26..30].copy_from_slice(&0x6972_6233u32.to_le_bytes());
        b[30..34].copy_from_slice(&0.12f32.to_le_bytes());
        let own = parse_own(&packet(UPDATE, b.clone(), 0.0)).unwrap();
        assert_eq!(own.id, 0x1234);
        assert_eq!((own.x, own.y, own.z), (-3.42, 74.51, 0.12));
        assert_eq!(own.heading, 0x233);
        // Not taken for another spawn's update, nor the other way round.
        assert_eq!(parse_update(&packet(UPDATE, b, 0.0)), None);
        assert_eq!(parse_own(&packet(UPDATE, vec![0u8; 28], 0.0)), None);
    }

    fn packet(opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        AppPacket {
            flow: Flow {
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9000),
                dst: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50000),
            },
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    fn zone_in(short: &str, id: u16) -> Vec<u8> {
        let mut z = format!("{short}\0Somewhere\0\0{short}\0").into_bytes();
        z.extend([0, 0, 0, 0, 0]);
        z.extend(id.to_le_bytes());
        z.resize(300, 0);
        z
    }

    /// An NPC's spawn message (or a player's, `npc` 0) with spawn id `id`.
    fn npc(name: &str, id: u16, npc: u8, pos: (f32, f32, f32)) -> Vec<u8> {
        let mut b = spawn(name, npc, 1, "", SPAWNED, pos, 100);
        let e = name.len() + 1;
        b[e..e + 4].copy_from_slice(&u32::from(id).to_le_bytes());
        b
    }

    fn update(id: u16, x: f32, y: f32, z: f32, heading: u16) -> Vec<u8> {
        let e = |v: f32| ((v * 8.0).round() as i32 as u32 & 0x7ffff) | 0x0700_0000;
        let mut b = id.to_le_bytes().to_vec();
        b.extend([0, 0]);
        b.extend(0x56u32.to_le_bytes());
        b.extend(e(z).to_le_bytes());
        b.extend(e(y).to_le_bytes());
        b.extend(e(x).to_le_bytes());
        b.extend((heading as u32 | 0x01fe_0000).to_le_bytes());
        b.extend(0x3bbu32.to_le_bytes());
        b
    }

    #[test]
    fn reads_an_update_as_the_walker_typed_it() {
        let b = update(0x2efe, 40.25, -427.625, -20.0, 0x652);
        let u = parse_update(&packet(UPDATE, b.clone(), 0.0)).unwrap();
        assert_eq!(u.id, 0x2efe);
        assert_eq!((u.x, u.y, u.z), (40.25, -427.625, -20.0));
        assert_eq!(u.heading, 0x652);
        assert!(parse_update(&packet(0x1234, b, 0.0)).is_none());
    }

    #[test]
    fn only_npcs_seen_to_pop_are_spawn_points() {
        let mut t = Pops::default();
        let names = |v: Vec<(Npc, f64)>| v.into_iter().map(|(n, _)| n.name).collect::<Vec<_>>();
        // The zone-in list: never kept.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("#Orrin_the_Cold00", 0x120, 1, (1.0, 1.0, 1.0)),
                1.0
            ))
            .is_empty());
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("Brask00", 0x150, 1, (2.0, 2.0, 2.0)),
                1.0
            ))
            .is_empty());
        assert!(t
            .feed(&packet(0x0001, zone_in("tharnhold", 77), 2.0))
            .is_empty());
        // Back in range under its old id: not a pop.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("#Orrin_the_Cold00", 0x120, 1, (9.0, 9.0, 9.0)),
                3.0
            ))
            .is_empty());
        // New, but below the highest id seen: up all along, out of range.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("Velka00", 0x130, 1, (3.0, 3.0, 3.0)),
                4.0
            ))
            .is_empty());
        // New and above: a pop, kept where it popped.
        let got = t.feed(&packet(
            SPAWNS[0],
            npc("Velka00", 0x151, 1, (59.0, -468.0, -19.25)),
            5.0,
        ));
        assert_eq!(names(got.clone()), ["Velka"]);
        assert_eq!(
            (got[0].0.x, got[0].0.y, got[0].0.zone.as_str()),
            (59.0, -468.0, "tharnhold")
        );
        // A player's spawn is not kept, but its id still counts.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("Somebody", 0x160, 0, (1.0, 1.0, 1.0)),
                6.0
            ))
            .is_empty());
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("Brask00", 0x155, 1, (1.0, 1.0, 1.0)),
                7.0
            ))
            .is_empty());
        // Nothing in a guild hall.
        let mut g = Pops::default();
        g.feed(&packet(0x0001, zone_in("guildhall", 345), 1.0));
        assert!(g
            .feed(&packet(
                SPAWNS[0],
                npc("Brask00", 0x500, 1, (1.0, 1.0, 1.0)),
                2.0
            ))
            .is_empty());
    }

    fn died(id: u32) -> Vec<u8> {
        let mut b = id.to_le_bytes().to_vec();
        b.extend(0x2f09u32.to_le_bytes());
        b.resize(40, 0);
        b
    }

    /// polove culls by range: its zone-in list holds the top ids, so the
    /// id rule keeps nothing there. A kill coming back on the spot where it
    /// died is a pop all the same.
    #[test]
    fn a_respawn_where_its_kind_died_is_a_spawn_point() {
        let mut t = Pops::default();
        let names = |v: Vec<(Npc, f64)>| v.into_iter().map(|(n, _)| n.name).collect::<Vec<_>>();
        t.feed(&packet(
            SPAWNS[0],
            npc("a_field_rabbit03", 0x300, 1, (5.0, 5.0, 1.0)),
            1.0,
        ));
        t.feed(&packet(
            SPAWNS[0],
            npc("Brask00", 0x900, 1, (2.0, 2.0, 2.0)),
            1.0,
        ));
        t.feed(&packet(0x0001, zone_in("polove", 77), 2.0));
        // Wandering into range under a lower id: not kept.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("a_field_rabbit07", 0x200, 1, (40.0, 9.0, 1.0)),
                3.0
            ))
            .is_empty());
        t.feed(&packet(DEATH, died(0x300), 10.0));
        t.feed(&packet(DEATH, died(0x200), 11.0));
        // Too soon to be its respawn.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("a_field_rabbit05", 0x210, 1, (5.0, 5.0, 1.0)),
                20.0
            ))
            .is_empty());
        // Another kind on the grave: not it.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("a_kept_chicken01", 0x211, 1, (5.0, 5.0, 1.0)),
                815.0
            ))
            .is_empty());
        // Its kind, on the spot, 805 s on: kept, once.
        let got = t.feed(&packet(
            SPAWNS[0],
            npc("a_field_rabbit11", 0x212, 1, (5.0, 5.0, 1.0)),
            815.0,
        ));
        assert_eq!(names(got), ["a field rabbit"]);
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("a_field_rabbit12", 0x213, 1, (5.0, 5.0, 1.0)),
                816.0
            ))
            .is_empty());
        // The one that wandered in died off its spawn point: its respawn
        // elsewhere is not matched to that spot.
        assert!(t
            .feed(&packet(
                SPAWNS[0],
                npc("a_field_rabbit07", 0x214, 1, (90.0, 9.0, 1.0)),
                900.0
            ))
            .is_empty());
    }
}
