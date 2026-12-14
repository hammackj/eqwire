//! Rare creatures: whether an NPC the character considered is a rare spawn.
//!
//! The client prints "a rare creature" in a consider line from a flag in
//! the server's reply to `/consider`, not from anything in the spawn: of
//! 25 NPCs considered in Legends captures of 2026-12-09, the 8 the client
//! called rare had spawn messages like the 17 it did not, byte for byte
//! and bit for bit where they differed at all (Warlord Skarlon's matched
//! the plain fire giants' beside it). So an NPC is known rare only once
//! someone considers it, and a spot whose spawn is rare one time and plain
//! the next (a placeholder) gets a record for each.
//!
//! The reply ([`CONSIDER`], 32 bytes; Legends sends 24, the same less the
//! last 8, see [`crate::legends`]):
//!
//! | where | what                                                   |
//! |-------|--------------------------------------------------------|
//! | 0     | the character's spawn id (u32): never kept             |
//! | 4     | the target's spawn id (u32)                            |
//! | 8     | 12 bytes not read (the faction standing among them)    |
//! | 20    | 1 if rare, else 0 (u8)                                 |
//!
//! The client asks with the same opcode; only the server's reply is read.
//! Checked against the log's consider lines: 8 of 8 rare and 17 of 17
//! not in Legends (2026-12-09), 1 and 14 in EverQuest (2026-12-05 to 08).

use crate::movement::from_server;
use crate::spawn::{parse_zone, read_npc, Npc, Zone};
use crate::stream::{AppPacket, Flow};
use serde::Serialize;
use std::collections::HashMap;

/// The consider request and reply, EverQuest's opcode.
pub const CONSIDER: u16 = 0x74e2;

/// Stored with each record.
pub const LAYOUT: &str = "npccon-2026-12-09";

/// The most sessions held: zoning starts a new one.
const SESSIONS: usize = 8;

/// An NPC considered: where its spawn stood and whether it was rare.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Considered {
    pub npc: String,
    /// Lowercased, as creatures are keyed.
    pub npc_key: String,
    pub zone: String,
    pub zone_id: u16,
    /// Where it spawned, as the NPC record has it.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub level: u8,
    pub rare: bool,
}

impl Considered {
    /// The spawn's NPC record key, then whether it was rare.
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.zone,
            self.npc_key,
            self.x.round() as i32,
            self.y.round() as i32,
            if self.rare { "rare" } else { "plain" }
        )
    }

    pub fn name(&self) -> String {
        if self.rare {
            format!("{} (rare)", self.npc)
        } else {
            self.npc.clone()
        }
    }
}

/// The target's spawn id and whether it is rare, from the server's reply.
pub fn parse_reply(p: &AppPacket) -> Option<(u32, bool)> {
    if p.opcode != CONSIDER || p.body.len() < 24 || !from_server(p.flow) {
        return None;
    }
    let target = u32::from_le_bytes(p.body[4..8].try_into().ok()?);
    match p.body[20] {
        0 => Some((target, false)),
        1 => Some((target, true)),
        _ => None,
    }
}

#[derive(Default)]
struct Session {
    zone: Option<Zone>,
    /// World NPCs by spawn id, as last spawned.
    npcs: HashMap<u16, Npc>,
    last: f64,
}

/// Ties each consider reply to the NPC it was about.
#[derive(Default)]
pub struct Cons {
    sessions: HashMap<(Flow, u32), Session>,
}

impl Cons {
    /// The NPC `p` says was considered, if it is a reply about one.
    pub fn feed(&mut self, p: &AppPacket) -> Option<Considered> {
        let at = (p.flow.min(p.flow.reverse()), p.session);
        if !self.sessions.contains_key(&at) && self.sessions.len() >= SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by(|a, b| a.1.last.total_cmp(&b.1.last))
                .map(|(k, _)| *k)?;
            self.sessions.remove(&oldest);
        }
        let s = self.sessions.entry(at).or_default();
        s.last = p.ts;
        if let Some(z) = parse_zone(&p.body) {
            s.zone = (!z.is_player_built()).then_some(z);
            return None;
        }
        if let Some((target, rare)) = parse_reply(p) {
            let id = u16::try_from(target).ok()?;
            let n = s.npcs.get(&id)?.clone().placed(s.zone.as_ref()?);
            return Some(Considered {
                npc: n.name,
                npc_key: n.name_key,
                zone: n.zone,
                zone_id: n.zone_id,
                x: n.x,
                y: n.y,
                z: n.z,
                level: n.level,
                rare,
            });
        }
        if let Some(n) = read_npc(&p.body) {
            let e = n.spawn_name.len() + 1;
            let id = u16::from_le_bytes([p.body[e], p.body[e + 1]]);
            s.npcs.insert(id, n);
        }
        None
    }
}

/// Every NPC considered in `packets` (EverQuest's opcodes), with when.
pub fn find(packets: &[AppPacket]) -> Vec<(Considered, f64)> {
    let mut cons = Cons::default();
    packets
        .iter()
        .filter_map(|p| cons.feed(p).map(|c| (c, p.ts)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::door::tests::zone_in;
    use crate::movement::SPAWNS;
    use crate::spawn::tests::{spawn, SPAWNED};
    use std::net::{Ipv4Addr, SocketAddrV4};

    // Every name, zone and number here is made up.
    const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9000);
    const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001);

    fn packet(to_client: bool, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        let (src, dst) = if to_client {
            (SERVER, CLIENT)
        } else {
            (CLIENT, SERVER)
        };
        AppPacket {
            flow: Flow { src, dst },
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    fn npc(name: &str, id: u16, x: f32) -> Vec<u8> {
        let mut b = spawn(name, 1, 1, "", SPAWNED, (x, 20.0, 3.0), 256);
        let e = name.len() + 1;
        b[e..e + 4].copy_from_slice(&(id as u32).to_le_bytes());
        b
    }

    fn reply(me: u32, target: u32, rare: u8) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&me.to_le_bytes());
        b[4..8].copy_from_slice(&target.to_le_bytes());
        b[8] = 6;
        b[12] = 4;
        b[20] = rare;
        b
    }

    #[test]
    fn a_reply_marks_the_npc_it_names_rare_or_plain() {
        let found = find(&[
            packet(true, SPAWNS[0], npc("Captain_Ruvok00", 0x2d89, 100.0), 1.0),
            packet(true, SPAWNS[0], npc("a_moor_crab03", 0x2d6d, -40.0), 1.0),
            packet(true, 0x1111, zone_in("testmoor", "The Test Moor", 901), 2.0),
            // The client's own request: never read as a reply.
            packet(false, CONSIDER, reply(0x2e90, 0x2d6d, 1), 9.0),
            packet(true, CONSIDER, reply(0x2e90, 0x2d89, 1), 10.0),
            packet(true, CONSIDER, reply(0x2e90, 0x2d6d, 0), 11.0),
            // A spawn id no spawn was seen for.
            packet(true, CONSIDER, reply(0x2e90, 0x2d00, 1), 12.0),
        ]);
        let got: Vec<_> = found.iter().map(|(c, ts)| (c.key(), *ts)).collect();
        assert_eq!(
            got,
            [
                ("testmoor/captain ruvok/100/20/rare".to_string(), 10.0),
                ("testmoor/a moor crab/-40/20/plain".to_string(), 11.0),
            ]
        );
        assert_eq!(found[0].0.name(), "Captain Ruvok (rare)");
        assert_eq!(found[0].0.zone_id, 901);
    }

    #[test]
    fn legends_short_reply_is_read_and_odd_flags_are_not() {
        let mut short = reply(1, 2, 1);
        short.truncate(24);
        assert_eq!(
            parse_reply(&packet(true, CONSIDER, short, 0.0)),
            Some((2, true))
        );
        assert_eq!(
            parse_reply(&packet(true, CONSIDER, reply(1, 2, 7), 0.0)),
            None
        );
        let mut cut = reply(1, 2, 1);
        cut.truncate(20);
        assert_eq!(parse_reply(&packet(true, CONSIDER, cut, 0.0)), None);
    }
}
