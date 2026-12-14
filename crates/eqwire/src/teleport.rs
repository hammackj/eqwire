//! NPCs that send you to another zone: a magus or translocator you say a
//! destination to.
//!
//! What an NPC says to the character comes in a message of its own
//! (EverQuest, December 2026: opcode [`SAYS`]):
//!
//! | where | what                                                   |
//! |-------|--------------------------------------------------------|
//! | 0     | three bytes                                            |
//! | 3     | what kind of line (u8): 0x33 spoken, 0x57 a corpse's   |
//! | 4     | three bytes, then the listener's spawn id (u32)        |
//! | 11    | the speaker's name, NUL-terminated ("Magus Alaria")    |
//! | then  | where the speaker stands: x, y, z (i32; x is /loc's first number) |
//! | then  | what it says, NUL-terminated; a destination it offers is in brackets: "[Nedaria's Landing]" |
//!
//! What the character says to its target, the client sends ([`ASKS`]):
//! its own name, the target's spawn name ("Magus_Alaria00"), each
//! NUL-terminated, 25 bytes, then the text. The same opcode carries every
//! chat line the character hears (other players' too); only a line the
//! client sent, to the NPC that then sends it, is read, and only when it
//! names one of the destinations the NPC offered.
//!
//! A teleport is a zone change of why 7 ([`crate::zoneline`]) that the
//! server grants within [`WITHIN`] seconds of a spoken line from an NPC
//! that offered a destination in brackets. A guild hall portal or a spell
//! has the same why and no such NPC. Found on 2026-12-07: Magus Alaria in
//! the Guild Lobby to Nedaria's Landing, Magus Wenla there to Everfrost,
//! and Magus Zeir in the Commonlands (2026-12-03) to the Plane of
//! Knowledge.
//!
//! What is kept is the NPC, where it stands and where it sends you: no
//! character and nothing else said.

use crate::spawn::{display_name, parse_zone, Zone};
use crate::stream::{AppPacket, Flow};
use crate::zoneline::{parse_change, ZONE_CHANGE};
use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddrV4;

/// What an NPC says.
pub const SAYS: u16 = 0x2abd;
/// What the character says.
pub const ASKS: u16 = 0xfcf9;
/// The record layout.
pub const LAYOUT: &str = "teleport-2026-12-08";
/// The longest from the NPC's last line, and from the character's, to the
/// zone change, in seconds.
pub const WITHIN: f64 = 30.0;
/// The longest from the NPC offering destinations to the zone change.
const OFFERED: f64 = 600.0;
/// Why: a teleport.
const TELEPORT: i32 = 7;
/// What kind of line: spoken.
const SPOKEN: u8 = 0x33;

/// A spoken line.
#[derive(Debug, Clone, PartialEq)]
pub struct Said {
    pub name: String,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub text: String,
}

fn cstr(b: &[u8]) -> Option<&[u8]> {
    b.split(|&c| c == 0).next().filter(|_| b.contains(&0))
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|c| (0x20..0x7f).contains(c))
}

/// The spoken line in a message from the server, if it is one.
pub fn parse_said(b: &[u8]) -> Option<Said> {
    if *b.get(3)? != SPOKEN {
        return None;
    }
    let name = cstr(b.get(11..)?)?;
    if name.len() < 2 || !printable(name) {
        return None;
    }
    let at = 11 + name.len() + 1;
    let i = |o: usize| -> Option<f32> {
        Some(i32::from_le_bytes(b.get(at + o..at + o + 4)?.try_into().ok()?) as f32)
    };
    let (x, y, z) = (i(0)?, i(4)?, i(8)?);
    let text = cstr(b.get(at + 12..)?)?;
    Some(Said {
        name: String::from_utf8_lossy(name).into_owned(),
        x,
        y,
        z,
        text: String::from_utf8_lossy(text).into_owned(),
    })
}

/// The target and text of a line the client sent, if it is one.
pub fn parse_asked(b: &[u8]) -> Option<(String, String)> {
    let me = cstr(b)?;
    let target = cstr(b.get(me.len() + 1..)?)?;
    let text = cstr(b.get(me.len() + target.len() + 2 + 25..)?)?;
    (!target.is_empty() && printable(target) && printable(text)).then(|| {
        (
            String::from_utf8_lossy(target).into_owned(),
            String::from_utf8_lossy(text).into_owned(),
        )
    })
}

/// The destinations a line offers, in brackets.
fn offers(text: &str) -> Vec<String> {
    text.split('[')
        .skip(1)
        .filter_map(|s| s.split_once(']').map(|(o, _)| o.trim().to_string()))
        .filter(|o| !o.is_empty())
        .collect()
}

/// An NPC that sends you to another zone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Teleport {
    pub zone: String,
    pub zone_id: u16,
    pub npc: String,
    pub npc_key: String,
    /// Where the NPC stands; /loc's first number is `x`.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub to_zone_id: u16,
    /// Where you land in `to_zone_id`.
    pub to_x: f32,
    pub to_y: f32,
    pub to_z: f32,
    /// The destination said, as the NPC offered it, when the capture kept
    /// what the client sent (from 2026-12-07).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phrase: Option<String>,
}

impl Teleport {
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.zone, self.npc_key, self.to_zone_id)
    }

    pub fn name(&self) -> String {
        format!("{} to zone {}", self.npc, self.to_zone_id)
    }
}

#[derive(Default)]
struct Session {
    zone: Option<Zone>,
    client: Option<SocketAddrV4>,
    /// The last line from an NPC: when, and what.
    said: Option<(f64, Said)>,
    /// Destinations each NPC offered, and when last.
    offered: HashMap<String, (f64, Vec<String>)>,
    /// The client's last line to a target: when, the target's name as
    /// shown, the text.
    asked: Option<(f64, String, String)>,
}

/// Every NPC teleport in `packets`, with the capture's second.
pub fn teleports(packets: &[AppPacket]) -> Vec<(Teleport, f64)> {
    let mut sessions: HashMap<(Flow, u32), Session> = HashMap::new();
    let mut out = Vec::new();
    for p in packets {
        let s = sessions
            .entry((p.flow.min(p.flow.reverse()), p.session))
            .or_default();
        if let Some(z) = parse_zone(&p.body) {
            s.zone = Some(z);
            s.client = Some(p.flow.dst);
            continue;
        }
        let Some(client) = s.client else {
            continue;
        };
        let from_client = p.flow.src == client;
        match p.opcode {
            SAYS if !from_client => {
                if let Some(l) = parse_said(&p.body) {
                    let o = offers(&l.text);
                    if !o.is_empty() {
                        s.offered.insert(l.name.clone(), (p.ts, o));
                    }
                    s.said = Some((p.ts, l));
                }
            }
            ASKS if from_client => {
                if let Some((target, text)) = parse_asked(&p.body) {
                    s.asked = Some((p.ts, display_name(&target), text));
                }
            }
            ZONE_CHANGE if !from_client => {
                let (Some(c), Some(zone), Some((at, said))) =
                    (parse_change(&p.body), &s.zone, &s.said)
                else {
                    continue;
                };
                let Some((when, offered)) = s.offered.get(&said.name) else {
                    continue;
                };
                if c.ok != 1
                    || c.why != TELEPORT
                    || zone.is_player_built()
                    || p.ts - at > WITHIN
                    || p.ts - when > OFFERED
                {
                    continue;
                }
                // What the character said, only when it names a
                // destination this NPC offered.
                let phrase = s
                    .asked
                    .as_ref()
                    .filter(|(t, target, _)| p.ts - t <= WITHIN && *target == said.name)
                    .and_then(|(_, _, text)| {
                        offered
                            .iter()
                            .find(|o| o.eq_ignore_ascii_case(text.trim()))
                            .cloned()
                    });
                out.push((
                    Teleport {
                        zone: zone.short.clone(),
                        zone_id: zone.id,
                        npc: said.name.clone(),
                        npc_key: said.name.to_lowercase(),
                        x: said.x,
                        y: said.y,
                        z: said.z,
                        to_zone_id: c.to_zone_id,
                        to_x: c.x,
                        to_y: c.y,
                        to_z: c.z,
                        phrase,
                    },
                    p.ts,
                ));
                s.said = None;
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::door::tests::zone_in;
    use crate::zoneline::tests::change;
    use std::net::Ipv4Addr;

    fn packet(to_client: bool, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        let (c, s) = (
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 7000),
        );
        AppPacket {
            flow: if to_client {
                Flow { src: s, dst: c }
            } else {
                Flow { src: c, dst: s }
            },
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    fn says(name: &str, at: [i32; 3], text: &str) -> Vec<u8> {
        let mut b = vec![1, 1, 0, 0x33, 1, 0, 0];
        b.extend(0x4315u32.to_le_bytes());
        b.extend(name.as_bytes());
        b.push(0);
        for v in at {
            b.extend(v.to_le_bytes());
        }
        b.extend(text.as_bytes());
        b.push(0);
        b
    }

    fn asks(target: &str, text: &str) -> Vec<u8> {
        let mut b = b"Someone\0".to_vec();
        b.extend(target.as_bytes());
        b.push(0);
        b.extend([0u8; 25]);
        b.extend(text.as_bytes());
        b.extend([0u8; 12]);
        b
    }

    const OFFER: &str = "I can send you to [Willow Landing], if you'd like.";

    /// Asking the made-up Magus Tamsin in Meadowvale for Willow Landing.
    fn trip(asked: &str, why: i32) -> Vec<AppPacket> {
        vec![
            packet(true, 0x1, zone_in("meadowvale", "Meadowvale", 900), 0.0),
            packet(
                false,
                ASKS,
                asks("Magus_Tamsin00", "Hail, Magus Tamsin"),
                5.0,
            ),
            packet(true, SAYS, says("Magus Tamsin", [611, 0, 1], OFFER), 5.1),
            packet(false, ASKS, asks("Magus_Tamsin00", asked), 9.0),
            packet(
                true,
                SAYS,
                says("Magus Tamsin", [611, 0, 1], "Safe travels."),
                9.1,
            ),
            packet(
                false,
                ZONE_CHANGE,
                change(901, [1053.0, 1463.0, 84.0], why, 0),
                9.5,
            ),
            packet(
                true,
                ZONE_CHANGE,
                change(901, [1053.0, 1463.0, 84.0], why, 1),
                9.6,
            ),
        ]
    }

    fn found(ps: &[AppPacket]) -> Vec<Teleport> {
        teleports(ps).into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn a_magus_sends_you_where_you_ask() {
        let got = found(&trip("willow landing", 7));
        assert_eq!(got.len(), 1);
        let t = &got[0];
        assert_eq!((t.zone.as_str(), t.zone_id), ("meadowvale", 900));
        assert_eq!(
            (t.npc.as_str(), t.npc_key.as_str()),
            ("Magus Tamsin", "magus tamsin")
        );
        assert_eq!((t.x, t.y, t.z), (611.0, 0.0, 1.0));
        assert_eq!((t.to_zone_id, t.to_x, t.to_y), (901, 1053.0, 1463.0));
        assert_eq!(
            t.phrase.as_deref(),
            Some("Willow Landing"),
            "as the NPC offered it"
        );
        assert_eq!(t.key(), "meadowvale/magus tamsin/901");
    }

    #[test]
    fn only_an_offered_destination_is_kept_as_said() {
        let got = found(&trip("my secret plans", 7));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].phrase, None);
    }

    #[test]
    fn a_portal_or_a_late_word_is_no_teleport() {
        // A clicked portal, a mission.
        assert!(found(&trip("Willow Landing", 1)).is_empty());
        assert!(found(&trip("Willow Landing", 10)).is_empty());
        // The NPC last spoke long before.
        let mut ps = trip("Willow Landing", 7);
        for p in ps.iter_mut().skip(5) {
            p.ts += 60.0;
        }
        assert!(found(&ps).is_empty());
        // An NPC that offered nowhere (a guard's shout) is not the sender.
        let mut ps = trip("Willow Landing", 7);
        ps[2].body = says("Magus Tamsin", [611, 0, 1], "Begone!");
        assert!(found(&ps).is_empty());
    }

    #[test]
    fn reads_a_spoken_line() {
        let l = parse_said(&says("Magus Tamsin", [1011, 1529, 80], OFFER)).unwrap();
        assert_eq!(
            (l.name.as_str(), l.x, l.y, l.z),
            ("Magus Tamsin", 1011.0, 1529.0, 80.0)
        );
        assert_eq!(offers(&l.text), ["Willow Landing"]);
        // A corpse's line is not spoken.
        let mut b = says("Magus Tamsin", [0, 0, 0], "x");
        b[3] = 0x57;
        assert!(parse_said(&b).is_none());
    }
}
