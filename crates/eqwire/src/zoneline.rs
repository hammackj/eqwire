//! Where the walk-through zone lines are: where a character stood when it
//! crossed into another zone on foot.
//!
//! A `zonepoint` record says only where a zone point lands you, so a map
//! cannot place the line itself. The client asks to change zone in a
//! message of its own (EverQuest, December 2026: opcode [`ZONE_CHANGE`],
//! 100 bytes), sent on the zone's session as it crosses; the server
//! answers with the same message, `ok` set:
//!
//! | where | what                                                  |
//! |-------|-------------------------------------------------------|
//! | 0     | the character's name (64 bytes; not kept)             |
//! | 64    | the zone it goes to (u16), then the instance (u16)    |
//! | 76    | where it lands: x, y, z (f32; x is /loc's first number) |
//! | 88    | why (i32, below)                                      |
//! | 92    | 0 asking; 1 the server's yes, other values its no     |
//!
//! Why, as seen across every capture to 2026-12-07 (155 changes):
//!
//! | why | what                                                   |
//! |-----|--------------------------------------------------------|
//! | 0   | through a zone point no door of the zone leads to: a walk-through zone line (Plane of Madness to Plane of Love, point 10) |
//! | 1   | through a zone point a door leads to (a portal clicked) |
//! | 7   | a teleport: a guild hall portal, a translocation        |
//! | 11  | back into the same zone, or out of a mission            |
//! | 10, 16, 18, 23, 27 | into or out of missions and guild halls  |
//!
//! Only the walk-through lines (why 0) are kept, and only where the client
//! said where its own character stood ([`crate::movement::parse_own`];
//! captures from 2026-12-07) at most [`LATEST`] seconds before asking. The
//! one walk-through change in the captures so far came before that, so
//! records come as characters cross lines from here on.
//!
//! What is kept is a place in a zone and where it leads: no character, no
//! time of day beyond the capture's second.

use crate::door::Point;
use crate::movement::{parse_own, Update};
use crate::spawn::{parse_zone, Zone};
use crate::stream::{AppPacket, Flow};
use serde::Serialize;
use std::collections::HashMap;

/// The zone change, asked and answered.
pub const ZONE_CHANGE: u16 = 0x276d;
/// The record layout.
pub const LAYOUT: &str = "zoneline-2026-12-07";
/// The furthest the character's last position may be from the asking, in
/// seconds.
pub const LATEST: f64 = 5.0;
/// Why: a walk-through zone line.
const ON_FOOT: i32 = 0;

/// A zone change message.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Change {
    pub to_zone_id: u16,
    pub to_instance: u16,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub why: i32,
    /// 0 asking; 1 the server's yes.
    pub ok: i32,
}

/// The zone change in `b`, if it is one.
pub fn parse_change(b: &[u8]) -> Option<Change> {
    if b.len() != 100 {
        return None;
    }
    let f = |o: usize| f32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let i = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let (x, y, z) = (f(76), f(80), f(84));
    if [x, y, z]
        .iter()
        .any(|v| !v.is_finite() || v.abs() > 100_000.0)
    {
        return None;
    }
    Some(Change {
        to_zone_id: u(64),
        to_instance: u(66),
        x,
        y,
        z,
        why: i(88),
        ok: i(92),
    })
}

/// Where a walk-through zone line was crossed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    pub zone: String,
    pub zone_id: u16,
    /// Where the character stood last before crossing; /loc's first
    /// number is `x`.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    /// 0–2047, 0 facing north.
    pub heading: u16,
    /// Seconds from that position to the crossing.
    pub lag: f64,
    pub to_zone_id: u16,
    /// Where it lands in `to_zone_id`.
    pub to_x: f32,
    pub to_y: f32,
    pub to_z: f32,
    /// The zone point crossed, when the capture carried the zone's points
    /// and one lands there: join `zonepoint` on zone and index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub point: Option<u32>,
}

impl Line {
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.zone,
            self.to_zone_id,
            self.x.round(),
            self.y.round()
        )
    }

    pub fn name(&self) -> String {
        format!("{} to zone {}", self.zone, self.to_zone_id)
    }
}

#[derive(Default)]
struct Session {
    zone: Option<Zone>,
    own: Option<(f64, Update)>,
    asked: Option<(f64, Change)>,
}

/// Every walk-through zone line crossed in `packets`, with the capture's
/// second; `points` are the zone points read from the same capture.
pub fn lines(packets: &[AppPacket], points: &[(Point, f64)]) -> Vec<(Line, f64)> {
    let mut sessions: HashMap<(Flow, u32), Session> = HashMap::new();
    let mut out = Vec::new();
    for p in packets {
        let s = sessions
            .entry((p.flow.min(p.flow.reverse()), p.session))
            .or_default();
        if let Some(z) = parse_zone(&p.body) {
            *s = Session {
                zone: Some(z),
                ..Default::default()
            };
            continue;
        }
        if let Some(u) = parse_own(p) {
            s.own = Some((p.ts, u));
            continue;
        }
        if p.opcode != ZONE_CHANGE {
            continue;
        }
        let Some(c) = parse_change(&p.body) else {
            continue;
        };
        if c.ok == 0 {
            s.asked = Some((p.ts, c));
            continue;
        }
        // The server's yes to what was asked on this session.
        let (Some((at, asked)), Some(zone), Some((seen, own))) = (s.asked.take(), &s.zone, s.own)
        else {
            continue;
        };
        if c.ok != 1
            || asked.why != ON_FOOT
            || asked.to_zone_id != c.to_zone_id
            || zone.is_player_built()
            || !(0.0..=LATEST).contains(&(at - seen))
        {
            continue;
        }
        let point = points
            .iter()
            .find(|(pt, _)| {
                pt.zone_id == zone.id
                    && pt.to_zone_id == c.to_zone_id
                    && (pt.x - c.x).abs() < 2.0
                    && (pt.y - c.y).abs() < 2.0
            })
            .map(|(pt, _)| pt.index);
        out.push((
            Line {
                zone: zone.short.clone(),
                zone_id: zone.id,
                x: own.x,
                y: own.y,
                z: own.z,
                heading: own.heading,
                lag: ((at - seen) * 10.0).round() / 10.0,
                to_zone_id: c.to_zone_id,
                to_x: c.x,
                to_y: c.y,
                to_z: c.z,
                point,
            },
            p.ts,
        ));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::door::tests::{points, zone_in};
    use crate::movement::{OWN_LEN, UPDATE};
    use std::net::{Ipv4Addr, SocketAddrV4};

    const CLIENT: u16 = 40001;
    const SERVER: u16 = 7000;

    /// A packet from the server (`to_client`) or from the client.
    fn packet(to_client: bool, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        let (c, s) = (
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), CLIENT),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), SERVER),
        );
        let flow = if to_client {
            Flow { src: s, dst: c }
        } else {
            Flow { src: c, dst: s }
        };
        AppPacket {
            flow,
            session: 1,
            ts,
            opcode,
            body,
        }
    }

    fn own(x: f32, y: f32, z: f32) -> Vec<u8> {
        let mut b = vec![0u8; OWN_LEN];
        b[2..4].copy_from_slice(&7u16.to_le_bytes());
        b[6..10].copy_from_slice(&y.to_le_bytes());
        b[18..22].copy_from_slice(&x.to_le_bytes());
        b[26..30].copy_from_slice(&256u32.to_le_bytes());
        b[30..34].copy_from_slice(&z.to_le_bytes());
        b
    }

    pub(crate) fn change(to: u16, at: [f32; 3], why: i32, ok: i32) -> Vec<u8> {
        let mut b = vec![0u8; 100];
        b[..4].copy_from_slice(b"Some");
        b[64..66].copy_from_slice(&to.to_le_bytes());
        b[66..68].copy_from_slice(&0xffffu16.to_le_bytes());
        for (i, v) in at.iter().enumerate() {
            b[76 + 4 * i..80 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        b[88..92].copy_from_slice(&why.to_le_bytes());
        b[92..96].copy_from_slice(&ok.to_le_bytes());
        b
    }

    /// Walking from Meadowvale (id 900) into zone 901 through point 10.
    pub(crate) fn crossing(why: i32, own_at: f64) -> Vec<AppPacket> {
        let to = [-1222.0, 547.0, -5.0];
        vec![
            packet(true, 0x1, zone_in("meadowvale", "Meadowvale", 900), 0.0),
            packet(
                true,
                crate::door::ZONE_POINTS,
                points(&[(10, 901, [-1222.0, 547.0, -6.0, 999.0])]),
                0.5,
            ),
            packet(false, UPDATE, own(310.5, -42.0, 3.0), own_at),
            packet(false, ZONE_CHANGE, change(901, to, why, 0), 10.0),
            packet(true, ZONE_CHANGE, change(901, to, why, 1), 10.2),
        ]
    }

    fn found(ps: &[AppPacket]) -> Vec<Line> {
        let (_, pts) = crate::door::doors_and_points(ps);
        lines(ps, &pts).into_iter().map(|(l, _)| l).collect()
    }

    #[test]
    fn a_line_crossed_on_foot_is_where_the_character_stood() {
        let got = found(&crossing(0, 9.6));
        assert_eq!(got.len(), 1);
        let l = &got[0];
        assert_eq!(
            (l.zone.as_str(), l.zone_id, l.to_zone_id),
            ("meadowvale", 900, 901)
        );
        assert_eq!((l.x, l.y, l.z, l.heading), (310.5, -42.0, 3.0, 256));
        assert_eq!((l.to_x, l.to_y), (-1222.0, 547.0));
        assert_eq!((l.point, l.lag), (Some(10), 0.4));
        assert_eq!(l.key(), "meadowvale/901/311/-42");
    }

    #[test]
    fn other_ways_out_are_not_lines() {
        // A portal clicked, a teleport.
        assert!(found(&crossing(1, 9.6)).is_empty());
        assert!(found(&crossing(7, 9.6)).is_empty());
        // The last position too long before.
        assert!(found(&crossing(0, 1.0)).is_empty());
        // The server said no.
        let mut ps = crossing(0, 9.6);
        ps[4].body = change(901, [-1222.0, 547.0, -5.0], 0, -1);
        assert!(found(&ps).is_empty());
        // Without the server's answer.
        ps.pop();
        assert!(found(&ps).is_empty());
    }

    #[test]
    fn reads_the_change() {
        let c = parse_change(&change(182, [1053.0, 1463.0, 84.0], 7, 1)).unwrap();
        assert_eq!(
            (c.to_zone_id, c.to_instance, c.why, c.ok),
            (182, 0xffff, 7, 1)
        );
        assert_eq!((c.x, c.y, c.z), (1053.0, 1463.0, 84.0));
        assert!(parse_change(&[0u8; 99]).is_none());
    }
}
