//! A zone's doors, and where its zone points lead: zone lines, portals,
//! the Plane of Knowledge's stones.
//!
//! Both come at every zone-in (EverQuest, December 2026), in the zone's
//! session; neither says which zone it is, so each is placed by the
//! session's zone-in, as spawns are ([`crate::spawn::Placer`]).
//!
//! The doors message, opcode [`DOORS`], is one 136-byte record per door
//! (all little-endian; positions are f32):
//!
//! | where | what                                                          |
//! |------:|---------------------------------------------------------------|
//! | 0     | the model, NUL-terminated in 32 bytes (`OBP_PORTAL_GREED`)     |
//! | 32    | x, y, z, heading (512 a full turn)                             |
//! | 48    | not read                                                      |
//! | 52    | the same four again (where it stands open?)                    |
//! | 68    | not read                                                      |
//! | 72    | size, in percent (u32; 100)                                   |
//! | 80    | door id (u32), from 1, the zone's own                          |
//! | 84    | open type (u8), then 3 bytes not read                          |
//! | 88    | a parameter (i32; -1 none): for open types 57 and 58, the zone |
//! |       | point the door sends you through                              |
//! | 92    | 44 bytes not read                                             |
//!
//! `x` is /loc's first number, as in the other records: the four doors of
//! the Plane of Love's Petalwick Inn frame the spot its "Investigate
//! Petalwick Inn" step was done.
//!
//! The zone points message, opcode [`ZONE_POINTS`]: a count (u32), then 32
//! bytes per point, then 32 bytes that are left-over memory (all 0xff in
//! some zones, pointers in others) and not read:
//!
//! | where | what                                                  |
//! |------:|-------------------------------------------------------|
//! | 0     | the point's number (u32), the zone's own               |
//! | 4     | x, y, z, heading where you arrive (f32)                |
//! | 20    | the zone it leads to (u16), its instance (u16)         |
//! | 24    | 8 zero bytes                                          |
//!
//! Read on 2026-12-07 across 15 zones. A point's position is where you
//! arrive in the zone it leads to: the Plane of Greed's point to the Plane
//! of Love lands at (-1207, 443), where the Greed portal stands there.
//! Heading 999 is "keep yours", as EQEmu has it. Walk-through zone lines
//! are points with no door (their regions are in the client's zone
//! files); portals and stones are doors whose parameter names a point: of
//! 555 doors of open type 57 or 58 seen, 474 named one sent in the same
//! zone. The rest lead somewhere the server decides when clicked.

use crate::spawn::{parse_zone, Zone};
use crate::stream::{AppPacket, Flow};
use serde::Serialize;
use std::collections::HashMap;

/// The doors message.
pub const DOORS: u16 = 0x250d;
/// The zone points message.
pub const ZONE_POINTS: u16 = 0x03e5;
/// The door records' layout.
pub const DOOR_LAYOUT: &str = "door-2026-12-07";
/// The zone point records' layout.
pub const POINT_LAYOUT: &str = "zonepoint-2026-12-07";

const DOOR_SIZE: usize = 136;
const POINT_SIZE: usize = 32;
/// After the points, this much that is not read.
const POINT_TRAILER: usize = 32;
/// The open types whose parameter is a zone point.
const TELEPORTS: [u8; 2] = [57, 58];

/// A door as sent, its zone not yet known.
#[derive(Debug, Clone, PartialEq)]
pub struct RawDoor {
    pub id: u32,
    pub name: String,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub heading: f32,
    pub size: u32,
    pub open_type: u8,
    pub param: i32,
}

/// A zone point as sent, its zone not yet known.
#[derive(Debug, Clone, PartialEq)]
pub struct RawPoint {
    pub index: u32,
    pub to_zone_id: u16,
    pub to_instance: u16,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub heading: f32,
}

fn f32_at(b: &[u8], o: usize) -> f32 {
    f32::from_le_bytes(b[o..o + 4].try_into().expect("in bounds"))
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("in bounds"))
}

/// The doors in a doors message; None for anything not laid out as one.
pub fn parse_doors(b: &[u8]) -> Option<Vec<RawDoor>> {
    if b.is_empty() || !b.len().is_multiple_of(DOOR_SIZE) {
        return None;
    }
    b.as_chunks::<DOOR_SIZE>()
        .0
        .iter()
        .map(|r| {
            let end = r[..32].iter().position(|&c| c == 0)?;
            let name = &r[..end];
            if name.len() < 2 || !name.iter().all(|c| c.is_ascii_graphic()) {
                return None;
            }
            let (x, y, z, heading) = (f32_at(r, 32), f32_at(r, 36), f32_at(r, 40), f32_at(r, 44));
            if ![x, y, z, heading]
                .iter()
                .all(|v| v.is_finite() && v.abs() < 100_000.0)
            {
                return None;
            }
            Some(RawDoor {
                id: u32_at(r, 80),
                name: String::from_utf8_lossy(name).into_owned(),
                x,
                y,
                z,
                heading,
                size: u32_at(r, 72),
                open_type: r[84],
                param: u32_at(r, 88) as i32,
            })
        })
        .collect()
}

/// The points in a zone points message; None for anything not laid out as
/// one.
pub fn parse_points(b: &[u8]) -> Option<Vec<RawPoint>> {
    let n = u32_at(b.get(..4)?, 0) as usize;
    if n > 500 || b.len() != 4 + n * POINT_SIZE + POINT_TRAILER {
        return None;
    }
    b[4..4 + n * POINT_SIZE]
        .as_chunks::<POINT_SIZE>()
        .0
        .iter()
        .map(|r| {
            let (x, y, z, heading) = (f32_at(r, 4), f32_at(r, 8), f32_at(r, 12), f32_at(r, 16));
            if ![x, y, z, heading].iter().all(|v| v.is_finite())
                || r[24..32].iter().any(|&c| c != 0)
            {
                return None;
            }
            Some(RawPoint {
                index: u32_at(r, 0),
                to_zone_id: u16::from_le_bytes([r[20], r[21]]),
                to_instance: u16::from_le_bytes([r[22], r[23]]),
                x,
                y,
                z,
                heading,
            })
        })
        .collect()
}

/// A door, placed in its zone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Door {
    pub zone: String,
    pub zone_id: u16,
    pub id: u32,
    /// The model: `OBJ_INTDOOR`, `OBP_PORTAL_GREED`, `POKTELE500`.
    pub name: String,
    /// /loc's first number.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    /// 512 a full turn.
    pub heading: f32,
    pub size: u32,
    pub open_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param: Option<i32>,
    /// For a door that sends you through a zone point sent with it: the
    /// point, and the zone it leads to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub point: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_zone_id: Option<u16>,
}

impl Door {
    pub fn key(&self) -> String {
        format!("{}/{}", self.zone, self.id)
    }

    pub fn name(&self) -> String {
        format!("{} door {} {}", self.zone, self.id, self.name)
    }
}

/// Where a zone point leads.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Point {
    pub zone: String,
    pub zone_id: u16,
    pub index: u32,
    pub to_zone_id: u16,
    #[serde(skip_serializing_if = "is_zero")]
    pub to_instance: u16,
    /// Where you arrive in `to_zone_id`; /loc's first number.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    /// 512 a full turn; absent for 999, "keep yours".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading: Option<f32>,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

impl Point {
    pub fn key(&self) -> String {
        format!("{}/{}", self.zone, self.index)
    }

    pub fn name(&self) -> String {
        format!(
            "{} point {} to zone {}",
            self.zone, self.index, self.to_zone_id
        )
    }
}

/// The doors and the zone points found, each with when it was sent.
pub type Found = (Vec<(Door, f64)>, Vec<(Point, f64)>);

/// A zone with the doors and points sent for it.
type Placed = (Zone, Vec<(RawDoor, f64)>, Vec<(RawPoint, f64)>);

#[derive(Default)]
struct Session {
    zone: Option<Option<Zone>>,
    doors: Vec<(RawDoor, f64)>,
    points: Vec<(RawPoint, f64)>,
}

/// The doors and zone points in `packets`, each placed in its zone, with
/// when each was sent. Guild halls and houses (doors players place) are
/// left out.
pub fn doors_and_points(packets: &[AppPacket]) -> Found {
    let mut sessions: HashMap<(Flow, u32), Session> = HashMap::new();
    let mut done: Vec<Placed> = Vec::new();
    let flush = |s: &mut Session, done: &mut Vec<Placed>| {
        if let Some(Some(z)) = &s.zone {
            if !s.doors.is_empty() || !s.points.is_empty() {
                done.push((
                    z.clone(),
                    std::mem::take(&mut s.doors),
                    std::mem::take(&mut s.points),
                ));
            }
        }
        s.doors.clear();
        s.points.clear();
    };
    for p in packets {
        let at = (p.flow.min(p.flow.reverse()), p.session);
        if let Some(z) = parse_zone(&p.body) {
            let s = sessions.entry(at).or_default();
            // What came before the zone-in is this zone's too.
            s.zone = Some((!z.is_player_built()).then_some(z));
            flush(s, &mut done);
            continue;
        }
        let s = match p.opcode {
            DOORS | ZONE_POINTS => sessions.entry(at).or_default(),
            _ => continue,
        };
        if p.opcode == DOORS {
            if let Some(d) = parse_doors(&p.body) {
                s.doors.extend(d.into_iter().map(|d| (d, p.ts)));
            }
        } else if let Some(pts) = parse_points(&p.body) {
            s.points.extend(pts.into_iter().map(|d| (d, p.ts)));
        }
        if s.zone.is_some() {
            flush(s, &mut done);
        }
    }
    let (mut doors, mut points) = (Vec::new(), Vec::new());
    // A zone's points, as last sent, for its doors to name.
    let mut known: HashMap<u16, HashMap<u32, u16>> = HashMap::new();
    for (z, _, pts) in &done {
        let m = known.entry(z.id).or_default();
        for (pt, _) in pts {
            m.insert(pt.index, pt.to_zone_id);
        }
    }
    for (z, ds, pts) in done {
        for (pt, ts) in pts {
            points.push((
                Point {
                    zone: z.short.clone(),
                    zone_id: z.id,
                    index: pt.index,
                    to_zone_id: pt.to_zone_id,
                    to_instance: pt.to_instance,
                    x: pt.x,
                    y: pt.y,
                    z: pt.z,
                    heading: (pt.heading != 999.0).then_some(pt.heading),
                },
                ts,
            ));
        }
        for (d, ts) in ds {
            let to = (TELEPORTS.contains(&d.open_type) && d.param >= 0)
                .then(|| known.get(&z.id)?.get(&(d.param as u32)).copied())
                .flatten();
            doors.push((
                Door {
                    zone: z.short.clone(),
                    zone_id: z.id,
                    id: d.id,
                    name: d.name,
                    x: d.x,
                    y: d.y,
                    z: d.z,
                    heading: d.heading,
                    size: d.size,
                    open_type: d.open_type,
                    param: (d.param >= 0).then_some(d.param),
                    point: to.map(|_| d.param as u32),
                    to_zone_id: to,
                },
                ts,
            ));
        }
    }
    (doors, points)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::stream::Flow;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn packet(opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        AppPacket {
            flow: Flow {
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 2082),
                dst: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50000),
            },
            session: 1,
            opcode,
            body,
            ts,
        }
    }

    pub(crate) fn door(name: &str, id: u32, pos: [f32; 4], open_type: u8, param: i32) -> Vec<u8> {
        let mut r = vec![0u8; DOOR_SIZE];
        r[..name.len()].copy_from_slice(name.as_bytes());
        for (i, v) in pos.iter().enumerate() {
            r[32 + 4 * i..36 + 4 * i].copy_from_slice(&v.to_le_bytes());
            r[52 + 4 * i..56 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        r[72..76].copy_from_slice(&100u32.to_le_bytes());
        r[80..84].copy_from_slice(&id.to_le_bytes());
        r[84] = open_type;
        r[88..92].copy_from_slice(&param.to_le_bytes());
        r
    }

    pub(crate) fn points(pts: &[(u32, u16, [f32; 4])]) -> Vec<u8> {
        let mut b = (pts.len() as u32).to_le_bytes().to_vec();
        for (i, z, pos) in pts {
            b.extend(i.to_le_bytes());
            for v in pos {
                b.extend(v.to_le_bytes());
            }
            b.extend(z.to_le_bytes());
            b.extend([0u8; 10]);
        }
        b.extend([0xffu8; POINT_TRAILER]);
        b
    }

    #[test]
    fn reads_doors_and_points() {
        let mut b = door(
            "OBJ_PORTAL_SWITCH",
            84,
            [-290.0, 2124.7, -22.0, 119.0],
            57,
            89,
        );
        b.extend(door("OBJ_INTDOOR", 2, [86.25, -68.6, 37.8, 0.0], 27, -1));
        let d = parse_doors(&b).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].id, d[0].open_type, d[0].param), (84, 57, 89));
        assert_eq!(d[0].name, "OBJ_PORTAL_SWITCH");
        assert_eq!((d[1].x, d[1].size), (86.25, 100));
        assert!(parse_doors(&b[..b.len() - 1]).is_none());

        let p = points(&[(89, 889, [-2305.0, 2626.0, 256.0, 103.0])]);
        assert_eq!(p.len(), 68, "one point, as the Guild Lobby's");
        let got = parse_points(&p).unwrap();
        assert_eq!(
            (got[0].index, got[0].to_zone_id, got[0].x),
            (89, 889, -2305.0)
        );
        assert!(parse_points(&p[..p.len() - 1]).is_none());
        assert_eq!(parse_points(&points(&[])).unwrap(), vec![]);
    }

    /// A zone-in message as the server sends one, for `parse_zone`.
    pub(crate) fn zone_in(short: &str, long: &str, id: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(short.as_bytes());
        b.push(0);
        b.extend(long.as_bytes());
        b.push(0);
        b.extend([0u8; 4]);
        b.extend(short.as_bytes());
        b.push(0);
        b.extend([0u8; 5]);
        b.extend(id.to_le_bytes());
        b.resize(400, 0);
        b
    }

    #[test]
    fn a_portal_names_where_it_leads() {
        assert!(parse_zone(&zone_in("polove", "Amaranth, Plane of Love", 888)).is_some());
        let mut doors = door(
            "OBJ_PORTAL_SWITCH",
            84,
            [-290.0, 2124.7, -22.0, 119.0],
            57,
            89,
        );
        doors.extend(door(
            "OBJ_HODOORLEFT",
            66,
            [-509.2, 490.2, 2.1, 56.0],
            85,
            3,
        ));
        let ps = vec![
            packet(
                ZONE_POINTS,
                points(&[
                    (89, 889, [-2305.0, 2626.0, 256.0, 999.0]),
                    (3, 203, [0.0; 4]),
                ]),
                1.0,
            ),
            packet(
                0x1111,
                zone_in("polove", "Amaranth, Plane of Love", 888),
                2.0,
            ),
            packet(DOORS, doors, 3.0),
        ];
        let (doors, points) = doors_and_points(&ps);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].0.key(), "polove/89");
        assert_eq!(points[0].0.heading, None, "999 is keep yours");
        let portal = &doors[0].0;
        assert_eq!((portal.point, portal.to_zone_id), (Some(89), Some(889)));
        assert_eq!(portal.key(), "polove/84");
        // A house door's parameter is not a point, whatever its value.
        assert_eq!((doors[1].0.param, doors[1].0.to_zone_id), (Some(3), None));
    }
}
